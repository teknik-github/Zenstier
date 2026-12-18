package cmdsig

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Command lifetime. The server signs commands valid for at most
// ServerCommandLifetime; the agent accepts up to MaxCommandLifetime ahead of
// its own clock, which leaves the difference for clock skew. A command is
// remembered until it expires, so a replay inside its lifetime is caught.
const (
	ServerCommandLifetime = 5 * time.Minute
	MaxCommandLifetime    = 10 * time.Minute
)

// ErrReplayFull: more unexpired commands than the cache holds. Refusing is
// the safe answer; at the server's rates this never happens.
var ErrReplayFull = errors.New("too many recent commands to track; refusing")

// CheckExpiry applies the lifetime rules to a verified command.
func CheckExpiry(expires, now time.Time) error {
	switch {
	case expires.IsZero():
		return errors.New("signed command has no expires_at")
	case now.After(expires):
		return ErrExpired
	case expires.Sub(now) > MaxCommandLifetime:
		return fmt.Errorf("expires_at is %s ahead, more than the %s allowed (check both clocks)",
			expires.Sub(now).Round(time.Second), MaxCommandLifetime)
	}
	return nil
}

// ErrExpired: the command's lifetime is over.
var ErrExpired = errors.New("command expired before delivery")

// ReplayCache remembers verified command ids until they expire. With a path
// it is also kept on disk, so a restart does not reopen the window.
type ReplayCache struct {
	mu      sync.Mutex
	seen    map[string]time.Time
	max     int
	path    string
	persist bool
}

// NewReplayCache loads path (if not empty) and drops expired entries. A path
// that cannot be read leaves an in-memory cache and returns the error so the
// caller can say so.
func NewReplayCache(path string, max int, now time.Time) (*ReplayCache, error) {
	if max <= 0 {
		max = 4096
	}
	c := &ReplayCache{seen: map[string]time.Time{}, max: max, path: path, persist: path != ""}
	if path == "" {
		return c, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return c, nil
		}
		return c, err
	}
	var stored map[string]time.Time
	if err := json.Unmarshal(raw, &stored); err != nil {
		return c, fmt.Errorf("replay cache %s is corrupt: %w", path, err)
	}
	for id, exp := range stored {
		if now.Before(exp) {
			c.seen[id] = exp
		}
	}
	return c, nil
}

// Add records id until expires. It returns false for an id already seen and
// unexpired.
func (c *ReplayCache) Add(id string, expires, now time.Time) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, exp := range c.seen {
		if !now.Before(exp) {
			delete(c.seen, k)
		}
	}
	if _, dup := c.seen[id]; dup {
		return false, nil
	}
	if len(c.seen) >= c.max {
		return false, ErrReplayFull
	}
	c.seen[id] = expires
	if c.persist {
		if err := c.save(); err != nil {
			// Kept in memory: the restart window is the only loss.
			return true, fmt.Errorf("persist replay cache: %w", err)
		}
	}
	return true, nil
}

// Len is the number of tracked ids.
func (c *ReplayCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.seen)
}

func (c *ReplayCache) save() error {
	out, err := json.Marshal(c.seen)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(c.path), 0o700); err != nil {
		return err
	}
	// A fresh 0600 file each time: WriteFile onto a leftover temp file would
	// keep that file's mode.
	f, err := os.CreateTemp(filepath.Dir(c.path), "."+filepath.Base(c.path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(out); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, c.path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// ── Input frames ────────────────────────────────────────────────────────────

// Frame sequence numbers are the server's clock in microseconds, made
// strictly increasing per server process. Frames can arrive slightly out of
// order (two HTTP requests in flight), so the guard accepts any unseen seq
// within FrameWindow below the highest seen, like an IPsec replay window, and
// refuses everything older or repeated.
const (
	FrameWindow    = int64(10 * time.Second / time.Microsecond)
	FrameMaxSkew   = MaxCommandLifetime
	maxFrameSeen   = 4096
	maxFrameGuards = 256
)

// ErrFrameReplay: a seq already seen, or older than the window.
var ErrFrameReplay = errors.New("input frame replayed or too old")

type window struct {
	max  int64
	seen map[int64]struct{}
	used time.Time
}

// FrameGuard tracks one window per session target. Windows are only created
// for frames whose signature verified, so an attacker cannot fill it.
type FrameGuard struct {
	mu      sync.Mutex
	windows map[string]*window
	// floor rises to the highest seq of any window evicted for space, so an
	// evicted session's frames stay refused.
	floor int64
}

func NewFrameGuard() *FrameGuard { return &FrameGuard{windows: map[string]*window{}} }

// Accept records seq for target, or refuses it.
func (g *FrameGuard) Accept(target string, seq int64, now time.Time) error {
	if seq <= 0 {
		return errors.New("input frame has no seq")
	}
	skew := now.UnixMicro() - seq
	if skew < 0 {
		skew = -skew
	}
	if skew > int64(FrameMaxSkew/time.Microsecond) {
		return fmt.Errorf("input frame seq is %s away from this agent's clock", time.Duration(skew)*time.Microsecond)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if seq <= g.floor {
		return ErrFrameReplay
	}
	w := g.windows[target]
	if w == nil {
		if len(g.windows) >= maxFrameGuards {
			g.evictLocked()
		}
		w = &window{seen: map[int64]struct{}{}}
		g.windows[target] = w
	}
	if seq <= w.max-FrameWindow {
		return ErrFrameReplay
	}
	if _, dup := w.seen[seq]; dup {
		return ErrFrameReplay
	}
	if len(w.seen) >= maxFrameSeen {
		return ErrReplayFull
	}
	w.seen[seq] = struct{}{}
	w.used = now
	if seq > w.max {
		w.max = seq
		for s := range w.seen {
			if s <= w.max-FrameWindow {
				delete(w.seen, s)
			}
		}
	}
	return nil
}

// evictLocked makes room by dropping the least recently used window, which
// belongs to a session that has ended (at most a handful are ever live).
// Its frames would go nowhere anyway; the floor keeps them refused.
func (g *FrameGuard) evictLocked() {
	var oldest string
	var at time.Time
	for k, w := range g.windows {
		if oldest == "" || w.used.Before(at) {
			oldest, at = k, w.used
		}
	}
	if w := g.windows[oldest]; w != nil && w.max > g.floor {
		g.floor = w.max
	}
	delete(g.windows, oldest)
}
