// Package spool keeps final command results on disk until the broker has
// acknowledged them.
//
// paho's outbound store is in memory: a result published while the broker is
// unreachable survives a reconnect but not an agent restart, and the dashboard
// then reports a command that actually ran as timed out. Each result is
// therefore written here first and deleted only once its QoS 1 publish is
// acknowledged on a live connection.
//
// One file per result, named by a monotonic sequence so a directory listing is
// the replay order. Files are written to a temp name, fsynced and renamed, so a
// crash leaves either the whole entry or nothing (a stray temp file, removed on
// the next Open).
package spool

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	fileExt   = ".json"
	tmpPrefix = ".tmp-"
	formatV   = 1
)

// ErrTooLarge is returned by Put for a result that alone exceeds MaxBytes.
var ErrTooLarge = errors.New("result exceeds the spool size limit")

// Limits bound the spool. A zero field means no limit on that axis.
type Limits struct {
	MaxEntries int
	MaxBytes   int64
	MaxAge     time.Duration
}

// Entry is one spooled result. The payload stays on disk until Read.
type Entry struct {
	Name    string
	ID      string
	Created time.Time
	Size    int64
}

type record struct {
	V       int             `json:"v"`
	ID      string          `json:"id"`
	Created time.Time       `json:"created"`
	Result  json.RawMessage `json:"result"`
}

type Spool struct {
	dir string
	lim Limits
	log *slog.Logger
	now func() time.Time
	// fsync on every write. Only tests turn it off.
	sync bool

	mu      sync.Mutex
	entries []Entry // sorted by Name, oldest first
	bytes   int64
	lastSeq int64
}

// Open creates the directory if needed and indexes what an earlier run left
// behind. Unreadable entries are logged and removed, never fatal.
func Open(dir string, lim Limits, log *slog.Logger) (*Spool, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create spool dir: %w", err)
	}
	// MkdirAll leaves an existing directory's mode alone; results carry
	// command output, so tighten it.
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("chmod spool dir: %w", err)
	}
	s := &Spool{dir: dir, lim: lim, log: log, now: time.Now, sync: true}
	if err := s.load(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.trimLocked()
	s.mu.Unlock()
	return s, nil
}

func (s *Spool) load() error {
	des, err := os.ReadDir(s.dir)
	if err != nil {
		return fmt.Errorf("read spool dir: %w", err)
	}
	for _, de := range des {
		name := de.Name()
		path := filepath.Join(s.dir, name)
		if strings.HasPrefix(name, tmpPrefix) {
			_ = os.Remove(path) // a write interrupted by a crash
			continue
		}
		if !strings.HasSuffix(name, fileExt) || !de.Type().IsRegular() {
			continue
		}
		seq, err := strconv.ParseInt(strings.TrimSuffix(name, fileExt), 10, 64)
		if err != nil {
			s.discard(path, "unrecognised file name")
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			s.discard(path, err.Error())
			continue
		}
		rec, err := decode(raw)
		if err != nil {
			s.discard(path, err.Error())
			continue
		}
		s.entries = append(s.entries, Entry{
			Name: name, ID: rec.ID, Created: rec.Created, Size: int64(len(raw)),
		})
		s.bytes += int64(len(raw))
		if seq > s.lastSeq {
			s.lastSeq = seq
		}
	}
	sort.Slice(s.entries, func(i, j int) bool { return s.entries[i].Name < s.entries[j].Name })
	if n := len(s.entries); n > 0 {
		s.log.Info("spooled results pending", "count", n, "bytes", s.bytes)
	}
	return nil
}

func decode(raw []byte) (record, error) {
	var rec record
	if err := json.Unmarshal(raw, &rec); err != nil {
		return rec, fmt.Errorf("corrupt entry: %w", err)
	}
	if rec.V != formatV || rec.ID == "" || len(rec.Result) == 0 || rec.Result[0] != '{' {
		return rec, errors.New("corrupt entry: missing fields")
	}
	return rec, nil
}

func (s *Spool) discard(path, reason string) {
	s.log.Warn("removing unreadable spool entry", "file", filepath.Base(path), "reason", reason)
	_ = os.Remove(path)
}

// Put durably stores a result. When Put returns nil the entry survives a crash.
func (s *Spool) Put(id string, result []byte) (Entry, error) {
	now := s.now()
	raw, err := json.Marshal(record{V: formatV, ID: id, Created: now.UTC(), Result: result})
	if err != nil {
		return Entry{}, fmt.Errorf("encode spool entry: %w", err)
	}
	if s.lim.MaxBytes > 0 && int64(len(raw)) > s.lim.MaxBytes {
		return Entry{}, ErrTooLarge
	}

	s.mu.Lock()
	seq := now.UnixNano()
	if seq <= s.lastSeq {
		seq = s.lastSeq + 1
	}
	s.lastSeq = seq
	s.mu.Unlock()

	e := Entry{Name: fmt.Sprintf("%020d%s", seq, fileExt), ID: id, Created: now, Size: int64(len(raw))}
	if err := writeAtomic(s.dir, e.Name, raw, s.sync); err != nil {
		return Entry{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	// Concurrent Puts can finish out of sequence order.
	i := sort.Search(len(s.entries), func(i int) bool { return s.entries[i].Name > e.Name })
	s.entries = append(s.entries, Entry{})
	copy(s.entries[i+1:], s.entries[i:])
	s.entries[i] = e
	s.bytes += e.Size
	s.trimLocked()
	return e, nil
}

func writeAtomic(dir, name string, data []byte, sync bool) error {
	f, err := os.CreateTemp(dir, tmpPrefix+"*") // 0600
	if err != nil {
		return fmt.Errorf("create spool entry: %w", err)
	}
	tmp := f.Name()
	fail := func(err error) error {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("write spool entry: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if sync {
		if err := f.Sync(); err != nil {
			return fail(err)
		}
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("write spool entry: %w", err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("commit spool entry: %w", err)
	}
	// The rename is only durable once the directory itself is synced.
	if sync {
		if d, err := os.Open(dir); err == nil {
			_ = d.Sync()
			d.Close()
		}
	}
	return nil
}

// trimLocked enforces the limits: expired entries first, then the oldest until
// the count and size fit.
func (s *Spool) trimLocked() {
	if s.lim.MaxAge > 0 {
		cutoff := s.now().Add(-s.lim.MaxAge)
		kept := s.entries[:0]
		for _, e := range s.entries {
			if e.Created.Before(cutoff) {
				s.dropLocked(e, "older than max_age")
				continue
			}
			kept = append(kept, e)
		}
		s.entries = kept
	}
	for len(s.entries) > 0 &&
		((s.lim.MaxEntries > 0 && len(s.entries) > s.lim.MaxEntries) ||
			(s.lim.MaxBytes > 0 && s.bytes > s.lim.MaxBytes)) {
		s.dropLocked(s.entries[0], "spool full")
		s.entries = s.entries[1:]
	}
}

func (s *Spool) dropLocked(e Entry, reason string) {
	s.log.Warn("dropping undelivered command result",
		"command_id", e.ID, "reason", reason, "spooled_at", e.Created.UTC().Format(time.RFC3339))
	_ = os.Remove(filepath.Join(s.dir, e.Name))
	s.bytes -= e.Size
}

// Entries returns the pending entries, oldest first, after expiring any that
// have outlived MaxAge.
func (s *Spool) Entries() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.trimLocked()
	return append([]Entry(nil), s.entries...)
}

// Len is the number of pending entries.
func (s *Spool) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}

// Read returns the stored result payload. An entry that has become unreadable
// is removed and reported as an error.
func (s *Spool) Read(e Entry) ([]byte, error) {
	path := filepath.Join(s.dir, e.Name)
	raw, err := os.ReadFile(path)
	if err == nil {
		var rec record
		if rec, err = decode(raw); err == nil {
			return rec.Result, nil
		}
	} else if errors.Is(err, os.ErrNotExist) {
		s.Remove(e) // trimmed or acknowledged meanwhile
		return nil, err
	}
	s.log.Warn("removing unreadable spool entry", "file", e.Name, "command_id", e.ID, "reason", err.Error())
	s.Remove(e)
	return nil, err
}

// Remove deletes an entry, typically once its publish was acknowledged.
func (s *Spool) Remove(e Entry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.entries {
		if s.entries[i].Name == e.Name {
			s.bytes -= s.entries[i].Size
			s.entries = append(s.entries[:i], s.entries[i+1:]...)
			break
		}
	}
	_ = os.Remove(filepath.Join(s.dir, e.Name))
}
