package logs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zenstier/agent/internal/protocol"
)

// Publisher sends one frame on a follow session's output topic.
type Publisher func(sessionID string, f protocol.LogFrame) error

// Manager owns the live follow sessions on this host.
type Manager struct {
	runner  *Runner
	publish Publisher
	log     *slog.Logger
	max     int

	// Tunables; tests shorten them.
	FlushEvery time.Duration // batch interval (500ms)
	RatePerSec int           // entries per second per session (200)
	BatchMax   int           // entries per frame (200)
	PollEvery  time.Duration // file follow poll (1s)
	MinLife    time.Duration // floor for the idle and total limits (MinFollowIdle)

	mu       sync.Mutex
	sessions map[string]*follow
}

type follow struct {
	id        string
	keepalive chan struct{}
	stop      chan string
	stopOnce  sync.Once
}

func (f *follow) end(reason string) {
	f.stopOnce.Do(func() { f.stop <- reason })
}

// NewManager allows at most max concurrent follows (MaxFollowSessions when
// max <= 0).
func NewManager(runner *Runner, max int, publish Publisher, log *slog.Logger) *Manager {
	if max <= 0 {
		max = MaxFollowSessions
	}
	return &Manager{
		runner: runner, publish: publish, log: log, max: max,
		FlushEvery: 500 * time.Millisecond, RatePerSec: 200, BatchMax: 200, PollEvery: time.Second, MinLife: MinFollowIdle,
		sessions: map[string]*follow{},
	}
}

// Open validates a log_follow and starts it. An error means nothing was
// started; the source is checked before the slot is taken, so a host
// without journald answers at once.
func (m *Manager) Open(req *protocol.LogRequest) error {
	q, err := Validate(req, m.runner.now(), true)
	if err != nil {
		return err
	}
	if !ValidSessionID(req.SessionID) {
		return invalid("invalid session id")
	}
	idle := clampDuration(req.IdleSec, DefaultFollowIdle, m.MinLife, MaxFollowIdle)
	maxLife := clampDuration(req.MaxSec, DefaultFollowMax, m.MinLife, HardFollowMax)

	// Fail fast on a missing source.
	switch q.Source {
	case protocol.LogSourceJournal:
		if _, err := m.runner.journalctl(); err != nil {
			return err
		}
	case protocol.LogSourceFile:
		f, _, err := openConfined(m.runner.logRoot(), q.Path)
		if err != nil {
			return err
		}
		f.Close()
	}

	m.mu.Lock()
	if _, dup := m.sessions[req.SessionID]; dup {
		m.mu.Unlock()
		return invalid("log session already open")
	}
	if len(m.sessions) >= m.max {
		m.mu.Unlock()
		return &BusyError{msg: fmt.Sprintf("too many live log views on this device (max %d)", m.max)}
	}
	s := &follow{id: req.SessionID, keepalive: make(chan struct{}, 1), stop: make(chan string, 1)}
	m.sessions[s.id] = s
	m.mu.Unlock()

	go m.run(s, q, idle, maxLife)
	m.log.Info("log follow opened", "session", s.id, "source", q.Source)
	return nil
}

// BusyError: the per-device follow limit is reached.
type BusyError struct{ msg string }

func (e *BusyError) Error() string { return e.msg }

// IsBusy reports whether err is the follow limit.
func IsBusy(err error) bool {
	var e *BusyError
	return errors.As(err, &e)
}

func clampDuration(sec int, def, min, max time.Duration) time.Duration {
	d := time.Duration(sec) * time.Second
	if d <= 0 {
		d = def
	}
	if d < min {
		d = min
	}
	if d > max {
		d = max
	}
	return d
}

// HandleInput applies one frame from the server: "k" keeps the session
// alive, "c" closes it. Frames for unknown sessions are ignored.
func (m *Manager) HandleInput(sessionID string, payload []byte) {
	m.mu.Lock()
	s := m.sessions[sessionID]
	m.mu.Unlock()
	if s == nil {
		return
	}
	var f protocol.LogFrame
	if err := json.Unmarshal(payload, &f); err != nil {
		return
	}
	switch f.T {
	case "k":
		select {
		case s.keepalive <- struct{}{}:
		default:
		}
	case "c":
		s.end("closed by user")
	}
}

// CloseAll ends every session; called when the broker connection drops and
// at shutdown.
func (m *Manager) CloseAll(reason string) {
	m.mu.Lock()
	all := make([]*follow, 0, len(m.sessions))
	for _, s := range m.sessions {
		all = append(all, s)
	}
	m.mu.Unlock()
	for _, s := range all {
		s.end(reason)
	}
}

// Count is the number of live sessions.
func (m *Manager) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sessions)
}

// Probe returns once the session table is usable; a watchdog liveness check.
func (m *Manager) Probe() { _ = m.Count() }

func (m *Manager) run(s *follow, q *Query, idle, maxLife time.Duration) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	entries := make(chan protocol.LogEntry, 1024)
	var dropped atomic.Int64
	emit := func(e protocol.LogEntry) {
		if q.Match != nil && !q.Match(e.Message) {
			return
		}
		select {
		case entries <- e:
		default:
			dropped.Add(1) // the batcher is behind; never block the source
		}
	}
	srcDone := make(chan error, 1)
	go func() {
		var err error
		if q.Source == protocol.LogSourceFile {
			err = m.followFile(ctx, q, emit)
		} else {
			err = m.followJournal(ctx, q, emit)
		}
		srcDone <- err
	}()

	var (
		seq    int64
		batch  []protocol.LogEntry
		bytes  int
		tokens = float64(m.RatePerSec)
		last   = time.Now()
	)
	flush := func() {
		d := int(dropped.Swap(0))
		if len(batch) == 0 && d == 0 {
			return
		}
		seq++
		if err := m.publish(s.id, protocol.LogFrame{T: "l", Seq: seq, Entries: batch, Dropped: d}); err != nil {
			m.log.Warn("log frame not delivered", "session", s.id, "err", err)
		}
		batch, bytes = nil, 0
	}
	take := func() bool {
		now := time.Now()
		tokens += now.Sub(last).Seconds() * float64(m.RatePerSec)
		last = now
		if tokens > float64(m.RatePerSec) {
			tokens = float64(m.RatePerSec)
		}
		if tokens < 1 {
			return false
		}
		tokens--
		return true
	}

	ticker := time.NewTicker(m.FlushEvery)
	defer ticker.Stop()
	idleTimer := time.NewTimer(idle)
	defer idleTimer.Stop()
	maxTimer := time.NewTimer(maxLife)
	defer maxTimer.Stop()

	reason := ""
loop:
	for {
		select {
		case e := <-entries:
			if !take() {
				dropped.Add(1)
				continue
			}
			size := entrySize(e)
			if bytes+size > MaxResultBytes {
				flush()
			}
			batch = append(batch, e)
			bytes += size
			if len(batch) >= m.BatchMax {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-s.keepalive:
			if !idleTimer.Stop() {
				<-idleTimer.C
			}
			idleTimer.Reset(idle)
		case <-idleTimer.C:
			reason = "idle timeout (no keepalive from the server)"
			break loop
		case <-maxTimer.C:
			reason = "session time limit"
			break loop
		case r := <-s.stop:
			reason = r
			break loop
		case err := <-srcDone:
			reason = "log source ended"
			if err != nil {
				reason = "log source failed: " + err.Error()
			}
			break loop
		}
	}
	cancel()
	// Whatever the source already produced still goes out.
	for drained := false; !drained; {
		select {
		case e := <-entries:
			if len(batch) < m.BatchMax {
				batch = append(batch, e)
			} else {
				dropped.Add(1)
			}
		default:
			drained = true
		}
	}
	flush()

	m.mu.Lock()
	delete(m.sessions, s.id)
	m.mu.Unlock()
	if err := m.publish(s.id, protocol.LogFrame{T: "x", Reason: reason}); err != nil {
		m.log.Warn("log follow end not delivered", "session", s.id, "err", err)
	}
	m.log.Info("log follow closed", "session", s.id, "reason", reason)
}

// followJournal runs journalctl --follow until ctx ends.
func (m *Manager) followJournal(ctx context.Context, q *Query, emit func(protocol.LogEntry)) error {
	cmd, stdout, stderr, err := m.runner.startJournal(ctx, q, true)
	if err != nil {
		return err
	}
	_ = readLines(stdout, maxJournalLine, func(line []byte) bool {
		if e, ok := parseJournalEntry(line); ok {
			emit(e)
		}
		return ctx.Err() == nil
	})
	werr := cmd.Wait()
	if ctx.Err() != nil {
		return nil
	}
	if werr != nil {
		if msg := stderr.String(); msg != "" {
			return errors.New(msg)
		}
		return werr
	}
	return nil
}

// followFile replays the last q.Lines matching lines, then polls the file
// for appended data. A truncated or replaced (rotated) file is reopened,
// through the same confinement, from its start.
func (m *Manager) followFile(ctx context.Context, q *Query, emit func(protocol.LogEntry)) error {
	root := m.runner.logRoot()
	f, info, err := openConfined(root, q.Path)
	if err != nil {
		return err
	}
	defer func() { f.Close() }()

	if q.Lines > 0 {
		lines, _, _, err := tailLines(f, info.Size(), m.runner.maxFileScan())
		if err != nil {
			return err
		}
		var matched []string
		for i := len(lines) - 1; i >= 0 && len(matched) < q.Lines; i-- {
			if q.Match == nil || q.Match(lines[i]) {
				matched = append(matched, lines[i])
			}
		}
		for i := len(matched) - 1; i >= 0; i-- {
			emit(protocol.LogEntry{Message: matched[i]})
		}
	}

	offset := info.Size()
	var partial []byte
	buf := make([]byte, 256<<10)
	ticker := time.NewTicker(m.PollEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
		cur, statErr := os.Stat(q.Path)
		rotated := statErr == nil && !os.SameFile(cur, info)
		truncated := statErr == nil && !rotated && cur.Size() < offset
		if rotated || truncated {
			nf, ninfo, err := openConfined(root, q.Path)
			if err != nil {
				return err
			}
			f.Close()
			f, info, offset, partial = nf, ninfo, 0, nil
		}
		for {
			n, err := f.ReadAt(buf, offset)
			if n > 0 {
				offset += int64(n)
				data := append(partial, buf[:n]...)
				partial = nil
				for {
					i := indexNewline(data)
					if i < 0 {
						break
					}
					emit(protocol.LogEntry{Message: cleanLine(data[:i])})
					data = data[i+1:]
				}
				if len(data) > maxFileLine {
					emit(protocol.LogEntry{Message: cleanLine(data)})
					data = nil
				}
				partial = append([]byte(nil), data...)
			}
			if err != nil || n < len(buf) {
				if err != nil && !errors.Is(err, io.EOF) {
					return err
				}
				break
			}
		}
	}
}

func indexNewline(b []byte) int {
	for i, c := range b {
		if c == '\n' {
			return i
		}
	}
	return -1
}
