package pty

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zenstier/agent/internal/protocol"
)

type recorder struct {
	mu      sync.Mutex
	out     strings.Builder
	lastSeq int64
	exit    *protocol.PtyFrame
	done    chan struct{}
}

func (r *recorder) publish(_ string, f protocol.PtyFrame) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch f.T {
	case "o":
		if f.Seq != r.lastSeq+1 {
			panic("output sequence gap")
		}
		r.lastSeq = f.Seq
		b, _ := base64.StdEncoding.DecodeString(f.D)
		r.out.Write(b)
	case "x":
		r.exit = &f
		close(r.done)
	}
	return nil
}

func input(t *testing.T, m *Manager, id string, f protocol.PtyFrame) {
	t.Helper()
	b, _ := json.Marshal(f)
	m.HandleInput(id, b)
}

func typeLine(t *testing.T, m *Manager, id, line string) {
	input(t, m, id, protocol.PtyFrame{T: "i", D: base64.StdEncoding.EncodeToString([]byte(line))})
}

func waitFor(t *testing.T, r *recorder, text string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		// The echo of the typed line contains the unexpanded $((6*7)), so
		// only the shell's own output matches.
		ok := strings.Contains(r.out.String(), text)
		r.mu.Unlock()
		if ok {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %q", text)
}

func TestShellSessionRoundTrip(t *testing.T) {
	rec := &recorder{done: make(chan struct{})}
	m := NewManager(Limits{MaxSessions: 2}, rec.publish, slog.New(slog.NewTextHandler(io.Discard, nil)))
	id := "session-roundtrip-1"
	if err := m.Open(&protocol.PtyOpen{SessionID: id, Cols: 100, Rows: 30}); err != nil {
		t.Fatal(err)
	}
	// The terminal must be a real tty with the requested size.
	typeLine(t, m, id, "stty size; tty; echo marker-$((6*7))\n")
	waitFor(t, rec, "marker-42")
	input(t, m, id, protocol.PtyFrame{T: "r", Cols: 120, Rows: 40})
	typeLine(t, m, id, "stty size; exit 3\n")

	select {
	case <-rec.done:
	case <-time.After(10 * time.Second):
		t.Fatalf("shell did not exit; output so far:\n%s", rec.out.String())
	}
	out := rec.out.String()
	for _, want := range []string{"30 100", "/dev/pts/", "marker-42", "40 120"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if rec.exit.Code == nil || *rec.exit.Code != 3 {
		t.Errorf("exit frame %+v", rec.exit)
	}
}

func TestCloseAndLimits(t *testing.T) {
	rec := &recorder{done: make(chan struct{})}
	m := NewManager(Limits{MaxSessions: 1}, rec.publish, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := m.Open(&protocol.PtyOpen{SessionID: "bad/id+#"}); err == nil {
		t.Fatal("session id with topic characters accepted")
	}
	if err := m.Open(&protocol.PtyOpen{SessionID: "session-limit-1"}); err != nil {
		t.Fatal(err)
	}
	if err := m.Open(&protocol.PtyOpen{SessionID: "session-limit-2"}); err == nil {
		t.Fatal("session limit not enforced")
	}
	input(t, m, "session-limit-1", protocol.PtyFrame{T: "c"})
	select {
	case <-rec.done:
	case <-time.After(10 * time.Second):
		t.Fatal("close did not end the session")
	}
	if rec.exit.Reason != "closed by user" {
		t.Errorf("reason %q", rec.exit.Reason)
	}
}

func TestIdleTimeout(t *testing.T) {
	rec := &recorder{done: make(chan struct{})}
	m := NewManager(Limits{MaxSessions: 1}, rec.publish, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := m.Open(&protocol.PtyOpen{SessionID: "session-idle-1", IdleSec: 1}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-rec.done:
	case <-time.After(10 * time.Second):
		t.Fatal("idle session was not closed")
	}
	if rec.exit.Reason != "idle timeout" {
		t.Errorf("reason %q", rec.exit.Reason)
	}
}

// The sender's idle limit is capped locally: a pty_open asking for an hour
// of idle time on a host capped at one second is closed after a second.
func TestIdleLimitCappedLocally(t *testing.T) {
	rec := &recorder{done: make(chan struct{})}
	m := NewManager(Limits{MaxSessions: 1, MaxIdle: time.Second}, rec.publish, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := m.Open(&protocol.PtyOpen{SessionID: "session-cap-1", IdleSec: 3600, MaxSec: 1 << 30}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-rec.done:
	case <-time.After(10 * time.Second):
		t.Fatal("idle cap not enforced")
	}
	if rec.exit.Reason != "idle timeout" {
		t.Errorf("reason %q", rec.exit.Reason)
	}
}

func TestLifetimesAndSizeClamp(t *testing.T) {
	m := NewManager(Limits{MaxIdle: time.Hour, MaxDuration: 2 * time.Hour}, nil, nil)
	cases := []struct {
		idle, max          int
		wantIdle, wantLife time.Duration
	}{
		{0, 0, defaultIdle, 2 * time.Hour}, // default 4h capped at 2h
		{60, 600, time.Minute, 10 * time.Minute},
		{1 << 62, 1 << 62, time.Hour, 2 * time.Hour}, // no overflow
		{-5, -5, defaultIdle, 2 * time.Hour},
	}
	for _, c := range cases {
		idle, life := m.lifetimes(&protocol.PtyOpen{IdleSec: c.idle, MaxSec: c.max})
		if idle != c.wantIdle || life != c.wantLife {
			t.Errorf("idle=%d max=%d: got %v/%v, want %v/%v", c.idle, c.max, idle, life, c.wantIdle, c.wantLife)
		}
	}
	if cols, rows := clampSize(65535, 65535); cols != MaxCols || rows != MaxRows {
		t.Errorf("size not clamped: %dx%d", cols, rows)
	}
	if cols, rows := clampSize(120, 40); cols != 120 || rows != 40 {
		t.Errorf("normal size changed: %dx%d", cols, rows)
	}
}

// Input frames and CloseAll can reach a session while Open is still starting
// its shell. Run with -race: this is the data race the session mutex fixes.
// CloseAll arriving before the shell exists must still end the session.
func TestInputAndCloseDuringOpen(t *testing.T) {
	for i := 0; i < 5; i++ {
		rec := &recorder{done: make(chan struct{})}
		m := NewManager(Limits{MaxSessions: 1}, rec.publish, slog.New(slog.NewTextHandler(io.Discard, nil)))
		id := fmt.Sprintf("session-race-%d", i)
		resize, _ := json.Marshal(protocol.PtyFrame{T: "r", Cols: 80, Rows: 24})
		keys, _ := json.Marshal(protocol.PtyFrame{T: "i", D: base64.StdEncoding.EncodeToString([]byte("true\n"))})
		stop := make(chan struct{})
		var wg sync.WaitGroup
		for _, frame := range [][]byte{resize, keys} {
			wg.Add(1)
			go func(frame []byte) {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					m.HandleInput(id, frame)
					m.Probe()
				}
			}(frame)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				m.CloseAll()
				time.Sleep(time.Millisecond)
			}
		}()
		if err := m.Open(&protocol.PtyOpen{SessionID: id, Cols: 80, Rows: 24}); err != nil {
			close(stop)
			wg.Wait()
			t.Fatal(err)
		}
		select {
		case <-rec.done:
		case <-time.After(15 * time.Second):
			close(stop)
			wg.Wait()
			t.Fatal("session not closed by CloseAll")
		}
		close(stop)
		wg.Wait()
		if rec.exit.Reason != "agent stopped" {
			t.Errorf("reason %q", rec.exit.Reason)
		}
	}
}
