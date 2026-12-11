package pty

import (
	"encoding/base64"
	"encoding/json"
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
	m := NewManager(2, rec.publish, slog.New(slog.NewTextHandler(io.Discard, nil)))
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
	m := NewManager(1, rec.publish, slog.New(slog.NewTextHandler(io.Discard, nil)))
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
	m := NewManager(1, rec.publish, slog.New(slog.NewTextHandler(io.Discard, nil)))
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
