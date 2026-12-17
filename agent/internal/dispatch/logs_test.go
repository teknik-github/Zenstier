package dispatch

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zenstier/agent/internal/logs"
	"github.com/zenstier/agent/internal/protocol"
)

func logMsg(t *testing.T, typ, id string, req *protocol.LogRequest) fakeMsg {
	t.Helper()
	raw, err := json.Marshal(protocol.Command{
		V: protocol.Version, ID: id, Type: typ,
		IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Minute), Logs: req,
	})
	if err != nil {
		t.Fatal(err)
	}
	return fakeMsg{payload: raw}
}

func waitResults(t *testing.T, c *capture, n int) []protocol.Result {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		got := append([]protocol.Result(nil), c.results...)
		c.mu.Unlock()
		if len(got) >= n {
			return got
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("want %d results", n)
	return nil
}

func TestLogQueryAnsweredDirectlyNeverSpooled(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "app.log")
	if err := os.WriteFile(p, []byte("one\ntwo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := &capture{}
	d := newDispatcher(c)
	sp := &recordingSpooler{}
	d.SetSpooler(sp)
	d.SetLogs(&logs.Runner{LogRoot: root, Journalctl: "/nonexistent"}, nil)

	d.HandleMessage(nil, logMsg(t, protocol.TypeLogQuery, "logs-1", &protocol.LogRequest{Source: "file", Path: p}))
	d.HandleMessage(nil, logMsg(t, protocol.TypeLogQuery, "logs-2", &protocol.LogRequest{Source: "journal"}))
	d.HandleMessage(nil, logMsg(t, protocol.TypeLogQuery, "logs-3", &protocol.LogRequest{Source: "journal", Units: []string{"-o"}}))
	results := waitResults(t, c, 3)

	byID := map[string]protocol.Result{}
	for _, r := range results {
		byID[r.ID] = r
	}
	if r := byID["logs-1"]; r.Status != protocol.StatusCompleted || r.Logs == nil || len(r.Logs.Entries) != 2 {
		t.Fatalf("file query: %+v", r)
	}
	if r := byID["logs-2"]; r.Status != protocol.StatusFailed || r.ErrorCode != protocol.ErrLogsUnavailable {
		t.Fatalf("no journald: %+v", r)
	}
	if r := byID["logs-3"]; r.Status != protocol.StatusRejected || r.ErrorCode != protocol.ErrInvalidCommand {
		t.Fatalf("invalid unit: %+v", r)
	}
	if len(sp.ids) != 0 {
		t.Fatalf("log results must never be spooled to disk: %v", sp.ids)
	}
}

func TestLogCommandsWithoutSupportAreRejected(t *testing.T) {
	c := &capture{}
	d := newDispatcher(c)
	d.HandleMessage(nil, logMsg(t, protocol.TypeLogQuery, "logs-1", &protocol.LogRequest{Source: "journal"}))
	d.HandleMessage(nil, logMsg(t, protocol.TypeLogFollow, "logs-2", &protocol.LogRequest{Source: "journal", SessionID: "abcdefgh"}))
	d.HandleMessage(nil, logMsg(t, protocol.TypeLogFollow, "logs-3", &protocol.LogRequest{Source: "journal"}))
	results := waitResults(t, c, 3)
	for _, r := range results {
		if r.Status != protocol.StatusRejected {
			t.Fatalf("%s: %+v", r.ID, r)
		}
	}
	if results[2].ErrorCode != protocol.ErrInvalidCommand {
		t.Fatalf("follow without session id: %+v", results[2])
	}
}

func TestLogQueryConcurrencyLimit(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "journalctl")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nsleep 2\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	c := &capture{}
	d := newDispatcher(c)
	d.SetLogs(&logs.Runner{Journalctl: bin}, nil)
	for i := 0; i < MaxConcurrentLogQueries+1; i++ {
		d.HandleMessage(nil, logMsg(t, protocol.TypeLogQuery, "logs-"+string(rune('a'+i)), &protocol.LogRequest{Source: "journal"}))
	}
	first := waitResults(t, c, 1)[0]
	if first.ErrorCode != protocol.ErrAgentBusy {
		t.Fatalf("the query over the limit should be refused at once: %+v", first)
	}
}
