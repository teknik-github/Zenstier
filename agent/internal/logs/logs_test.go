package logs

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/zenstier/agent/internal/protocol"
)

var now = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

func intp(n int) *int { return &n }

func mustValidate(t *testing.T, req *protocol.LogRequest, follow bool) *Query {
	t.Helper()
	q, err := Validate(req, now, follow)
	if err != nil {
		t.Fatalf("Validate(%+v): %v", req, err)
	}
	return q
}

func TestValidateRejects(t *testing.T) {
	long := strings.Repeat("a", MaxFilterLen+1)
	cases := map[string]*protocol.LogRequest{
		"unknown source":       {Source: "shell"},
		"unit with option":     {Source: "journal", Units: []string{"-o"}},
		"unit with space":      {Source: "journal", Units: []string{"ssh service"}},
		"unit with glob":       {Source: "journal", Units: []string{"ssh*"}},
		"unit with slash":      {Source: "journal", Units: []string{"../etc"}},
		"unit with newline":    {Source: "journal", Units: []string{"a\nb"}},
		"too many units":       {Source: "journal", Units: []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}},
		"priority high":        {Source: "journal", Priority: intp(8)},
		"priority negative":    {Source: "journal", Priority: intp(-1)},
		"boot bogus":           {Source: "journal", Boot: "-1"},
		"since garbage":        {Source: "journal", Since: "yesterday"},
		"since option":         {Source: "journal", Since: "--output=cat"},
		"relative too long":    {Source: "journal", Since: "367d"},
		"relative zero":        {Source: "journal", Since: "0m"},
		"since after until":    {Source: "journal", Since: "1h", Until: "2h"},
		"lines too many":       {Source: "journal", Lines: MaxLines + 1},
		"lines negative":       {Source: "journal", Lines: -1},
		"filter too long":      {Source: "journal", Filter: long},
		"bad regex":            {Source: "journal", Filter: "(", Regex: true},
		"path on journal":      {Source: "journal", Path: "/var/log/syslog"},
		"file without path":    {Source: "file"},
		"file relative path":   {Source: "file", Path: "var/log/syslog"},
		"file with units":      {Source: "file", Path: "/var/log/syslog", Units: []string{"ssh"}},
		"file with time range": {Source: "file", Path: "/var/log/syslog", Since: "1h"},
		"file nul":             {Source: "file", Path: "/var/log/sys\x00log"},
		"files with filter":    {Source: "files", Filter: "x"},
	}
	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Validate(req, now, false)
			if err == nil || !IsInvalid(err) {
				t.Fatalf("expected invalid, got %v", err)
			}
		})
	}
	follows := map[string]*protocol.LogRequest{
		"follow since":     {Source: "journal", Since: "1h"},
		"follow previous":  {Source: "journal", Boot: "previous"},
		"follow backlog":   {Source: "journal", Lines: MaxFollowBacklog + 1},
		"follow file list": {Source: "files"},
	}
	for name, req := range follows {
		t.Run(name, func(t *testing.T) {
			if _, err := Validate(req, now, true); err == nil || !IsInvalid(err) {
				t.Fatalf("expected invalid, got %v", err)
			}
		})
	}
}

func TestJournalArgs(t *testing.T) {
	loc := time.FixedZone("X", 2*3600)
	q := mustValidate(t, &protocol.LogRequest{
		Source: "journal", Units: []string{"ssh.service", "nginx@1.service", "ssh.service"},
		Since: "90m", Until: "2026-12-17T09:30:00Z", Priority: intp(3), Boot: "current", Lines: 50,
	}, false)
	got := JournalArgs(q, false, loc)
	want := []string{
		"--no-pager", "--quiet", "--output=json", "--reverse", "--lines=51",
		"--since=2026-12-17 10:30:00", "--until=2026-12-17 11:30:00",
		"--priority=3", "--boot=0", "--unit=ssh.service", "--unit=nginx@1.service",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("args\n got %q\nwant %q", got, want)
	}

	// A text filter scans instead of letting journalctl cut.
	q = mustValidate(t, &protocol.LogRequest{Source: "journal", Filter: "fail", Kernel: true, Boot: "previous"}, false)
	got = JournalArgs(q, false, time.UTC)
	want = []string{"--no-pager", "--quiet", "--output=json", "--reverse", "--dmesg", "--boot=-1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("filtered args\n got %q\nwant %q", got, want)
	}

	q = mustValidate(t, &protocol.LogRequest{Source: "journal", Units: []string{"cron.service"}, SessionID: "abcdefgh"}, true)
	got = JournalArgs(q, true, time.UTC)
	want = []string{"--no-pager", "--quiet", "--output=json", "--follow", "--lines=0", "--unit=cron.service"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("follow args\n got %q\nwant %q", got, want)
	}

	// Every argument is one --name=value token: nothing can start a new option.
	for _, a := range JournalArgs(mustValidate(t, &protocol.LogRequest{Source: "journal", Units: []string{"a-b"}}, false), false, time.UTC) {
		if !strings.HasPrefix(a, "--") {
			t.Fatalf("argument %q is not a long option", a)
		}
	}
}

func TestFilters(t *testing.T) {
	q := mustValidate(t, &protocol.LogRequest{Source: "journal", Filter: "Failed"}, false)
	if !q.Match("password FAILED for root") || q.Match("accepted") {
		t.Fatal("literal filter should be case-insensitive substring")
	}
	q = mustValidate(t, &protocol.LogRequest{Source: "journal", Filter: "a.c", CaseSensitive: true}, false)
	if q.Match("abc") || !q.Match("xa.cx") {
		t.Fatal("literal filter must not be a regex")
	}
	q = mustValidate(t, &protocol.LogRequest{Source: "journal", Filter: `port \d+$`, Regex: true}, false)
	if !q.Match("listening on PORT 22") || q.Match("port x") {
		t.Fatal("regex filter")
	}
	// RE2: a pattern that backtracks catastrophically elsewhere is linear here.
	q = mustValidate(t, &protocol.LogRequest{Source: "journal", Filter: `(a+)+$`, Regex: true}, false)
	start := time.Now()
	q.Match(strings.Repeat("a", 5000) + "!")
	if time.Since(start) > time.Second {
		t.Fatal("regex filter is not linear")
	}
}

// stubJournal writes a fake journalctl that records its argv and prints the
// given JSON lines (reversed order is the caller's job).
func stubJournal(t *testing.T, lines []string, extra string) (bin, argvFile string) {
	t.Helper()
	dir := t.TempDir()
	argvFile = filepath.Join(dir, "argv")
	data := filepath.Join(dir, "data")
	if err := os.WriteFile(data, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bin = filepath.Join(dir, "journalctl")
	script := fmt.Sprintf("#!/bin/sh\nfor a in \"$@\"; do printf '%%s\\n' \"$a\"; done > %s\ncat %s\n%s\n", argvFile, data, extra)
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, argvFile
}

func journalLine(us int64, prio int, unit, msg string) string {
	b, _ := json.Marshal(map[string]any{
		"__REALTIME_TIMESTAMP": fmt.Sprint(us), "PRIORITY": fmt.Sprint(prio),
		"_SYSTEMD_UNIT": unit, "SYSLOG_IDENTIFIER": "sshd", "_PID": "42", "MESSAGE": msg,
	})
	return string(b)
}

func TestQueryJournal(t *testing.T) {
	var lines []string
	for i := 10; i >= 1; i-- { // newest first, as --reverse prints
		msg := fmt.Sprintf("line %d", i)
		if i%2 == 0 {
			msg = fmt.Sprintf("Failed password %d", i)
		}
		lines = append(lines, journalLine(1_700_000_000_000_000+int64(i), 3, "ssh.service", msg))
	}
	// Non-UTF-8 message as a byte array, and garbage that must be skipped.
	lines = append(lines, `{"__REALTIME_TIMESTAMP":"1","MESSAGE":[104,105,255]}`, `not json`)
	bin, argv := stubJournal(t, lines, "")
	r := &Runner{Journalctl: bin, Now: func() time.Time { return now }, Location: time.UTC}

	res, err := r.Query(context.Background(), &protocol.LogRequest{Source: "journal", Filter: "failed", Lines: 3})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Entries) != 3 || !res.Truncated {
		t.Fatalf("want 3 entries truncated, got %d truncated=%v", len(res.Entries), res.Truncated)
	}
	// Oldest first: 6, 8, 10.
	if res.Entries[0].Message != "Failed password 6" || res.Entries[2].Message != "Failed password 10" {
		t.Fatalf("order: %+v", res.Entries)
	}
	e := res.Entries[2]
	if e.Unit != "ssh.service" || e.Ident != "sshd" || e.PID != "42" || e.Priority == nil || *e.Priority != 3 || !strings.HasPrefix(e.TS, "2023-11-14T") {
		t.Fatalf("fields: %+v", e)
	}
	raw, _ := os.ReadFile(argv)
	if !strings.Contains(string(raw), "--reverse\n") || strings.Contains(string(raw), "--lines") {
		t.Fatalf("filtered query argv: %q", raw)
	}

	res, err = r.Query(context.Background(), &protocol.LogRequest{Source: "journal", Lines: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Entries) != 11 || res.Truncated {
		t.Fatalf("want 11 entries, got %d", len(res.Entries))
	}
	if res.Entries[0].Message != "hi�" {
		t.Fatalf("byte-array message: %q", res.Entries[0].Message)
	}
}

func TestQueryJournalByteCap(t *testing.T) {
	big := strings.Repeat("x", MaxMessageBytes+500)
	var lines []string
	for i := 0; i < 60; i++ {
		lines = append(lines, journalLine(int64(1000+i), 6, "a.service", big))
	}
	bin, _ := stubJournal(t, lines, "")
	r := &Runner{Journalctl: bin}
	res, err := r.Query(context.Background(), &protocol.LogRequest{Source: "journal", Lines: 2000})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated || len(res.Entries) == 0 || len(res.Entries) >= 60 {
		t.Fatalf("byte cap: %d entries truncated=%v", len(res.Entries), res.Truncated)
	}
	enc, _ := json.Marshal(res)
	if len(enc) > MaxResultBytes+4096 {
		t.Fatalf("result is %d bytes", len(enc))
	}
	if !strings.HasSuffix(res.Entries[0].Message, "…[truncated]") || len(res.Entries[0].Message) > MaxMessageBytes+20 {
		t.Fatal("message not clipped")
	}
}

func TestQueryJournalTimeout(t *testing.T) {
	bin, _ := stubJournal(t, []string{journalLine(1, 6, "a", "first")}, "sleep 30")
	r := &Runner{Journalctl: bin, QueryTimeout: 300 * time.Millisecond}
	start := time.Now()
	res, err := r.Query(context.Background(), &protocol.LogRequest{Source: "journal", Filter: "never"})
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("journalctl was not killed on timeout")
	}
	if !res.ScanLimited || res.Notice == "" {
		t.Fatalf("timeout not reported: %+v", res)
	}
}

func TestJournalUnavailable(t *testing.T) {
	r := &Runner{Journalctl: "/nonexistent/journalctl"}
	_, err := r.Query(context.Background(), &protocol.LogRequest{Source: "journal"})
	if !IsUnavailable(err) || !strings.Contains(err.Error(), "journald is not available") {
		t.Fatalf("want unavailable, got %v", err)
	}
}

func TestPathConfinement(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "log")
	outside := filepath.Join(base, "secret")
	must(t, os.MkdirAll(filepath.Join(root, "nginx"), 0o755))
	must(t, os.WriteFile(outside, []byte("TOP SECRET\n"), 0o600))
	must(t, os.WriteFile(filepath.Join(root, "syslog"), []byte("a\nb\n"), 0o644))
	must(t, os.WriteFile(filepath.Join(root, "nginx", "access.log"), []byte("GET /\n"), 0o644))
	must(t, os.Symlink(outside, filepath.Join(root, "escape.log")))
	must(t, os.Symlink(base, filepath.Join(root, "updir")))
	must(t, os.Symlink(filepath.Join(root, "syslog"), filepath.Join(root, "inside.log")))
	must(t, os.WriteFile(filepath.Join(root, "old.log.gz"), []byte("x"), 0o644))
	must(t, syscall.Mkfifo(filepath.Join(root, "fifo"), 0o644))

	ok := func(p string) {
		t.Helper()
		f, _, err := openConfined(root, p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		f.Close()
	}
	refused := func(p string) {
		t.Helper()
		if f, _, err := openConfined(root, p); err == nil {
			f.Close()
			t.Fatalf("%s was opened", p)
		}
	}
	ok(filepath.Join(root, "syslog"))
	ok(filepath.Join(root, "nginx", "access.log"))
	ok(filepath.Join(root, "inside.log")) // a symlink that stays inside is fine
	refused(outside)
	refused(filepath.Join(root, "escape.log"))
	refused(filepath.Join(root, "updir", "secret"))
	refused(filepath.Join(root, "..", "secret"))
	refused(root + "/./syslog")
	refused(root + "//syslog")
	refused(root)                               // a directory
	refused(filepath.Join(root, "nginx"))       // a directory
	refused(filepath.Join(root, "fifo"))        // not a regular file, and must not block
	refused(filepath.Join(root, "old.log.gz"))  // compressed
	refused(filepath.Join(root, "missing.log")) // missing
	refused(root + "x/syslog")                  // sibling with a shared prefix
	refused("/etc/passwd")

	_, err := (&Runner{LogRoot: root}).Query(context.Background(), &protocol.LogRequest{Source: "file", Path: filepath.Join(root, "escape.log")})
	if err == nil || !IsInvalid(err) {
		t.Fatalf("escape via query: %v", err)
	}
}

func TestTailFile(t *testing.T) {
	root := t.TempDir()
	var b strings.Builder
	for i := 1; i <= 100; i++ {
		fmt.Fprintf(&b, "line %d %s\r\n", i, map[bool]string{true: "ERROR", false: "ok"}[i%10 == 0])
	}
	b.WriteString("partial")
	p := filepath.Join(root, "app.log")
	must(t, os.WriteFile(p, []byte(b.String()), 0o644))
	r := &Runner{LogRoot: root}

	res, err := r.Query(context.Background(), &protocol.LogRequest{Source: "file", Path: p, Lines: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Entries) != 5 || !res.Truncated || res.Entries[4].Message != "partial" || res.Entries[0].Message != "line 97 ok" {
		t.Fatalf("tail: %+v", res.Entries)
	}
	res, err = r.Query(context.Background(), &protocol.LogRequest{Source: "file", Path: p, Filter: "error", Lines: 3})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Entries) != 3 || res.Entries[2].Message != "line 100 ERROR" || res.Entries[0].Message != "line 80 ERROR" {
		t.Fatalf("filtered tail: %+v", res.Entries)
	}

	// Only the end of a big file is read; the partial first line is dropped.
	r.MaxFileScan = 64
	res, err = r.Query(context.Background(), &protocol.LogRequest{Source: "file", Path: p, Lines: 100})
	if err != nil {
		t.Fatal(err)
	}
	if !res.ScanLimited || len(res.Entries) > 6 || strings.HasPrefix(res.Entries[0].Message, "ne") {
		t.Fatalf("window: %+v", res)
	}

	bin := filepath.Join(root, "wtmp")
	must(t, os.WriteFile(bin, make([]byte, 4096), 0o644))
	if _, err := (&Runner{LogRoot: root}).Query(context.Background(), &protocol.LogRequest{Source: "file", Path: bin}); err == nil || !IsInvalid(err) {
		t.Fatalf("binary file: %v", err)
	}
}

func TestListFiles(t *testing.T) {
	root := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(root, "a", "b"), 0o755))
	must(t, os.WriteFile(filepath.Join(root, "syslog"), []byte("x"), 0o644))
	must(t, os.WriteFile(filepath.Join(root, "a", "b", "deep.log"), []byte("x"), 0o644))
	must(t, os.WriteFile(filepath.Join(root, "syslog.2.gz"), []byte("x"), 0o644))
	must(t, os.Symlink("/etc/passwd", filepath.Join(root, "link")))
	res, err := (&Runner{LogRoot: root}).Query(context.Background(), &protocol.LogRequest{Source: "files"})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range res.Files {
		got = append(got, f.Path)
	}
	want := []string{filepath.Join(root, "a", "b", "deep.log"), filepath.Join(root, "syslog")}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("files: %q", got)
	}
}

// ── follow ──────────────────────────────────────────────────────────────────

type frames struct {
	mu  sync.Mutex
	all map[string][]protocol.LogFrame
}

func (f *frames) publish(id string, fr protocol.LogFrame) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.all == nil {
		f.all = map[string][]protocol.LogFrame{}
	}
	f.all[id] = append(f.all[id], fr)
	return nil
}

func (f *frames) get(id string) []protocol.LogFrame {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]protocol.LogFrame(nil), f.all[id]...)
}

func (f *frames) waitEnd(t *testing.T, id string, within time.Duration) protocol.LogFrame {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		for _, fr := range f.get(id) {
			if fr.T == "x" {
				return fr
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("session %s did not end", id)
	return protocol.LogFrame{}
}

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func newTestManager(r *Runner, out *frames) *Manager {
	m := NewManager(r, 2, out.publish, quietLog())
	m.FlushEvery = 20 * time.Millisecond
	m.PollEvery = 20 * time.Millisecond
	return m
}

func entriesOf(fs []protocol.LogFrame) []string {
	var out []string
	for _, f := range fs {
		for _, e := range f.Entries {
			out = append(out, e.Message)
		}
	}
	return out
}

func TestFollowJournalLimitsAndClose(t *testing.T) {
	bin, argv := stubJournal(t, []string{
		journalLine(1, 6, "a.service", "hello"),
		journalLine(2, 6, "a.service", "skip me"),
		journalLine(3, 6, "a.service", "hello again"),
	}, "sleep 30")
	out := &frames{}
	m := newTestManager(&Runner{Journalctl: bin}, out)

	open := func(id string) error {
		return m.Open(&protocol.LogRequest{Source: "journal", Filter: "hello", SessionID: id, Units: []string{"a.service"}})
	}
	must(t, open("session-1"))
	must(t, open("session-2"))
	if err := open("session-3"); err == nil || !IsBusy(err) {
		t.Fatalf("third follow should hit the limit, got %v", err)
	}
	if err := open("session-1"); err == nil {
		t.Fatal("duplicate session accepted")
	}
	if err := m.Open(&protocol.LogRequest{Source: "journal", SessionID: "bad/id+#"}); err == nil {
		t.Fatal("invalid session id accepted")
	}

	time.Sleep(200 * time.Millisecond)
	if got := entriesOf(out.get("session-1")); !reflect.DeepEqual(got, []string{"hello", "hello again"}) {
		t.Fatalf("filtered follow entries: %q", got)
	}
	raw, _ := os.ReadFile(argv)
	if !strings.Contains(string(raw), "--follow\n") {
		t.Fatalf("argv: %q", raw)
	}

	m.HandleInput("session-1", []byte(`{"t":"c"}`))
	if end := out.waitEnd(t, "session-1", 3*time.Second); end.Reason != "closed by user" {
		t.Fatalf("reason %q", end.Reason)
	}
	m.CloseAll("agent lost its broker connection")
	if end := out.waitEnd(t, "session-2", 3*time.Second); !strings.Contains(end.Reason, "broker") {
		t.Fatalf("reason %q", end.Reason)
	}
	deadline := time.Now().Add(2 * time.Second)
	for m.Count() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if m.Count() != 0 {
		t.Fatal("sessions not removed")
	}
	must(t, open("session-4")) // slots are free again
	m.CloseAll("done")
	out.waitEnd(t, "session-4", 3*time.Second)
}

func TestFollowIdleKeepaliveAndMax(t *testing.T) {
	bin, _ := stubJournal(t, nil, "sleep 30")
	out := &frames{}
	m := newTestManager(&Runner{Journalctl: bin}, out)
	m.MinLife = 0

	// Keepalives hold an idle session open; without them it ends.
	must(t, m.Open(&protocol.LogRequest{Source: "journal", SessionID: "idle-session", IdleSec: 1, MaxSec: 60}))
	for i := 0; i < 6; i++ {
		time.Sleep(300 * time.Millisecond)
		m.HandleInput("idle-session", []byte(`{"t":"k"}`))
	}
	for _, f := range out.get("idle-session") {
		if f.T == "x" {
			t.Fatalf("ended despite keepalives: %q", f.Reason)
		}
	}
	if end := out.waitEnd(t, "idle-session", 3*time.Second); !strings.HasPrefix(end.Reason, "idle timeout") {
		t.Fatalf("reason %q", end.Reason)
	}

	// The total limit holds even with keepalives.
	must(t, m.Open(&protocol.LogRequest{Source: "journal", SessionID: "max-session", IdleSec: 30, MaxSec: 1}))
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(200 * time.Millisecond):
				m.HandleInput("max-session", []byte(`{"t":"k"}`))
			}
		}
	}()
	end := out.waitEnd(t, "max-session", 3*time.Second)
	close(stop)
	if end.Reason != "session time limit" {
		t.Fatalf("reason %q", end.Reason)
	}

	// Durations above the hard cap are clamped, not honoured.
	if got := clampDuration(int((2 * HardFollowMax).Seconds()), DefaultFollowMax, MinFollowIdle, HardFollowMax); got != HardFollowMax {
		t.Fatalf("max not clamped: %s", got)
	}
}

func TestFollowRateLimit(t *testing.T) {
	var lines []string
	for i := 0; i < 500; i++ {
		lines = append(lines, journalLine(int64(i), 6, "a", fmt.Sprintf("m%d", i)))
	}
	bin, _ := stubJournal(t, lines, "sleep 30")
	out := &frames{}
	m := newTestManager(&Runner{Journalctl: bin}, out)
	m.RatePerSec = 50
	must(t, m.Open(&protocol.LogRequest{Source: "journal", SessionID: "rate-session"}))
	time.Sleep(300 * time.Millisecond)
	m.CloseAll("done")
	out.waitEnd(t, "rate-session", 3*time.Second)
	fs := out.get("rate-session")
	delivered, dropped := len(entriesOf(fs)), 0
	for _, f := range fs {
		dropped += f.Dropped
	}
	if delivered > 80 || dropped == 0 || delivered+dropped != 500 {
		t.Fatalf("rate limit: delivered %d dropped %d", delivered, dropped)
	}
}

func TestFollowFile(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "app.log")
	must(t, os.WriteFile(p, []byte("old 1\nold 2\nold 3\n"), 0o644))
	out := &frames{}
	m := newTestManager(&Runner{LogRoot: root}, out)
	must(t, m.Open(&protocol.LogRequest{Source: "file", Path: p, Lines: 2, SessionID: "file-session"}))
	time.Sleep(100 * time.Millisecond)

	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	must(t, err)
	_, _ = f.WriteString("new 1\nnew")
	f.Close()
	time.Sleep(150 * time.Millisecond)
	f, _ = os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.WriteString(" 2\n")
	f.Close()
	time.Sleep(150 * time.Millisecond)

	// Rotation: a new file at the same path is read from its start.
	must(t, os.Rename(p, p+".1"))
	must(t, os.WriteFile(p, []byte("rotated 1\n"), 0o644))
	time.Sleep(200 * time.Millisecond)

	m.HandleInput("file-session", []byte(`{"t":"c"}`))
	out.waitEnd(t, "file-session", 3*time.Second)
	got := entriesOf(out.get("file-session"))
	want := []string{"old 2", "old 3", "new 1", "new 2", "rotated 1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("file follow: %q", got)
	}

	if err := m.Open(&protocol.LogRequest{Source: "file", Path: "/etc/passwd", SessionID: "escape-session"}); err == nil {
		t.Fatal("follow outside the log root was started")
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
