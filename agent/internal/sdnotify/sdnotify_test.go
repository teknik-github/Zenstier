package sdnotify

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func listen(t *testing.T, name string) *net.UnixConn {
	t.Helper()
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: name, Net: "unixgram"})
	if err != nil {
		t.Fatalf("listen %q: %v", name, err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func read(t *testing.T, conn *net.UnixConn) string {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return string(buf[:n])
}

func TestFormat(t *testing.T) {
	if got := Format("READY=1", "STATUS=connected to broker"); got != "READY=1\nSTATUS=connected to broker" {
		t.Fatalf("got %q", got)
	}
	if got := Format("WATCHDOG=1"); got != "WATCHDOG=1" {
		t.Fatalf("got %q", got)
	}
}

func TestSocketAddr(t *testing.T) {
	for _, ok := range []string{"/run/systemd/notify", "@/org/freedesktop/systemd1/notify/123"} {
		if _, err := socketAddr(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "@", "/", "relative/sock", "vsock:2:1234"} {
		if _, err := socketAddr(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestNotifyPathSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notify")
	conn := listen(t, path)
	n := &Notifier{socket: path}
	if err := n.Notify("READY=1", "STATUS=running"); err != nil {
		t.Fatal(err)
	}
	if got := read(t, conn); got != "READY=1\nSTATUS=running" {
		t.Fatalf("got %q", got)
	}
}

// systemd hands services an abstract socket ("@...") in some setups (e.g.
// systemd-run --user, nspawn). The '@' must become a leading NUL.
func TestNotifyAbstractSocket(t *testing.T) {
	name := fmt.Sprintf("@zenstier-sdnotify-test-%d-%d", os.Getpid(), time.Now().UnixNano())
	conn := listen(t, name)
	n := &Notifier{socket: name}
	if err := n.Notify("WATCHDOG=1"); err != nil {
		t.Fatal(err)
	}
	if got := read(t, conn); got != "WATCHDOG=1" {
		t.Fatalf("got %q", got)
	}
}

func TestNotifyWithoutSocketIsNoop(t *testing.T) {
	var nilNotifier *Notifier
	for _, n := range []*Notifier{{}, nilNotifier} {
		if n.Enabled() {
			t.Fatal("enabled without a socket")
		}
		if err := n.Notify("READY=1"); err != nil {
			t.Fatalf("no-op returned %v", err)
		}
		if n.WatchdogInterval() != 0 {
			t.Fatal("watchdog without a socket")
		}
	}
}

func TestWatchdogInterval(t *testing.T) {
	cases := []struct {
		usec, pid string
		want      time.Duration
	}{
		{"", "", 0},
		{"90000000", "", 90 * time.Second},
		{"90000000", "42", 90 * time.Second},
		{"90000000", "43", 0}, // meant for another process
		{"90000000", "x", 0},
		{"0", "", 0},
		{"-5", "", 0},
		{"abc", "", 0},
	}
	for _, c := range cases {
		if got := watchdogInterval(c.usec, c.pid, 42); got != c.want {
			t.Errorf("watchdogInterval(%q, %q) = %v, want %v", c.usec, c.pid, got, c.want)
		}
	}
}

func TestFromEnvUnsets(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "/run/systemd/notify")
	t.Setenv("WATCHDOG_USEC", "60000000")
	t.Setenv("WATCHDOG_PID", fmt.Sprint(os.Getpid()))
	n := FromEnv()
	if !n.Enabled() || n.WatchdogInterval() != time.Minute {
		t.Fatalf("not read: %+v", n)
	}
	for _, k := range []string{"NOTIFY_SOCKET", "WATCHDOG_USEC", "WATCHDOG_PID"} {
		if _, ok := os.LookupEnv(k); ok {
			t.Errorf("%s still set; children would inherit it", k)
		}
	}
}

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestWatchdogStaleBeats(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	w := NewWatchdog(&Notifier{socket: "/x", watchdog: time.Minute}, quietLog())
	w.now = func() time.Time { return now }
	w.Expect("main")
	w.Expect("other")

	if s := w.stale(now.Add(59 * time.Second)); len(s) != 0 {
		t.Fatalf("fresh beats reported stale: %v", s)
	}
	now = now.Add(50 * time.Second)
	w.Beat("main")
	if s := w.stale(now.Add(30 * time.Second)); len(s) != 1 || s[0] != "other" {
		t.Fatalf("stale = %v, want [other]", s)
	}
}

func TestWatchdogStuckProbe(t *testing.T) {
	w := NewWatchdog(&Notifier{socket: "/x", watchdog: time.Minute}, quietLog())
	release := make(chan struct{})
	w.Probe("fast", func() {})
	w.Probe("blocked", func() { <-release })

	ctx := context.Background()
	if stuck := w.runProbes(ctx, 50*time.Millisecond); len(stuck) != 1 || stuck[0] != "blocked" {
		t.Fatalf("stuck = %v, want [blocked]", stuck)
	}
	// Still blocked: counted again without starting a second copy.
	if stuck := w.runProbes(ctx, 50*time.Millisecond); len(stuck) != 1 || stuck[0] != "blocked" {
		t.Fatalf("stuck = %v, want [blocked]", stuck)
	}
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for {
		stuck := w.runProbes(ctx, 50*time.Millisecond)
		if len(stuck) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("probe still stuck after release: %v", stuck)
		}
	}
}

// End to end: pings arrive while everything is alive and stop when a loop
// stops beating.
func TestWatchdogRunPingsOnlyWhileAlive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notify")
	conn := listen(t, path)
	w := NewWatchdog(&Notifier{socket: path, watchdog: 200 * time.Millisecond}, quietLog())
	w.Expect("main")
	w.Probe("ok", func() {})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := make(chan struct{})
	go func() {
		t := time.NewTicker(w.BeatEvery())
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				w.Beat("main")
			}
		}
	}()
	go w.Run(ctx)

	if got := read(t, conn); got != "WATCHDOG=1" {
		t.Fatalf("got %q", got)
	}
	close(stop)
	// Drain pings already in flight, then expect silence once the beat is
	// older than the interval.
	time.Sleep(400 * time.Millisecond)
	conn.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	buf := make([]byte, 64)
	for {
		if _, err := conn.Read(buf); err != nil {
			break
		}
	}
	conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if n, err := conn.Read(buf); err == nil {
		t.Fatalf("pinged with a stale loop: %q", buf[:n])
	}
}

func TestWatchdogDisabled(t *testing.T) {
	w := NewWatchdog(&Notifier{}, quietLog())
	if w.Enabled() {
		t.Fatal("enabled without WATCHDOG_USEC")
	}
	done := make(chan struct{})
	go func() { w.Run(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run did not return when disabled")
	}
	if w.BeatEvery() != time.Hour {
		t.Fatal("BeatEvery when disabled")
	}
}
