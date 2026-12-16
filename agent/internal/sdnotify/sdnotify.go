// Package sdnotify speaks systemd's service notification protocol without cgo
// or libsystemd: a datagram of newline-separated KEY=VALUE pairs written to
// the unix socket named by $NOTIFY_SOCKET.
//
// Every call is a no-op when the variable is unset, which is the case under a
// Type=exec unit (hosts upgraded in place keep theirs), in a container, or
// when the agent is run by hand. The agent therefore behaves the same under
// both unit types; only systemd's view of readiness and liveness changes.
package sdnotify

import (
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// Notifier sends state changes to systemd.
type Notifier struct {
	socket   string
	watchdog time.Duration
}

// FromEnv reads NOTIFY_SOCKET, WATCHDOG_USEC and WATCHDOG_PID once and then
// unsets them, as sd_notify(3)'s unset_environment does, so nothing the agent
// spawns (commands, terminals, the update guard) inherits a socket it could
// use to speak for the agent.
func FromEnv() *Notifier {
	n := &Notifier{
		socket:   os.Getenv("NOTIFY_SOCKET"),
		watchdog: watchdogInterval(os.Getenv("WATCHDOG_USEC"), os.Getenv("WATCHDOG_PID"), os.Getpid()),
	}
	for _, k := range []string{"NOTIFY_SOCKET", "WATCHDOG_USEC", "WATCHDOG_PID"} {
		os.Unsetenv(k)
	}
	return n
}

// Enabled reports whether a notification socket is configured.
func (n *Notifier) Enabled() bool { return n != nil && n.socket != "" }

// WatchdogInterval is WatchdogSec= as passed in WATCHDOG_USEC, or zero when
// the watchdog is off (or meant for another process). systemd expects a
// WATCHDOG=1 more often than this; half of it is the documented cadence.
func (n *Notifier) WatchdogInterval() time.Duration {
	if n == nil || n.socket == "" {
		return 0
	}
	return n.watchdog
}

// Notify sends one datagram with the given KEY=VALUE assignments, e.g.
// Notify("READY=1", "STATUS=connected"). It does nothing without a socket.
func (n *Notifier) Notify(state ...string) error {
	if !n.Enabled() || len(state) == 0 {
		return nil
	}
	addr, err := socketAddr(n.socket)
	if err != nil {
		return err
	}
	conn, err := net.DialUnix("unixgram", nil, addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte(Format(state...)))
	return err
}

// Format encodes assignments as one notification message.
func Format(state ...string) string { return strings.Join(state, "\n") }

// socketAddr maps $NOTIFY_SOCKET to a unix address. An absolute path is a
// filesystem socket; a leading '@' names a socket in the abstract namespace,
// which Go's syscall layer encodes as a leading NUL byte. Anything else
// (relative paths, systemd 254's "vsock:" form) is not supported.
func socketAddr(s string) (*net.UnixAddr, error) {
	if len(s) < 2 || (s[0] != '/' && s[0] != '@') {
		return nil, errors.New("unsupported NOTIFY_SOCKET " + strconv.Quote(s))
	}
	return &net.UnixAddr{Name: s, Net: "unixgram"}, nil
}

// watchdogInterval parses WATCHDOG_USEC. WATCHDOG_PID, when set, names the
// process the watchdog is for; any other process must not ping.
func watchdogInterval(usec, pid string, self int) time.Duration {
	if usec == "" {
		return 0
	}
	if pid != "" {
		p, err := strconv.Atoi(pid)
		if err != nil || p != self {
			return 0
		}
	}
	u, err := strconv.ParseUint(usec, 10, 63)
	if err != nil || u == 0 {
		return 0
	}
	return time.Duration(u) * time.Microsecond
}
