package logs

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/zenstier/agent/internal/protocol"
)

// journalctl's own time syntax, read in the host's local zone. Every systemd
// version accepts it; "@epoch" and zone suffixes are newer.
const journalTimeLayout = "2006-01-02 15:04:05"

// A journal entry longer than this (one JSON line) is skipped, not read
// into memory.
const maxJournalLine = 1 << 20

// JournalArgs builds journalctl's argv (without the program name) for a
// validated query. Every value is one argument in --name=value form, so
// none can be read as another option.
func JournalArgs(q *Query, follow bool, loc *time.Location) []string {
	args := []string{"--no-pager", "--quiet", "--output=json"}
	if follow {
		args = append(args, "--follow", "--lines="+strconv.Itoa(q.Lines))
	} else {
		// Newest first, so the scan can stop once it has enough. Without a
		// text filter journalctl can do the cut itself; one extra entry says
		// whether more existed.
		args = append(args, "--reverse")
		if q.Match == nil {
			args = append(args, "--lines="+strconv.Itoa(q.Lines+1))
		}
		if !q.Since.IsZero() {
			args = append(args, "--since="+q.Since.In(loc).Format(journalTimeLayout))
		}
		if !q.Until.IsZero() {
			args = append(args, "--until="+q.Until.In(loc).Format(journalTimeLayout))
		}
	}
	if q.Priority >= 0 {
		args = append(args, "--priority="+strconv.Itoa(q.Priority))
	}
	if q.Kernel {
		args = append(args, "--dmesg")
	}
	switch q.Boot {
	case "current":
		args = append(args, "--boot=0")
	case "previous":
		args = append(args, "--boot=-1")
	}
	for _, u := range q.Units {
		args = append(args, "--unit="+u)
	}
	return args
}

// journalEnv is the whole environment journalctl runs with: no pager, no
// colours, nothing inherited from the agent.
func journalEnv() []string {
	return []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG=C.UTF-8",
		"SYSTEMD_PAGER=",
		"SYSTEMD_COLORS=0",
		"SYSTEMD_LESS=",
	}
}

// journalctl resolves the binary, or says clearly that this host has none.
func (r *Runner) journalctl() (string, error) {
	if r.Journalctl != "" {
		if _, err := os.Stat(r.Journalctl); err != nil {
			return "", &UnavailableError{msg: "journald is not available on this host (journalctl not found); read a file under /var/log instead"}
		}
		return r.Journalctl, nil
	}
	if p, err := exec.LookPath("journalctl"); err == nil {
		return p, nil
	}
	for _, p := range []string{"/usr/bin/journalctl", "/bin/journalctl"} {
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", &UnavailableError{msg: "journald is not available on this host (journalctl not found); read a file under /var/log instead"}
}

// startJournal starts journalctl in its own process group, killed with it
// when ctx ends.
func (r *Runner) startJournal(ctx context.Context, q *Query, follow bool) (*exec.Cmd, io.ReadCloser, *limitedBuffer, error) {
	bin, err := r.journalctl()
	if err != nil {
		return nil, nil, nil, err
	}
	cmd := exec.CommandContext(ctx, bin, JournalArgs(q, follow, r.location())...)
	cmd.Env = journalEnv()
	cmd.Dir = "/"
	cmd.Stdin = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 2 * time.Second
	stderr := &limitedBuffer{max: 2048}
	cmd.Stderr = stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, nil, fmt.Errorf("start journalctl: %w", err)
	}
	return cmd, stdout, stderr, nil
}

// queryJournal returns the newest q.Lines matching entries, oldest first.
func (r *Runner) queryJournal(parent context.Context, q *Query) (*protocol.LogResult, error) {
	ctx, cancel := context.WithTimeout(parent, r.queryTimeout())
	defer cancel()
	cmd, stdout, stderr, err := r.startJournal(ctx, q, false)
	if err != nil {
		return nil, err
	}

	res := &protocol.LogResult{Source: protocol.LogSourceJournal}
	c := newCollector(q.Lines)
	stopped := false
	readErr := readLines(stdout, maxJournalLine, func(line []byte) bool {
		e, ok := parseJournalEntry(line)
		if !ok {
			return true
		}
		res.Scanned++
		if q.Match == nil || q.Match(e.Message) {
			if !c.add(e) {
				stopped = true
				return false
			}
		}
		if res.Scanned >= r.maxScan() {
			res.ScanLimited = true
			stopped = true
			return false
		}
		return true
	})
	if stopped || readErr != nil {
		cancel() // journalctl may still be writing; it is killed with its group
	}
	waitErr := cmd.Wait()
	timedOut := errors.Is(ctx.Err(), context.DeadlineExceeded) && !stopped
	if timedOut {
		res.ScanLimited = true
		res.Notice = fmt.Sprintf("stopped after %s; narrow the time range or filter", r.queryTimeout())
	}
	if parent.Err() != nil {
		return nil, parent.Err()
	}
	if waitErr != nil && !stopped && !timedOut && res.Scanned == 0 {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = waitErr.Error()
		}
		return nil, fmt.Errorf("journalctl failed: %s", msg)
	}
	if res.Notice == "" {
		res.Notice = strings.TrimSpace(stderr.String())
	}
	res.Entries, res.Truncated = c.result()
	return res, nil
}

// parseJournalEntry reads one line of `journalctl -o json`.
func parseJournalEntry(line []byte) (protocol.LogEntry, bool) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(line, &raw); err != nil {
		return protocol.LogEntry{}, false
	}
	e := protocol.LogEntry{Message: clipMessage(fieldString(raw["MESSAGE"]))}
	if us, err := strconv.ParseInt(fieldString(raw["__REALTIME_TIMESTAMP"]), 10, 64); err == nil && us > 0 {
		e.TS = time.UnixMicro(us).UTC().Format("2006-01-02T15:04:05.000000Z07:00")
	}
	if p, err := strconv.Atoi(fieldString(raw["PRIORITY"])); err == nil && p >= 0 && p <= 7 {
		e.Priority = &p
	}
	e.Unit = clipField(fieldString(raw["_SYSTEMD_UNIT"]))
	if e.Unit == "" {
		e.Unit = clipField(fieldString(raw["_SYSTEMD_USER_UNIT"]))
	}
	e.Ident = clipField(fieldString(raw["SYSLOG_IDENTIFIER"]))
	if e.Ident == "" {
		e.Ident = clipField(fieldString(raw["_COMM"]))
	}
	if pid := fieldString(raw["_PID"]); len(pid) <= 10 {
		if _, err := strconv.Atoi(pid); err == nil {
			e.PID = pid
		}
	}
	return e, true
}

// fieldString decodes a journal JSON field: a string, a byte array (for
// non-UTF-8 data), or an array of either when the field repeats (the first
// value wins).
func fieldString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var bytes []byte
	var nums []int
	if json.Unmarshal(raw, &nums) == nil {
		bytes = make([]byte, 0, len(nums))
		for _, n := range nums {
			bytes = append(bytes, byte(n))
		}
		return strings.ToValidUTF8(string(bytes), "�")
	}
	var many []json.RawMessage
	if json.Unmarshal(raw, &many) == nil && len(many) > 0 {
		return fieldString(many[0])
	}
	return ""
}

// clipMessage makes a message valid UTF-8 and at most MaxMessageBytes.
func clipMessage(s string) string {
	s = strings.ToValidUTF8(s, "�")
	if len(s) <= MaxMessageBytes {
		return s
	}
	cut := MaxMessageBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…[truncated]"
}

func clipField(s string) string {
	s = strings.ToValidUTF8(s, "�")
	if len(s) > 256 {
		cut := 256
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		return s[:cut]
	}
	return s
}

// readLines calls fn for each line of r (without the newline) until fn
// returns false or r ends. Lines longer than max are skipped whole.
func readLines(r io.Reader, max int, fn func([]byte) bool) error {
	br := bufio.NewReaderSize(r, 64<<10)
	var long []byte
	skipping := false
	for {
		chunk, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			if !skipping {
				long = append(long, chunk...)
				if len(long) > max {
					long, skipping = nil, true
				}
			}
			continue
		}
		if len(chunk) > 0 {
			line := chunk
			if long != nil {
				line = append(long, chunk...)
				long = nil
			}
			if !skipping {
				line = trimEOL(line)
				if len(line) > 0 && !fn(line) {
					return nil
				}
			}
			skipping = false
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func trimEOL(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b
}

// limitedBuffer keeps the first max bytes written to it.
type limitedBuffer struct {
	max int
	buf []byte
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := b.max - len(b.buf); room > 0 {
		if len(p) < room {
			room = len(p)
		}
		b.buf = append(b.buf, p[:room]...)
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string { return strings.ToValidUTF8(string(b.buf), "") }
