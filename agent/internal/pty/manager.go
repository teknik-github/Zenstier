package pty

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"regexp"
	"sync"
	"syscall"
	"time"

	"github.com/zenstier/agent/internal/protocol"
)

const (
	defaultIdle = 15 * time.Minute
	defaultMax  = 4 * time.Hour
	// Window sizes beyond these are clamped: no real screen is larger, and
	// the shell and every full-screen program size buffers from them.
	MaxCols = 1000
	MaxRows = 500
	// Output is read in chunks of at most this size; each becomes one MQTT
	// message, comfortably under the broker's 256 KiB limit once base64'd.
	readChunk = 16 << 10
)

// Session ids become an MQTT topic level, so wildcards and separators are out.
var sessionIDPattern = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)

// Publisher sends one frame on a session's output topic.
type Publisher func(sessionID string, f protocol.PtyFrame) error

// A session is in the table from the moment Open reserves its slot, before
// the shell exists: input frames and CloseAll can reach it while start is
// still running, so everything start sets is guarded by mu.
type session struct {
	id    string
	input chan struct{} // signalled on every keystroke, for the idle timer

	mu       sync.Mutex
	master   *os.File  // nil until started
	cmd      *exec.Cmd // nil until started
	reason   string    // why it was closed; first one wins
	hungUp   bool      // SIGHUP sent
	closeReq bool      // terminate called before the shell started
}

func (s *session) pty() *os.File {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.master
}

// Limits bound every session whatever pty_open asks for (config pty:).
type Limits struct {
	MaxSessions int
	MaxIdle     time.Duration
	MaxDuration time.Duration
}

// Manager owns the live sessions on this host.
type Manager struct {
	mu       sync.Mutex
	sessions map[string]*session
	lim      Limits
	publish  Publisher
	log      *slog.Logger
}

func NewManager(lim Limits, publish Publisher, log *slog.Logger) *Manager {
	if lim.MaxSessions <= 0 {
		lim.MaxSessions = 4
	}
	if lim.MaxIdle <= 0 {
		lim.MaxIdle = 2 * time.Hour
	}
	if lim.MaxDuration <= 0 {
		lim.MaxDuration = 12 * time.Hour
	}
	return &Manager{sessions: map[string]*session{}, lim: lim, publish: publish, log: log}
}

// lifetimes turns the sender's idle and total limits into ones within the
// local caps: absent means the default, and nothing exceeds the cap.
func (m *Manager) lifetimes(spec *protocol.PtyOpen) (idle, maxLife time.Duration) {
	return clampSec(spec.IdleSec, defaultIdle, m.lim.MaxIdle), clampSec(spec.MaxSec, defaultMax, m.lim.MaxDuration)
}

func clampSec(sec int, def, max time.Duration) time.Duration {
	d := def
	if sec > 0 {
		if int64(sec) >= int64(max/time.Second) {
			return max
		}
		d = time.Duration(sec) * time.Second
	}
	return min(d, max)
}

func clampSize(cols, rows uint16) (uint16, uint16) {
	return min(cols, MaxCols), min(rows, MaxRows)
}

// shell picks a login shell. bash where present, since that is what an
// operator expects; sh everywhere else (Alpine, minimal images).
func shell() string {
	for _, s := range []string{"/bin/bash", "/bin/sh"} {
		if _, err := os.Stat(s); err == nil {
			return s
		}
	}
	return "/bin/sh"
}

func environ() []string {
	home := os.Getenv("HOME")
	if home == "" {
		home = "/root"
		if os.Geteuid() != 0 {
			home = "/"
		}
	}
	path := os.Getenv("PATH")
	if path == "" {
		path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	}
	env := []string{
		"TERM=xterm-256color",
		"COLORTERM=truecolor",
		"HOME=" + home,
		"PATH=" + path,
		"SHELL=" + shell(),
		"ZENSTIER_TERMINAL=1",
	}
	for _, k := range []string{"LANG", "LC_ALL", "USER", "LOGNAME", "TZ"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// Open starts a shell for a new session.
func (m *Manager) Open(spec *protocol.PtyOpen) error {
	if !sessionIDPattern.MatchString(spec.SessionID) {
		return errors.New("invalid session id")
	}
	m.mu.Lock()
	if _, dup := m.sessions[spec.SessionID]; dup {
		m.mu.Unlock()
		return errors.New("session already open")
	}
	if len(m.sessions) >= m.lim.MaxSessions {
		m.mu.Unlock()
		return fmt.Errorf("too many open terminals on this device (max %d)", m.lim.MaxSessions)
	}
	// Reserve the slot before the slow part so a burst cannot overshoot max.
	s := &session{id: spec.SessionID, input: make(chan struct{}, 1)}
	m.sessions[s.id] = s
	m.mu.Unlock()

	if err := m.start(s, spec); err != nil {
		m.mu.Lock()
		delete(m.sessions, s.id)
		m.mu.Unlock()
		return err
	}
	return nil
}

func (m *Manager) start(s *session, spec *protocol.PtyOpen) error {
	master, slavePath, err := openPTY()
	if err != nil {
		return fmt.Errorf("open pty: %w", err)
	}
	slave, err := os.OpenFile(slavePath, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		master.Close()
		return fmt.Errorf("open %s: %w", slavePath, err)
	}
	defer slave.Close() // the child holds its own copies
	setSize(master, spec.Cols, spec.Rows)
	idle, maxLife := m.lifetimes(spec)

	sh := shell()
	cmd := exec.Command(sh, "-l")
	cmd.Env = environ()
	for _, e := range cmd.Env {
		if len(e) > 5 && e[:5] == "HOME=" {
			cmd.Dir = e[5:]
		}
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	// A new session with the pty as its controlling terminal: job control,
	// Ctrl-C and SIGHUP on close all behave as in a real login.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		master.Close()
		return fmt.Errorf("start %s: %w", sh, err)
	}
	s.mu.Lock()
	s.master, s.cmd = master, cmd
	closeReq := s.closeReq
	s.mu.Unlock()
	if closeReq {
		// CloseAll (agent stopping) reached the session while it started.
		m.hangUp(s)
	}

	done := make(chan struct{})
	go m.pump(s)
	go m.watch(s, idle, maxLife, done)
	go func() {
		err := cmd.Wait()
		close(done)
		code := 0
		if err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				code = exit.ExitCode()
			} else {
				code = -1
			}
		}
		// The reader sees EIO once the last slave fd closes; give it a moment
		// to forward the shell's final output before the exit frame.
		time.Sleep(100 * time.Millisecond)
		master.Close()

		m.mu.Lock()
		delete(m.sessions, s.id)
		m.mu.Unlock()

		s.mu.Lock()
		reason := s.reason
		s.mu.Unlock()
		if reason == "" {
			reason = "exited"
		}
		if err := m.publish(s.id, protocol.PtyFrame{T: "x", Code: &code, Reason: reason}); err != nil {
			m.log.Warn("terminal exit not delivered", "session", s.id, "err", err)
		}
		m.log.Info("terminal closed", "session", s.id, "code", code, "reason", reason)
	}()
	m.log.Info("terminal opened", "session", s.id, "shell", sh)
	return nil
}

// pump forwards screen output. Publishing blocks, which is the back-pressure:
// a shell flooding output is slowed to what the broker accepts.
func (m *Manager) pump(s *session) {
	buf := make([]byte, readChunk)
	var seq int64
	for {
		n, err := s.master.Read(buf)
		if n > 0 {
			seq++
			frame := protocol.PtyFrame{T: "o", Seq: seq, D: base64.StdEncoding.EncodeToString(buf[:n])}
			if perr := m.publish(s.id, frame); perr != nil {
				m.log.Warn("terminal output dropped", "session", s.id, "err", perr)
			}
		}
		if err != nil {
			return // EIO after the shell exits, or the master was closed
		}
	}
}

func (m *Manager) watch(s *session, idle, maxLife time.Duration, done <-chan struct{}) {
	idleTimer := time.NewTimer(idle)
	defer idleTimer.Stop()
	maxTimer := time.NewTimer(maxLife)
	defer maxTimer.Stop()
	for {
		select {
		case <-done:
			return
		case <-s.input:
			// Go 1.23+ timers: Reset discards a pending expiry, so no drain
			// (the old Stop-then-receive idiom would block forever here).
			idleTimer.Reset(idle)
		case <-idleTimer.C:
			m.terminate(s, "idle timeout")
			return
		case <-maxTimer.C:
			m.terminate(s, "session time limit")
			return
		}
	}
}

// terminate hangs up the whole process group, as closing a real terminal
// would, and kills it if it has not gone a few seconds later. On a session
// still starting it records the request, and start hangs up once the shell
// exists.
func (m *Manager) terminate(s *session, reason string) {
	s.mu.Lock()
	if s.reason == "" {
		s.reason = reason
	}
	started := s.cmd != nil
	if !started {
		s.closeReq = true
	}
	s.mu.Unlock()
	if started {
		m.hangUp(s)
	}
}

func (m *Manager) hangUp(s *session) {
	s.mu.Lock()
	if s.hungUp || s.cmd == nil || s.cmd.Process == nil {
		s.mu.Unlock()
		return
	}
	s.hungUp = true
	pgid := s.cmd.Process.Pid
	s.mu.Unlock()
	syscall.Kill(-pgid, syscall.SIGHUP)
	go func() {
		time.Sleep(3 * time.Second)
		syscall.Kill(-pgid, syscall.SIGKILL)
	}()
}

// HandleInput applies one frame from the server to its session. Frames for
// unknown sessions are ignored: they belong to a session that already ended.
func (m *Manager) HandleInput(sessionID string, payload []byte) {
	m.mu.Lock()
	s := m.sessions[sessionID]
	m.mu.Unlock()
	if s == nil {
		return
	}
	master := s.pty()
	if master == nil {
		return // still starting; the browser has not seen a prompt yet
	}
	var f protocol.PtyFrame
	if err := json.Unmarshal(payload, &f); err != nil {
		return
	}
	switch f.T {
	case "i":
		data, err := base64.StdEncoding.DecodeString(f.D)
		if err != nil || len(data) == 0 {
			return
		}
		select {
		case s.input <- struct{}{}:
		default:
		}
		master.Write(data)
	case "r":
		setSize(master, f.Cols, f.Rows)
	case "c":
		m.terminate(s, "closed by user")
	}
}

// Probe returns once the session table is usable; a watchdog liveness check.
func (m *Manager) Probe() {
	m.mu.Lock()
	_ = len(m.sessions)
	m.mu.Unlock()
}

// CloseAll ends every session, for agent shutdown.
func (m *Manager) CloseAll() {
	m.mu.Lock()
	all := make([]*session, 0, len(m.sessions))
	for _, s := range m.sessions {
		all = append(all, s)
	}
	m.mu.Unlock()
	for _, s := range all {
		m.terminate(s, "agent stopped")
	}
}
