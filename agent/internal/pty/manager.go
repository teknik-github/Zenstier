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
	// Output is read in chunks of at most this size; each becomes one MQTT
	// message, comfortably under the broker's 256 KiB limit once base64'd.
	readChunk = 16 << 10
)

// Session ids become an MQTT topic level, so wildcards and separators are out.
var sessionIDPattern = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)

// Publisher sends one frame on a session's output topic.
type Publisher func(sessionID string, f protocol.PtyFrame) error

type session struct {
	id       string
	master   *os.File
	cmd      *exec.Cmd
	input    chan struct{} // signalled on every keystroke, for the idle timer
	closing  sync.Once
	reason   string
	reasonMu sync.Mutex
}

// Manager owns the live sessions on this host.
type Manager struct {
	mu       sync.Mutex
	sessions map[string]*session
	max      int
	publish  Publisher
	log      *slog.Logger
}

func NewManager(max int, publish Publisher, log *slog.Logger) *Manager {
	return &Manager{sessions: map[string]*session{}, max: max, publish: publish, log: log}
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
	if len(m.sessions) >= m.max {
		m.mu.Unlock()
		return fmt.Errorf("too many open terminals on this device (max %d)", m.max)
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
	s.master, s.cmd = master, cmd

	idle := time.Duration(spec.IdleSec) * time.Second
	if idle <= 0 {
		idle = defaultIdle
	}
	maxLife := time.Duration(spec.MaxSec) * time.Second
	if maxLife <= 0 {
		maxLife = defaultMax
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

		s.reasonMu.Lock()
		reason := s.reason
		s.reasonMu.Unlock()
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
			if !idleTimer.Stop() {
				<-idleTimer.C
			}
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
// would, and kills it if it has not gone a few seconds later.
func (m *Manager) terminate(s *session, reason string) {
	s.closing.Do(func() {
		s.reasonMu.Lock()
		s.reason = reason
		s.reasonMu.Unlock()
		if s.cmd == nil || s.cmd.Process == nil {
			return
		}
		pgid := s.cmd.Process.Pid
		syscall.Kill(-pgid, syscall.SIGHUP)
		go func() {
			time.Sleep(3 * time.Second)
			syscall.Kill(-pgid, syscall.SIGKILL)
		}()
	})
}

// HandleInput applies one frame from the server to its session. Frames for
// unknown sessions are ignored: they belong to a session that already ended.
func (m *Manager) HandleInput(sessionID string, payload []byte) {
	m.mu.Lock()
	s := m.sessions[sessionID]
	m.mu.Unlock()
	if s == nil || s.master == nil {
		return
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
		s.master.Write(data)
	case "r":
		setSize(s.master, f.Cols, f.Rows)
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
