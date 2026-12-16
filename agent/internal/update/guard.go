package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/zenstier/agent/internal/protocol"
)

// The guard is `zenstier update-guard`, run from the PREVIOUS binary (the
// <exe>.prev hard link) so that it is code that already proved itself on
// this host. It is started outside the agent's service:
//
//   - under systemd, as a transient unit via systemd-run, so it has its own
//     cgroup and survives the agent's restart (KillMode=mixed would kill a
//     plain child along with the old agent);
//   - elsewhere, as a setsid child, which outlives the agent's exit.
//
// The firewall rollback uses the same two mechanisms.

// systemd abstracts systemctl for tests.
type systemd interface {
	Show(unit string) (UnitState, error)
	ResetFailed(unit string) error
	Restart(unit string) error
}

type systemctl struct{}

func (systemctl) Show(unit string) (UnitState, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", "show", unit,
		"-p", "ActiveState", "-p", "SubState", "-p", "Result", "-p", "NRestarts").Output()
	if err != nil {
		return UnitState{}, err
	}
	return parseShow(string(out)), nil
}

func (systemctl) ResetFailed(unit string) error {
	return run(15*time.Second, "systemctl", "reset-failed", unit)
}

// Restart does not wait for the unit to come up: a Type=notify unit blocks
// until READY=1, and the guard has nothing left to do once it is queued.
func (systemctl) Restart(unit string) error {
	return run(30*time.Second, "systemctl", "--no-block", "restart", unit)
}

func run(timeout time.Duration, name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func parseShow(out string) UnitState {
	st := UnitState{Known: true, NRestarts: -1}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "ActiveState":
			st.ActiveState = v
		case "SubState":
			st.SubState = v
		case "Result":
			st.Result = v
		case "NRestarts":
			if n, err := strconv.Atoi(v); err == nil {
				st.NRestarts = n
			}
		}
	}
	return st
}

// GuardOptions configures RunGuard.
type GuardOptions struct {
	// ExpectRestart is set when the old binary arms the guard just before
	// exiting into the new one: that restart is planned, not a crash.
	ExpectRestart bool
	Log           *slog.Logger
}

type guard struct {
	sd     systemd
	now    func() time.Time
	poll   time.Duration
	signal func(pid int) error
	exeOf  func(pid int) (string, error)
	log    *slog.Logger
}

func defaultGuard(log *slog.Logger) *guard {
	return &guard{
		sd:   systemctl{},
		now:  time.Now,
		poll: 2 * time.Second,
		signal: func(pid int) error {
			return syscall.Kill(pid, syscall.SIGTERM)
		},
		exeOf: func(pid int) (string, error) {
			return os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
		},
		log: log,
	}
}

// RunGuard watches the update on probation until it is confirmed or rolled
// back. Only one guard runs at a time; a second one exits at once.
func RunGuard(ctx context.Context, opts GuardOptions) error {
	log := opts.Log
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return defaultGuard(log).run(ctx, opts.ExpectRestart)
}

func (g *guard) run(ctx context.Context, expectRestart bool) error {
	lock, err := tryLock(LockPath())
	if err != nil {
		return err
	}
	if lock == nil {
		g.log.Info("another update guard is already watching")
		return nil
	}
	defer lock.Close()

	p, err := ReadProbation()
	if err != nil || p == nil {
		return err
	}
	g.log.Info("watching agent update", "from", p.From, "to", p.To, "deadline", p.Deadline)

	baseline, planned := 0, 0
	key := p.To + "@" + p.InstalledAt.String()
	if p.Unit != "" {
		if st, err := g.sd.Show(p.Unit); err == nil && st.NRestarts >= 0 {
			baseline = st.NRestarts
		}
		if expectRestart {
			planned = 1
		}
	}

	for {
		p, err := ReadProbation()
		if err != nil {
			// A corrupt marker cannot be trusted for paths; stop watching.
			return err
		}
		if p != nil && p.To+"@"+p.InstalledAt.String() != key {
			// Replaced by a later update with its own guard.
			return nil
		}
		obs := Observation{
			Now:              g.now(),
			Probation:        p,
			BaselineRestarts: baseline,
			PlannedRestarts:  planned,
		}
		if p != nil && p.Unit != "" {
			if st, err := g.sd.Show(p.Unit); err == nil {
				obs.Unit = st
			}
		}
		v := Decide(obs)
		switch v.Action {
		case Done:
			g.log.Info("agent update confirmed")
			return nil
		case Rollback:
			return g.rollback(p, v)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(g.poll):
		}
	}
}

// rollback puts the previous binary back, leaves a report for it, clears
// probation and restarts the service.
func (g *guard) rollback(p *Probation, v Verdict) error {
	g.log.Warn("rolling back agent update", "from", p.To, "to", p.From, "reason", v.Reason)

	restored, err := restoreBinary(p)
	if err != nil {
		// Leave the marker: a later guard (re-armed by the next start of
		// the agent) tries again.
		return fmt.Errorf("restore %s: %w", p.Prev, err)
	}
	if !restored {
		// The new binary is no longer installed (a reinstall, or the rename
		// never happened). Nothing to undo and nothing to report.
		g.log.Info("installed binary is not the release on probation; nothing to roll back")
		return removeIfExists(ProbationPath())
	}

	report := protocol.UpdateRollback{
		FromVersion: p.From,
		ToVersion:   p.To,
		Code:        v.Code,
		Reason:      v.Reason,
		At:          g.now().UTC(),
	}
	if err := writeJSON(RollbackPath(), &report); err != nil {
		g.log.Error("could not write rollback report", "err", err)
	}
	if err := removeIfExists(ProbationPath()); err != nil {
		g.log.Error("could not clear probation marker", "err", err)
	}

	if p.Unit != "" {
		// After a crash loop the unit may have hit StartLimitBurst; a plain
		// restart is refused until the failure is reset.
		if err := g.sd.ResetFailed(p.Unit); err != nil {
			g.log.Warn("reset-failed", "err", err)
		}
		if err := g.sd.Restart(p.Unit); err != nil {
			return err
		}
		g.log.Info("restarted service on the previous binary", "unit", p.Unit)
		return nil
	}

	// No systemd: stop the new binary if it is still running, and let
	// whatever supervises the agent start the restored one.
	if p.PID > 0 {
		if target, err := g.exeOf(p.PID); err == nil &&
			strings.TrimSuffix(target, " (deleted)") == p.Exe {
			if err := g.signal(p.PID); err != nil {
				g.log.Warn("could not stop the new binary", "pid", p.PID, "err", err)
			}
		}
	}
	return nil
}

// restoreBinary renames the previous binary back over Exe, atomically. It
// reports false when Exe no longer holds the release on probation.
func restoreBinary(p *Probation) (bool, error) {
	cur, err := fileSHA256(p.Exe)
	if err != nil {
		return false, err
	}
	if !strings.EqualFold(cur, p.NewSHA256) {
		return false, nil
	}
	if _, err := os.Stat(p.Prev); err != nil {
		return false, err
	}
	tmp := filepath.Join(filepath.Dir(p.Exe), ".zenstier-rollback")
	os.Remove(tmp)
	if err := os.Link(p.Prev, tmp); err != nil {
		if err := copyFile(p.Prev, tmp); err != nil {
			return false, err
		}
	}
	if err := os.Rename(tmp, p.Exe); err != nil {
		os.Remove(tmp)
		return false, err
	}
	return true, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// tryLock takes an exclusive flock on path without blocking. It returns
// nil, nil when another process holds it.
func tryLock(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, nil
		}
		return nil, err
	}
	return f, nil
}

// guardRunning reports whether a guard holds the lock.
func guardRunning() bool {
	f, err := tryLock(LockPath())
	if err != nil {
		return false
	}
	if f == nil {
		return true
	}
	f.Close()
	return false
}

// ── Arming ──────────────────────────────────────────────────────────────────

// armGuard starts `<prev> update-guard` outside the agent's service.
func armGuard(prev string, expectRestart bool) error {
	args := []string{"update-guard"}
	if expectRestart {
		args = append(args, "--expect-restart")
	}

	if _, err := os.Stat("/run/systemd/system"); err == nil {
		if sdrun, err := exec.LookPath("systemd-run"); err == nil {
			unit := "zenstier-update-guard-" + strconv.FormatInt(time.Now().UnixNano(), 36)
			runArgs := append([]string{
				"--quiet", "--collect", "--unit=" + unit,
				"--description=Zenstier agent update rollback guard",
				"--", prev,
			}, args...)
			err := run(30*time.Second, sdrun, runArgs...)
			if err == nil {
				return nil
			}
			// Inside a service, a plain child is killed with the agent's
			// cgroup when it restarts, so it would guard nothing.
			if currentUnit() != "" {
				return err
			}
		}
	}

	cmd := exec.Command(prev, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Dir = "/"
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait() // reaped if we outlive it
	return nil
}

// armGuardHook is replaced in tests.
var armGuardHook = armGuard

// EnsureGuard re-arms the guard for an update still on probation, for when
// the one armed at install time is gone: the host rebooted, or the agent
// runs as a container's PID 1 and the container restarted. The new binary
// calls this as it starts, but the guard it launches is still the previous
// binary. It does nothing when a guard is already running.
func EnsureGuard() error {
	p, err := ReadProbation()
	if err != nil || p == nil {
		return err
	}
	if guardRunning() {
		return nil
	}
	if _, err := os.Stat(p.Prev); err != nil {
		return fmt.Errorf("cannot re-arm the update guard: %w", err)
	}
	return armGuardHook(p.Prev, false)
}
