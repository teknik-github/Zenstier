package update

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zenstier/agent/internal/protocol"
)

// After an update is installed it is on probation until the new binary has
// connected to the broker, published its online status and stayed connected
// for ConfirmAfter. Until then a guard process running the PREVIOUS binary
// watches it and puts that binary back if the deadline passes or the
// service crash-loops. The new binary is the thing under suspicion, so
// nothing in the rollback path depends on it.

// StateDir holds the probation marker, the rollback report and the guard's
// lock. systemd's StateDirectory=zenstier keeps it writable even under the
// restricted unit's ProtectSystem=strict. A variable so tests can move it.
var StateDir = "/var/lib/zenstier"

const (
	// ProbationWindow is how long a new binary has to confirm itself. It
	// leaves room for the restart delay, several rounds of connect backoff
	// and ConfirmAfter, and is shorter than a rollout's default 10-minute
	// update timeout, so the rollback report usually names the failure
	// before the timeout does.
	ProbationWindow = 5 * time.Minute
	// ConfirmAfter is how long the new binary must stay connected after its
	// first online status before it confirms. It catches a release that
	// connects and then dies.
	ConfirmAfter = 20 * time.Second
	// CrashLoopRestarts is how many unplanned restarts of the unit during
	// probation count as a crash loop.
	CrashLoopRestarts = 3
)

func updateDir() string { return filepath.Join(StateDir, "update") }

// ProbationPath is the marker that says an update is not yet confirmed.
func ProbationPath() string { return filepath.Join(updateDir(), "probation.json") }

// RollbackPath is the report the guard leaves for the restored agent.
func RollbackPath() string { return filepath.Join(updateDir(), "rollback.json") }

// LockPath is held by the running guard; at most one watches at a time.
func LockPath() string { return filepath.Join(updateDir(), "guard.lock") }

// Probation is the marker written just before the new binary is renamed
// into place.
type Probation struct {
	From string `json:"from"`
	To   string `json:"to"`
	// Exe is the installed path; Prev the previous binary kept beside it.
	Exe  string `json:"exe"`
	Prev string `json:"prev"`
	// NewSHA256 identifies the new binary. The guard only restores when
	// Exe still has this digest, so it never undoes a later reinstall.
	NewSHA256 string `json:"new_sha256"`
	// Unit is the systemd service the agent ran as ("" outside systemd).
	Unit        string    `json:"unit,omitempty"`
	InstalledAt time.Time `json:"installed_at"`
	Deadline    time.Time `json:"deadline"`
	// PID is recorded by the new binary when it starts, so a guard outside
	// systemd can stop it after restoring the old one.
	PID int `json:"pid,omitempty"`
}

// ReadProbation returns the marker, or nil when no update is on probation.
func ReadProbation() (*Probation, error) {
	var p Probation
	if err := readJSON(ProbationPath(), &p); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return &p, nil
}

// NoteStarted records the pid of the new binary in its own marker.
func NoteStarted(version string, pid int) error {
	p, err := ReadProbation()
	if err != nil || p == nil || p.To != version {
		return err
	}
	p.PID = pid
	return writeJSON(ProbationPath(), p)
}

// Confirm ends probation for version. It reports whether there was one to
// end; a marker for another version is left to the guard.
func Confirm(version string) (bool, error) {
	p, err := ReadProbation()
	if err != nil || p == nil || p.To != version {
		return false, err
	}
	if err := os.Remove(ProbationPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	return true, nil
}

// PendingRollback returns the report of a rollback the server has not
// acknowledged yet, or nil.
func PendingRollback() (*protocol.UpdateRollback, error) {
	var r protocol.UpdateRollback
	if err := readJSON(RollbackPath(), &r); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return &r, nil
}

// ClearRollback deletes the report once the broker acknowledged it, if it
// is still the one that was sent.
func ClearRollback(sent *protocol.UpdateRollback) error {
	cur, err := PendingRollback()
	if err != nil || cur == nil || !cur.At.Equal(sent.At) {
		return err
	}
	if err := os.Remove(RollbackPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// ── Decision ────────────────────────────────────────────────────────────────

// UnitState is what systemctl show says about the agent's service.
type UnitState struct {
	Known       bool
	ActiveState string
	SubState    string
	Result      string
	// NRestarts is -1 when systemd is too old to report it.
	NRestarts int
}

// Observation is everything the guard decides on.
type Observation struct {
	Now       time.Time
	Probation *Probation
	Unit      UnitState
	// BaselineRestarts is NRestarts when the guard started; PlannedRestarts
	// is how many of the restarts since then are expected (1 when the old
	// binary armed the guard and is about to exit into the new one).
	BaselineRestarts int
	PlannedRestarts  int
}

type Action int

const (
	Wait Action = iota
	// Done: the marker is gone (confirmed or cancelled); exit.
	Done
	Rollback
)

type Verdict struct {
	Action Action
	Code   string
	Reason string
}

// Decide is the guard's policy, kept pure so it can be tested exhaustively.
//
// A unit systemd has given up on (start-limit-hit, or failed with no restart
// configured) is rolled back at once: nothing else will start it again.
// Repeated unplanned restarts are a crash loop. Otherwise the deadline
// decides, which also covers a binary that runs but never connects, and
// hosts without systemd where there is no unit to watch.
func Decide(o Observation) Verdict {
	p := o.Probation
	if p == nil {
		return Verdict{Action: Done}
	}
	if o.Unit.Known && o.Unit.ActiveState == "failed" {
		why := o.Unit.Result
		if why == "" || why == "success" {
			why = "failed"
		}
		return Verdict{
			Action: Rollback,
			Code:   protocol.RollbackCodeServiceFailed,
			Reason: fmt.Sprintf("systemd stopped restarting %s under %s (%s)", p.Unit, p.To, why),
		}
	}
	if o.Unit.Known && o.Unit.NRestarts >= 0 {
		unplanned := o.Unit.NRestarts - o.BaselineRestarts - o.PlannedRestarts
		if unplanned >= CrashLoopRestarts {
			return Verdict{
				Action: Rollback,
				Code:   protocol.RollbackCodeCrashLoop,
				Reason: fmt.Sprintf("%s restarted %d times without confirming", p.To, unplanned),
			}
		}
	}
	if !o.Now.Before(p.Deadline) {
		return Verdict{
			Action: Rollback,
			Code:   protocol.RollbackCodeUnconfirmed,
			Reason: fmt.Sprintf("%s did not connect to the broker and stay connected within %s",
				p.To, p.Deadline.Sub(p.InstalledAt).Round(time.Second)),
		}
	}
	return Verdict{Action: Wait}
}

// ── Files ───────────────────────────────────────────────────────────────────

func readJSON(path string, v any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// writeJSON replaces path atomically, so a reader never sees half a file.
func writeJSON(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op once renamed
	if _, err := f.Write(append(raw, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// unitFromCgroup finds the systemd service in /proc/self/cgroup content:
// "0::/system.slice/zenstier.service" (v2) or
// "1:name=systemd:/system.slice/zenstier.service" (v1). Scopes (an SSH
// session, a container) are not services and yield "".
func unitFromCgroup(content string) string {
	for _, line := range strings.Split(content, "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		if parts[0] != "0" && parts[1] != "name=systemd" {
			continue
		}
		segs := strings.Split(strings.TrimRight(parts[2], "/"), "/")
		for i := len(segs) - 1; i >= 0; i-- {
			if strings.HasSuffix(segs[i], ".service") {
				return segs[i]
			}
		}
	}
	return ""
}

// currentUnit is the service this process runs in, or "".
func currentUnit() string {
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return ""
	}
	return unitFromCgroup(string(raw))
}
