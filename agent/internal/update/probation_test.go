package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zenstier/agent/internal/protocol"
)

var t0 = time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)

func probationAt(unit string) *Probation {
	return &Probation{
		From: "0.1.0", To: "0.2.0", Unit: unit,
		InstalledAt: t0, Deadline: t0.Add(ProbationWindow),
	}
}

func TestDecide(t *testing.T) {
	sd := func(active, result string, restarts int) UnitState {
		return UnitState{Known: true, ActiveState: active, Result: result, NRestarts: restarts}
	}
	cases := []struct {
		name string
		obs  Observation
		want Action
		code string
	}{
		{"confirmed", Observation{Now: t0, Probation: nil}, Done, ""},
		{"within window", Observation{Now: t0.Add(time.Minute), Probation: probationAt("")}, Wait, ""},
		{"deadline, no systemd", Observation{Now: t0.Add(ProbationWindow), Probation: probationAt("")}, Rollback, protocol.RollbackCodeUnconfirmed},
		{"running but never connected", Observation{
			Now: t0.Add(ProbationWindow + time.Second), Probation: probationAt("zenstier.service"),
			Unit: sd("active", "success", 1), PlannedRestarts: 1,
		}, Rollback, protocol.RollbackCodeUnconfirmed},
		{"planned restart only", Observation{
			Now: t0.Add(time.Minute), Probation: probationAt("zenstier.service"),
			Unit: sd("active", "success", 8), BaselineRestarts: 7, PlannedRestarts: 1,
		}, Wait, ""},
		{"two crashes is not yet a loop", Observation{
			Now: t0.Add(time.Minute), Probation: probationAt("zenstier.service"),
			Unit: sd("activating", "exit-code", 3), PlannedRestarts: 1,
		}, Wait, ""},
		{"crash loop", Observation{
			Now: t0.Add(time.Minute), Probation: probationAt("zenstier.service"),
			Unit: sd("activating", "exit-code", 4), PlannedRestarts: 1,
		}, Rollback, protocol.RollbackCodeCrashLoop},
		{"crash loop counted from baseline", Observation{
			Now: t0.Add(time.Minute), Probation: probationAt("zenstier.service"),
			Unit: sd("activating", "exit-code", 13), BaselineRestarts: 10,
		}, Rollback, protocol.RollbackCodeCrashLoop},
		{"start limit hit", Observation{
			Now: t0.Add(30 * time.Second), Probation: probationAt("zenstier.service"),
			Unit: sd("failed", "start-limit-hit", 2), PlannedRestarts: 1,
		}, Rollback, protocol.RollbackCodeServiceFailed},
		{"old systemd without NRestarts", Observation{
			Now: t0.Add(time.Minute), Probation: probationAt("zenstier.service"),
			Unit: sd("activating", "exit-code", -1),
		}, Wait, ""},
		{"unit state unknown falls back to the deadline", Observation{
			Now: t0.Add(time.Minute), Probation: probationAt("zenstier.service"),
			Unit: UnitState{},
		}, Wait, ""},
	}
	for _, c := range cases {
		v := Decide(c.obs)
		if v.Action != c.want || v.Code != c.code {
			t.Errorf("%s: got %+v, want action %d code %q", c.name, v, c.want, c.code)
		}
		if v.Action == Rollback && !strings.Contains(v.Reason, "0.2.0") {
			t.Errorf("%s: reason %q does not name the release", c.name, v.Reason)
		}
	}
}

func TestUnitFromCgroup(t *testing.T) {
	cases := map[string]string{
		"0::/system.slice/zenstier.service\n":                                                     "zenstier.service",
		"0::/system.slice/zenstier.service/sub\n":                                                 "zenstier.service",
		"12:pids:/system.slice/zenstier.service\n1:name=systemd:/system.slice/zenstier.service\n": "zenstier.service",
		"0::/user.slice/user-0.slice/session-3.scope\n":                                           "",
		"0::/\n": "",
		"0::/system.slice/docker-0123abcd.scope\n": "",
		"": "",
	}
	for in, want := range cases {
		if got := unitFromCgroup(in); got != want {
			t.Errorf("unitFromCgroup(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseShow(t *testing.T) {
	st := parseShow("ActiveState=failed\nSubState=failed\nResult=start-limit-hit\nNRestarts=5\n")
	if !st.Known || st.ActiveState != "failed" || st.Result != "start-limit-hit" || st.NRestarts != 5 {
		t.Fatalf("%+v", st)
	}
	if st := parseShow("ActiveState=active\n"); st.NRestarts != -1 {
		t.Fatalf("missing NRestarts parsed as %d", st.NRestarts)
	}
}

func TestConfirmOnlyOwnVersion(t *testing.T) {
	withState(t)
	if ok, err := Confirm("0.2.0"); ok || err != nil {
		t.Fatalf("confirm without marker: %v %v", ok, err)
	}
	if err := writeJSON(ProbationPath(), probationAt("")); err != nil {
		t.Fatal(err)
	}
	if ok, _ := Confirm("0.1.0"); ok {
		t.Fatal("the old version confirmed the new one")
	}
	if err := NoteStarted("0.2.0", 1234); err != nil {
		t.Fatal(err)
	}
	if p, _ := ReadProbation(); p == nil || p.PID != 1234 {
		t.Fatalf("pid not recorded: %+v", p)
	}
	if ok, err := Confirm("0.2.0"); !ok || err != nil {
		t.Fatalf("confirm: %v %v", ok, err)
	}
	if p, _ := ReadProbation(); p != nil {
		t.Fatal("marker survived confirmation")
	}
}

func TestClearRollbackOnlyWhatWasSent(t *testing.T) {
	withState(t)
	sent := &protocol.UpdateRollback{FromVersion: "0.1.0", ToVersion: "0.2.0", At: t0}
	if err := writeJSON(RollbackPath(), sent); err != nil {
		t.Fatal(err)
	}
	// A newer rollback written meanwhile must survive the ack of the old one.
	newer := &protocol.UpdateRollback{FromVersion: "0.1.0", ToVersion: "0.3.0", At: t0.Add(time.Hour)}
	writeJSON(RollbackPath(), newer)
	if err := ClearRollback(sent); err != nil {
		t.Fatal(err)
	}
	if r, _ := PendingRollback(); r == nil || r.ToVersion != "0.3.0" {
		t.Fatalf("newer report lost: %+v", r)
	}
	ClearRollback(newer)
	if r, _ := PendingRollback(); r != nil {
		t.Fatal("report not cleared")
	}
}

// ── Guard ───────────────────────────────────────────────────────────────────

type fakeSystemd struct {
	mu        sync.Mutex
	states    []UnitState // returned in turn; the last one repeats
	calls     int
	reset     []string
	restarted []string
}

func (f *fakeSystemd) Show(string) (UnitState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.calls
	if i >= len(f.states) {
		i = len(f.states) - 1
	}
	f.calls++
	return f.states[i], nil
}
func (f *fakeSystemd) ResetFailed(u string) error { f.reset = append(f.reset, u); return nil }
func (f *fakeSystemd) Restart(u string) error     { f.restarted = append(f.restarted, u); return nil }

// installed lays out an exe that was just updated: Exe holds the new binary,
// Prev the old one, and the marker is down.
func installed(t *testing.T, unit string) *Probation {
	t.Helper()
	withState(t)
	dir := t.TempDir()
	exe := filepath.Join(dir, "zenstier")
	newBin := []byte("new binary")
	os.WriteFile(exe, newBin, 0o755)
	os.WriteFile(exe+".prev", []byte("old binary"), 0o755)
	sum := sha256.Sum256(newBin)
	p := probationAt(unit)
	p.Exe, p.Prev, p.NewSHA256 = exe, exe+".prev", hex.EncodeToString(sum[:])
	if err := writeJSON(ProbationPath(), p); err != nil {
		t.Fatal(err)
	}
	return p
}

func testGuard(sd systemd, now *time.Time) *guard {
	return &guard{
		sd:     sd,
		now:    func() time.Time { return *now },
		poll:   time.Millisecond,
		signal: func(int) error { return errors.New("no signals in tests") },
		exeOf:  func(int) (string, error) { return "", errors.New("no /proc in tests") },
		log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

func TestGuardRollsBackCrashLoop(t *testing.T) {
	p := installed(t, "zenstier.service")
	sd := &fakeSystemd{states: []UnitState{
		{Known: true, ActiveState: "active", NRestarts: 2},     // baseline
		{Known: true, ActiveState: "activating", NRestarts: 3}, // the planned restart
		{Known: true, ActiveState: "activating", NRestarts: 5},
		{Known: true, ActiveState: "failed", Result: "start-limit-hit", NRestarts: 6},
	}}
	now := t0.Add(time.Minute)
	if err := testGuard(sd, &now).run(context.Background(), true); err != nil {
		t.Fatal(err)
	}

	if got, _ := os.ReadFile(p.Exe); string(got) != "old binary" {
		t.Fatalf("exe = %q, want the previous binary", got)
	}
	if m, _ := ReadProbation(); m != nil {
		t.Fatal("marker left after rollback")
	}
	r, err := PendingRollback()
	if err != nil || r == nil {
		t.Fatalf("no rollback report: %v", err)
	}
	if r.FromVersion != "0.1.0" || r.ToVersion != "0.2.0" || r.Code != protocol.RollbackCodeServiceFailed || !r.At.Equal(now) {
		t.Fatalf("report %+v", r)
	}
	if len(sd.reset) != 1 || len(sd.restarted) != 1 || sd.restarted[0] != "zenstier.service" {
		t.Fatalf("reset %v restart %v; a start-limited unit needs reset-failed then restart", sd.reset, sd.restarted)
	}
}

func TestGuardExitsWhenConfirmed(t *testing.T) {
	p := installed(t, "")
	now := t0.Add(time.Minute)
	g := testGuard(&fakeSystemd{states: []UnitState{{}}}, &now)
	done := make(chan error, 1)
	go func() { done <- g.run(context.Background(), true) }()
	time.Sleep(20 * time.Millisecond)
	if ok, err := Confirm(p.To); !ok || err != nil {
		t.Fatalf("confirm: %v %v", ok, err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("guard kept running after confirmation")
	}
	if got, _ := os.ReadFile(p.Exe); string(got) != "new binary" {
		t.Fatalf("confirmed update was rolled back: %q", got)
	}
	if r, _ := PendingRollback(); r != nil {
		t.Fatal("rollback reported for a confirmed update")
	}
}

func TestGuardDeadlineWithoutSystemd(t *testing.T) {
	p := installed(t, "")
	now := t0.Add(ProbationWindow)
	if err := testGuard(&fakeSystemd{states: []UnitState{{}}}, &now).run(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(p.Exe); string(got) != "old binary" {
		t.Fatalf("exe = %q", got)
	}
	if r, _ := PendingRollback(); r == nil || r.Code != protocol.RollbackCodeUnconfirmed {
		t.Fatalf("report %+v", r)
	}
}

// A reinstall during probation replaced the binary: the guard must not undo
// it, and there is nothing to report.
func TestGuardLeavesForeignBinaryAlone(t *testing.T) {
	p := installed(t, "")
	os.WriteFile(p.Exe, []byte("reinstalled by hand"), 0o755)
	now := t0.Add(ProbationWindow)
	if err := testGuard(&fakeSystemd{states: []UnitState{{}}}, &now).run(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(p.Exe); string(got) != "reinstalled by hand" {
		t.Fatalf("guard replaced a binary it did not install: %q", got)
	}
	if m, _ := ReadProbation(); m != nil {
		t.Fatal("stale marker left")
	}
	if r, _ := PendingRollback(); r != nil {
		t.Fatal("rollback reported although nothing was restored")
	}
}

func TestOnlyOneGuard(t *testing.T) {
	installed(t, "")
	held, err := tryLock(LockPath())
	if err != nil || held == nil {
		t.Fatalf("lock: %v", err)
	}
	defer held.Close()
	if !guardRunning() {
		t.Fatal("held lock not seen")
	}
	now := t0.Add(ProbationWindow)
	if err := testGuard(&fakeSystemd{states: []UnitState{{}}}, &now).run(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if m, _ := ReadProbation(); m == nil {
		t.Fatal("second guard acted while the first held the lock")
	}
}

func TestEnsureGuardRearmsFromPrevious(t *testing.T) {
	p := installed(t, "")
	var armed []string
	armGuardHook = func(prev string, expect bool) error {
		if expect {
			t.Error("a re-armed guard must not expect a planned restart")
		}
		armed = append(armed, prev)
		return nil
	}
	if err := EnsureGuard(); err != nil {
		t.Fatal(err)
	}
	if len(armed) != 1 || armed[0] != p.Prev {
		t.Fatalf("armed %v, want the previous binary", armed)
	}

	held, _ := tryLock(LockPath())
	defer held.Close()
	EnsureGuard()
	if len(armed) != 1 {
		t.Fatal("re-armed although a guard holds the lock")
	}
}
