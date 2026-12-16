package creds

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eclipse/paho.mqtt.golang/packets"

	"github.com/zenstier/agent/internal/config"
)

var (
	oldPW = strings.Repeat("o", 43)
	newPW = strings.Repeat("n", 43)
	twoPW = strings.Repeat("t", 43)

	authErr = packets.ErrorRefusedNotAuthorised
	netErr  = fmt.Errorf("%w : %w", packets.ConnErrors[packets.ErrNetworkError], errors.New("connection refused"))
)

func baseConfig() *config.Config {
	cfg := config.Defaults()
	cfg.DeviceID = "dev-test"
	cfg.MQTT = config.MQTTConfig{Host: "broker", Port: 8883, Username: "dev-test", Password: oldPW}
	return &cfg
}

// fileStore is a Store persisting to a real config file in a temp dir.
func fileStore(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	cfg := baseConfig()
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	return New(cfg, func(c *config.Config) error { return config.Save(path, c) }), path
}

func password(s *Store) string {
	_, pw := s.Credentials()
	return pw
}

func TestNoRotationUsesCurrentEvenAfterAuthFailure(t *testing.T) {
	s := New(baseConfig(), nil)
	if got := password(s); got != oldPW {
		t.Fatalf("got %q", got)
	}
	s.AttemptFailed(authErr)
	if got := password(s); got != oldPW {
		t.Fatalf("single candidate must stay: got %q", got)
	}
}

func TestStagePersistsBeforeReturning(t *testing.T) {
	s, path := fileStore(t)
	if err := s.Stage("cred-1", newPW); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.MQTT.Password != oldPW {
		t.Fatalf("current password must be kept: %q", loaded.MQTT.Password)
	}
	if len(loaded.MQTT.PendingPasswords) != 1 ||
		loaded.MQTT.PendingPasswords[0] != (config.PendingCredential{ID: "cred-1", Password: newPW}) {
		t.Fatalf("pending not persisted: %+v", loaded.MQTT.PendingPasswords)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("config mode %04o, want 0600", info.Mode().Perm())
	}
}

func TestSwitchedBrokerPromotesPending(t *testing.T) {
	s, path := fileStore(t)
	if err := s.Stage("cred-1", newPW); err != nil {
		t.Fatal(err)
	}
	// The broker switched and dropped the session: the new password is tried
	// first and works.
	if got := password(s); got != newPW {
		t.Fatalf("first attempt after staging should use the new password, got %q", got)
	}
	id, err := s.Connected()
	if err != nil || id != "cred-1" {
		t.Fatalf("Connected() = %q, %v", id, err)
	}
	if s.ActiveID() != "cred-1" {
		t.Fatalf("active id %q", s.ActiveID())
	}
	loaded, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.MQTT.Password != newPW || loaded.MQTT.CredentialID != "cred-1" || len(loaded.MQTT.PendingPasswords) != 0 {
		t.Fatalf("promotion not persisted: %+v", loaded.MQTT)
	}
	// The old password is gone for good.
	s.AttemptFailed(authErr)
	if got := password(s); got != newPW {
		t.Fatalf("only the new password should remain, got %q", got)
	}
}

func TestUnswitchedBrokerFallsBackToOld(t *testing.T) {
	s, path := fileStore(t)
	if err := s.Stage("cred-1", newPW); err != nil {
		t.Fatal(err)
	}
	if got := password(s); got != newPW {
		t.Fatalf("got %q", got)
	}
	// The server never set the new password: refused.
	s.AttemptFailed(authErr)
	if got := password(s); got != oldPW {
		t.Fatalf("should fall back to the old password, got %q", got)
	}
	if id, err := s.Connected(); id != "" || err != nil {
		t.Fatalf("old password working must not promote: %q %v", id, err)
	}
	// The new one stays staged: the server may still switch later.
	loaded, _ := config.Load(path)
	if loaded.MQTT.Password != oldPW || len(loaded.MQTT.PendingPasswords) != 1 {
		t.Fatalf("state changed: %+v", loaded.MQTT)
	}
	// Later the broker does switch: old refused, new works.
	if got := password(s); got != oldPW {
		t.Fatalf("connected candidate should be tried first, got %q", got)
	}
	s.AttemptFailed(authErr)
	if got := password(s); got != newPW {
		t.Fatalf("got %q", got)
	}
	if id, _ := s.Connected(); id != "cred-1" {
		t.Fatalf("late switch should promote, got %q", id)
	}
}

func TestNetworkFailureKeepsCandidate(t *testing.T) {
	s := New(baseConfig(), nil)
	if err := s.Stage("cred-1", newPW); err != nil {
		t.Fatal(err)
	}
	password(s)
	s.AttemptFailed(netErr)
	if got := password(s); got != newPW {
		t.Fatalf("a network error must not change the password, got %q", got)
	}
}

func TestFallbackCyclesThroughEveryCandidate(t *testing.T) {
	s := New(baseConfig(), nil)
	_ = s.Stage("cred-1", newPW)
	_ = s.Stage("cred-2", twoPW)
	seen := map[string]bool{}
	for i := 0; i < 3; i++ {
		seen[password(s)] = true
		s.AttemptFailed(authErr)
	}
	if len(seen) != 3 {
		t.Fatalf("expected all three candidates tried, saw %d", len(seen))
	}
}

func TestPromotionKeepsNewerPendingAndDropsOlder(t *testing.T) {
	s := New(baseConfig(), nil)
	_ = s.Stage("cred-1", newPW)
	_ = s.Stage("cred-2", twoPW)
	// Candidates: old, cred-2, cred-1. The broker holds cred-1.
	for password(s) != newPW {
		s.AttemptFailed(authErr)
	}
	if id, _ := s.Connected(); id != "cred-1" {
		t.Fatalf("got %q", id)
	}
	m := s.cfg.MQTT
	if m.Password != newPW || len(m.PendingPasswords) != 1 || m.PendingPasswords[0].ID != "cred-2" {
		t.Fatalf("cred-2 is newer and must stay staged: %+v", m)
	}
}

func TestStageIsIdempotent(t *testing.T) {
	s := New(baseConfig(), nil)
	if err := s.Stage("cred-1", newPW); err != nil {
		t.Fatal(err)
	}
	if err := s.Stage("cred-1", newPW); err != nil {
		t.Fatalf("redelivery should succeed: %v", err)
	}
	if n := len(s.cfg.MQTT.PendingPasswords); n != 1 {
		t.Fatalf("staged twice: %d", n)
	}
	if err := s.Stage("cred-1", twoPW); err == nil {
		t.Fatal("same id with a different password must be refused")
	}
	password(s)
	_, _ = s.Connected()
	if err := s.Stage("cred-1", newPW); err != nil {
		t.Fatalf("redelivery after promotion should succeed: %v", err)
	}
	if n := len(s.cfg.MQTT.PendingPasswords); n != 0 {
		t.Fatalf("an active credential must not be staged again: %d", n)
	}
}

func TestStageCapsPending(t *testing.T) {
	s := New(baseConfig(), nil)
	for i := 0; i < MaxPending+2; i++ {
		if err := s.Stage(fmt.Sprintf("cred-%d", i), strings.Repeat(fmt.Sprint(i), 40)); err != nil {
			t.Fatal(err)
		}
	}
	p := s.cfg.MQTT.PendingPasswords
	if len(p) != MaxPending || p[0].ID != fmt.Sprintf("cred-%d", MaxPending+1) {
		t.Fatalf("want the %d newest, got %+v", MaxPending, p)
	}
	if s.cfg.MQTT.Password != oldPW {
		t.Fatal("staging must never touch the current password")
	}
}

func TestStageRejectsWeakInput(t *testing.T) {
	s := New(baseConfig(), nil)
	if err := s.Stage("cred-1", "short"); err == nil {
		t.Fatal("short password accepted")
	}
	if err := s.Stage("", newPW); err == nil {
		t.Fatal("empty id accepted")
	}
}

func TestStageFailureLeavesNothingStaged(t *testing.T) {
	cfg := baseConfig()
	s := New(cfg, func(*config.Config) error { return errors.New("disk full") })
	if err := s.Stage("cred-1", newPW); err == nil {
		t.Fatal("expected the save error")
	}
	if len(cfg.MQTT.PendingPasswords) != 0 {
		t.Fatal("an unsaved password must not be kept: the agent did not acknowledge it")
	}
	if got := password(s); got != oldPW {
		t.Fatalf("got %q", got)
	}
}

// A promotion whose write fails is kept in memory; the file still lists the
// winner as pending, so a restart finds it by falling back.
func TestPromotionSurvivesFailedWriteAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	cfg := baseConfig()
	_ = config.Save(path, cfg)
	failing := false
	s := New(cfg, func(c *config.Config) error {
		if failing {
			return errors.New("read-only filesystem")
		}
		return config.Save(path, c)
	})
	_ = s.Stage("cred-1", newPW)
	failing = true
	password(s)
	if id, err := s.Connected(); id != "cred-1" || err == nil {
		t.Fatalf("want promotion with a write error, got %q %v", id, err)
	}

	loaded, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	restarted := New(loaded, nil)
	if got := password(restarted); got != oldPW {
		t.Fatalf("got %q", got)
	}
	restarted.AttemptFailed(authErr)
	if got := password(restarted); got != newPW {
		t.Fatalf("restart must find the staged password, got %q", got)
	}
}

func TestUpdateSharesTheLockAndPersists(t *testing.T) {
	s, path := fileStore(t)
	_ = s.Stage("cred-1", newPW)
	if err := s.Update(func(c *config.Config) { c.Groups = []string{"g1"} }); err != nil {
		t.Fatal(err)
	}
	loaded, _ := config.Load(path)
	if len(loaded.Groups) != 1 || len(loaded.MQTT.PendingPasswords) != 1 {
		t.Fatalf("groups save lost the staged credential: %+v", loaded)
	}
}

func TestIsAuthFailure(t *testing.T) {
	if !IsAuthFailure(packets.ErrorRefusedBadUsernameOrPassword) || !IsAuthFailure(packets.ErrorRefusedNotAuthorised) {
		t.Fatal("auth errors not recognised")
	}
	if IsAuthFailure(netErr) || IsAuthFailure(nil) {
		t.Fatal("network error taken for an auth failure")
	}
}
