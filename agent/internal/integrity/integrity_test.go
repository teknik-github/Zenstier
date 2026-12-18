package integrity

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/zenstier/agent/internal/config"
	"github.com/zenstier/agent/internal/creds"
)

func writeConfig(t *testing.T, dir string, cfg *config.Config) string {
	t.Helper()
	path := filepath.Join(dir, "config.yaml")
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	return path
}

func baseConfig(t *testing.T, dir string) *config.Config {
	ca := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(ca, []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.DeviceID = "dev-1"
	cfg.ServerURL = "https://zenstier.example"
	cfg.MQTT = config.MQTTConfig{Host: "broker.example", Port: 8883, Username: "dev-1", Password: strings.Repeat("a", 40), CAFile: ca}
	cfg.Groups = []string{"g1"}
	return &cfg
}

func collect(t *testing.T, path string) string {
	t.Helper()
	r := &Reporter{ConfigPath: path, UnitPaths: []string{}}
	rep := r.Collect()
	if rep.Errors["config"] != "" {
		t.Fatalf("config error: %s", rep.Errors["config"])
	}
	if rep.ConfigSHA256 == "" {
		t.Fatal("no config hash")
	}
	return rep.ConfigSHA256
}

// Credential rotation, group pushes and pin updates rewrite the file through
// the agent itself; none of them may look like tampering.
func TestConfigHashStableAcrossAgentRewrites(t *testing.T) {
	dir := t.TempDir()
	cfg := baseConfig(t, dir)
	path := writeConfig(t, dir, cfg)
	before := collect(t, path)

	store := creds.New(cfg, func(c *config.Config) error { return config.Save(path, c) })
	if err := store.Stage("cred-1", strings.Repeat("b", 40)); err != nil {
		t.Fatal(err)
	}
	if got := collect(t, path); got != before {
		t.Fatal("staging a rotated password changed the hash")
	}
	store.Credentials()
	if _, err := store.Connected(); err != nil {
		t.Fatal(err)
	}
	if err := store.Update(func(c *config.Config) {
		c.Groups = []string{"g2", "g3"}
		c.TLSPins.Broker = config.EndpointPins{ID: "pins-1", Pins: []string{"x"}}
		c.Agent.LogLevel = "debug"
	}); err != nil {
		t.Fatal(err)
	}
	if got := collect(t, path); got != before {
		t.Fatal("groups, pins or log level changed the hash")
	}
}

func TestConfigHashCoversSecurityRelevantFields(t *testing.T) {
	dir := t.TempDir()
	cfg := baseConfig(t, dir)
	path := writeConfig(t, dir, cfg)
	before := collect(t, path)

	edits := map[string]func(c *config.Config){
		"mqtt host":      func(c *config.Config) { c.MQTT.Host = "evil.example" },
		"mqtt port":      func(c *config.Config) { c.MQTT.Port = 1883 },
		"ca file":        func(c *config.Config) { c.MQTT.CAFile = "/tmp/other.crt" },
		"server url":     func(c *config.Config) { c.ServerURL = "https://evil.example" },
		"shell":          func(c *config.Config) { c.Exec.Shell = "/bin/bash" },
		"max concurrent": func(c *config.Config) { c.Exec.MaxConcurrent = 64 },
		"max timeout":    func(c *config.Config) { c.Exec.MaxTimeout.D *= 2 },
	}
	for name, edit := range edits {
		c := *cfg
		edit(&c)
		p := writeConfig(t, t.TempDir(), &c)
		if c.MQTT.CAFile == "/tmp/other.crt" {
			// A missing CA file is reported as an error, not hashed.
			r := (&Reporter{ConfigPath: p, UnitPaths: []string{}}).Collect()
			if r.ConfigSHA256 != "" || r.Errors["config"] == "" {
				t.Errorf("%s: want an error, got hash %q", name, r.ConfigSHA256)
			}
			continue
		}
		if got := collect(t, p); got == before {
			t.Errorf("%s: change not reflected in the hash", name)
		}
	}

	// Same path, different CA content.
	if err := os.WriteFile(cfg.MQTT.CAFile, []byte("other CA"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := collect(t, path); got == before {
		t.Error("CA content change not reflected in the hash")
	}
}

func TestReportBinaryUnitsAndMode(t *testing.T) {
	dir := t.TempDir()
	fakeExe := filepath.Join(dir, "exe")
	if err := os.WriteFile(fakeExe, []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	selfExe = fakeExe
	binaryOnce = sync.Once{}

	unit := filepath.Join(dir, "zenstier.service")
	dropins := filepath.Join(dir, "zenstier.service.d")
	_ = os.WriteFile(unit, []byte("[Service]\nExecStart=/usr/local/bin/zenstier run\n"), 0o644)
	_ = os.MkdirAll(dropins, 0o755)
	_ = os.WriteFile(filepath.Join(dropins, "override.conf"), []byte("[Service]\nExecStart=\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dropins, "ignored.txt"), []byte("x"), 0o644)

	cfg := baseConfig(t, dir)
	path := writeConfig(t, dir, cfg)
	r := &Reporter{
		ConfigPath: path,
		UnitPaths:  []string{unit, dropins, filepath.Join(dir, "missing.service")},
		Pins: func() config.TLSPins {
			return config.TLSPins{Broker: config.EndpointPins{ID: "p1", Pins: []string{"k"}, Pending: []config.PinSet{{ID: "p2", Pins: []string{"n"}}}}}
		},
	}
	rep := r.Collect()

	want := sha256.Sum256([]byte("binary"))
	if rep.BinarySHA256 != hex.EncodeToString(want[:]) {
		t.Errorf("binary hash = %s", rep.BinarySHA256)
	}
	if len(rep.Units) != 2 || rep.Units[0].Path != unit || !strings.HasSuffix(rep.Units[1].Path, "override.conf") {
		t.Errorf("units = %+v", rep.Units)
	}
	if rep.ConfigMode != "0600" || rep.ConfigUID == nil {
		t.Errorf("mode %q uid %v", rep.ConfigMode, rep.ConfigUID)
	}
	if rep.TLSPins == nil || rep.TLSPins.Broker.ID != "p1" || len(rep.TLSPins.Broker.Pending) != 1 {
		t.Errorf("pins = %+v", rep.TLSPins)
	}
	if rep.Version == "" || rep.Arch == "" {
		t.Errorf("version %q arch %q", rep.Version, rep.Arch)
	}
	if len(rep.Errors) != 0 {
		t.Errorf("errors = %v", rep.Errors)
	}

	// A drop-in change shows up.
	_ = os.WriteFile(filepath.Join(dropins, "override.conf"), []byte("[Service]\nExecStart=/tmp/evil\n"), 0o644)
	if again := r.Collect(); again.Units[1].SHA256 == rep.Units[1].SHA256 {
		t.Error("drop-in edit not reflected")
	}
}

func TestConfigHashIgnoresCommandKeyAndDefaultAllow(t *testing.T) {
	cfg := config.Defaults()
	cfg.DeviceID, cfg.MQTT.Host, cfg.MQTT.Port = "dev-1", "broker", 8883
	base, err := ConfigSHA256(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	// The agent rewrites its command key itself.
	cfg.CommandKey = &config.CommandKeyCert{Cert: "x", Signature: "y"}
	// An explicit "allowed" is the default.
	on := true
	cfg.Allow.Exec = &on
	if got, _ := ConfigSHA256(&cfg); got != base {
		t.Fatal("command key or a default allow entry changed the config hash")
	}
	// A restriction is security-relevant.
	cfg.Allow = config.RestrictedAllow()
	if got, _ := ConfigSHA256(&cfg); got == base {
		t.Fatal("restricting the allow list did not change the config hash")
	}
}
