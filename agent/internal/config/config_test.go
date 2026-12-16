package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSaveLoadRoundTripsCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "config.yaml")
	cfg := Defaults()
	cfg.DeviceID = "dev-1"
	cfg.MQTT = MQTTConfig{
		Host: "broker", Port: 8883, Username: "dev-1", Password: "current",
		CredentialID:     "cred-a",
		PendingPasswords: []PendingCredential{{ID: "cred-b", Password: "next"}},
	}
	if err := Save(path, &cfg); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %04o, want 0600", info.Mode().Perm())
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("temp file left behind")
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.MQTT.CredentialID != "cred-a" || len(loaded.MQTT.PendingPasswords) != 1 ||
		loaded.MQTT.PendingPasswords[0].Password != "next" {
		t.Fatalf("credentials not round-tripped: %+v", loaded.MQTT)
	}
}

// A config written before rotation existed has neither field and loads as
// "enrollment password, nothing pending".
func TestLoadConfigWithoutRotationFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	raw := "version: 1\ndevice_id: dev-1\nmqtt:\n  host: broker\n  port: 8883\n  username: dev-1\n  password: pw\n"
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MQTT.Password != "pw" || cfg.MQTT.CredentialID != "" || cfg.MQTT.PendingPasswords != nil {
		t.Fatalf("unexpected: %+v", cfg.MQTT)
	}
}

func TestSaveReplacesLeftoverTempFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path+".tmp", []byte("garbage"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := Defaults()
	cfg.DeviceID = "dev-1"
	cfg.MQTT = MQTTConfig{Host: "b", Port: 1, Password: "x"}
	if err := Save(path, &cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
}

func TestLoadRefusesWorldReadableConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("device_id: x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("a config holding broker passwords must not be readable by others")
	}
}
