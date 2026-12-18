// Package config loads and persists the agent's on-disk configuration.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"
)

const DefaultPath = "/etc/zenstier/config.yaml"

// Duration lets the YAML file carry human-readable values like "5m".
type Duration struct{ D time.Duration }

func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	var s string
	if err := node.Decode(&s); err != nil {
		return err
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	d.D = parsed
	return nil
}

func (d Duration) MarshalYAML() (any, error) { return d.D.String(), nil }

type MQTTConfig struct {
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	CAFile   string `yaml:"ca_file,omitempty"`
	// InsecureSkipVerify is deliberately not a config knob. There is no
	// scenario in which a root agent should skip certificate verification.

	// CredentialID names the rotation that issued Password; empty for the
	// password from enrollment.
	CredentialID string `yaml:"credential_id,omitempty"`
	// PendingPasswords were delivered by rotate_credential and may become the
	// broker's password at any moment. Newest first. The agent falls back
	// through them until one works, then drops Password and anything older.
	// See internal/creds.
	PendingPasswords []PendingCredential `yaml:"pending_passwords,omitempty"`
}

// PendingCredential is a staged password and the rotation that issued it.
type PendingCredential struct {
	ID       string `yaml:"id"`
	Password string `yaml:"password"`
}

type ExecConfig struct {
	Shell          string   `yaml:"shell"`
	DefaultTimeout Duration `yaml:"default_timeout"`
	MaxTimeout     Duration `yaml:"max_timeout"`
	MaxConcurrent  int      `yaml:"max_concurrent"`
	QueueDepth     int      `yaml:"queue_depth"`
	MaxOutputBytes int      `yaml:"max_output_bytes"`
	WorkDir        string   `yaml:"work_dir"`
	// AllowedShells lists the absolute paths a command may name as its
	// shell. Empty: the usual POSIX shells (sh, bash, dash, ash, zsh, ksh,
	// mksh, yash) where /etc/shells lists them. Shell is always allowed.
	AllowedShells []string `yaml:"allowed_shells,omitempty"`
	// AllowedEnv adds variable names a command may set, beside the built-in
	// allow list (see internal/executor/policy.go). An entry is a name or a
	// prefix ending in "*". The hard deny list (loader, shell start-up,
	// interpreter and resolver variables) wins over it.
	AllowedEnv []string `yaml:"allowed_env,omitempty"`
}

// PtyConfig bounds interactive terminals whatever pty_open asks for.
type PtyConfig struct {
	MaxSessions int `yaml:"max_sessions"`
	// MaxIdle and MaxDuration cap the session's idle and total time; the
	// server's values apply when shorter.
	MaxIdle     Duration `yaml:"max_idle"`
	MaxDuration Duration `yaml:"max_duration"`
}

// TransferConfig bounds file_get and file_put whatever the command says.
type TransferConfig struct {
	// MaxBytes is the largest file moved in either direction. A command's own
	// size or limit applies when smaller; zero or absent there means this.
	MaxBytes    int64    `yaml:"max_bytes"`
	MaxDuration Duration `yaml:"max_duration"`
}

type AgentConfig struct {
	HeartbeatInterval Duration `yaml:"heartbeat_interval"`
	LogLevel          string   `yaml:"log_level"`
}

// SpoolConfig bounds the on-disk store of results awaiting a broker
// acknowledgement. The oldest entries are dropped first when a limit is hit.
type SpoolConfig struct {
	Dir        string   `yaml:"dir"`
	MaxEntries int      `yaml:"max_entries"`
	MaxBytes   int64    `yaml:"max_bytes"`
	MaxAge     Duration `yaml:"max_age"`
}

type Config struct {
	Version   int            `yaml:"version"`
	DeviceID  string         `yaml:"device_id"`
	ServerURL string         `yaml:"server_url"`
	MQTT      MQTTConfig     `yaml:"mqtt"`
	Exec      ExecConfig     `yaml:"exec"`
	Agent     AgentConfig    `yaml:"agent"`
	Spool     SpoolConfig    `yaml:"spool"`
	Pty       PtyConfig      `yaml:"pty"`
	Transfer  TransferConfig `yaml:"transfer"`
	Groups    []string       `yaml:"groups,omitempty"`
	// TLSPins restricts which keys the broker and the dashboard may present.
	// Written by enrollment and update_pins; see internal/pins.
	TLSPins TLSPins `yaml:"tls_pins,omitempty"`
	// CommandKey is the certificate of the key the dashboard signs commands
	// with. Written by enrollment and update_command_key; see internal/cmdsig.
	CommandKey *CommandKeyCert `yaml:"command_key,omitempty"`
	// Allow is the local allow list: what this host lets the dashboard do at
	// all. Only a local edit changes it; nothing the server sends can.
	Allow AllowConfig `yaml:"allow,omitempty"`
}

// CommandKeyCert is a command-signing key certificate: the exact text the
// release key signed and the base64 signature.
type CommandKeyCert struct {
	Cert      string `yaml:"cert"`
	Signature string `yaml:"signature"`
}

// AllowConfig switches whole classes of command off on this host. An unset
// entry means allowed. Firewall, host-access and patch changes are shell
// scripts, so they fall under exec.
type AllowConfig struct {
	Exec         *bool `yaml:"exec,omitempty"`
	Pty          *bool `yaml:"pty,omitempty"`
	FileTransfer *bool `yaml:"file_transfer,omitempty"`
	Update       *bool `yaml:"update,omitempty"`
	Logs         *bool `yaml:"logs,omitempty"`
	// RunAs, when set, lists the only accounts a command may run as
	// (run_as). Unset: any existing account. An account with uid 0 under any
	// name is then accepted only if that name is listed.
	RunAs []string `yaml:"run_as,omitempty"`
}

// Allow is the effective allow list.
type Allow struct {
	Exec, Pty, FileTransfer, Update, Logs bool
	// RunAs is nil when any account is allowed.
	RunAs []string
}

func on(b *bool) bool { return b == nil || *b }

// Effective resolves unset entries to allowed.
func (a AllowConfig) Effective() Allow {
	var runAs []string
	if len(a.RunAs) > 0 {
		runAs = append([]string(nil), a.RunAs...)
	}
	return Allow{Exec: on(a.Exec), Pty: on(a.Pty), FileTransfer: on(a.FileTransfer), Update: on(a.Update), Logs: on(a.Logs), RunAs: runAs}
}

// IsDefault reports whether everything is allowed.
func (a Allow) IsDefault() bool {
	return a.Exec && a.Pty && a.FileTransfer && a.Update && a.Logs && len(a.RunAs) == 0
}

// RestrictedAllow is the monitoring-only profile (`enroll --restricted`):
// no shell commands, terminals or file transfers. Facts, logs and signed
// self-updates stay on.
func RestrictedAllow() AllowConfig {
	off := false
	return AllowConfig{Exec: &off, Pty: &off, FileTransfer: &off}
}

// TLSPins holds the SPKI pin sets per endpoint. A pin is the base64
// (standard, padded) SHA-256 of a certificate's DER SubjectPublicKeyInfo,
// the same value as HPKP's pin-sha256 and curl's --pinnedpubkey sha256//.
type TLSPins struct {
	Broker EndpointPins `yaml:"broker,omitempty"`
	Server EndpointPins `yaml:"server,omitempty"`
}

// EndpointPins is the enforced pin set of one endpoint plus sets the server
// delivered that have not yet been seen on a connection. Empty Pins means
// the endpoint is not pinned.
type EndpointPins struct {
	ID      string   `yaml:"id,omitempty"`
	Pins    []string `yaml:"pins,omitempty"`
	Pending []PinSet `yaml:"pending,omitempty"`
}

// PinSet is one delivered pin set and the id the server gave it.
type PinSet struct {
	ID   string   `yaml:"id"`
	Pins []string `yaml:"pins"`
}

func Defaults() Config {
	return Config{
		Version: 1,
		Exec: ExecConfig{
			Shell:          "/bin/sh",
			DefaultTimeout: Duration{5 * time.Minute},
			MaxTimeout:     Duration{time.Hour},
			MaxConcurrent:  4,
			QueueDepth:     32,
			MaxOutputBytes: 1 << 20,
			WorkDir:        "/",
		},
		Agent: AgentConfig{
			HeartbeatInterval: Duration{30 * time.Second},
			LogLevel:          "info",
		},
		Spool: SpoolConfig{
			Dir:        "/var/lib/zenstier/spool",
			MaxEntries: 1000,
			MaxBytes:   64 << 20,
			MaxAge:     Duration{24 * time.Hour},
		},
		Pty: PtyConfig{
			MaxSessions: 4,
			MaxIdle:     Duration{2 * time.Hour},
			MaxDuration: Duration{12 * time.Hour},
		},
		Transfer: TransferConfig{
			MaxBytes:    1 << 30,
			MaxDuration: Duration{time.Hour},
		},
	}
}

// Hard ceilings a config value cannot exceed.
const (
	MaxPtySessions = 32
)

// Load reads the config and refuses to continue if the file holding the broker
// password is readable by anyone but its owner.
func Load(path string) (*Config, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf(
			"%s is group/world accessible (%04o); run: chmod 0600 %s",
			path, info.Mode().Perm(), path)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	return Parse(raw)
}

// Parse decodes a config file's contents and applies defaults, without the
// permission check Load makes.
func Parse(raw []byte) (*Config, error) {
	cfg := Defaults()
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}

	// Re-apply defaults for anything the file left empty.
	d := Defaults()
	if cfg.Exec.Shell == "" {
		cfg.Exec.Shell = d.Exec.Shell
	}
	if cfg.Exec.DefaultTimeout.D == 0 {
		cfg.Exec.DefaultTimeout = d.Exec.DefaultTimeout
	}
	if cfg.Exec.MaxTimeout.D == 0 {
		cfg.Exec.MaxTimeout = d.Exec.MaxTimeout
	}
	if cfg.Exec.MaxConcurrent <= 0 {
		cfg.Exec.MaxConcurrent = d.Exec.MaxConcurrent
	}
	if cfg.Exec.QueueDepth <= 0 {
		cfg.Exec.QueueDepth = d.Exec.QueueDepth
	}
	if cfg.Exec.MaxOutputBytes <= 0 {
		cfg.Exec.MaxOutputBytes = d.Exec.MaxOutputBytes
	}
	if cfg.Exec.WorkDir == "" {
		cfg.Exec.WorkDir = d.Exec.WorkDir
	}
	if cfg.Agent.HeartbeatInterval.D == 0 {
		cfg.Agent.HeartbeatInterval = d.Agent.HeartbeatInterval
	}
	if cfg.Spool.Dir == "" {
		cfg.Spool.Dir = d.Spool.Dir
	}
	if cfg.Spool.MaxEntries <= 0 {
		cfg.Spool.MaxEntries = d.Spool.MaxEntries
	}
	if cfg.Spool.MaxBytes <= 0 {
		cfg.Spool.MaxBytes = d.Spool.MaxBytes
	}
	if cfg.Spool.MaxAge.D <= 0 {
		cfg.Spool.MaxAge = d.Spool.MaxAge
	}
	if cfg.Pty.MaxSessions <= 0 {
		cfg.Pty.MaxSessions = d.Pty.MaxSessions
	}
	if cfg.Pty.MaxSessions > MaxPtySessions {
		cfg.Pty.MaxSessions = MaxPtySessions
	}
	if cfg.Pty.MaxIdle.D <= 0 {
		cfg.Pty.MaxIdle = d.Pty.MaxIdle
	}
	if cfg.Pty.MaxDuration.D <= 0 {
		cfg.Pty.MaxDuration = d.Pty.MaxDuration
	}
	if cfg.Transfer.MaxBytes <= 0 {
		cfg.Transfer.MaxBytes = d.Transfer.MaxBytes
	}
	if cfg.Transfer.MaxDuration.D <= 0 {
		cfg.Transfer.MaxDuration = d.Transfer.MaxDuration
	}
	for _, sh := range cfg.Exec.AllowedShells {
		if !filepath.IsAbs(sh) {
			return nil, fmt.Errorf("exec.allowed_shells: %q is not an absolute path", sh)
		}
	}

	if cfg.DeviceID == "" {
		return nil, fmt.Errorf("config is missing device_id; run `zenstier enroll`")
	}
	if cfg.MQTT.Host == "" || cfg.MQTT.Port == 0 {
		return nil, fmt.Errorf("config is missing mqtt.host/mqtt.port")
	}
	return &cfg, nil
}

// Save writes the config atomically with 0600 permissions.
func Save(path string, cfg *Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}

	out, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}

	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		// A leftover temp file from a crashed run must not block enrollment.
		if os.IsExist(err) {
			_ = os.Remove(tmp)
			f, err = os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		}
		if err != nil {
			return fmt.Errorf("open temp config: %w", err)
		}
	}

	if _, err := f.Write(out); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("write config: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("sync config: %w", err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	// The rename is only durable once the directory is synced. A staged
	// credential is acknowledged to the server right after Save returns, so
	// a power cut must not roll the file back to before it.
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("open config dir: %w", err)
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("sync config dir: %w", err)
	}
	return nil
}
