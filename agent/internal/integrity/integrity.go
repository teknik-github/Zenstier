// Package integrity reports hashes of what the agent runs as, so the server
// can notice when they change outside its own update flow.
//
// It detects careless tampering and configuration drift: a binary swapped by
// hand, an edited unit or drop-in, a config pointed at another broker. It
// cannot stop a determined attacker with root on the host, who can make the
// agent report anything at all.
//
// The config is hashed as a normalised view of its security-relevant
// settings only, so the legitimate rewrites the agent makes itself (credential
// rotation, group membership) do not change the hash. Pins are reported in
// clear instead of hashed, so the server can tell a pin set it pushed from an
// edit.
package integrity

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"syscall"

	"github.com/zenstier/agent/internal/buildinfo"
	"github.com/zenstier/agent/internal/config"
	"github.com/zenstier/agent/internal/protocol"
)

// UnitPaths are the unit files and drop-in directories checked. A drop-in can
// override ExecStart, so it matters as much as the unit itself.
var UnitPaths = []string{
	"/etc/systemd/system/zenstier.service",
	"/etc/systemd/system/zenstier-restricted.service",
	"/lib/systemd/system/zenstier.service",
	"/usr/lib/systemd/system/zenstier.service",
	"/etc/systemd/system/zenstier.service.d",
	"/run/systemd/system/zenstier.service.d",
	"/usr/lib/systemd/system/zenstier.service.d",
}

// selfExe is the running image. Reading it rather than os.Executable()
// gives the binary actually running, even if the file was replaced since.
var selfExe = "/proc/self/exe"

var (
	binaryOnce sync.Once
	binaryHash string
	binaryErr  error
)

// binarySHA256 hashes the running image once: it cannot change while the
// process lives.
func binarySHA256() (string, error) {
	binaryOnce.Do(func() { binaryHash, binaryErr = fileSHA256(selfExe) })
	return binaryHash, binaryErr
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

// ConfigView is the security-relevant part of the config. Field order is the
// serialisation order, so the hash is stable. Bump Format on any change.
type ConfigView struct {
	Format    int      `json:"format"`
	DeviceID  string   `json:"device_id"`
	ServerURL string   `json:"server_url"`
	MQTT      mqttView `json:"mqtt"`
	Exec      execView `json:"exec"`
	// Allow is set only when the local allow list restricts anything, so
	// the default serialises (and hashes) exactly as before it existed.
	Allow *allowView `json:"allow,omitempty"`
}

type allowView struct {
	Exec         bool `json:"exec"`
	Pty          bool `json:"pty"`
	FileTransfer bool `json:"file_transfer"`
	Update       bool `json:"update"`
	Logs         bool `json:"logs"`
	// Omitted when unset, so lists that never set it hash as before.
	RunAs []string `json:"run_as,omitempty"`
}

type mqttView struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	CAFile   string `json:"ca_file"`
	// The CA decides which broker certificates verify, so its content
	// counts, not just its path.
	CASHA256 string `json:"ca_sha256"`
}

type execView struct {
	Shell          string `json:"shell"`
	DefaultTimeout string `json:"default_timeout"`
	MaxTimeout     string `json:"max_timeout"`
	MaxConcurrent  int    `json:"max_concurrent"`
	QueueDepth     int    `json:"queue_depth"`
	MaxOutputBytes int    `json:"max_output_bytes"`
	WorkDir        string `json:"work_dir"`
	// What a command may pick for itself. Omitted when unset, so a config
	// without them hashes exactly as before they existed.
	AllowedShells []string `json:"allowed_shells,omitempty"`
	AllowedEnv    []string `json:"allowed_env,omitempty"`
}

// ConfigFormat versions ConfigView.
const ConfigFormat = 1

// View builds the normalised view. Deliberately left out: the broker
// password, its rotation id and pending passwords, broadcast groups (all
// rewritten by the agent at the server's request), log level, heartbeat,
// spool, pty and transfer limits (operational), pins and the command-signing certificate
// (both rewritten by the agent, reported in clear).
func View(cfg *config.Config) (ConfigView, error) {
	v := ConfigView{
		Format:    ConfigFormat,
		DeviceID:  cfg.DeviceID,
		ServerURL: cfg.ServerURL,
		MQTT: mqttView{
			Host:     cfg.MQTT.Host,
			Port:     cfg.MQTT.Port,
			Username: cfg.MQTT.Username,
			CAFile:   cfg.MQTT.CAFile,
		},
		Exec: execView{
			Shell:          cfg.Exec.Shell,
			DefaultTimeout: cfg.Exec.DefaultTimeout.D.String(),
			MaxTimeout:     cfg.Exec.MaxTimeout.D.String(),
			MaxConcurrent:  cfg.Exec.MaxConcurrent,
			QueueDepth:     cfg.Exec.QueueDepth,
			MaxOutputBytes: cfg.Exec.MaxOutputBytes,
			WorkDir:        cfg.Exec.WorkDir,
			AllowedShells:  cfg.Exec.AllowedShells,
			AllowedEnv:     cfg.Exec.AllowedEnv,
		},
	}
	if a := cfg.Allow.Effective(); !a.IsDefault() {
		v.Allow = &allowView{Exec: a.Exec, Pty: a.Pty, FileTransfer: a.FileTransfer, Update: a.Update, Logs: a.Logs, RunAs: a.RunAs}
	}
	if cfg.MQTT.CAFile != "" {
		sum, err := fileSHA256(cfg.MQTT.CAFile)
		if err != nil {
			return v, fmt.Errorf("hash CA file: %w", err)
		}
		v.MQTT.CASHA256 = sum
	}
	return v, nil
}

// ConfigSHA256 hashes the normalised view.
func ConfigSHA256(cfg *config.Config) (string, error) {
	v, err := View(cfg)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte("zenstier-config\n"), raw...))
	return hex.EncodeToString(sum[:]), nil
}

// Reporter collects reports for one agent process.
type Reporter struct {
	ConfigPath string
	// Pins returns the pin sets in force; nil reports none.
	Pins func() config.TLSPins
	// CommandKey returns the command-signing key in force; nil reports none.
	CommandKey func() *protocol.CommandKeyReport
	// Allow is the allow list the running agent enforces (read at start).
	Allow *config.Allow
	// UnitPaths overrides the default list (tests).
	UnitPaths []string
}

// Collect builds a report. It never fails as a whole: a part that cannot be
// read is named in Errors and left out.
func (r *Reporter) Collect() *protocol.Integrity {
	out := &protocol.Integrity{
		Version: buildinfo.Version,
		Arch:    runtime.GOARCH,
	}
	errs := map[string]string{}

	if sum, err := binarySHA256(); err != nil {
		errs["binary"] = err.Error()
	} else {
		out.BinarySHA256 = sum
	}
	if exe, err := os.Executable(); err == nil {
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		out.BinaryPath = exe
	}

	paths := r.UnitPaths
	if paths == nil {
		paths = UnitPaths
	}
	units, err := unitHashes(paths)
	if err != nil {
		errs["units"] = err.Error()
	}
	out.Units = units

	if r.ConfigPath != "" {
		out.ConfigPath = r.ConfigPath
		if info, err := os.Stat(r.ConfigPath); err != nil {
			errs["config"] = err.Error()
		} else {
			out.ConfigMode = fmt.Sprintf("%04o", info.Mode().Perm())
			if st, ok := info.Sys().(*syscall.Stat_t); ok {
				uid, gid := int(st.Uid), int(st.Gid)
				out.ConfigUID, out.ConfigGID = &uid, &gid
			}
			// What the file says now, which the agent enforces from its
			// next start: catches an edit before it takes effect.
			if raw, err := os.ReadFile(r.ConfigPath); err != nil {
				errs["config"] = err.Error()
			} else if cfg, err := config.Parse(raw); err != nil {
				errs["config"] = err.Error()
			} else if sum, err := ConfigSHA256(cfg); err != nil {
				errs["config"] = err.Error()
			} else {
				out.ConfigSHA256 = sum
			}
		}
	}

	if r.Pins != nil {
		out.TLSPins = PinsReport(r.Pins())
	}
	if r.CommandKey != nil {
		out.CommandKey = r.CommandKey()
	}
	if r.Allow != nil {
		out.Allow = AllowReport(*r.Allow)
	}
	if len(errs) > 0 {
		out.Errors = errs
	}
	return out
}

// AllowReport converts the effective allow list to the wire form.
func AllowReport(a config.Allow) *protocol.AllowReport {
	return &protocol.AllowReport{Exec: a.Exec, Pty: a.Pty, FileTransfer: a.FileTransfer, Update: a.Update, Logs: a.Logs}
}

// PinsReport converts config pins to the wire form.
func PinsReport(p config.TLSPins) *protocol.TLSPinsReport {
	conv := func(e config.EndpointPins) protocol.EndpointPinsReport {
		out := protocol.EndpointPinsReport{ID: e.ID, Pins: append([]string{}, e.Pins...)}
		for _, set := range e.Pending {
			out.Pending = append(out.Pending, protocol.PinSet{ID: set.ID, Pins: append([]string{}, set.Pins...)})
		}
		return out
	}
	return &protocol.TLSPinsReport{Broker: conv(p.Broker), Server: conv(p.Server)}
}

// unitHashes hashes each existing unit file, and each *.conf in an existing
// drop-in directory. Missing paths are skipped; sorted by path.
func unitHashes(paths []string) ([]protocol.FileHash, error) {
	var out []protocol.FileHash
	var firstErr error
	add := func(path string) {
		sum, err := fileSHA256(path)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			return
		}
		out = append(out, protocol.FileHash{Path: path, SHA256: sum})
	}
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			continue
		}
		if !info.IsDir() {
			add(p)
			continue
		}
		matches, _ := filepath.Glob(filepath.Join(p, "*.conf"))
		for _, m := range matches {
			add(m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, firstErr
}
