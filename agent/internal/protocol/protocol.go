// Package protocol defines the Zenstier MQTT wire format.
//
// This is the contract with the Next.js backend (mirrored in
// src/lib/protocol.ts). Any change here must be mirrored there. See that file
// for when the version needs a bump: additive optional fields and new command
// types do not.
package protocol

import (
	"fmt"
	"time"
)

const Version = 1

// Topics.
func CommandTopic(deviceID string) string { return fmt.Sprintf("zenstier/%s/command", deviceID) }
func ResultTopic(deviceID string) string  { return fmt.Sprintf("zenstier/%s/result", deviceID) }
func StatusTopic(deviceID string) string  { return fmt.Sprintf("zenstier/%s/status", deviceID) }

// PtyInFilter matches keystrokes for every terminal session on a device.
func PtyInFilter(deviceID string) string { return fmt.Sprintf("zenstier/%s/pty/+/in", deviceID) }

// PtyOutTopic carries one session's screen output back to the server.
func PtyOutTopic(deviceID, sessionID string) string {
	return fmt.Sprintf("zenstier/%s/pty/%s/out", deviceID, sessionID)
}
func BroadcastTopic(groupID string) string {
	return fmt.Sprintf("zenstier/broadcast/%s/command", groupID)
}

// Command types.
const (
	TypeExec         = "exec"
	TypeCancel       = "cancel"
	TypePing         = "ping"
	TypeCollectFacts = "collect_facts"
	TypeUpdateGroups = "update_groups"
	TypeFileGet      = "file_get"
	TypeFilePut      = "file_put"
	TypeUpdateAgent  = "update_agent"
	TypePtyOpen      = "pty_open"
)

// PtyOpen starts an interactive terminal. Input and output then flow on the
// session's own pty/{session_id}/{in,out} topics, not as results.
type PtyOpen struct {
	SessionID string `json:"session_id"`
	Cols      uint16 `json:"cols"`
	Rows      uint16 `json:"rows"`
	// The agent closes a session idle (no input) this long, or open this
	// long in total. Zero means the agent's own default.
	IdleSec int `json:"idle_sec,omitempty"`
	MaxSec  int `json:"max_sec,omitempty"`
}

// PtyFrame is one message on a session topic.
//
//	server → agent:  {"t":"i","d":<b64 input>}  {"t":"r","cols":..,"rows":..}  {"t":"c"}
//	agent → server:  {"t":"o","seq":n,"d":<b64 output>}  {"t":"x","code":n,"reason":".."}
type PtyFrame struct {
	T      string `json:"t"`
	Seq    int64  `json:"seq,omitempty"`
	D      string `json:"d,omitempty"`
	Cols   uint16 `json:"cols,omitempty"`
	Rows   uint16 `json:"rows,omitempty"`
	Code   *int   `json:"code,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// Result kinds.
const (
	KindAccepted = "accepted"
	KindChunk    = "chunk"
	KindResult   = "result"
)

// Result statuses.
const (
	StatusQueued    = "queued"
	StatusRunning   = "running"
	StatusCompleted = "completed"
	StatusFailed    = "failed"
	StatusTimeout   = "timeout"
	StatusCanceled  = "canceled"
	StatusRejected  = "rejected"
)

// Error codes.
const (
	ErrAgentBusy       = "agent_busy"
	ErrInvalidCommand  = "invalid_command"
	ErrExpired         = "expired"
	ErrUnsupportedType = "unsupported_type"
	ErrSpawnFailed     = "spawn_failed"
	ErrRunAsFailed     = "run_as_failed"
	ErrTimeout         = "timeout"
	ErrInternal        = "internal"
	ErrTransferFailed  = "transfer_failed"
	ErrUpdateRefused   = "update_refused"
)

// AgentUpdate describes a signed release. Signature is base64 ed25519 over
// update.Manifest(Version, Arch, SHA256).
type AgentUpdate struct {
	Version   string `json:"version"`
	Arch      string `json:"arch"`
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature"`
}

// Transfer is the HTTP leg of a file_get or file_put. Token is single-use and
// authorises only URL.
type Transfer struct {
	ID       string `json:"id"`
	URL      string `json:"url"`
	Token    string `json:"token"`
	Path     string `json:"path"`
	Size     int64  `json:"size,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
	Mode     uint32 `json:"mode,omitempty"`
	MaxBytes int64  `json:"max_bytes,omitempty"`
}

// Command is published by the backend to a device's command topic.
type Command struct {
	V          int               `json:"v"`
	ID         string            `json:"id"`
	BatchID    string            `json:"batch_id,omitempty"`
	Type       string            `json:"type"`
	IssuedAt   time.Time         `json:"issued_at"`
	ExpiresAt  time.Time         `json:"expires_at"`
	IssuedBy   string            `json:"issued_by,omitempty"`
	Command    string            `json:"command"`
	Shell      string            `json:"shell,omitempty"`
	WorkDir    string            `json:"work_dir,omitempty"`
	Env        map[string]string `json:"env,omitempty"`
	RunAs      string            `json:"run_as,omitempty"`
	TimeoutSec int               `json:"timeout_sec,omitempty"`
	Stream     bool              `json:"stream,omitempty"`
	MaxOutput  int               `json:"max_output_bytes,omitempty"`
	TargetID   string            `json:"target_id,omitempty"` // for type=cancel
	Groups     []string          `json:"groups,omitempty"`    // for type=update_groups
	Transfer   *Transfer         `json:"transfer,omitempty"`  // for type=file_get|file_put
	Update     *AgentUpdate      `json:"update,omitempty"`    // for type=update_agent
	Pty        *PtyOpen          `json:"pty,omitempty"`       // for type=pty_open
}

// Validate applies the checks that must pass before a command is queued.
func (c *Command) Validate() error {
	if c.V != Version {
		return fmt.Errorf("unsupported protocol version %d", c.V)
	}
	if c.ID == "" {
		return fmt.Errorf("missing command id")
	}
	switch c.Type {
	case "", TypeExec:
		if c.Command == "" {
			return fmt.Errorf("empty command")
		}
	case TypeCancel:
		if c.TargetID == "" {
			return fmt.Errorf("cancel requires target_id")
		}
	case TypeFileGet, TypeFilePut:
		if c.Transfer == nil || c.Transfer.URL == "" || c.Transfer.Token == "" || c.Transfer.Path == "" {
			return fmt.Errorf("%s requires transfer.url, transfer.token and transfer.path", c.Type)
		}
	case TypeUpdateAgent:
		if c.Update == nil || c.Update.URL == "" || c.Update.Signature == "" {
			return fmt.Errorf("update_agent requires update.url and update.signature")
		}
	case TypePtyOpen:
		if c.Pty == nil || c.Pty.SessionID == "" {
			return fmt.Errorf("pty_open requires pty.session_id")
		}
	case TypeUpdateGroups, TypePing, TypeCollectFacts:
	default:
		return fmt.Errorf("unsupported type %q", c.Type)
	}
	return nil
}

// Result is published by the device to its result topic.
type Result struct {
	V            int    `json:"v"`
	ID           string `json:"id"`
	DeviceID     string `json:"device_id"`
	Kind         string `json:"kind"`
	Status       string `json:"status,omitempty"`
	ExitCode     *int   `json:"exit_code,omitempty"`
	Stdout       string `json:"stdout,omitempty"`
	Stderr       string `json:"stderr,omitempty"`
	Truncated    bool   `json:"truncated,omitempty"`
	DroppedBytes int    `json:"dropped_bytes,omitempty"`

	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	DurationMS *int64     `json:"duration_ms,omitempty"`

	AgentVersion string `json:"agent_version,omitempty"`
	ErrorCode    string `json:"error_code,omitempty"`
	Error        string `json:"error,omitempty"`

	// chunk-only
	Seq    int    `json:"seq,omitempty"`
	Stream string `json:"stream,omitempty"`
	Data   string `json:"data,omitempty"`
	EOF    bool   `json:"eof,omitempty"`

	// collect_facts only.
	Facts *Facts `json:"facts,omitempty"`

	// file_get / file_put only: what was actually written or sent.
	SHA256 string `json:"sha256,omitempty"`
	Bytes  int64  `json:"bytes,omitempty"`
}

// Package is one installed package.
type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Update is a package with a newer version available from configured repos.
type Update struct {
	Name      string `json:"name"`
	Current   string `json:"current,omitempty"`
	Available string `json:"available,omitempty"`
	Security  bool   `json:"security,omitempty"`
}

// Service is one systemd service unit.
type Service struct {
	Name        string `json:"name"`
	Active      string `json:"active"`
	Sub         string `json:"sub"`
	Description string `json:"description,omitempty"`
}

// Listener is a socket accepting connections.
type Listener struct {
	Proto   string `json:"proto"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	Process string `json:"process,omitempty"`
}

// Facts is the inventory returned by collect_facts. Every section is
// best-effort: a host without systemd still reports packages and ports, and
// the failure is named in Errors rather than failing the whole collection.
type Facts struct {
	PackageManager string     `json:"package_manager,omitempty"`
	PackagesTotal  int        `json:"packages_total"`
	Packages       []Package  `json:"packages,omitempty"`
	Updates        []Update   `json:"updates,omitempty"`
	Services       []Service  `json:"services,omitempty"`
	Listeners      []Listener `json:"listeners,omitempty"`
	// RebootRequired is nil when the host gives no reliable signal either way
	// (no reboot-required hook, no needs-restarting), rather than a guess.
	RebootRequired *bool `json:"reboot_required,omitempty"`
	// Set when a section was cut to keep the message under the broker's size
	// limit. PackagesTotal still reports the real count.
	Truncated   bool              `json:"truncated,omitempty"`
	Errors      map[string]string `json:"errors,omitempty"`
	CollectedAt time.Time         `json:"collected_at"`
}

// OSInfo describes the host, reported at enrollment and on every connect.
type OSInfo struct {
	Distro    string `json:"distro,omitempty"`
	VersionID string `json:"version,omitempty"`
	Kernel    string `json:"kernel,omitempty"`
	Arch      string `json:"arch,omitempty"`
	Pretty    string `json:"pretty,omitempty"`
	Hostname  string `json:"hostname,omitempty"`
}

// Metrics is the resource snapshot attached to heartbeats.
type Metrics struct {
	CPUPercent  float64 `json:"cpu_percent"`
	MemTotalKB  uint64  `json:"mem_total_kb"`
	MemUsedKB   uint64  `json:"mem_used_kb"`
	MemPercent  float64 `json:"mem_percent"`
	DiskTotalKB uint64  `json:"disk_total_kb"`
	DiskUsedKB  uint64  `json:"disk_used_kb"`
	DiskPercent float64 `json:"disk_percent"`
	Load1       float64 `json:"load1"`
	Load5       float64 `json:"load5"`
	Load15      float64 `json:"load15"`
	UptimeSec   uint64  `json:"uptime_sec"`
	Processes   int     `json:"processes"`
}

// Status is published retained on the device's status topic.
type Status struct {
	V            int       `json:"v"`
	State        string    `json:"state"` // online | offline
	DeviceID     string    `json:"device_id"`
	AgentVersion string    `json:"agent_version,omitempty"`
	SessionID    string    `json:"session_id,omitempty"`
	BootID       string    `json:"boot_id,omitempty"`
	Reason       string    `json:"reason,omitempty"`
	StartedAt    string    `json:"started_at,omitempty"`
	TS           time.Time `json:"ts"`
	OS           *OSInfo   `json:"os,omitempty"`
	Metrics      *Metrics  `json:"metrics,omitempty"`
}
