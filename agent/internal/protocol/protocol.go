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
	// For type=rotate_credential.
	Credential *Credential `json:"credential,omitempty"`
	// For type=update_pins.
	TLSPins *PinUpdate `json:"tls_pins,omitempty"`
	// For type=log_query and type=log_follow.
	Logs *LogRequest `json:"logs,omitempty"`
	// For type=update_command_key.
	CommandKey *CommandKeyCert `json:"command_key,omitempty"`
}

// Validate applies the checks that must pass before a command is queued.
func (c *Command) Validate() error {
	if c.V != Version {
		return fmt.Errorf("unsupported protocol version %d", c.V)
	}
	if c.ID == "" {
		return fmt.Errorf("missing command id")
	}
	// Ids are persisted (replay cache, spool) and echoed back; the server's
	// are a uuid behind a short prefix.
	if len(c.ID) > MaxCommandIDLen || len(c.BatchID) > MaxCommandIDLen || len(c.TargetID) > MaxCommandIDLen {
		return fmt.Errorf("command id longer than %d characters", MaxCommandIDLen)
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
	case TypeRotateCredential:
		if c.Credential == nil || c.Credential.Password == "" {
			return fmt.Errorf("rotate_credential requires credential.password")
		}
	case TypeUpdatePins:
		if c.TLSPins == nil || c.TLSPins.ID == "" {
			return fmt.Errorf("update_pins requires tls_pins.id")
		}
	case TypeLogQuery, TypeLogFollow:
		if c.Logs == nil {
			return fmt.Errorf("%s requires logs", c.Type)
		}
		if c.Type == TypeLogFollow && c.Logs.SessionID == "" {
			return fmt.Errorf("log_follow requires logs.session_id")
		}
	case TypeUpdateCommandKey:
		if c.CommandKey == nil || c.CommandKey.Cert == "" || c.CommandKey.Signature == "" {
			return fmt.Errorf("update_command_key requires command_key.cert and command_key.signature")
		}
	case TypeUpdateGroups:
		// Each group becomes a subscription: bounded, and never a wildcard
		// or a separator.
		if len(c.Groups) > MaxGroups {
			return fmt.Errorf("update_groups lists %d groups; at most %d", len(c.Groups), MaxGroups)
		}
		for _, g := range c.Groups {
			if !validGroupID(g) {
				return fmt.Errorf("invalid group id %q", g)
			}
		}
	case TypePing, TypeCollectFacts:
	default:
		return fmt.Errorf("unsupported type %q", c.Type)
	}
	return nil
}

// Bounds Validate applies.
const (
	MaxCommandIDLen = 128
	MaxGroups       = 256
)

// validGroupID accepts the characters a group id can safely put in a topic
// level.
func validGroupID(g string) bool {
	if g == "" || len(g) > 128 {
		return false
	}
	for _, r := range g {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.', r == ':':
		default:
			return false
		}
	}
	return true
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

	// log_query only.
	Logs *LogResult `json:"logs,omitempty"`
}

// Package is one installed package.
//
// Source and SourceVersion name what distribution advisories are keyed on:
// the Debian/Ubuntu source package (dpkg ${source:Package} and
// ${source:Version}), the source RPM name and the epoch-qualified version
// (rpm), or the Alpine origin. Each is omitted when it equals Name or
// Version, which keeps a full inventory under the broker's message limit.
type Package struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	Source        string `json:"source,omitempty"`
	SourceVersion string `json:"source_version,omitempty"`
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
	// Firewall and Fail2ban describe the host firewall (ufw) and fail2ban.
	// Nil only from agents that predate them.
	Firewall *Firewall `json:"firewall,omitempty"`
	Fail2ban *Fail2ban `json:"fail2ban,omitempty"`
	// Integrity is the agent's self-report; see Integrity below.
	Integrity *Integrity `json:"integrity,omitempty"`
	// HostAccess lists local accounts, sudo rights, SSH authorized keys and
	// sshd settings. Nil only from agents that predate it.
	HostAccess *HostAccess `json:"host_access,omitempty"`
	// Set when a section was cut to keep the message under the broker's size
	// limit. PackagesTotal still reports the real count.
	Truncated   bool              `json:"truncated,omitempty"`
	Errors      map[string]string `json:"errors,omitempty"`
	CollectedAt time.Time         `json:"collected_at"`
}

// Firewall is the state of ufw, read from its own files rather than from
// `ufw status` text, plus whether another firewall manages the host.
type Firewall struct {
	// UFWInstalled is false when the ufw binary is absent; nothing else is
	// then reported for ufw.
	UFWInstalled bool `json:"ufw_installed"`
	// Status is "active", "inactive" or "unknown" (status could not be read).
	Status string `json:"status,omitempty"`
	// Default policies: "allow", "deny", "reject", or "disabled" for routed
	// when forwarding is off.
	DefaultIncoming string `json:"default_incoming,omitempty"`
	DefaultOutgoing string `json:"default_outgoing,omitempty"`
	DefaultRouted   string `json:"default_routed,omitempty"`
	// Logging is "off", "low", "medium", "high" or "full".
	Logging        string         `json:"logging,omitempty"`
	Rules          []FirewallRule `json:"rules,omitempty"`
	RulesTruncated bool           `json:"rules_truncated,omitempty"`
	// OtherFirewall names a firewall other than ufw that is active:
	// "firewalld" or "nftables". OtherDetail says how it was detected.
	OtherFirewall string `json:"other_firewall,omitempty"`
	OtherDetail   string `json:"other_detail,omitempty"`
	// PendingRollbacks are changes applied with an automatic revert that has
	// not fired or been cancelled yet.
	PendingRollbacks []FirewallRollback `json:"pending_rollbacks,omitempty"`
	Error            string             `json:"error,omitempty"`
}

// FirewallRule is one ufw rule, from a "### tuple ###" line of
// /etc/ufw/user.rules or user6.rules.
type FirewallRule struct {
	// Number is the rule's position in `ufw status numbered`. Display only:
	// numbers shift, so rules are deleted by their spec.
	Number int `json:"number"`
	// Action is allow, deny, reject or limit.
	Action string `json:"action"`
	// Direction is "in", "out", or "fwd" for a routed rule.
	Direction string `json:"direction"`
	// Log is "", "log" or "log-all".
	Log string `json:"log,omitempty"`
	// Proto is tcp, udp, any, or another protocol name ufw accepts.
	Proto string `json:"proto"`
	// Port and FromPort are "" for any, else "22", "8000:8100" or "80,443".
	Port     string `json:"port,omitempty"`
	FromPort string `json:"from_port,omitempty"`
	// App and FromApp are ufw application profile names.
	App     string `json:"app,omitempty"`
	FromApp string `json:"from_app,omitempty"`
	// From and To are an address or CIDR; "any" for 0.0.0.0/0 and ::/0.
	From string `json:"from"`
	To   string `json:"to"`
	// Interface (and InterfaceOut for routed rules) restrict the rule.
	Interface    string `json:"interface,omitempty"`
	InterfaceOut string `json:"interface_out,omitempty"`
	IPv6         bool   `json:"v6,omitempty"`
	Comment      string `json:"comment,omitempty"`
}

// FirewallRollback is a scheduled revert of a firewall change.
type FirewallRollback struct {
	ID    string    `json:"id"`
	DueAt time.Time `json:"due_at"`
	What  string    `json:"what,omitempty"`
}

// Fail2ban is the state of the fail2ban server and its jails.
type Fail2ban struct {
	Installed bool           `json:"installed"`
	Running   bool           `json:"running"`
	Version   string         `json:"version,omitempty"`
	Jails     []Fail2banJail `json:"jails,omitempty"`
	// TotalBanned is the number of IPs banned right now, across jails.
	TotalBanned int `json:"total_banned"`
	// AvailableJails are the jails defined in jail.conf and jail.d, enabled
	// or not, which the dashboard offers to configure.
	AvailableJails []string `json:"available_jails,omitempty"`
	// Managed is what Zenstier's drop-in (jail.d/zenstier.local) sets. Nil
	// when the file does not exist.
	Managed *Fail2banManaged `json:"managed,omitempty"`
	Error   string           `json:"error,omitempty"`
}

// Fail2banJail is one running jail. Times are in seconds.
type Fail2banJail struct {
	Name            string   `json:"name"`
	MaxRetry        int      `json:"maxretry"`
	FindTime        int      `json:"findtime"`
	BanTime         int      `json:"bantime"`
	IgnoreIP        []string `json:"ignoreip,omitempty"`
	CurrentlyFailed int      `json:"currently_failed"`
	TotalFailed     int      `json:"total_failed"`
	CurrentlyBanned int      `json:"currently_banned"`
	TotalBanned     int      `json:"total_banned"`
	Banned          []string `json:"banned,omitempty"`
	// BannedTruncated is set when Banned lists fewer than CurrentlyBanned.
	BannedTruncated bool `json:"banned_truncated,omitempty"`
}

// Fail2banManaged is the parsed content of jail.d/zenstier.local. SHA256 is
// of the file as read; a change script refuses to overwrite a file that no
// longer matches it.
type Fail2banManaged struct {
	SHA256   string                `json:"sha256"`
	IgnoreIP []string              `json:"ignoreip,omitempty"`
	Jails    []Fail2banManagedJail `json:"jails,omitempty"`
}

// Fail2banManagedJail is one jail section of the managed drop-in. Zero
// means the section does not set the value. Times are in seconds.
type Fail2banManagedJail struct {
	Name     string `json:"name"`
	Enabled  bool   `json:"enabled"`
	MaxRetry int    `json:"maxretry,omitempty"`
	FindTime int    `json:"findtime,omitempty"`
	BanTime  int    `json:"bantime,omitempty"`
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

// UpdateRollback reports that the agent's update guard put the previous
// binary back because a self-update never confirmed itself. The restored
// agent attaches it to its on-connect "online" status until the broker has
// acknowledged one; the server keys it on (device, At), so a re-delivery
// is harmless.
type UpdateRollback struct {
	// FromVersion is the version the update started from, which is running
	// again; ToVersion is the release that failed.
	FromVersion string `json:"from_version"`
	ToVersion   string `json:"to_version"`
	// Code is one of the RollbackCode* values; Reason is for people.
	Code   string    `json:"code,omitempty"`
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
}

// Rollback codes.
const (
	// The new binary did not connect and stay connected in time.
	RollbackCodeUnconfirmed = "unconfirmed"
	// The service kept restarting under the new binary.
	RollbackCodeCrashLoop = "crash_loop"
	// systemd gave up on the service (e.g. start-limit-hit).
	RollbackCodeServiceFailed = "service_failed"
)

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
	// Only on an on-connect "online" after an automatic update rollback.
	Rollback *UpdateRollback `json:"rollback,omitempty"`
	// Rotation id of the password this connection authenticated with; only
	// on the on-connect "online". See TypeRotateCredential.
	CredentialID string `json:"credential_id,omitempty"`
	// Only on the on-connect "online". See Integrity.
	Integrity *Integrity `json:"integrity,omitempty"`
	// Only on the on-connect "online": Capability* values.
	Capabilities []string `json:"capabilities,omitempty"`
	// On the on-connect "online" and on heartbeats, so a rotated key is
	// noticed within a heartbeat. See TypeUpdateCommandKey.
	CommandKey *CommandKeyReport `json:"command_key,omitempty"`
}

// ── Credential rotation ─────────────────────────────────────────────────────

// TypeRotateCredential delivers a new broker password. The agent persists it
// as pending next to the current one and acknowledges with a completed
// result; only then does the server set it at the broker, which drops the
// session. The agent falls back to the old password until the new one has
// worked once, and reports its id as Status.CredentialID on that connect.
// The command id is the rotation id.
const TypeRotateCredential = "rotate_credential"

// ErrCredentialFailed: the new password could not be persisted. The server
// leaves the broker unchanged.
const ErrCredentialFailed = "credential_failed"

// Credential is the payload of rotate_credential. Password must never be
// logged or echoed in a result.
type Credential struct {
	Password string `json:"password"`
}

// ── TLS pins and integrity ──────────────────────────────────────────────────

// TypeUpdatePins delivers a new SPKI pin set for the broker and the
// dashboard. The agent keeps it pending beside the set it enforces until a
// connection presents a key in it (see internal/pins), and reports both in
// Integrity.TLSPins. The server re-sends it on every connect until the agent
// holds it. Command ids carry the "pins-" prefix and have no history row.
const TypeUpdatePins = "update_pins"

// ErrPinsInvalid: the pin set was malformed or could not be persisted.
const ErrPinsInvalid = "pins_invalid"

// PinUpdate is the payload of update_pins. Pins are base64 SHA-256 of the
// DER SubjectPublicKeyInfo; an empty list unpins that endpoint.
type PinUpdate struct {
	ID     string   `json:"id"`
	Broker []string `json:"broker"`
	Server []string `json:"server"`
}

// PinSet is one delivered set.
type PinSet struct {
	ID   string   `json:"id"`
	Pins []string `json:"pins"`
}

// EndpointPinsReport is what an endpoint enforces (ID/Pins, empty when not
// pinned) and the delivered sets still waiting for a matching connection.
type EndpointPinsReport struct {
	ID      string   `json:"id,omitempty"`
	Pins    []string `json:"pins"`
	Pending []PinSet `json:"pending,omitempty"`
}

// TLSPinsReport is the pin state of both endpoints.
type TLSPinsReport struct {
	Broker EndpointPinsReport `json:"broker"`
	Server EndpointPinsReport `json:"server"`
}

// FileHash is a file and its SHA-256 (hex).
type FileHash struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Integrity is the agent's report on what it runs as, attached to the
// on-connect status and to facts. Anyone with root on the host can forge it:
// it detects drift and careless tampering, not a determined attacker.
type Integrity struct {
	// Version and Arch of the running build, to look up the signed release.
	Version string `json:"version,omitempty"`
	Arch    string `json:"arch,omitempty"`
	// SHA-256 of the running image (/proc/self/exe).
	BinarySHA256 string `json:"binary_sha256,omitempty"`
	BinaryPath   string `json:"binary_path,omitempty"`
	// Unit files and drop-ins that exist.
	Units []FileHash `json:"units,omitempty"`
	// SHA-256 of the normalised security-relevant config view (see
	// internal/integrity), as the file reads now.
	ConfigSHA256 string `json:"config_sha256,omitempty"`
	ConfigPath   string `json:"config_path,omitempty"`
	ConfigMode   string `json:"config_mode,omitempty"`
	ConfigUID    *int   `json:"config_uid,omitempty"`
	ConfigGID    *int   `json:"config_gid,omitempty"`
	// TLSPins in force and pending.
	TLSPins *TLSPinsReport `json:"tls_pins,omitempty"`
	// CommandKey is the command-signing key in force, reported in clear
	// (the agent rewrites it itself, so it is not part of ConfigSHA256).
	CommandKey *CommandKeyReport `json:"command_key,omitempty"`
	// Allow is the effective local allow list. Non-default values are also
	// part of ConfigSHA256.
	Allow *AllowReport `json:"allow,omitempty"`
	// Parts that could not be read, by name.
	Errors map[string]string `json:"errors,omitempty"`
}

// ── Host access ─────────────────────────────────────────────────────────────

// HostAccess is who can get onto the host and who can become root: local
// accounts, privileged group membership, SSH authorized keys, sudo rules and
// the sshd settings that matter most. Every part is best-effort; a part that
// could not be read is named in Errors (or, for one user's keys, in that
// user's KeysError) so the server never mistakes "unreadable" for "empty".
type HostAccess struct {
	Users []LocalUser `json:"users,omitempty"`
	// UsersTotal is the number of accounts in /etc/passwd; Users may list
	// fewer when UsersTruncated is set (accounts without a login shell,
	// keys or sudo are dropped first).
	UsersTotal     int  `json:"users_total"`
	UsersTruncated bool `json:"users_truncated,omitempty"`
	// ShadowReadable is false when /etc/shadow could not be read, so the
	// password and expiry state of every user is unknown.
	ShadowReadable bool `json:"shadow_readable"`
	// Groups are the privileged groups (sudo, wheel, admin) and every group
	// a sudoers rule names, with their members.
	Groups        []AccessGroup   `json:"groups,omitempty"`
	Keys          []AuthorizedKey `json:"keys,omitempty"`
	KeysTruncated bool            `json:"keys_truncated,omitempty"`
	Sudo          *SudoReport     `json:"sudo,omitempty"`
	SSHD          *SSHDReport     `json:"sshd,omitempty"`
	// Errors names parts that could not be read: passwd, shadow, group,
	// sudoers, sshd.
	Errors map[string]string `json:"errors,omitempty"`
}

// LocalUser is one /etc/passwd entry.
type LocalUser struct {
	Name  string `json:"name"`
	UID   int    `json:"uid"`
	GID   int    `json:"gid"`
	Home  string `json:"home,omitempty"`
	Shell string `json:"shell,omitempty"`
	// Login is false for nologin, false, sync, halt and shutdown shells.
	Login bool `json:"login"`
	// Password is "set", "empty", "locked" (a "!" prefix) or "none" ("*",
	// "!!"); "" when /etc/shadow could not be read.
	Password string `json:"password,omitempty"`
	// Expired is set when the account expiry date has passed.
	Expired bool `json:"expired,omitempty"`
	// Groups are the user's privileged groups (see HostAccess.Groups).
	Groups []string `json:"groups,omitempty"`
	// KeysError is set when an authorized keys file of this user exists but
	// could not be read; the user's keys are then unknown, not absent.
	KeysError string `json:"keys_error,omitempty"`
}

// AccessGroup is a group and its members (listed and by primary gid).
type AccessGroup struct {
	Name    string   `json:"name"`
	GID     int      `json:"gid"`
	Members []string `json:"members,omitempty"`
}

// AuthorizedKey is one key line of a user's authorized keys file.
type AuthorizedKey struct {
	User string `json:"user"`
	File string `json:"file"`
	Line int    `json:"line"`
	Type string `json:"type"`
	// Fingerprint is "SHA256:" and the unpadded base64 SHA-256 of the
	// decoded blob, as ssh-keygen -l prints it.
	Fingerprint string `json:"fingerprint"`
	// Blob is the base64 key exactly as written, so a removal can match the
	// line without trusting the comment.
	Blob    string   `json:"blob"`
	Comment string   `json:"comment,omitempty"`
	Options []string `json:"options,omitempty"`
}

// SudoReport is the parsed sudoers policy.
type SudoReport struct {
	// Files read, in order (/etc/sudoers and its includes).
	Files []string `json:"files,omitempty"`
	// Rules are the effective non-comment lines (user specs, aliases,
	// Defaults), continuation lines joined. Capped; RulesTruncated says so.
	Rules          []SudoRule `json:"rules,omitempty"`
	RulesTruncated bool       `json:"rules_truncated,omitempty"`
	// Principals are the users, groups and other principals some user spec
	// grants sudo to, after expanding User_Alias.
	Principals []SudoPrincipal `json:"principals,omitempty"`
}

// SudoRule is one effective line of a sudoers file.
type SudoRule struct {
	File string `json:"file"`
	Line int    `json:"line"`
	// Kind is "spec" (a user specification), "alias" or "defaults".
	Kind string `json:"kind"`
	Text string `json:"text"`
}

// SudoPrincipal is someone a user spec grants sudo to.
type SudoPrincipal struct {
	// Kind is "user", "group" (%group), "uid" (#uid), "netgroup" (+name),
	// "nonunix_group" (%:group) or "all" (ALL).
	Kind string `json:"kind"`
	Name string `json:"name"`
	// AllCommands: some rule lets the principal run any command (ALL).
	AllCommands bool `json:"all_commands,omitempty"`
	// NoPasswd: some rule needs no password (NOPASSWD:).
	NoPasswd bool `json:"nopasswd,omitempty"`
}

// SSHDReport is the effective sshd configuration for a connection that no
// Match block applies to.
type SSHDReport struct {
	Installed bool `json:"installed"`
	// Source is "sshd -T" or "config" (parsed sshd_config and its includes,
	// with OpenSSH defaults for what it does not set).
	Source                       string   `json:"source,omitempty"`
	PermitRootLogin              string   `json:"permit_root_login,omitempty"`
	PasswordAuthentication       string   `json:"password_authentication,omitempty"`
	PubkeyAuthentication         string   `json:"pubkey_authentication,omitempty"`
	KbdInteractiveAuthentication string   `json:"kbd_interactive_authentication,omitempty"`
	PermitEmptyPasswords         string   `json:"permit_empty_passwords,omitempty"`
	AuthorizedKeysFile           []string `json:"authorized_keys_file,omitempty"`
	// AuthorizedKeysCommand, when set, is a program sshd asks for more
	// keys; those keys are not visible here.
	AuthorizedKeysCommand string   `json:"authorized_keys_command,omitempty"`
	Ports                 []int    `json:"ports,omitempty"`
	AllowUsers            []string `json:"allow_users,omitempty"`
	AllowGroups           []string `json:"allow_groups,omitempty"`
	DenyUsers             []string `json:"deny_users,omitempty"`
	DenyGroups            []string `json:"deny_groups,omitempty"`
	Error                 string   `json:"error,omitempty"`
}

// ── Signed commands and the local allow list ────────────────────────────────

// TypeUpdateCommandKey delivers a command-signing key certificate (see
// internal/cmdsig). It is the one message an agent accepts without a valid
// command signature, because the certificate itself is signed by the release
// key embedded at build time. Ids carry the "ckey-" prefix and have no
// history row; the server re-sends it until the agent reports the key id.
const TypeUpdateCommandKey = "update_command_key"

// CommandKeyCert is a certificate as it travels: the exact signed text and
// the base64 release-key signature over it.
type CommandKeyCert struct {
	Cert      string `json:"cert"`
	Signature string `json:"signature"`
}

// Error codes for refusals that happen before anything runs.
const (
	// The command was unsigned, signed by another key, for another target,
	// retained, or otherwise failed verification.
	ErrSignatureInvalid = "signature_invalid"
	// The host's local allow list (config "allow:") refuses this kind of
	// command. The server cannot change that list.
	ErrNotAllowed = "not_allowed"
	// update_command_key: the certificate did not verify, was older than
	// the current one, or could not be saved.
	ErrCommandKeyInvalid = "command_key_invalid"
)

// Capabilities announced in the on-connect status.
const (
	// The agent verifies signed envelopes and refuses unsigned commands.
	CapabilitySignedCommands = "signed_commands"
	// The agent enforces a local allow list (Integrity.Allow).
	CapabilityAllowList = "allow_list"
)

// CommandKeyReport is the command-signing key the agent holds. Empty KeyID:
// none yet, so the agent refuses everything but a key delivery.
type CommandKeyReport struct {
	KeyID  string `json:"key_id,omitempty"`
	Serial uint64 `json:"serial,omitempty"`
}

// AllowReport is the effective local allow list.
type AllowReport struct {
	Exec         bool `json:"exec"`
	Pty          bool `json:"pty"`
	FileTransfer bool `json:"file_transfer"`
	Update       bool `json:"update"`
	Logs         bool `json:"logs"`
}
