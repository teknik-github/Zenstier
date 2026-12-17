package protocol

import (
	"fmt"
	"time"
)

// ── Remote logs ─────────────────────────────────────────────────────────────
//
// Read-only access to the systemd journal and to regular files under
// /var/log. Nothing here is executable: the agent builds a fixed journalctl
// argv (never a shell) from validated fields, or reads a file it has confined
// to /var/log itself. See internal/logs.
//
// log_query is one-shot: the result carries the entries in Result.Logs. Its
// id has the "logs-" prefix and no history row; the server relays it to the
// waiting request and never stores the content.
//
// log_follow starts a live tail. Frames then flow on the session's own
// topics, like a terminal:
//
//	agent → server  zenstier/{device}/logs/{session}/out  {"t":"l",...} {"t":"x",...}
//	server → agent  zenstier/{device}/logs/{session}/in   {"t":"k"} keepalive, {"t":"c"} close
//
// A follow ends when the server closes it, when no keepalive arrived for
// IdleSec, after MaxSec, or when the agent loses its broker connection.

const (
	TypeLogQuery  = "log_query"
	TypeLogFollow = "log_follow"
)

// ErrLogsUnavailable: the requested source does not exist on this host
// (no journalctl, no such file).
const ErrLogsUnavailable = "logs_unavailable"

// Log sources.
const (
	LogSourceJournal = "journal"
	LogSourceFile    = "file"
	// LogSourceFiles lists the readable files under /var/log (query only).
	LogSourceFiles = "files"
)

// LogsInFilter matches the server's frames for every log session of a device.
func LogsInFilter(deviceID string) string { return fmt.Sprintf("zenstier/%s/logs/+/in", deviceID) }

// LogsOutTopic carries one follow session's frames to the server.
func LogsOutTopic(deviceID, sessionID string) string {
	return fmt.Sprintf("zenstier/%s/logs/%s/out", deviceID, sessionID)
}

// LogRequest is the payload of log_query and log_follow. Every field is
// re-validated by the agent (internal/logs.Validate); the server applies the
// same rules first (src/lib/protocol.ts logRequestSchema).
type LogRequest struct {
	Source string `json:"source"`
	// Journal: systemd unit names, OR'd. Empty: every unit.
	Units []string `json:"units,omitempty"`
	// Journal: a relative age ("15m", "2h", "7d") or RFC 3339. Ignored by
	// log_follow.
	Since string `json:"since,omitempty"`
	Until string `json:"until,omitempty"`
	// Journal: 0 (emerg) to 7 (debug); that level and more severe.
	Priority *int `json:"priority,omitempty"`
	// Journal: kernel messages only (journalctl --dmesg).
	Kernel bool `json:"kernel,omitempty"`
	// Journal: "current" or "previous"; empty means every boot.
	Boot string `json:"boot,omitempty"`
	// Text filter applied by the agent to each message: a literal substring,
	// or an RE2 expression when Regex is set. Case-insensitive unless
	// CaseSensitive.
	Filter        string `json:"filter,omitempty"`
	Regex         bool   `json:"regex,omitempty"`
	CaseSensitive bool   `json:"case_sensitive,omitempty"`
	// File: an absolute path under /var/log.
	Path string `json:"path,omitempty"`
	// Most recent matching lines to return (query) or replay first (follow).
	Lines int `json:"lines,omitempty"`

	// log_follow only.
	SessionID string `json:"session_id,omitempty"`
	IdleSec   int    `json:"idle_sec,omitempty"`
	MaxSec    int    `json:"max_sec,omitempty"`
}

// LogEntry is one journal entry or file line.
type LogEntry struct {
	// RFC 3339 (UTC) for journal entries; empty for file lines.
	TS       string `json:"t,omitempty"`
	Priority *int   `json:"p,omitempty"`
	Unit     string `json:"u,omitempty"`
	Ident    string `json:"i,omitempty"`
	PID      string `json:"pid,omitempty"`
	Message  string `json:"m"`
}

// LogFile is one readable file under /var/log.
type LogFile struct {
	Path     string    `json:"path"`
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
}

// LogResult is the answer to a log_query, oldest entry first.
type LogResult struct {
	Source  string     `json:"source"`
	Entries []LogEntry `json:"entries,omitempty"`
	Files   []LogFile  `json:"files,omitempty"`
	// More entries matched than were returned (line or byte cap).
	Truncated bool `json:"truncated,omitempty"`
	// The scan stopped at its limit before covering the whole range, so
	// older matches may exist.
	ScanLimited bool `json:"scan_limited,omitempty"`
	Scanned     int  `json:"scanned"`
	// Diagnostic from the source, e.g. journalctl's "No journal files were
	// found."
	Notice string `json:"notice,omitempty"`
}

// LogFrame is one message on a follow session topic.
type LogFrame struct {
	T       string     `json:"t"`
	Seq     int64      `json:"seq,omitempty"`
	Entries []LogEntry `json:"e,omitempty"`
	// Entries discarded since the previous frame (rate or buffer limit).
	Dropped int    `json:"dropped,omitempty"`
	Reason  string `json:"reason,omitempty"`
}
