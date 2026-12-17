package logs

import (
	"context"
	"encoding/json"
	"time"

	"github.com/zenstier/agent/internal/protocol"
)

// DefaultLogRoot is the only directory files are read from.
const DefaultLogRoot = "/var/log"

// Runner answers log queries. The zero value reads the real journal and
// /var/log; tests point it at a stub journalctl and a temporary root.
type Runner struct {
	// Journalctl is the binary to run; empty looks it up.
	Journalctl string
	// LogRoot confines the file source; empty is /var/log.
	LogRoot string
	// Location interprets journalctl's --since/--until; nil is time.Local,
	// which is what journalctl itself uses.
	Location *time.Location
	Now      func() time.Time
	// QueryTimeout bounds one query (default 25s, under the server's wait).
	QueryTimeout time.Duration
	// MaxScan bounds the entries a filtered query reads (default 500k).
	MaxScan int
	// MaxFileScan bounds the bytes read from the end of a file (default 8 MiB).
	MaxFileScan int64
}

func (r *Runner) location() *time.Location {
	if r.Location != nil {
		return r.Location
	}
	return time.Local
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runner) queryTimeout() time.Duration {
	if r.QueryTimeout > 0 {
		return r.QueryTimeout
	}
	return 25 * time.Second
}

func (r *Runner) maxScan() int {
	if r.MaxScan > 0 {
		return r.MaxScan
	}
	return 500_000
}

func (r *Runner) maxFileScan() int64 {
	if r.MaxFileScan > 0 {
		return r.MaxFileScan
	}
	return 8 << 20
}

func (r *Runner) logRoot() string {
	if r.LogRoot != "" {
		return r.LogRoot
	}
	return DefaultLogRoot
}

// Query validates and answers a log_query.
func (r *Runner) Query(ctx context.Context, req *protocol.LogRequest) (*protocol.LogResult, error) {
	q, err := Validate(req, r.now(), false)
	if err != nil {
		return nil, err
	}
	switch q.Source {
	case protocol.LogSourceFiles:
		return r.listFiles()
	case protocol.LogSourceFile:
		return r.tailFile(q)
	default:
		return r.queryJournal(ctx, q)
	}
}

// collector keeps matching entries newest first, up to the line cap plus
// one (which only proves more exist) and the byte budget.
type collector struct {
	lines   int
	bytes   int
	entries []protocol.LogEntry
	full    bool
}

func newCollector(lines int) *collector { return &collector{lines: lines} }

// add takes the next (older) entry; false means stop scanning.
func (c *collector) add(e protocol.LogEntry) bool {
	if len(c.entries) >= c.lines {
		c.full = true
		return false
	}
	size := entrySize(e)
	if c.bytes+size > MaxResultBytes {
		c.full = true
		return false
	}
	c.bytes += size
	c.entries = append(c.entries, e)
	return true
}

// result returns the entries oldest first, and whether any were left out.
func (c *collector) result() ([]protocol.LogEntry, bool) {
	out := make([]protocol.LogEntry, len(c.entries))
	for i, e := range c.entries {
		out[len(c.entries)-1-i] = e
	}
	return out, c.full
}

// entrySize is the encoded size of an entry plus its separating comma.
func entrySize(e protocol.LogEntry) int {
	b, err := json.Marshal(e)
	if err != nil {
		return MaxResultBytes
	}
	return len(b) + 1
}
