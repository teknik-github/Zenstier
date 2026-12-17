// Package logs reads the systemd journal and files under /var/log for the
// dashboard, read-only and bounded.
//
// Nothing here runs a shell or anything the server chose: journalctl gets an
// argv built from validated fields (JournalArgs), and files are opened only
// after confining the path to the log root (openConfined). The text filter is
// applied here, with Go's RE2 or a literal match, so it works on every
// systemd version and cannot backtrack.
package logs

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/zenstier/agent/internal/protocol"
)

// Limits shared with src/lib/protocol.ts (logRequestSchema); keep in step.
const (
	MaxUnits         = 8
	MaxLines         = 2000
	DefaultLines     = 200
	MaxFollowBacklog = 200
	MaxFilterLen     = 256
	MaxPathLen       = 512
	// One entry's message is cut to this many bytes.
	MaxMessageBytes = 8 << 10
	// Encoded entries in one result, so it fits the broker's 256 KiB
	// message limit with room for the envelope.
	MaxResultBytes = 192 << 10
	// The longest relative age accepted ("366d").
	MaxRelative = 366 * 24 * time.Hour
)

// Follow limits.
const (
	MaxFollowSessions = 3
	DefaultFollowIdle = 90 * time.Second
	MinFollowIdle     = 10 * time.Second
	MaxFollowIdle     = 10 * time.Minute
	DefaultFollowMax  = 15 * time.Minute
	HardFollowMax     = time.Hour
)

var (
	// systemd unit names: no leading dash (never an option), no spaces,
	// globs or path separators.
	unitPattern     = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9:_.@-]{0,127}$`)
	relativePattern = regexp.MustCompile(`^([0-9]{1,6})([smhd])$`)
	sessionPattern  = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)
)

// InvalidError is a request that fails validation; the dispatcher answers
// invalid_command.
type InvalidError struct{ msg string }

func (e *InvalidError) Error() string { return e.msg }

func invalid(format string, args ...any) error {
	return &InvalidError{msg: fmt.Sprintf(format, args...)}
}

// UnavailableError is a source this host does not have; the dispatcher
// answers logs_unavailable.
type UnavailableError struct{ msg string }

func (e *UnavailableError) Error() string { return e.msg }

// IsInvalid reports whether err is a validation failure.
func IsInvalid(err error) bool {
	var e *InvalidError
	return errors.As(err, &e)
}

// IsUnavailable reports whether err names a missing source.
func IsUnavailable(err error) bool {
	var e *UnavailableError
	return errors.As(err, &e)
}

// Query is a validated request.
type Query struct {
	Source   string
	Units    []string
	Since    time.Time // zero: unset
	Until    time.Time // zero: unset
	Priority int       // -1: unset
	Kernel   bool
	Boot     string
	Path     string
	Lines    int
	// Match is nil when there is no text filter.
	Match func(string) bool
}

// Validate checks every field of a request and normalises it. follow selects
// the log_follow rules (no time range, a smaller backlog).
func Validate(req *protocol.LogRequest, now time.Time, follow bool) (*Query, error) {
	if req == nil {
		return nil, invalid("missing logs request")
	}
	q := &Query{Source: req.Source, Priority: -1, Lines: req.Lines}

	switch req.Source {
	case protocol.LogSourceJournal, protocol.LogSourceFile:
	case protocol.LogSourceFiles:
		if follow {
			return nil, invalid("source %q cannot be followed", req.Source)
		}
		if len(req.Units) > 0 || req.Since != "" || req.Until != "" || req.Priority != nil ||
			req.Kernel || req.Boot != "" || req.Filter != "" || req.Path != "" {
			return nil, invalid("source %q takes no other fields", req.Source)
		}
		return q, nil
	default:
		return nil, invalid("unknown log source %q", req.Source)
	}

	maxLines := MaxLines
	if follow {
		maxLines = MaxFollowBacklog
	}
	switch {
	case req.Lines == 0 && follow:
		q.Lines = 0
	case req.Lines == 0:
		q.Lines = DefaultLines
	case req.Lines < 0 || req.Lines > maxLines:
		return nil, invalid("lines must be between 1 and %d", maxLines)
	}

	if req.Source == protocol.LogSourceFile {
		if len(req.Units) > 0 || req.Priority != nil || req.Kernel || req.Boot != "" {
			return nil, invalid("units, priority, kernel and boot apply to the journal only")
		}
		if req.Since != "" || req.Until != "" {
			return nil, invalid("a time range applies to the journal only")
		}
		if err := checkPath(req.Path); err != nil {
			return nil, err
		}
		q.Path = req.Path
	} else {
		if req.Path != "" {
			return nil, invalid("path applies to the file source only")
		}
		if len(req.Units) > MaxUnits {
			return nil, invalid("at most %d units", MaxUnits)
		}
		seen := map[string]bool{}
		for _, u := range req.Units {
			if !unitPattern.MatchString(u) {
				return nil, invalid("invalid unit name %q", truncateForError(u))
			}
			if !seen[u] {
				seen[u] = true
				q.Units = append(q.Units, u)
			}
		}
		if req.Priority != nil {
			if *req.Priority < 0 || *req.Priority > 7 {
				return nil, invalid("priority must be between 0 and 7")
			}
			q.Priority = *req.Priority
		}
		switch req.Boot {
		case "", "current", "previous":
			q.Boot = req.Boot
		default:
			return nil, invalid("boot must be current or previous")
		}
		q.Kernel = req.Kernel
		if follow && (req.Since != "" || req.Until != "") {
			return nil, invalid("a follow starts now; since and until do not apply")
		}
		if follow && req.Boot == "previous" {
			return nil, invalid("the previous boot cannot be followed")
		}
		var err error
		if q.Since, err = parseTime(req.Since, now); err != nil {
			return nil, invalid("since: %v", err)
		}
		if q.Until, err = parseTime(req.Until, now); err != nil {
			return nil, invalid("until: %v", err)
		}
		if !q.Since.IsZero() && !q.Until.IsZero() && !q.Since.Before(q.Until) {
			return nil, invalid("since must be before until")
		}
	}

	match, err := compileFilter(req.Filter, req.Regex, req.CaseSensitive)
	if err != nil {
		return nil, err
	}
	q.Match = match
	return q, nil
}

// ValidSessionID reports whether id can be a follow session id: it becomes a
// topic level, so no wildcards or separators.
func ValidSessionID(id string) bool { return sessionPattern.MatchString(id) }

// parseTime reads a relative age ("15m" = fifteen minutes ago) or RFC 3339.
func parseTime(s string, now time.Time) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if m := relativePattern.FindStringSubmatch(s); m != nil {
		n, _ := strconv.Atoi(m[1])
		unit := map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour}[m[2]]
		d := time.Duration(n) * unit
		if d <= 0 || d > MaxRelative {
			return time.Time{}, fmt.Errorf("relative time must be between 1s and 366d")
		}
		return now.Add(-d), nil
	}
	if len(s) > 40 {
		return time.Time{}, fmt.Errorf("too long")
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("use a relative age like 15m, 2h, 7d or an RFC 3339 time")
	}
	return t, nil
}

func checkPath(p string) error {
	switch {
	case p == "":
		return invalid("path is required for the file source")
	case len(p) > MaxPathLen:
		return invalid("path is too long")
	case strings.ContainsRune(p, 0):
		return invalid("invalid path")
	case !strings.HasPrefix(p, "/"):
		return invalid("path must be absolute")
	}
	return nil
}

func compileFilter(filter string, isRegex, caseSensitive bool) (func(string) bool, error) {
	if filter == "" {
		return nil, nil
	}
	if len(filter) > MaxFilterLen {
		return nil, invalid("filter is longer than %d characters", MaxFilterLen)
	}
	if isRegex {
		expr := filter
		if !caseSensitive {
			expr = "(?i)" + expr
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			return nil, invalid("invalid filter expression: %v", err)
		}
		return re.MatchString, nil
	}
	if caseSensitive {
		return func(s string) bool { return strings.Contains(s, filter) }, nil
	}
	lower := strings.ToLower(filter)
	return func(s string) bool { return strings.Contains(strings.ToLower(s), lower) }, nil
}

func truncateForError(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}
