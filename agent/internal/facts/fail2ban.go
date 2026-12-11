package facts

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/zenstier/agent/internal/protocol"
)

// fail2ban is read through its control socket, which needs root (the agent
// runs as root). Its client prints for people, so instead of parsing that,
// a short Python program uses fail2ban's own client library, which is
// installed wherever fail2ban is, and prints JSON: one process for all
// jails rather than five per jail. Only if that fails does the text of
// `fail2ban-client status` stand in, without the jail settings.

var fail2banDir = "/etc/fail2ban"

// ManagedFileName is the drop-in Zenstier writes (src/lib/firewall.ts).
const ManagedFileName = "zenstier.local"

const (
	maxBannedPerJail = 500
	maxIgnoreIP      = 100
	maxJails         = 200
)

const defaultFail2banSocket = "/var/run/fail2ban/fail2ban.sock"

// fail2banQuery runs under the interpreter fail2ban itself uses, so it works
// with Python 2 and 3. argv: socket path, max banned IPs per jail.
const fail2banQuery = `
import json, sys, errno

def main():
    sock = sys.argv[1]
    max_banned = int(sys.argv[2])
    try:
        from fail2ban.client.csocket import CSocket
    except Exception as e:
        return {"error": "cannot load the fail2ban client library: %s" % e}

    def ask(*cmd):
        s = CSocket(sock)
        try:
            code, value = s.send(list(cmd))
        finally:
            try:
                s.close()
            except Exception:
                pass
        if code != 0:
            raise RuntimeError(str(value))
        return value

    try:
        ask("ping")
    except EnvironmentError as e:
        if e.errno in (errno.ENOENT, errno.ECONNREFUSED):
            return {"running": False}
        return {"error": "fail2ban socket: %s" % e}

    out = {"running": True, "jails": [], "errors": []}
    try:
        out["version"] = str(ask("version"))
    except Exception:
        pass
    names = dict(ask("status")).get("Jail list", "")
    for name in [n.strip() for n in str(names).split(",") if n.strip()]:
        jail = {"name": name}
        try:
            status = dict(ask("status", name))
            flt = dict(status.get("Filter", []))
            act = dict(status.get("Actions", []))
            jail["currently_failed"] = int(flt.get("Currently failed", 0))
            jail["total_failed"] = int(flt.get("Total failed", 0))
            jail["currently_banned"] = int(act.get("Currently banned", 0))
            jail["total_banned"] = int(act.get("Total banned", 0))
            banned = act.get("Banned IP list", [])
            if not isinstance(banned, (list, tuple)):
                banned = str(banned).split()
            jail["banned"] = [str(b) for b in banned[:max_banned]]
            for key in ("maxretry", "findtime", "bantime"):
                jail[key] = int(ask("get", name, key))
            jail["ignoreip"] = [str(a) for a in ask("get", name, "ignoreip")]
        except Exception as e:
            out["errors"].append("%s: %s" % (name, e))
        out["jails"].append(jail)
    return out

print(json.dumps(main()))
`

type fail2banReport struct {
	Running *bool  `json:"running"`
	Version string `json:"version"`
	Error   string `json:"error"`
	Jails   []struct {
		Name            string   `json:"name"`
		CurrentlyFailed int      `json:"currently_failed"`
		TotalFailed     int      `json:"total_failed"`
		CurrentlyBanned int      `json:"currently_banned"`
		TotalBanned     int      `json:"total_banned"`
		Banned          []string `json:"banned"`
		MaxRetry        int      `json:"maxretry"`
		FindTime        int      `json:"findtime"`
		BanTime         int      `json:"bantime"`
		IgnoreIP        []string `json:"ignoreip"`
	} `json:"jails"`
	Errors []string `json:"errors"`
}

func collectFail2ban(ctx context.Context) *protocol.Fail2ban {
	f2b := &protocol.Fail2ban{}
	client, err := exec.LookPath("fail2ban-client")
	if err != nil {
		return f2b
	}
	f2b.Installed = true
	f2b.AvailableJails = availableJails(fail2banDir)
	managed, err := readManaged(filepath.Join(fail2banDir, "jail.d", ManagedFileName))
	f2b.Managed = managed
	var errs []string
	if err != nil {
		errs = append(errs, err.Error())
	}

	out, qerr := runFor(ctx, firewallStepTimeout, pythonFor(client), "-c", fail2banQuery,
		fail2banSocket(fail2banDir), strconv.Itoa(maxBannedPerJail))
	report, perr := ParseFail2banReport(out)
	switch {
	case qerr == nil && perr == nil && report.Error == "":
		fillFromReport(f2b, report)
		errs = append(errs, report.Errors...)
	default:
		// The library route failed: fall back to the client's text.
		if qerr != nil {
			errs = append(errs, "fail2ban query: "+qerr.Error())
		} else if report != nil && report.Error != "" {
			errs = append(errs, report.Error)
		}
		if e := fail2banFromText(ctx, f2b); e != "" {
			errs = append(errs, e)
		}
	}
	for _, j := range f2b.Jails {
		f2b.TotalBanned += j.CurrentlyBanned
	}
	if len(errs) > 0 {
		f2b.Error = truncate(strings.Join(errs, "; "), 1000)
	}
	return f2b
}

// ParseFail2banReport decodes the query program's output.
func ParseFail2banReport(out []byte) (*fail2banReport, error) {
	var r fail2banReport
	if err := json.Unmarshal(bytes.TrimSpace(out), &r); err != nil {
		return nil, err
	}
	return &r, nil
}

func fillFromReport(f2b *protocol.Fail2ban, r *fail2banReport) {
	f2b.Running = r.Running != nil && *r.Running
	f2b.Version = truncate(r.Version, 32)
	for _, j := range r.Jails {
		jail := protocol.Fail2banJail{
			Name:            j.Name,
			MaxRetry:        j.MaxRetry,
			FindTime:        j.FindTime,
			BanTime:         j.BanTime,
			CurrentlyFailed: j.CurrentlyFailed,
			TotalFailed:     j.TotalFailed,
			CurrentlyBanned: j.CurrentlyBanned,
			TotalBanned:     j.TotalBanned,
			Banned:          j.Banned,
			IgnoreIP:        j.IgnoreIP,
		}
		capJail(&jail)
		f2b.Jails = append(f2b.Jails, jail)
	}
}

func capJail(j *protocol.Fail2banJail) {
	if len(j.Banned) > maxBannedPerJail {
		j.Banned = j.Banned[:maxBannedPerJail]
	}
	if len(j.Banned) < j.CurrentlyBanned {
		j.BannedTruncated = true
	}
	if len(j.IgnoreIP) > maxIgnoreIP {
		j.IgnoreIP = j.IgnoreIP[:maxIgnoreIP]
	}
}

// fail2banFromText fills what `fail2ban-client status` shows: whether the
// server runs, the jails, their counts and banned IPs. Returns an error text.
func fail2banFromText(ctx context.Context, f2b *protocol.Fail2ban) string {
	if _, err := runFor(ctx, firewallStepTimeout, "fail2ban-client", "ping"); err != nil {
		f2b.Running = false
		return ""
	}
	f2b.Running = true
	out, err := runFor(ctx, firewallStepTimeout, "fail2ban-client", "status")
	if err != nil {
		return "fail2ban-client status: " + err.Error()
	}
	for _, name := range ParseFail2banStatus(out) {
		jail := protocol.Fail2banJail{Name: name}
		if out, err := runFor(ctx, firewallStepTimeout, "fail2ban-client", "status", name); err == nil {
			ParseFail2banJailStatus(out, &jail)
		}
		capJail(&jail)
		f2b.Jails = append(f2b.Jails, jail)
	}
	return ""
}

// ParseFail2banStatus reads the jail list from `fail2ban-client status`:
//
//	Status
//	|- Number of jail:	2
//	`- Jail list:	nginx-http-auth, sshd
func ParseFail2banStatus(out []byte) []string {
	var names []string
	for _, line := range strings.Split(string(out), "\n") {
		_, value, ok := strings.Cut(line, "Jail list:")
		if !ok {
			continue
		}
		for _, n := range strings.Split(value, ",") {
			if n = strings.TrimSpace(n); n != "" {
				names = append(names, n)
			}
		}
	}
	return names
}

// ParseFail2banJailStatus reads `fail2ban-client status <jail>`:
//
//	|  |- Currently failed:	0
//	|  |- Total failed:	3
//	   |- Currently banned:	2
//	   |- Total banned:	2
//	   `- Banned IP list:	203.0.113.7 198.51.100.9
func ParseFail2banJailStatus(out []byte, j *protocol.Fail2banJail) {
	for _, line := range strings.Split(string(out), "\n") {
		label, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		label = strings.TrimLeft(label, "|`- \t")
		value = strings.TrimSpace(value)
		n, _ := strconv.Atoi(value)
		switch label {
		case "Currently failed":
			j.CurrentlyFailed = n
		case "Total failed":
			j.TotalFailed = n
		case "Currently banned":
			j.CurrentlyBanned = n
		case "Total banned":
			j.TotalBanned = n
		case "Banned IP list":
			j.Banned = strings.Fields(value)
		}
	}
}

// pythonFor returns the interpreter named on fail2ban-client's #! line.
func pythonFor(client string) string {
	f, err := os.Open(client)
	if err != nil {
		return "python3"
	}
	defer f.Close()
	line, _ := bufio.NewReader(f).ReadString('\n')
	return ShebangInterpreter(line)
}

// ShebangInterpreter picks the interpreter out of a #! line, resolving
// "/usr/bin/env python3"; anything unusable falls back to python3.
func ShebangInterpreter(line string) string {
	fields := strings.Fields(strings.TrimPrefix(strings.TrimSpace(line), "#!"))
	if !strings.HasPrefix(strings.TrimSpace(line), "#!") || len(fields) == 0 {
		return "python3"
	}
	if filepath.Base(fields[0]) == "env" {
		for _, f := range fields[1:] {
			if !strings.HasPrefix(f, "-") {
				return f
			}
		}
		return "python3"
	}
	if !strings.Contains(filepath.Base(fields[0]), "python") {
		return "python3"
	}
	return fields[0]
}

// fail2banSocket reads `socket =` from fail2ban.conf, then fail2ban.local.
func fail2banSocket(dir string) string {
	socket := defaultFail2banSocket
	for _, name := range []string{"fail2ban.conf", "fail2ban.local"} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		for _, s := range parseINI(raw) {
			if v := s.values["socket"]; s.name == "Definition" && strings.HasPrefix(v, "/") {
				socket = strings.Fields(v)[0]
			}
		}
	}
	return socket
}

// availableJails lists the jails defined in the configuration, enabled or
// not, in the order fail2ban reads it.
func availableJails(dir string) []string {
	files := []string{filepath.Join(dir, "jail.conf")}
	confs, _ := filepath.Glob(filepath.Join(dir, "jail.d", "*.conf"))
	locals, _ := filepath.Glob(filepath.Join(dir, "jail.d", "*.local"))
	files = append(files, confs...)
	files = append(files, filepath.Join(dir, "jail.local"))
	files = append(files, locals...)
	seen := map[string]bool{}
	var names []string
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		for _, s := range parseINI(raw) {
			if s.name == "DEFAULT" || s.name == "INCLUDES" || s.name == "" || seen[s.name] {
				continue
			}
			seen[s.name] = true
			names = append(names, s.name)
		}
	}
	sort.Strings(names)
	if len(names) > maxJails {
		names = names[:maxJails]
	}
	return names
}

// readManaged parses Zenstier's drop-in. A missing file is not an error.
func readManaged(path string) (*protocol.Fail2banManaged, error) {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return ParseManaged(raw), nil
}

// ParseManaged reads the drop-in's [DEFAULT] ignoreip and its jail sections.
// A value that is not a plain number is reported as -1, which the server
// rejects rather than rewriting the file over it.
func ParseManaged(raw []byte) *protocol.Fail2banManaged {
	sum := sha256.Sum256(raw)
	m := &protocol.Fail2banManaged{SHA256: hex.EncodeToString(sum[:])}
	num := func(v string, ok bool) int {
		if !ok {
			return 0
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return -1
		}
		return n
	}
	for _, s := range parseINI(raw) {
		if s.name == "DEFAULT" {
			if v, ok := s.values["ignoreip"]; ok {
				m.IgnoreIP = strings.FieldsFunc(v, func(r rune) bool {
					return r == ' ' || r == ',' || r == '\t' || r == '\n'
				})
			}
			continue
		}
		if s.name == "" || s.name == "INCLUDES" {
			continue
		}
		j := protocol.Fail2banManagedJail{Name: s.name}
		switch strings.ToLower(s.values["enabled"]) {
		case "true", "yes", "1", "on":
			j.Enabled = true
		}
		mr, ok := s.values["maxretry"]
		j.MaxRetry = num(mr, ok)
		ft, ok := s.values["findtime"]
		j.FindTime = num(ft, ok)
		bt, ok := s.values["bantime"]
		j.BanTime = num(bt, ok)
		m.Jails = append(m.Jails, j)
	}
	return m
}

type iniSection struct {
	name   string
	values map[string]string
}

// parseINI is enough of Python's configparser for fail2ban files: sections,
// "key = value" or "key: value", comments, and indented continuation lines.
func parseINI(raw []byte) []iniSection {
	sections := []iniSection{{values: map[string]string{}}}
	cur := &sections[0]
	lastKey := ""
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			if lastKey != "" {
				cur.values[lastKey] += "\n" + trimmed
			}
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			sections = append(sections, iniSection{
				name:   strings.TrimSpace(trimmed[1 : len(trimmed)-1]),
				values: map[string]string{},
			})
			cur = &sections[len(sections)-1]
			lastKey = ""
			continue
		}
		i := strings.IndexAny(trimmed, "=:")
		if i <= 0 {
			continue
		}
		lastKey = strings.ToLower(strings.TrimSpace(trimmed[:i]))
		cur.values[lastKey] = strings.TrimSpace(trimmed[i+1:])
	}
	return sections
}
