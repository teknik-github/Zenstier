package facts

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zenstier/agent/internal/protocol"
)

// Firewall state comes from ufw's own files where possible: the rule files
// carry a machine-readable "### tuple ###" line per rule, which is what ufw
// itself reads back, so nothing depends on the layout of `ufw status`. Only
// whether the firewall is loaded right now needs a command.

// Paths are variables so tests can point them at fixtures.
var (
	ufwDir          = "/etc/ufw"
	ufwDefaultsFile = "/etc/default/ufw"
	// Written by change scripts applied with automatic rollback (see
	// src/lib/firewall.ts): one directory per pending revert.
	rollbackDir = "/var/lib/zenstier/firewall/rollback"
)

// firewallStepTimeout bounds each firewall or fail2ban query. They are local
// and fast; a hung one must not hold up the rest of the inventory.
const firewallStepTimeout = 10 * time.Second

// maxFirewallRules caps the rule list; FirewallRulesTruncated says so.
const maxFirewallRules = 500

func collectFirewall(ctx context.Context) *protocol.Firewall {
	fw := &protocol.Firewall{UFWInstalled: have("ufw")}
	var errs []string

	if fw.UFWInstalled {
		fw.Status = "unknown"
		out, err := runFor(ctx, firewallStepTimeout, "ufw", "status")
		if err != nil {
			errs = append(errs, "ufw status: "+err.Error())
		} else {
			fw.Status = ParseUFWStatus(out)
		}
		if raw, err := os.ReadFile(ufwDefaultsFile); err == nil {
			fw.DefaultIncoming, fw.DefaultOutgoing, fw.DefaultRouted = ParseUFWDefaults(raw)
		} else {
			errs = append(errs, err.Error())
		}
		if raw, err := os.ReadFile(filepath.Join(ufwDir, "ufw.conf")); err == nil {
			fw.Logging = ParseUFWLogging(raw)
		}
		var v4, v6 []byte
		v4, err4 := os.ReadFile(filepath.Join(ufwDir, "user.rules"))
		v6, err6 := os.ReadFile(filepath.Join(ufwDir, "user6.rules"))
		if err4 != nil && !os.IsNotExist(err4) {
			errs = append(errs, err4.Error())
		}
		if err6 != nil && !os.IsNotExist(err6) {
			errs = append(errs, err6.Error())
		}
		fw.Rules = ParseUFWRules(v4, v6)
		if len(fw.Rules) > maxFirewallRules {
			fw.Rules = fw.Rules[:maxFirewallRules]
			fw.RulesTruncated = true
		}
	}

	fw.OtherFirewall, fw.OtherDetail = otherFirewall(ctx, fw.Status == "active")
	fw.PendingRollbacks = readRollbacks(rollbackDir)

	if len(errs) > 0 {
		fw.Error = strings.Join(errs, "; ")
	}
	return fw
}

// ParseUFWStatus reads the first line of `ufw status`.
func ParseUFWStatus(out []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		v, ok := strings.CutPrefix(strings.TrimSpace(sc.Text()), "Status:")
		if !ok {
			continue
		}
		switch strings.TrimSpace(v) {
		case "active":
			return "active"
		case "inactive":
			return "inactive"
		}
		return "unknown"
	}
	return "unknown"
}

// shellValues reads KEY=value lines (with optional quotes), as in
// /etc/default/ufw and /etc/ufw/ufw.conf.
func shellValues(raw []byte) map[string]string {
	values := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		values[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	return values
}

func policyName(iptables string) string {
	switch strings.ToUpper(iptables) {
	case "ACCEPT":
		return "allow"
	case "DROP":
		return "deny"
	case "REJECT":
		return "reject"
	}
	return ""
}

// ParseUFWDefaults reads the default policies from /etc/default/ufw.
func ParseUFWDefaults(raw []byte) (incoming, outgoing, routed string) {
	v := shellValues(raw)
	return policyName(v["DEFAULT_INPUT_POLICY"]),
		policyName(v["DEFAULT_OUTPUT_POLICY"]),
		policyName(v["DEFAULT_FORWARD_POLICY"])
}

// ParseUFWLogging reads LOGLEVEL from /etc/ufw/ufw.conf.
func ParseUFWLogging(raw []byte) string {
	switch level := strings.ToLower(shellValues(raw)["LOGLEVEL"]); level {
	case "off", "low", "medium", "high", "full":
		return level
	}
	return ""
}

// ParseUFWRules reads the tuple lines of user.rules and user6.rules, numbered
// as `ufw status numbered` numbers them: IPv4 rules first, then IPv6.
//
//	### tuple ### allow tcp 2222 0.0.0.0/0 any 203.0.113.0/24 in comment=6f6666696365
//	### tuple ### allow tcp 80,443 0.0.0.0/0 any 0.0.0.0/0 Nginx%20Full - in
//	### tuple ### route:allow any any 0.0.0.0/0 any 10.0.0.0/8 in_eth0!out_eth1
//
// Fields: action proto dport dst sport src [dapp sapp] direction [comment=hex].
func ParseUFWRules(v4, v6 []byte) []protocol.FirewallRule {
	var rules []protocol.FirewallRule
	for _, src := range []struct {
		raw  []byte
		ipv6 bool
	}{{v4, false}, {v6, true}} {
		sc := bufio.NewScanner(bytes.NewReader(src.raw))
		for sc.Scan() {
			tuple, ok := strings.CutPrefix(sc.Text(), "### tuple ###")
			if !ok {
				continue
			}
			rule, ok := parseTuple(strings.Fields(tuple))
			if !ok {
				continue
			}
			rule.IPv6 = src.ipv6
			rule.Number = len(rules) + 1
			rules = append(rules, rule)
		}
	}
	return rules
}

func parseTuple(f []string) (protocol.FirewallRule, bool) {
	var r protocol.FirewallRule
	if n := len(f); n > 0 && strings.HasPrefix(f[n-1], "comment=") {
		if b, err := hex.DecodeString(strings.TrimPrefix(f[n-1], "comment=")); err == nil {
			r.Comment = string(b)
		}
		f = f[:n-1]
	}
	// 7 fields, or 9 with application names; older ufw wrote 6 or 8 with no
	// direction, which meant "in".
	direction := "in"
	switch len(f) {
	case 7, 9:
		direction = f[len(f)-1]
		f = f[:len(f)-1]
	case 6, 8:
	default:
		return r, false
	}

	action := f[0]
	route := false
	if a, ok := strings.CutPrefix(action, "route:"); ok {
		action, route = a, true
	}
	if a, log, ok := strings.Cut(action, "_"); ok {
		action = a
		r.Log = log // "log" or "log-all"
	}
	switch action {
	case "allow", "deny", "reject", "limit":
		r.Action = action
	default:
		return r, false
	}

	r.Proto = f[1]
	r.Port = anyToEmpty(f[2])
	r.To = anyAddress(f[3])
	r.FromPort = anyToEmpty(f[4])
	r.From = anyAddress(f[5])
	if len(f) == 8 {
		r.App = appName(f[6])
		r.FromApp = appName(f[7])
	}

	// "in", "out", "in_eth0", and for routed rules "in_eth0!out_eth1".
	for _, part := range strings.Split(direction, "!") {
		dir, iface, _ := strings.Cut(part, "_")
		switch dir {
		case "in":
			r.Interface = iface
			if !route {
				r.Direction = "in"
			}
		case "out":
			if route {
				r.InterfaceOut = iface
			} else {
				r.Direction = "out"
				r.Interface = iface
			}
		default:
			return r, false
		}
	}
	if route {
		r.Direction = "fwd"
	}
	return r, true
}

func anyToEmpty(s string) string {
	if s == "any" {
		return ""
	}
	return s
}

func anyAddress(s string) string {
	if s == "0.0.0.0/0" || s == "::/0" || s == "any" {
		return "any"
	}
	return s
}

func appName(s string) string {
	if s == "-" {
		return ""
	}
	return strings.ReplaceAll(s, "%20", " ")
}

// ── Other firewalls ──────────────────────────────────────────────────────────

// otherFirewall reports a firewall other than ufw that controls the host.
// firewalld always counts. An nftables ruleset counts when nftables.service
// is active, or, while ufw is not, when an input chain outside ufw's and
// fail2ban's tables drops by default.
func otherFirewall(ctx context.Context, ufwActive bool) (string, string) {
	if have("systemctl") {
		if out, _ := runFor(ctx, firewallStepTimeout, "systemctl", "is-active", "firewalld"); strings.TrimSpace(string(out)) == "active" {
			return "firewalld", "firewalld.service is active"
		}
		if out, _ := runFor(ctx, firewallStepTimeout, "systemctl", "is-active", "nftables"); strings.TrimSpace(string(out)) == "active" {
			return "nftables", "nftables.service is active"
		}
	} else if have("firewall-cmd") {
		if out, _ := runFor(ctx, firewallStepTimeout, "firewall-cmd", "--state"); strings.TrimSpace(string(out)) == "running" {
			return "firewalld", "firewall-cmd --state reports running"
		}
	}
	if ufwActive || !have("nft") {
		return "", ""
	}
	out, err := runFor(ctx, firewallStepTimeout, "nft", "-j", "list", "ruleset")
	if err != nil {
		return "", ""
	}
	if table := ForeignDropChain(out); table != "" {
		return "nftables", "input chain in table " + table + " drops by default"
	}
	return "", ""
}

// ForeignDropChain reads `nft -j list ruleset` and returns the table of an
// input base chain with a drop policy that neither ufw (chains named ufw-*,
// via iptables-nft) nor fail2ban (f2b-*) created, or "".
func ForeignDropChain(out []byte) string {
	var doc struct {
		Nftables []struct {
			Chain *struct {
				Family string `json:"family"`
				Table  string `json:"table"`
				Name   string `json:"name"`
				Hook   string `json:"hook"`
				Policy string `json:"policy"`
			} `json:"chain"`
		} `json:"nftables"`
	}
	if json.Unmarshal(out, &doc) != nil {
		return ""
	}
	ufwTables := map[string]bool{}
	for _, item := range doc.Nftables {
		if c := item.Chain; c != nil && strings.HasPrefix(c.Name, "ufw") {
			ufwTables[c.Family+" "+c.Table] = true
		}
	}
	for _, item := range doc.Nftables {
		c := item.Chain
		if c == nil || c.Hook != "input" || c.Policy != "drop" {
			continue
		}
		key := c.Family + " " + c.Table
		if ufwTables[key] || strings.HasPrefix(c.Table, "f2b") {
			continue
		}
		return key
	}
	return ""
}

// ── Pending rollbacks ────────────────────────────────────────────────────────

var rollbackIDPattern = regexp.MustCompile(`^[a-f0-9]{16}$`)

func readRollbacks(dir string) []protocol.FirewallRollback {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []protocol.FirewallRollback
	for _, e := range entries {
		if !e.IsDir() || !rollbackIDPattern.MatchString(e.Name()) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name(), "due"))
		if err != nil {
			continue
		}
		due, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
		if err != nil {
			continue
		}
		rb := protocol.FirewallRollback{ID: e.Name(), DueAt: time.Unix(due, 0).UTC()}
		if what, err := os.ReadFile(filepath.Join(dir, e.Name(), "what")); err == nil {
			rb.What = truncate(strings.TrimSpace(string(what)), 256)
		}
		out = append(out, rb)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DueAt.Before(out[j].DueAt) })
	return out
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}
