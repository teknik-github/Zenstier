package facts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zenstier/agent/internal/protocol"
)

// The fixtures under testdata were captured from ufw 0.36.2 and fail2ban
// 1.0.2 on Ubuntu 24.04 (iptables-nft), after adding the rules listed in
// ufw-status-numbered.txt.

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestParseUFWRulesMatchesStatusNumbered(t *testing.T) {
	rules := ParseUFWRules(readFixture(t, "ufw-user.rules"), readFixture(t, "ufw-user6.rules"))
	// `ufw status numbered` lists 22 rules; the numbering must agree.
	numbered := 0
	for _, line := range strings.Split(string(readFixture(t, "ufw-status-numbered.txt")), "\n") {
		if strings.HasPrefix(line, "[") {
			numbered++
		}
	}
	if len(rules) != numbered || numbered != 22 {
		t.Fatalf("parsed %d rules, status lists %d", len(rules), numbered)
	}

	want := map[int]protocol.FirewallRule{
		1:  {Number: 1, Action: "deny", Direction: "in", Proto: "any", From: "203.0.113.99", To: "any"},
		2:  {Number: 2, Action: "allow", Direction: "in", Proto: "tcp", Port: "22", From: "any", To: "any"},
		3:  {Number: 3, Action: "allow", Direction: "in", Proto: "tcp", Port: "2222", From: "203.0.113.0/24", To: "any", Comment: "office (HQ) #1"},
		4:  {Number: 4, Action: "limit", Direction: "in", Proto: "tcp", Port: "2200", From: "any", To: "any"},
		6:  {Number: 6, Action: "allow", Direction: "in", Proto: "tcp", Port: "22", App: "OpenSSH", From: "any", To: "any"},
		7:  {Number: 7, Action: "allow", Direction: "in", Proto: "tcp", Port: "80,443", App: "Nginx Full", From: "203.0.113.0/24", To: "any"},
		8:  {Number: 8, Action: "reject", Direction: "out", Proto: "tcp", Port: "25", From: "any", To: "192.0.2.0/24"},
		9:  {Number: 9, Action: "allow", Direction: "in", Log: "log-all", Proto: "tcp", Port: "80", From: "any", To: "any", Interface: "eth0"},
		10: {Number: 10, Action: "allow", Direction: "fwd", Proto: "any", From: "10.0.0.0/8", To: "any", Interface: "eth0", InterfaceOut: "eth1"},
		11: {Number: 11, Action: "allow", Direction: "in", Proto: "udp", Port: "1053", FromPort: "53", From: "192.0.2.5", To: "any"},
		13: {Number: 13, Action: "allow", Direction: "in", Proto: "tcp", Port: "5432", From: "192.0.2.10", To: "192.0.2.1"},
		14: {Number: 14, Action: "allow", Direction: "out", Proto: "udp", Port: "53", From: "any", To: "any", Interface: "eth0"},
		15: {Number: 15, Action: "deny", Direction: "in", Proto: "esp", From: "198.51.100.0/24", To: "any"},
		16: {Number: 16, Action: "allow", Direction: "in", Proto: "tcp", Port: "22", From: "any", To: "any", IPv6: true},
		19: {Number: 19, Action: "allow", Direction: "in", Proto: "udp", Port: "8000:8100", From: "2001:db8::/32", To: "any", IPv6: true},
		22: {Number: 22, Action: "allow", Direction: "out", Proto: "udp", Port: "53", From: "any", To: "any", Interface: "eth0", IPv6: true},
	}
	for n, w := range want {
		if got := rules[n-1]; got != w {
			t.Errorf("rule %d:\n got %+v\nwant %+v", n, got, w)
		}
	}
}

func TestParseTupleOldAndMalformed(t *testing.T) {
	// ufw before 0.31 wrote no direction field.
	r, ok := parseTuple(strings.Fields("allow tcp 22 0.0.0.0/0 any 0.0.0.0/0"))
	if !ok || r.Direction != "in" || r.Port != "22" {
		t.Fatalf("old format: %+v %v", r, ok)
	}
	for _, bad := range []string{
		"",
		"allow tcp 22",
		"accept tcp 22 0.0.0.0/0 any 0.0.0.0/0 in",
		"allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 sideways",
		"allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 a b c d",
	} {
		if _, ok := parseTuple(strings.Fields(bad)); ok {
			t.Errorf("accepted %q", bad)
		}
	}
	// A comment that is not hex is dropped, not fatal.
	r, ok = parseTuple(strings.Fields("allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in comment=zz"))
	if !ok || r.Comment != "" {
		t.Fatalf("bad comment: %+v %v", r, ok)
	}
	// Route rule with only an outgoing interface.
	r, ok = parseTuple(strings.Fields("route:deny any any 0.0.0.0/0 any 0.0.0.0/0 out_wg0"))
	if !ok || r.Direction != "fwd" || r.InterfaceOut != "wg0" || r.Interface != "" {
		t.Fatalf("route out: %+v %v", r, ok)
	}
}

func TestParseUFWStatusAndConfig(t *testing.T) {
	if got := ParseUFWStatus(readFixture(t, "ufw-status-active.txt")); got != "active" {
		t.Fatalf("active: %q", got)
	}
	if got := ParseUFWStatus(readFixture(t, "ufw-status-inactive.txt")); got != "inactive" {
		t.Fatalf("inactive: %q", got)
	}
	if got := ParseUFWStatus([]byte("ERROR: problem running iptables\n")); got != "unknown" {
		t.Fatalf("error: %q", got)
	}
	in, out, routed := ParseUFWDefaults(readFixture(t, "default-ufw"))
	if in != "deny" || out != "allow" || routed != "deny" {
		t.Fatalf("defaults %s %s %s", in, out, routed)
	}
	if got := ParseUFWLogging(readFixture(t, "ufw.conf")); got != "medium" {
		t.Fatalf("logging %q", got)
	}
	if got := ParseUFWLogging([]byte("LOGLEVEL=bogus\n")); got != "" {
		t.Fatalf("bogus logging %q", got)
	}
}

func TestForeignDropChain(t *testing.T) {
	// ufw's own drop policy (iptables-nft) and fail2ban's table do not count.
	if got := ForeignDropChain(readFixture(t, "nft-ufw-active.json")); got != "" {
		t.Fatalf("ufw ruleset flagged as foreign: %q", got)
	}
	// ufw disabled, plus a hand-written inet filter table that drops.
	if got := ForeignDropChain(readFixture(t, "nft-own-ruleset.json")); got != "inet filter" {
		t.Fatalf("own ruleset: %q", got)
	}
	if got := ForeignDropChain([]byte("not json")); got != "" {
		t.Fatalf("garbage: %q", got)
	}
}

func TestReadRollbacks(t *testing.T) {
	dir := t.TempDir()
	write := func(id, name, content string) {
		if err := os.MkdirAll(filepath.Join(dir, id), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, id, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("0123456789abcdef", "due", "1797000300\n")
	write("0123456789abcdef", "what", "ufw enable, rollback in 5 min\n")
	write("fedcba9876543210", "due", "1797000000\n")
	write("not-a-rollback", "due", "1\n")
	write("aaaaaaaaaaaaaaaa", "due", "soon\n")
	write("bbbbbbbbbbbbbbbb", "what", "no due file\n")

	got := readRollbacks(dir)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if got[0].ID != "fedcba9876543210" || got[1].ID != "0123456789abcdef" {
		t.Fatalf("order %+v", got)
	}
	if !got[1].DueAt.Equal(time.Unix(1797000300, 0)) || got[1].What != "ufw enable, rollback in 5 min" {
		t.Fatalf("fields %+v", got[1])
	}
	if readRollbacks(filepath.Join(dir, "missing")) != nil {
		t.Fatal("missing dir should be nil")
	}
}

func TestCollectFirewallFromFiles(t *testing.T) {
	// No ufw binary on the test host (the golang image): only rollbacks and
	// the other-firewall probe run, and nothing fails.
	if have("ufw") {
		t.Skip("ufw installed on the test host")
	}
	old := rollbackDir
	rollbackDir = t.TempDir()
	defer func() { rollbackDir = old }()
	fw := collectFirewall(t.Context())
	if fw.UFWInstalled || fw.Status != "" || fw.Error != "" {
		t.Fatalf("%+v", fw)
	}
}
