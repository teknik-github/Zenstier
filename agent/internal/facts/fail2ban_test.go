package facts

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/zenstier/agent/internal/protocol"
)

func TestParseFail2banReport(t *testing.T) {
	r, err := ParseFail2banReport(readFixture(t, "fail2ban-query.json"))
	if err != nil {
		t.Fatal(err)
	}
	f2b := &protocol.Fail2ban{}
	fillFromReport(f2b, r)
	if !f2b.Running || f2b.Version != "1.0.2" || len(f2b.Jails) != 2 {
		t.Fatalf("%+v", f2b)
	}
	sshd := f2b.Jails[1]
	want := protocol.Fail2banJail{
		Name: "sshd", MaxRetry: 3, FindTime: 900, BanTime: 7200,
		IgnoreIP:        []string{"127.0.0.0/8", "203.0.113.0/24", "::1"},
		CurrentlyBanned: 1, TotalBanned: 2, Banned: []string{"203.0.113.7"},
	}
	if !reflect.DeepEqual(sshd, want) {
		t.Fatalf("sshd\n got %+v\nwant %+v", sshd, want)
	}
	if f2b.Jails[0].Banned[0] != "2001:db8::bad" {
		t.Fatalf("recidive %+v", f2b.Jails[0])
	}

	stopped, err := ParseFail2banReport([]byte(`{"running": false}` + "\n"))
	if err != nil || stopped.Running == nil || *stopped.Running {
		t.Fatalf("stopped: %+v %v", stopped, err)
	}
	failed, _ := ParseFail2banReport([]byte(`{"error": "cannot load the fail2ban client library: No module named fail2ban"}`))
	if failed.Error == "" {
		t.Fatal("error not decoded")
	}
	if _, err := ParseFail2banReport([]byte("Traceback (most recent call last):")); err == nil {
		t.Fatal("a traceback must not parse")
	}
}

func TestBannedListIsCapped(t *testing.T) {
	j := protocol.Fail2banJail{CurrentlyBanned: 2000}
	for i := 0; i < 2000; i++ {
		j.Banned = append(j.Banned, "203.0.113.1")
	}
	capJail(&j)
	if len(j.Banned) != maxBannedPerJail || !j.BannedTruncated {
		t.Fatalf("%d %v", len(j.Banned), j.BannedTruncated)
	}
}

func TestParseFail2banText(t *testing.T) {
	if got := ParseFail2banStatus(readFixture(t, "fail2ban-status.txt")); !reflect.DeepEqual(got, []string{"recidive", "sshd"}) {
		t.Fatalf("jails %v", got)
	}
	var j protocol.Fail2banJail
	ParseFail2banJailStatus(readFixture(t, "fail2ban-status-sshd.txt"), &j)
	if j.CurrentlyBanned != 1 || j.TotalBanned != 2 || !reflect.DeepEqual(j.Banned, []string{"203.0.113.7"}) {
		t.Fatalf("%+v", j)
	}
	// An empty banned list.
	var empty protocol.Fail2banJail
	ParseFail2banJailStatus([]byte("   |- Currently banned:\t0\n   `- Banned IP list:\t\n"), &empty)
	if len(empty.Banned) != 0 || empty.CurrentlyBanned != 0 {
		t.Fatalf("%+v", empty)
	}
}

func TestAvailableJailsFromRealConfig(t *testing.T) {
	jails := availableJails(filepath.Join("testdata", "fail2ban"))
	// Ubuntu 24.04's jail.conf defines 91 jails besides DEFAULT and INCLUDES;
	// the drop-ins add none that are new.
	if len(jails) != 91 {
		t.Fatalf("got %d jails", len(jails))
	}
	for _, name := range []string{"sshd", "recidive", "nginx-http-auth", "3proxy"} {
		found := false
		for _, j := range jails {
			found = found || j == name
		}
		if !found {
			t.Errorf("missing %s", name)
		}
	}
	for _, j := range jails {
		if j == "DEFAULT" || j == "INCLUDES" || strings.ContainsAny(j, " []") {
			t.Errorf("bad jail name %q", j)
		}
	}
	if got := fail2banSocket(filepath.Join("testdata", "fail2ban")); got != "/var/run/fail2ban/fail2ban.sock" {
		t.Fatalf("socket %q", got)
	}
}

func TestParseManaged(t *testing.T) {
	raw := readFixture(t, filepath.Join("fail2ban", "jail.d", "zenstier.local"))
	m := ParseManaged(raw)
	sum := sha256.Sum256(raw)
	if m.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("hash")
	}
	if !reflect.DeepEqual(m.IgnoreIP, []string{"127.0.0.1/8", "::1", "203.0.113.0/24"}) {
		t.Fatalf("ignoreip %v", m.IgnoreIP)
	}
	want := []protocol.Fail2banManagedJail{
		{Name: "recidive", Enabled: true, MaxRetry: 3, FindTime: 86400, BanTime: 604800},
		{Name: "sshd", Enabled: true, MaxRetry: 3, FindTime: 900, BanTime: 7200},
	}
	if !reflect.DeepEqual(m.Jails, want) {
		t.Fatalf("jails %+v", m.Jails)
	}

	// Hand edits: a continuation line, a "10m" time, a missing key.
	edited := ParseManaged([]byte("[DEFAULT]\nignoreip = 127.0.0.1/8 ::1,\n    198.51.100.0/24\n[sshd]\nenabled = no\nbantime = 10m\n"))
	if !reflect.DeepEqual(edited.IgnoreIP, []string{"127.0.0.1/8", "::1", "198.51.100.0/24"}) {
		t.Fatalf("continuation %v", edited.IgnoreIP)
	}
	j := edited.Jails[0]
	if j.Enabled || j.BanTime != -1 || j.MaxRetry != 0 {
		t.Fatalf("edited jail %+v", j)
	}
	// -1 is sent, so the server can refuse to rewrite over it.
	b, _ := json.Marshal(j)
	if !strings.Contains(string(b), `"bantime":-1`) {
		t.Fatalf("encoded %s", b)
	}
}

func TestShebangInterpreter(t *testing.T) {
	for line, want := range map[string]string{
		"#!/usr/bin/python3\n":           "/usr/bin/python3",
		"#!/usr/bin/python3 -s\n":        "/usr/bin/python3",
		"#!/usr/bin/env python3\n":       "python3",
		"#!/usr/bin/env -S python3 -s\n": "python3",
		"#!/bin/sh\n":                    "python3",
		"import sys\n":                   "python3",
		"":                               "python3",
	} {
		if got := ShebangInterpreter(line); got != want {
			t.Errorf("%q: got %q want %q", line, got, want)
		}
	}
}
