package facts

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zenstier/agent/internal/protocol"
)

// Keys generated with ssh-keygen; fingerprints are what `ssh-keygen -l`
// prints for them.
const (
	edBlob  = "AAAAC3NzaC1lZDI1NTE5AAAAIMYeisoFuPggqC5jhsUsJzCMATxJNCaSI+2tHgCivybp"
	edFP    = "SHA256:YgHAB/Sq1Je1OMugAB7jCuHzN8Bt46FQ/0PBr69KwMc"
	rsaBlob = "AAAAB3NzaC1yc2EAAAADAQABAAABAQCygeBioIM7MTKfJNApSYRFn/5E/qymq0VMmu3PCuGwnNajEG9UitRJOPiAT267u42HpesJGWok8AuYQ+H94u2XKIOD/QB+3CqY0i5pG8qNa4VldhHlijD4rIsVT8dxJAJm72StL2mF0NKWBrF4woiWMmM5nsJvghHSYXxRPb+9V9uACJnfbU4vam50IJ/eAVtMpxDKEGeI7GMlJCDMq/+LNx+atSxWJolRVmTIYT1mnk32nt2FrLhN8HzvPJkUYN4ZGbjLoWfUr1PO3piO1ds5J5z3pVdsIciGZXqVSYYQr82ZDjDnyPn8ACiUXav5UeZX4FHImPOXGWWayAWr/0VT"
	rsaFP   = "SHA256:GSkBVVIvLHu7zpHB2jdO+M0V/SWRboNIYUIgGM0KTTQ"
	ecBlob  = "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBAUws1JP+EMa1Qd3AMjN8qKzXy8WQ657MbLILlnoCu4vjT2BBoHysu/qrzLCqlRxAXyla1Gef88f3NR3tZFLVOo="
	ecFP    = "SHA256:s7E0R+6cuOkTfNYpwq/Sg3DwZPOPZbzKQdiess4VidE"
)

func TestParseAuthorizedKeysPlainOptionsAndGarbage(t *testing.T) {
	raw := strings.Join([]string{
		"# a comment",
		"",
		"ssh-ed25519 " + edBlob + " alice@laptop",
		`from="10.0.0.0/8,192.168.1.1",command="echo \"hi there\"",no-pty ssh-rsa ` + rsaBlob + " bob key with spaces",
		"   \tecdsa-sha2-nistp256 " + ecBlob + "\r",
		"ssh-ed25519 notbase64!!! x",
		// Blob of one type labelled as another: sshd rejects it.
		"ssh-rsa " + edBlob + " mislabelled",
		"unknown-type " + edBlob,
		`command="unterminated ssh-ed25519 ` + edBlob,
		"ssh-ed25519",
		"\x1b[31mssh-ed25519 " + edBlob,
		"ssh-ed25519 " + edBlob + " evil\x1b]0;title\x07comment",
		"restrict ssh-ed25519 " + edBlob,
	}, "\n")
	keys := ParseAuthorizedKeys([]byte(raw), "alice", "/home/alice/.ssh/authorized_keys")
	if len(keys) != 5 {
		t.Fatalf("got %d keys, want 5: %+v", len(keys), keys)
	}
	k := keys[0]
	if k.Type != "ssh-ed25519" || k.Fingerprint != edFP || k.Comment != "alice@laptop" || k.Line != 3 || k.Blob != edBlob || len(k.Options) != 0 {
		t.Errorf("plain key: %+v", k)
	}
	k = keys[1]
	if k.Type != "ssh-rsa" || k.Fingerprint != rsaFP || k.Comment != "bob key with spaces" {
		t.Errorf("rsa key: %+v", k)
	}
	wantOpts := []string{`from="10.0.0.0/8,192.168.1.1"`, `command="echo \"hi there\""`, "no-pty"}
	if !reflect.DeepEqual(k.Options, wantOpts) {
		t.Errorf("options = %q, want %q", k.Options, wantOpts)
	}
	if keys[2].Fingerprint != ecFP || keys[2].Comment != "" || keys[2].Line != 5 {
		t.Errorf("ecdsa key with CR and leading space: %+v", keys[2])
	}
	if c := keys[3].Comment; strings.ContainsAny(c, "\x1b\x07") || !strings.HasPrefix(c, "evil?]0;title?comment") {
		t.Errorf("control characters survived in the comment: %q", c)
	}
	if !reflect.DeepEqual(keys[4].Options, []string{"restrict"}) {
		t.Errorf("restrict: %+v", keys[4])
	}
	for _, k := range keys {
		if k.User != "alice" || k.File != "/home/alice/.ssh/authorized_keys" {
			t.Errorf("user/file not set: %+v", k)
		}
	}
}

func TestParseAuthorizedKeysHostile(t *testing.T) {
	// Huge, binary and pathological input must not panic and must yield
	// nothing that is not a real key.
	inputs := [][]byte{
		[]byte(strings.Repeat(`"`, 100_000)),
		[]byte(strings.Repeat("a,", 50_000) + " ssh-ed25519 " + edBlob),
		{0, 1, 2, 3, 0xff, 0xfe, '\n', 0},
		[]byte(`\"\"\" ssh-ed25519 ` + edBlob),
		[]byte("ssh-ed25519 " + strings.Repeat("A", maxBlobChars+4)),
		[]byte("ssh-ed25519 AAAA"),
	}
	for i, in := range inputs {
		keys := ParseAuthorizedKeys(in, "u", "/f")
		switch i {
		case 1:
			if len(keys) != 1 || len(keys[0].Options) != maxOptions {
				t.Errorf("input %d: %d keys, options %d", i, len(keys), len(keys[0].Options))
			}
		case 3:
			// \" outside quotes is skipped as an escaped quote, so the options
			// field ends at the space and the key parses.
			if len(keys) != 1 {
				t.Errorf("input %d: got %d keys", i, len(keys))
			}
		default:
			if len(keys) != 0 {
				t.Errorf("input %d: got %d keys", i, len(keys))
			}
		}
	}
	// Many keys in one file are capped.
	var b strings.Builder
	for i := 0; i < maxKeysPerFile+50; i++ {
		b.WriteString("ssh-ed25519 " + edBlob + "\n")
	}
	if n := len(ParseAuthorizedKeys([]byte(b.String()), "u", "/f")); n != maxKeysPerFile {
		t.Errorf("cap: got %d", n)
	}
}

func TestExpandAuthorizedKeysFile(t *testing.T) {
	cases := []struct {
		pattern string
		want    string
		ok      bool
	}{
		{".ssh/authorized_keys", "/home/bob/.ssh/authorized_keys", true},
		{"%h/.ssh/authorized_keys2", "/home/bob/.ssh/authorized_keys2", true},
		{"/etc/ssh/keys/%u", "/etc/ssh/keys/bob", true},
		{"/etc/ssh/keys/%U.pub", "/etc/ssh/keys/1001.pub", true},
		{"/k/100%%", "/k/100%", true},
		{"/k/%k", "", false},
		{"/k/%", "", false},
		{"none", "", false},
		{"%h/../../etc/shadow", "/etc/shadow", true},
	}
	for _, c := range cases {
		got, ok := ExpandAuthorizedKeysFile(c.pattern, "bob", "/home/bob", 1001)
		if got != c.want || ok != c.ok {
			t.Errorf("%q: got %q %v, want %q %v", c.pattern, got, ok, c.want, c.ok)
		}
	}
	if _, ok := ExpandAuthorizedKeysFile(".ssh/authorized_keys", "x", "", 1); ok {
		t.Error("relative pattern without a home directory must give no path")
	}
}

func TestParsePasswdShadowGroup(t *testing.T) {
	passwd := strings.Join([]string{
		"root:x:0:0:root:/root:/bin/bash",
		"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
		"alice:x:1000:1000:Alice,,,:/home/alice:/bin/bash",
		"bob:x:1001:1001::/home/bob:",
		"svc:x:999:999::/var/lib/svc:/bin/false",
		"broken:x:abc:1::/:/bin/sh",
		"short:x:5",
		"+nisuser::::::",
		"alice:x:2000:2000::/tmp:/bin/sh",
		"toor:x:0:0::/root:/bin/sh",
	}, "\n")
	users := ParsePasswd([]byte(passwd))
	names := []string{}
	for _, u := range users {
		names = append(names, u.Name)
	}
	if want := []string{"root", "daemon", "alice", "bob", "svc", "toor"}; !reflect.DeepEqual(names, want) {
		t.Fatalf("users = %v, want %v", names, want)
	}
	if !users[0].Login || users[1].Login || !users[3].Login || users[4].Login {
		t.Errorf("login flags wrong: %+v", users)
	}
	if users[2].UID != 1000 || users[2].Home != "/home/alice" || users[5].UID != 0 {
		t.Errorf("fields wrong: %+v", users)
	}

	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	today := now.Unix() / 86_400
	shadow := strings.Join([]string{
		"root:$6$abc$def:19000:0:99999:7:::",
		"daemon:*:19000:0:99999:7:::",
		"alice:!$6$abc$def:19000:0:99999:7::1:",
		"bob::19000:0:99999:7:::",
		"svc:!!:19000::::::",
		"toor:!:19000:0:99999:7::" + itoa(today+10) + ":",
		"garbage",
	}, "\n")
	sh := ParseShadow([]byte(shadow), now)
	want := map[string]shadowEntry{
		"root":   {Password: "set"},
		"daemon": {Password: "none"},
		"alice":  {Password: "locked", Expired: true},
		"bob":    {Password: "empty"},
		"svc":    {Password: "none"},
		"toor":   {Password: "none"},
	}
	for name, w := range want {
		if sh[name] != w {
			t.Errorf("%s: got %+v, want %+v", name, sh[name], w)
		}
	}
	if _, ok := sh["garbage"]; ok {
		t.Error("garbage line parsed")
	}

	groups := ParseGroup([]byte("sudo:x:27:alice, carol\nwheel:x:10:\nadm:x:4:syslog\nbad:x:zz:a\nops:x:1001:\n"))
	if len(groups) != 4 || !reflect.DeepEqual(groups[0].Members, []string{"alice", "carol"}) {
		t.Fatalf("groups: %+v", groups)
	}
	sudo := &protocol.SudoReport{Principals: []protocol.SudoPrincipal{{Kind: "group", Name: "ops"}, {Kind: "group", Name: "#4"}}}
	ag := accessGroups(groups, users, sudo)
	byName := map[string][]string{}
	for _, g := range ag {
		byName[g.Name] = g.Members
	}
	if _, ok := byName["adm"]; !ok {
		t.Error("group named by gid (%#4) not reported")
	}
	if !reflect.DeepEqual(byName["ops"], []string{"bob"}) {
		t.Errorf("primary-group member missing: %v", byName["ops"])
	}
	if !reflect.DeepEqual(byName["sudo"], []string{"alice", "carol"}) || byName["wheel"] != nil {
		t.Errorf("privileged groups: %v", byName)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestParseSudoers(t *testing.T) {
	files := map[string]string{
		"/etc/sudoers": `# /etc/sudoers
Defaults	env_reset
Defaults:%ops !authenticate
User_Alias ADMINS = alice, %admins, \
    BOB_ALIAS
User_Alias BOB_ALIAS = bob
Cmnd_Alias SVC = /bin/systemctl restart nginx
root	ALL=(ALL:ALL) ALL
%sudo   ALL=(ALL:ALL) ALL   # members of sudo
ADMINS ALL = (root) NOPASSWD: ALL
deploy, !mallory ALL = (www-data) SVC
#1005 ALL=(ALL) /usr/bin/id
+netops ALL=ALL
%:Domain\ Admins ALL=(ALL) ALL
@includedir /etc/sudoers.d
#include sudoers.local
`,
		"/etc/sudoers.d/10-ci":   "ci ALL=(ALL) NOPASSWD: /usr/bin/apt-get update, /usr/bin/apt-get upgrade\n",
		"/etc/sudoers.d/20-all":  "ALL ALL=(ALL) NOPASSWD: /usr/bin/uptime\n",
		"/etc/sudoers.d/old.bak": "evil ALL=(ALL) ALL\n",
		"/etc/sudoers.d/tmp~":    "evil2 ALL=(ALL) ALL\n",
		"/etc/sudoers.d/loop":    "@include /etc/sudoers\n",
		"/etc/sudoers.local":     "carol ALL=(ALL) SETENV: NOPASSWD: ALL\n",
	}
	read := func(p string) ([]byte, error) {
		if c, ok := files[p]; ok {
			return []byte(c), nil
		}
		return nil, os.ErrNotExist
	}
	list := func(dir string) ([]string, error) {
		var out []string
		for p := range files {
			if filepath.Dir(p) == dir {
				out = append(out, filepath.Base(p))
			}
		}
		return out, nil
	}
	rep, errs := ParseSudoers("/etc/sudoers", read, list)
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	wantFiles := []string{"/etc/sudoers", "/etc/sudoers.d/10-ci", "/etc/sudoers.d/20-all", "/etc/sudoers.d/loop", "/etc/sudoers.local"}
	if !reflect.DeepEqual(rep.Files, wantFiles) {
		t.Errorf("files = %v, want %v", rep.Files, wantFiles)
	}
	got := map[string]protocol.SudoPrincipal{}
	for _, p := range rep.Principals {
		got[p.Kind+":"+p.Name] = p
	}
	want := map[string]protocol.SudoPrincipal{
		"user:root":                   {Kind: "user", Name: "root", AllCommands: true},
		"group:sudo":                  {Kind: "group", Name: "sudo", AllCommands: true},
		"user:alice":                  {Kind: "user", Name: "alice", AllCommands: true, NoPasswd: true},
		"group:admins":                {Kind: "group", Name: "admins", AllCommands: true, NoPasswd: true},
		"user:bob":                    {Kind: "user", Name: "bob", AllCommands: true, NoPasswd: true},
		"user:deploy":                 {Kind: "user", Name: "deploy"},
		"uid:1005":                    {Kind: "uid", Name: "1005"},
		"netgroup:netops":             {Kind: "netgroup", Name: "netops", AllCommands: true},
		"nonunix_group:Domain Admins": {Kind: "nonunix_group", Name: "Domain Admins", AllCommands: true},
		"user:ci":                     {Kind: "user", Name: "ci", NoPasswd: true},
		"all:ALL":                     {Kind: "all", Name: "ALL", NoPasswd: true},
		"user:carol":                  {Kind: "user", Name: "carol", AllCommands: true, NoPasswd: true},
	}
	if !reflect.DeepEqual(got, want) {
		for k, w := range want {
			if got[k] != w {
				t.Errorf("%s: got %+v, want %+v", k, got[k], w)
			}
		}
		for k := range got {
			if _, ok := want[k]; !ok {
				t.Errorf("unexpected principal %s", k)
			}
		}
	}
	kinds := map[string]int{}
	for _, r := range rep.Rules {
		kinds[r.Kind]++
		if strings.Contains(r.Text, "#") && !strings.HasPrefix(r.Text, "#1005") {
			t.Errorf("comment kept in rule: %q", r.Text)
		}
	}
	if kinds["defaults"] != 2 || kinds["alias"] != 3 {
		t.Errorf("rule kinds: %v", kinds)
	}
	// The continuation line is joined and keeps the first line's number.
	for _, r := range rep.Rules {
		if strings.HasPrefix(r.Text, "User_Alias ADMINS") && (r.Line != 4 || !strings.Contains(r.Text, "BOB_ALIAS")) {
			t.Errorf("continuation: %+v", r)
		}
	}
}

func TestParseSudoersMissingIncludeAndCaps(t *testing.T) {
	var b strings.Builder
	b.WriteString("@include /etc/missing\n")
	for i := 0; i < maxSudoRules+20; i++ {
		b.WriteString("u ALL=(ALL) /bin/true\n")
	}
	read := func(p string) ([]byte, error) {
		if p == "/etc/sudoers" {
			return []byte(b.String()), nil
		}
		return nil, &os.PathError{Op: "open", Path: p, Err: syscall.EACCES}
	}
	rep, errs := ParseSudoers("/etc/sudoers", read, func(string) ([]string, error) { return nil, nil })
	if len(errs) != 1 || !strings.Contains(errs[0], "/etc/missing") {
		t.Errorf("errors: %v", errs)
	}
	if len(rep.Rules) != maxSudoRules || !rep.RulesTruncated || len(rep.Principals) != 1 {
		t.Errorf("caps: %d rules, truncated %v, %d principals", len(rep.Rules), rep.RulesTruncated, len(rep.Principals))
	}
}

func TestSSHD(t *testing.T) {
	out := []byte(`port 22
port 2222
permitrootlogin without-password
pubkeyauthentication yes
passwordauthentication no
kbdinteractiveauthentication no
permitemptypasswords no
authorizedkeysfile .ssh/authorized_keys /etc/ssh/keys/%u
authorizedkeyscommand none
allowusers alice bob@10.0.0.*
usepam yes
`)
	rep := ParseSSHDT(out)
	if rep == nil || rep.Source != "sshd -T" || rep.PermitRootLogin != "without-password" || rep.PasswordAuthentication != "no" ||
		!reflect.DeepEqual(rep.Ports, []int{22, 2222}) || !reflect.DeepEqual(rep.AuthorizedKeysFile, []string{".ssh/authorized_keys", "/etc/ssh/keys/%u"}) ||
		rep.AuthorizedKeysCommand != "" || !reflect.DeepEqual(rep.AllowUsers, []string{"alice", "bob@10.0.0.*"}) {
		t.Errorf("sshd -T: %+v", rep)
	}
	if ParseSSHDT([]byte("garbage\n")) != nil {
		t.Error("unrecognised output must give nil")
	}

	dir := t.TempDir()
	old := sshdConfigFile
	sshdConfigFile = filepath.Join(dir, "sshd_config")
	defer func() { sshdConfigFile = old }()
	if err := os.MkdirAll(filepath.Join(dir, "sshd_config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("sshd_config", `# comment
Include sshd_config.d/*.conf
PasswordAuthentication yes
Port 2200
PermitRootLogin=yes
Match User backup
  PasswordAuthentication no
  PermitRootLogin no
`)
	write("sshd_config.d/50-cloud.conf", "PasswordAuthentication no\nAuthorizedKeysFile none\n")
	rep, err := ParseSSHDConfig(sshdConfigFile, readBounded, filepath.Glob)
	if err != nil {
		t.Fatal(err)
	}
	// The include comes first, so its value wins; Match does not apply.
	if rep.PasswordAuthentication != "no" || rep.PermitRootLogin != "yes" || !reflect.DeepEqual(rep.Ports, []int{2200}) ||
		rep.PubkeyAuthentication != "yes" || !reflect.DeepEqual(rep.AuthorizedKeysFile, []string{"none"}) || rep.Source != "config" {
		t.Errorf("config: %+v", rep)
	}
	if _, ok := ExpandAuthorizedKeysFile(rep.AuthorizedKeysFile[0], "u", "/home/u", 1); ok {
		t.Error("AuthorizedKeysFile none must give no path")
	}
}

func TestReadBoundedRefusesSymlinksAndFifos(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "secret")
	if err := os.WriteFile(target, []byte("ssh-ed25519 "+edBlob+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "authorized_keys")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readBounded(link); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("symlink read: %v", err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := readBounded(fifo); done <- err }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("fifo read: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("reading a FIFO blocked")
	}
	if raw, err := readBounded(target); err != nil || len(raw) == 0 {
		t.Errorf("regular file: %v", err)
	}
}

func TestCollectHostAccessFromFixtures(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "home", "alice")
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	unreadable := filepath.Join(dir, "home", "bob")
	if err := os.MkdirAll(filepath.Join(unreadable, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(p, content string, mode os.FileMode) {
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(home, ".ssh", "authorized_keys"), "ssh-ed25519 "+edBlob+" alice@laptop\n", 0o600)
	// A directory where the keys file should be: unreadable as a file.
	if err := os.MkdirAll(filepath.Join(unreadable, ".ssh", "authorized_keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(dir, "passwd"), "root:x:0:0::/nonexistent:/bin/sh\nalice:x:1000:1000::"+home+":/bin/bash\nbob:x:1001:1001::"+unreadable+":/bin/bash\n", 0o644)
	write(filepath.Join(dir, "group"), "sudo:x:27:alice\n", 0o644)
	write(filepath.Join(dir, "sudoers"), "%sudo ALL=(ALL) ALL\n", 0o440)

	restore := setPaths(map[*string]string{
		&passwdFile:     filepath.Join(dir, "passwd"),
		&shadowFile:     filepath.Join(dir, "shadow-missing"),
		&groupFile:      filepath.Join(dir, "group"),
		&sudoersFile:    filepath.Join(dir, "sudoers"),
		&sshdConfigFile: filepath.Join(dir, "sshd_config-missing"),
	})
	defer restore()
	oldBins := sshdBinaries
	sshdBinaries = nil
	defer func() { sshdBinaries = oldBins }()

	ha := collectHostAccess(t.Context())
	if ha.UsersTotal != 3 || ha.ShadowReadable || ha.Errors["shadow"] == "" {
		t.Errorf("users/shadow: %+v", ha)
	}
	if ha.SSHD == nil || ha.SSHD.Installed {
		t.Errorf("sshd should be reported as not installed: %+v", ha.SSHD)
	}
	if len(ha.Keys) != 1 || ha.Keys[0].User != "alice" || ha.Keys[0].Fingerprint != edFP {
		t.Errorf("keys: %+v", ha.Keys)
	}
	if ha.Users[2].KeysError == "" || ha.Users[1].KeysError != "" {
		t.Errorf("keys errors: alice %q, bob %q", ha.Users[1].KeysError, ha.Users[2].KeysError)
	}
	if !reflect.DeepEqual(ha.Users[1].Groups, []string{"sudo"}) {
		t.Errorf("alice groups: %v", ha.Users[1].Groups)
	}
	if ha.Sudo == nil || len(ha.Sudo.Principals) != 1 {
		t.Errorf("sudo: %+v", ha.Sudo)
	}
}

func setPaths(m map[*string]string) func() {
	old := map[*string]string{}
	for p, v := range m {
		old[p] = *p
		*p = v
	}
	return func() {
		for p, v := range old {
			*p = v
		}
	}
}

func TestFitHostAccess(t *testing.T) {
	ha := &protocol.HostAccess{Sudo: &protocol.SudoReport{}}
	for i := 0; i < 300; i++ {
		ha.Users = append(ha.Users, protocol.LocalUser{Name: "sys" + itoa(int64(i)), UID: 100 + i, Shell: "/usr/sbin/nologin"})
		ha.Sudo.Rules = append(ha.Sudo.Rules, protocol.SudoRule{File: "/etc/sudoers", Kind: "spec", Text: strings.Repeat("x", 200)})
	}
	ha.Users = append(ha.Users, protocol.LocalUser{Name: "root", UID: 0, Login: true})
	for i := 0; i < 100; i++ {
		ha.Keys = append(ha.Keys, protocol.AuthorizedKey{User: "root", Type: "ssh-rsa", Blob: rsaBlob, Fingerprint: rsaFP})
	}
	FitHostAccess(ha, 30_000)
	b, _ := json.Marshal(ha)
	if len(b) > 30_000 {
		t.Fatalf("still %d bytes", len(b))
	}
	if !ha.Sudo.RulesTruncated || !ha.UsersTruncated || !ha.KeysTruncated {
		t.Errorf("flags: rules %v users %v keys %v", ha.Sudo.RulesTruncated, ha.UsersTruncated, ha.KeysTruncated)
	}
	if len(ha.Users) != 1 || ha.Users[0].Name != "root" {
		t.Errorf("root must be kept over system accounts: %d users", len(ha.Users))
	}
}
