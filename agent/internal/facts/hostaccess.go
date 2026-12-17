package facts

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/zenstier/agent/internal/protocol"
)

// Host access: local accounts, privileged groups, SSH authorized keys, sudo
// rules and sshd settings. Everything is read from files except the sshd
// settings, which come from `sshd -T` when it works.
//
// Most of what is parsed here can be written by an unprivileged user (their
// own authorized_keys) or comes from files a careless admin can mangle, so
// every parser is bounded and skips what it does not understand. Files are
// opened without following a final symlink and only when they are regular
// files, so a user cannot point the agent at a FIFO or a device.

// Paths are variables so tests can point them at fixtures.
var (
	passwdFile     = "/etc/passwd"
	shadowFile     = "/etc/shadow"
	groupFile      = "/etc/group"
	sudoersFile    = "/etc/sudoers"
	sshdConfigFile = "/etc/ssh/sshd_config"
	sshdBinaries   = []string{"/usr/sbin/sshd", "/usr/local/sbin/sshd", "/sbin/sshd"}
)

const (
	// hostAccessMaxBytes is the share of the facts message host access may
	// take; the rest of the inventory is trimmed by Fit before this is.
	hostAccessMaxBytes = 64_000
	maxUsers           = 2_000
	maxKeysPerFile     = 200
	maxKeys            = 1_000
	maxSudoRules       = 300
	maxSudoRuleChars   = 512
	maxSudoIncludes    = 64
	maxSudoDepth       = 8
	maxFileBytes       = 1 << 20
	maxCommentChars    = 256
	maxOptions         = 20
	maxOptionChars     = 256
	maxBlobChars       = 16_384
)

// privilegedGroupNames are reported even when no sudoers rule names them:
// they grant sudo by distribution default, or root-equivalent tools (wheel
// for su on many systems).
var privilegedGroupNames = []string{"sudo", "wheel", "admin"}

func collectHostAccess(ctx context.Context) *protocol.HostAccess {
	ha := &protocol.HostAccess{}
	errs := map[string]string{}

	users, err := readPasswd()
	if err != nil {
		errs["passwd"] = err.Error()
	}
	ha.UsersTotal = len(users)

	if raw, err := readBounded(shadowFile); err == nil {
		ha.ShadowReadable = true
		shadow := ParseShadow(raw, time.Now())
		for i := range users {
			if e, ok := shadow[users[i].Name]; ok {
				users[i].Password = e.Password
				users[i].Expired = e.Expired
			}
		}
	} else {
		errs["shadow"] = err.Error()
	}

	var groups []groupEntry
	if raw, err := readBounded(groupFile); err == nil {
		groups = ParseGroup(raw)
	} else {
		errs["group"] = err.Error()
	}

	if _, err := os.Lstat(sudoersFile); err == nil {
		sudo, serrs := ParseSudoers(sudoersFile, readBounded, listSudoersDir)
		ha.Sudo = sudo
		if len(serrs) > 0 {
			errs["sudoers"] = clip(strings.Join(serrs, "; "), 1024)
		}
	} else if !os.IsNotExist(err) {
		errs["sudoers"] = err.Error()
	}

	ha.SSHD = collectSSHD(ctx)
	if ha.SSHD != nil && ha.SSHD.Error != "" {
		errs["sshd"] = ha.SSHD.Error
	}

	ha.Groups = accessGroups(groups, users, ha.Sudo)
	member := map[string][]string{}
	for _, g := range ha.Groups {
		for _, m := range g.Members {
			member[m] = append(member[m], g.Name)
		}
	}
	for i := range users {
		users[i].Groups = member[users[i].Name]
	}

	patterns := defaultAuthorizedKeysFiles
	if ha.SSHD != nil && ha.SSHD.Installed && ha.SSHD.AuthorizedKeysFile != nil {
		patterns = ha.SSHD.AuthorizedKeysFile
	}
	for i := range users {
		u := &users[i]
		var keyErrs []string
		for _, p := range patterns {
			path, ok := ExpandAuthorizedKeysFile(p, u.Name, u.Home, u.UID)
			if !ok {
				continue
			}
			raw, err := readBounded(path)
			if err != nil {
				if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
					keyErrs = append(keyErrs, err.Error())
				}
				continue
			}
			for _, k := range ParseAuthorizedKeys(raw, u.Name, path) {
				if len(ha.Keys) >= maxKeys {
					ha.KeysTruncated = true
					break
				}
				ha.Keys = append(ha.Keys, k)
			}
		}
		if len(keyErrs) > 0 {
			u.KeysError = clip(strings.Join(keyErrs, "; "), 512)
		}
	}
	ha.Users = users
	if len(ha.Users) > maxUsers {
		ha.Users = ha.Users[:maxUsers]
		ha.UsersTruncated = true
	}

	if len(errs) > 0 {
		ha.Errors = errs
	}
	FitHostAccess(ha, hostAccessMaxBytes)
	return ha
}

// readBounded reads a regular file, refusing a symlink as the final
// component and anything that is not a regular file, and reads at most
// maxFileBytes. O_NONBLOCK keeps a FIFO from blocking the open.
func readBounded(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%s is a symlink; not read", path)
		}
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file; not read", path)
	}
	return io.ReadAll(io.LimitReader(f, maxFileBytes))
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// printable replaces control characters so a hostile comment cannot inject
// terminal escapes or fake lines into whatever displays it.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return '?'
		}
		return r
	}, s)
}

// ── passwd, shadow, group ────────────────────────────────────────────────────

func readPasswd() ([]protocol.LocalUser, error) {
	raw, err := readBounded(passwdFile)
	if err != nil {
		return nil, err
	}
	return ParsePasswd(raw), nil
}

var noLoginShells = map[string]bool{
	"/usr/sbin/nologin": true, "/sbin/nologin": true, "/bin/nologin": true, "/usr/bin/nologin": true,
	"/bin/false": true, "/usr/bin/false": true, "/bin/sync": true, "/sbin/shutdown": true,
	"/sbin/halt": true, "/usr/sbin/shutdown": true, "/usr/sbin/halt": true,
}

// ParsePasswd reads /etc/passwd. Lines that are not seven colon-separated
// fields with numeric ids are skipped, as are NIS "+"/"-" entries.
func ParsePasswd(raw []byte) []protocol.LocalUser {
	var users []protocol.LocalUser
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64*1024), 64*1024)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "+") || strings.HasPrefix(line, "-") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) != 7 || parts[0] == "" || seen[parts[0]] {
			continue
		}
		uid, err1 := strconv.Atoi(parts[2])
		gid, err2 := strconv.Atoi(parts[3])
		if err1 != nil || err2 != nil || uid < 0 || gid < 0 {
			continue
		}
		seen[parts[0]] = true
		shell := parts[6]
		users = append(users, protocol.LocalUser{
			Name:  clip(printable(parts[0]), 64),
			UID:   uid,
			GID:   gid,
			Home:  clip(printable(parts[5]), 256),
			Shell: clip(printable(shell), 256),
			// An empty shell means /bin/sh.
			Login: !noLoginShells[shell],
		})
	}
	return users
}

type shadowEntry struct {
	Password string
	Expired  bool
}

// ParseShadow reads /etc/shadow into each user's password state and whether
// the account has expired. The hashes themselves never leave this function.
func ParseShadow(raw []byte, now time.Time) map[string]shadowEntry {
	out := map[string]shadowEntry{}
	today := now.Unix() / 86_400
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64*1024), 64*1024)
	for sc.Scan() {
		parts := strings.Split(strings.TrimRight(sc.Text(), "\r"), ":")
		if len(parts) < 2 || parts[0] == "" {
			continue
		}
		e := shadowEntry{Password: passwordState(parts[1])}
		if len(parts) >= 8 && parts[7] != "" {
			if days, err := strconv.ParseInt(parts[7], 10, 64); err == nil && days >= 0 && today >= days {
				e.Expired = true
			}
		}
		out[parts[0]] = e
	}
	return out
}

func passwordState(pw string) string {
	switch {
	case pw == "":
		return "empty"
	case strings.HasPrefix(pw, "!"):
		rest := strings.TrimLeft(pw, "!")
		if rest == "" || rest == "*" {
			return "none"
		}
		return "locked"
	case strings.HasPrefix(pw, "*"):
		return "none"
	}
	return "set"
}

type groupEntry struct {
	Name    string
	GID     int
	Members []string
}

// ParseGroup reads /etc/group.
func ParseGroup(raw []byte) []groupEntry {
	var groups []groupEntry
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 256*1024), 256*1024)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "+") || strings.HasPrefix(line, "-") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) != 4 || parts[0] == "" {
			continue
		}
		gid, err := strconv.Atoi(parts[2])
		if err != nil || gid < 0 {
			continue
		}
		g := groupEntry{Name: parts[0], GID: gid}
		for _, m := range strings.Split(parts[3], ",") {
			if m = strings.TrimSpace(m); m != "" {
				g.Members = append(g.Members, m)
			}
		}
		groups = append(groups, g)
	}
	return groups
}

// accessGroups lists the privileged groups and the groups sudoers names,
// each with its members: those listed in /etc/group and those whose primary
// group it is.
func accessGroups(groups []groupEntry, users []protocol.LocalUser, sudo *protocol.SudoReport) []protocol.AccessGroup {
	wanted := map[string]bool{}
	for _, n := range privilegedGroupNames {
		wanted[n] = true
	}
	wantedGID := map[int]bool{}
	if sudo != nil {
		for _, p := range sudo.Principals {
			if p.Kind != "group" {
				continue
			}
			if gid, ok := strings.CutPrefix(p.Name, "#"); ok {
				if n, err := strconv.Atoi(gid); err == nil {
					wantedGID[n] = true
				}
				continue
			}
			wanted[p.Name] = true
		}
	}
	var out []protocol.AccessGroup
	for _, g := range groups {
		if !wanted[g.Name] && !wantedGID[g.GID] {
			continue
		}
		set := map[string]bool{}
		for _, m := range g.Members {
			set[m] = true
		}
		for _, u := range users {
			if u.GID == g.GID {
				set[u.Name] = true
			}
		}
		ag := protocol.AccessGroup{Name: g.Name, GID: g.GID}
		for m := range set {
			ag.Members = append(ag.Members, m)
		}
		sort.Strings(ag.Members)
		if len(ag.Members) > 500 {
			ag.Members = ag.Members[:500]
		}
		out = append(out, ag)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ── Authorized keys ──────────────────────────────────────────────────────────

// defaultAuthorizedKeysFiles is OpenSSH's default AuthorizedKeysFile.
var defaultAuthorizedKeysFiles = []string{".ssh/authorized_keys", ".ssh/authorized_keys2"}

// ExpandAuthorizedKeysFile turns one AuthorizedKeysFile pattern into a path
// for a user: %% is "%", %h the home directory, %u the user name and %U the
// uid; a relative result is taken from the home directory. Patterns with
// any other token, and "none", give no path.
func ExpandAuthorizedKeysFile(pattern, user, home string, uid int) (string, bool) {
	if pattern == "" || strings.EqualFold(pattern, "none") {
		return "", false
	}
	var b strings.Builder
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		if c != '%' {
			b.WriteByte(c)
			continue
		}
		if i+1 >= len(pattern) {
			return "", false
		}
		i++
		switch pattern[i] {
		case '%':
			b.WriteByte('%')
		case 'h':
			b.WriteString(home)
		case 'u':
			b.WriteString(user)
		case 'U':
			b.WriteString(strconv.Itoa(uid))
		default:
			return "", false
		}
	}
	path := b.String()
	if !strings.HasPrefix(path, "/") {
		if home == "" || !strings.HasPrefix(home, "/") {
			return "", false
		}
		path = strings.TrimRight(home, "/") + "/" + path
	}
	return filepath.Clean(path), true
}

// keyTypes are the key types sshd accepts in authorized_keys, including
// certificates and security keys.
var keyTypes = map[string]bool{
	"ssh-rsa":                                     true,
	"ssh-dss":                                     true,
	"ssh-ed25519":                                 true,
	"ecdsa-sha2-nistp256":                         true,
	"ecdsa-sha2-nistp384":                         true,
	"ecdsa-sha2-nistp521":                         true,
	"sk-ssh-ed25519@openssh.com":                  true,
	"sk-ecdsa-sha2-nistp256@openssh.com":          true,
	"ssh-rsa-cert-v01@openssh.com":                true,
	"ssh-dss-cert-v01@openssh.com":                true,
	"ssh-ed25519-cert-v01@openssh.com":            true,
	"ecdsa-sha2-nistp256-cert-v01@openssh.com":    true,
	"ecdsa-sha2-nistp384-cert-v01@openssh.com":    true,
	"ecdsa-sha2-nistp521-cert-v01@openssh.com":    true,
	"sk-ssh-ed25519-cert-v01@openssh.com":         true,
	"sk-ecdsa-sha2-nistp256-cert-v01@openssh.com": true,
}

// ParseAuthorizedKeys reads an authorized_keys file. Lines sshd would not
// accept as a key (bad type, blob that does not decode or names another
// type) are skipped: they grant nothing.
func ParseAuthorizedKeys(raw []byte, user, file string) []protocol.AuthorizedKey {
	var keys []protocol.AuthorizedKey
	lineNo := 0
	for _, line := range bytes.Split(raw, []byte{'\n'}) {
		lineNo++
		k, ok := ParseAuthorizedKeyLine(string(line))
		if !ok {
			continue
		}
		k.User, k.File, k.Line = user, file, lineNo
		keys = append(keys, k)
		if len(keys) >= maxKeysPerFile {
			break
		}
	}
	return keys
}

// ParseAuthorizedKeyLine parses one line the way sshd does: try a key at
// the start of the line; failing that, skip an options field (up to the
// first space or tab outside double quotes, where \" does not end a quoted
// string) and try again.
func ParseAuthorizedKeyLine(line string) (protocol.AuthorizedKey, bool) {
	line = strings.TrimRight(line, "\r")
	line = strings.TrimLeft(line, " \t")
	if line == "" || line[0] == '#' {
		return protocol.AuthorizedKey{}, false
	}
	if k, ok := parseKeyPart(line); ok {
		return k, true
	}
	end := skipOptions(line)
	if end >= len(line) {
		return protocol.AuthorizedKey{}, false
	}
	k, ok := parseKeyPart(strings.TrimLeft(line[end:], " \t"))
	if !ok {
		return protocol.AuthorizedKey{}, false
	}
	k.Options = splitOptions(line[:end])
	return k, true
}

// skipOptions returns the index just past the options field, mirroring
// sshkey_advance_past_options in OpenSSH.
func skipOptions(s string) int {
	quoted := false
	i := 0
	for ; i < len(s) && (quoted || (s[i] != ' ' && s[i] != '\t')); i++ {
		if s[i] == '\\' && i+1 < len(s) && s[i+1] == '"' {
			i++
		} else if s[i] == '"' {
			quoted = !quoted
		}
	}
	return i
}

// splitOptions splits the options field at commas outside double quotes.
func splitOptions(s string) []string {
	var out []string
	quoted := false
	start := 0
	add := func(o string) {
		if o == "" || len(out) >= maxOptions {
			return
		}
		out = append(out, clip(printable(o), maxOptionChars))
	}
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s) && s[i+1] == '"':
			i++
		case s[i] == '"':
			quoted = !quoted
		case s[i] == ',' && !quoted:
			add(s[start:i])
			start = i + 1
		}
	}
	add(s[start:])
	return out
}

// parseKeyPart parses "type base64 [comment]".
func parseKeyPart(s string) (protocol.AuthorizedKey, bool) {
	fields := fieldsST(s)
	if len(fields) < 2 || !keyTypes[fields[0]] || len(fields[1]) > maxBlobChars {
		return protocol.AuthorizedKey{}, false
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return protocol.AuthorizedKey{}, false
	}
	if name, ok := sshString(blob); !ok || name != fields[0] {
		return protocol.AuthorizedKey{}, false
	}
	sum := sha256.Sum256(blob)
	k := protocol.AuthorizedKey{
		Type:        fields[0],
		Blob:        fields[1],
		Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]),
	}
	// The comment is the rest of the line after the blob, as written.
	rest := strings.TrimLeft(s, " \t")
	rest = strings.TrimLeft(rest[len(fields[0]):], " \t")
	rest = strings.TrimSpace(rest[len(fields[1]):])
	k.Comment = clip(printable(rest), maxCommentChars)
	return k, true
}

// fieldsST splits at spaces and tabs only, as sshd's key parser does.
func fieldsST(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '\t' })
}

// sshString reads the first length-prefixed string of an SSH wire blob,
// which for a public key is its type name.
func sshString(b []byte) (string, bool) {
	if len(b) < 4 {
		return "", false
	}
	n := binary.BigEndian.Uint32(b)
	if n == 0 || n > 64 || int(n) > len(b)-4 {
		return "", false
	}
	return string(b[4 : 4+n]), true
}

// ── sudoers ──────────────────────────────────────────────────────────────────

func listSudoersDir(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names, nil
}

type sudoLine struct {
	file string
	line int
	text string
}

// ParseSudoers reads a sudoers file and everything it includes, and derives
// who is granted sudo. read and list are the file system (tests pass maps).
// It never evaluates host lists or runas restrictions: a principal named in
// any user specification is reported, which errs on the side of showing
// more access, not less.
func ParseSudoers(root string, read func(string) ([]byte, error), list func(string) ([]string, error)) (*protocol.SudoReport, []string) {
	rep := &protocol.SudoReport{}
	var errs []string
	var lines []sudoLine
	visited := map[string]bool{}

	var load func(path string, depth int)
	load = func(path string, depth int) {
		if depth > maxSudoDepth || len(rep.Files) >= maxSudoIncludes || visited[path] {
			return
		}
		visited[path] = true
		raw, err := read(path)
		if err != nil {
			errs = append(errs, err.Error())
			return
		}
		rep.Files = append(rep.Files, path)
		for _, l := range joinContinuations(raw) {
			text := stripSudoComment(l.text)
			if text == "" {
				continue
			}
			if inc, dir, ok := sudoInclude(text); ok {
				if !strings.HasPrefix(inc, "/") {
					inc = filepath.Join(filepath.Dir(path), inc)
				}
				if dir {
					names, err := list(inc)
					if err != nil {
						if !os.IsNotExist(err) {
							errs = append(errs, err.Error())
						}
						continue
					}
					sort.Strings(names)
					for _, n := range names {
						// sudo skips names ending in "~" or containing ".".
						if strings.HasSuffix(n, "~") || strings.Contains(n, ".") {
							continue
						}
						load(filepath.Join(inc, n), depth+1)
					}
				} else {
					load(inc, depth+1)
				}
				continue
			}
			lines = append(lines, sudoLine{file: path, line: l.line, text: text})
		}
	}
	load(root, 0)

	// Aliases first: sudo allows a User_Alias to be used before the line
	// that defines it.
	userAliases := map[string][]string{}
	for _, l := range lines {
		if kw, rest, ok := aliasLine(l.text); ok && kw == "User_Alias" {
			for _, def := range strings.Split(rest, ":") {
				name, members, ok := strings.Cut(def, "=")
				if !ok {
					continue
				}
				userAliases[strings.TrimSpace(name)] = splitList(members)
			}
		}
	}

	principals := map[string]*protocol.SudoPrincipal{}
	for _, l := range lines {
		kind := "spec"
		switch {
		case isDefaults(l.text):
			kind = "defaults"
		default:
			if _, _, ok := aliasLine(l.text); ok {
				kind = "alias"
			}
		}
		if len(rep.Rules) < maxSudoRules {
			rep.Rules = append(rep.Rules, protocol.SudoRule{
				File: l.file, Line: l.line, Kind: kind, Text: clip(printable(l.text), maxSudoRuleChars),
			})
		} else {
			rep.RulesTruncated = true
		}
		if kind != "spec" {
			continue
		}
		users, cmnds, ok := splitSpec(l.text)
		if !ok {
			continue
		}
		all := specAllCommands(cmnds)
		nopasswd := strings.Contains(cmnds, "NOPASSWD:")
		for _, p := range expandUsers(users, userAliases) {
			key := p.Kind + "\x00" + p.Name
			existing := principals[key]
			if existing == nil {
				cp := p
				principals[key] = &cp
				existing = &cp
			}
			existing.AllCommands = existing.AllCommands || all
			existing.NoPasswd = existing.NoPasswd || nopasswd
		}
	}
	for _, p := range principals {
		rep.Principals = append(rep.Principals, *p)
	}
	sort.Slice(rep.Principals, func(i, j int) bool {
		if rep.Principals[i].Kind != rep.Principals[j].Kind {
			return rep.Principals[i].Kind < rep.Principals[j].Kind
		}
		return rep.Principals[i].Name < rep.Principals[j].Name
	})
	if len(rep.Principals) > 500 {
		rep.Principals = rep.Principals[:500]
	}
	return rep, errs
}

// joinContinuations splits into lines and joins those ending in a backslash
// with the next, keeping the first line's number.
func joinContinuations(raw []byte) []sudoLine {
	var out []sudoLine
	var cur strings.Builder
	start := 0
	for i, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimRight(line, "\r")
		if cur.Len() == 0 {
			start = i + 1
		}
		if strings.HasSuffix(line, "\\") && !strings.HasSuffix(line, "\\\\") {
			cur.WriteString(strings.TrimSuffix(line, "\\"))
			cur.WriteByte(' ')
			continue
		}
		cur.WriteString(line)
		out = append(out, sudoLine{line: start, text: cur.String()})
		cur.Reset()
	}
	if cur.Len() > 0 {
		out = append(out, sudoLine{line: start, text: cur.String()})
	}
	return out
}

// stripSudoComment removes a comment. "#" starts one unless the line is an
// #include/#includedir directive, it is escaped or quoted, or it is followed
// by a digit (a numeric uid or gid such as #1000 or %#100).
func stripSudoComment(s string) string {
	t := strings.TrimSpace(s)
	if strings.HasPrefix(t, "#include ") || strings.HasPrefix(t, "#includedir ") ||
		strings.HasPrefix(t, "#include\t") || strings.HasPrefix(t, "#includedir\t") {
		return t
	}
	quoted := false
	for i := 0; i < len(t); i++ {
		switch c := t[i]; {
		case c == '\\':
			i++
		case c == '"':
			quoted = !quoted
		case c == '#' && !quoted:
			if i+1 < len(t) && t[i+1] >= '0' && t[i+1] <= '9' {
				continue
			}
			return strings.TrimSpace(t[:i])
		}
	}
	return t
}

// sudoInclude recognises @include, @includedir and their "#" forms.
func sudoInclude(s string) (path string, dir bool, ok bool) {
	for _, p := range []struct {
		prefix string
		dir    bool
	}{{"@includedir", true}, {"#includedir", true}, {"@include", false}, {"#include", false}} {
		rest, found := strings.CutPrefix(s, p.prefix)
		if !found || rest == "" || (rest[0] != ' ' && rest[0] != '\t') {
			continue
		}
		path = strings.TrimSpace(rest)
		path = strings.Trim(path, `"`)
		return path, p.dir, path != ""
	}
	return "", false, false
}

func isDefaults(s string) bool {
	if !strings.HasPrefix(s, "Defaults") {
		return false
	}
	rest := s[len("Defaults"):]
	return rest == "" || strings.ContainsRune(" \t:@>!", rune(rest[0]))
}

func aliasLine(s string) (keyword, rest string, ok bool) {
	for _, kw := range []string{"User_Alias", "Runas_Alias", "Host_Alias", "Cmnd_Alias", "Cmd_Alias"} {
		if r, found := strings.CutPrefix(s, kw); found && r != "" && (r[0] == ' ' || r[0] == '\t') {
			return kw, strings.TrimSpace(r), true
		}
	}
	return "", "", false
}

// splitSpec splits "users hosts = commands" into the user list and the
// command side.
func splitSpec(s string) (users []string, cmnds string, ok bool) {
	left, right, found := strings.Cut(s, "=")
	if !found {
		return nil, "", false
	}
	// An escaped space belongs to a name ("%:Domain\ Admins").
	left = strings.ReplaceAll(left, `\ `, "\x00")
	// Collapse spaces around commas so the user list is one field.
	var b strings.Builder
	parts := strings.Split(left, ",")
	for i, p := range parts {
		if i > 0 {
			b.WriteByte(',')
		}
		if i > 0 {
			p = strings.TrimLeft(p, " \t")
		}
		if i < len(parts)-1 {
			p = strings.TrimRight(p, " \t")
		}
		b.WriteString(p)
	}
	fields := strings.Fields(b.String())
	if len(fields) < 2 {
		return nil, "", false
	}
	users = splitList(strings.ReplaceAll(fields[0], "\x00", " "))
	return users, right, true
}

func splitList(s string) []string {
	var out []string
	for _, item := range strings.Split(s, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// specAllCommands reports whether a command side grants ALL commands: a
// bare ALL in a command list, after any runas list and tags.
func specAllCommands(cmnds string) bool {
	// Drop runas lists like (root) or (ALL : ALL).
	var b strings.Builder
	depth := 0
	for _, r := range cmnds {
		switch {
		case r == '(':
			depth++
		case r == ')':
			if depth > 0 {
				depth--
			}
		case depth == 0:
			b.WriteRune(r)
		}
	}
	for _, group := range strings.Split(b.String(), ",") {
		item := strings.TrimSpace(group)
		// Tags (NOPASSWD:, SETENV:, …) precede the command.
		for {
			i := strings.Index(item, ":")
			if i <= 0 || strings.ContainsAny(item[:i], " \t/") {
				break
			}
			item = strings.TrimSpace(item[i+1:])
		}
		if item == "ALL" {
			return true
		}
		// "host = cmd : host2 = ALL" puts the next host list after a colon.
		if j := strings.LastIndex(item, "="); j >= 0 && strings.TrimSpace(item[j+1:]) == "ALL" {
			return true
		}
	}
	return false
}

// expandUsers turns a user list into principals, expanding User_Alias
// names and dropping negated entries.
func expandUsers(items []string, aliases map[string][]string) []protocol.SudoPrincipal {
	var out []protocol.SudoPrincipal
	seen := map[string]bool{}
	var walk func(items []string, depth int)
	walk = func(items []string, depth int) {
		if depth > 8 {
			return
		}
		for _, item := range items {
			item = strings.TrimSpace(item)
			if item == "" || strings.HasPrefix(item, "!") {
				continue
			}
			if members, ok := aliases[item]; ok {
				if !seen["alias:"+item] {
					seen["alias:"+item] = true
					walk(members, depth+1)
				}
				continue
			}
			p := principalOf(item)
			if p.Name == "" && p.Kind != "all" {
				continue
			}
			out = append(out, p)
		}
	}
	walk(items, 0)
	return out
}

func principalOf(item string) protocol.SudoPrincipal {
	item = strings.Trim(item, `"`)
	item = strings.ReplaceAll(item, `\`, "")
	switch {
	case item == "ALL":
		return protocol.SudoPrincipal{Kind: "all", Name: "ALL"}
	case strings.HasPrefix(item, "%:"):
		return protocol.SudoPrincipal{Kind: "nonunix_group", Name: clip(printable(item[2:]), 64)}
	case strings.HasPrefix(item, "%"):
		return protocol.SudoPrincipal{Kind: "group", Name: clip(printable(item[1:]), 64)}
	case strings.HasPrefix(item, "+"):
		return protocol.SudoPrincipal{Kind: "netgroup", Name: clip(printable(item[1:]), 64)}
	case strings.HasPrefix(item, "#"):
		return protocol.SudoPrincipal{Kind: "uid", Name: clip(printable(item[1:]), 16)}
	}
	return protocol.SudoPrincipal{Kind: "user", Name: clip(printable(item), 64)}
}

// ── sshd ─────────────────────────────────────────────────────────────────────

// sshdDefaults are OpenSSH's defaults (8.x and later) for the settings
// reported, used when parsing the config files.
func sshdDefaults() *protocol.SSHDReport {
	return &protocol.SSHDReport{
		Installed:                    true,
		PermitRootLogin:              "prohibit-password",
		PasswordAuthentication:       "yes",
		PubkeyAuthentication:         "yes",
		KbdInteractiveAuthentication: "yes",
		PermitEmptyPasswords:         "no",
		AuthorizedKeysFile:           append([]string(nil), defaultAuthorizedKeysFiles...),
		Ports:                        []int{22},
	}
}

func collectSSHD(ctx context.Context) *protocol.SSHDReport {
	bin := ""
	for _, b := range sshdBinaries {
		if fileExists(b) {
			bin = b
			break
		}
	}
	_, cfgErr := os.Stat(sshdConfigFile)
	if bin == "" && cfgErr != nil {
		return &protocol.SSHDReport{Installed: false}
	}
	var tErr error
	if bin != "" {
		out, err := runFor(ctx, firewallStepTimeout, bin, "-T")
		if err == nil {
			if rep := ParseSSHDT(out); rep != nil {
				return rep
			}
			err = fmt.Errorf("unrecognised output")
		}
		tErr = err
	}
	rep, err := ParseSSHDConfig(sshdConfigFile, readBounded, filepath.Glob)
	if err != nil {
		msg := err.Error()
		if tErr != nil {
			msg = "sshd -T: " + tErr.Error() + "; " + msg
		}
		return &protocol.SSHDReport{Installed: true, Error: clip(msg, 1024)}
	}
	return rep
}

// ParseSSHDT reads `sshd -T`, which prints every setting as a lowercase
// "keyword value" line. Nil when the output has none of the keywords.
func ParseSSHDT(out []byte) *protocol.SSHDReport {
	rep := &protocol.SSHDReport{Installed: true, Source: "sshd -T"}
	found := false
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), " ")
		if !ok {
			continue
		}
		if applySSHD(rep, strings.ToLower(k), strings.TrimSpace(v)) {
			found = true
		}
	}
	if !found {
		return nil
	}
	return rep
}

// applySSHD sets one keyword. List keywords (port, allow/deny) accumulate,
// since sshd -T prints one "port" line per port; for the rest the caller
// passes only the occurrence that applies.
func applySSHD(rep *protocol.SSHDReport, k, v string) bool {
	lower := strings.ToLower(v)
	switch k {
	case "permitrootlogin":
		rep.PermitRootLogin = lower
	case "passwordauthentication":
		rep.PasswordAuthentication = lower
	case "pubkeyauthentication":
		rep.PubkeyAuthentication = lower
	case "kbdinteractiveauthentication", "challengeresponseauthentication":
		if rep.KbdInteractiveAuthentication == "" || k == "kbdinteractiveauthentication" {
			rep.KbdInteractiveAuthentication = lower
		}
	case "permitemptypasswords":
		rep.PermitEmptyPasswords = lower
	case "authorizedkeysfile":
		rep.AuthorizedKeysFile = capList(strings.Fields(v), 16)
	case "authorizedkeyscommand":
		if lower != "none" {
			rep.AuthorizedKeysCommand = clip(printable(v), 256)
		}
	case "port":
		for _, f := range strings.Fields(v) {
			if n, err := strconv.Atoi(f); err == nil && n > 0 && n < 65536 && len(rep.Ports) < 16 {
				rep.Ports = append(rep.Ports, n)
			}
		}
	case "allowusers":
		rep.AllowUsers = capList(append(rep.AllowUsers, strings.Fields(v)...), 64)
	case "allowgroups":
		rep.AllowGroups = capList(append(rep.AllowGroups, strings.Fields(v)...), 64)
	case "denyusers":
		rep.DenyUsers = capList(append(rep.DenyUsers, strings.Fields(v)...), 64)
	case "denygroups":
		rep.DenyGroups = capList(append(rep.DenyGroups, strings.Fields(v)...), 64)
	default:
		return false
	}
	return true
}

func capList(items []string, n int) []string {
	if len(items) > n {
		items = items[:n]
	}
	for i := range items {
		items[i] = clip(printable(items[i]), 256)
	}
	return items
}

// ParseSSHDConfig reads sshd_config and its Include files the way sshd
// does for a connection no Match block applies to: the first value of a
// keyword wins, a Match line ends what applies globally, and unset
// keywords take OpenSSH's defaults.
func ParseSSHDConfig(path string, read func(string) ([]byte, error), glob func(string) ([]string, error)) (*protocol.SSHDReport, error) {
	rep := sshdDefaults()
	rep.Source = "config"
	seen := map[string]bool{}
	files := 0
	var load func(p string, depth int) (bool, error)
	// load returns stop=true once a Match block starts.
	load = func(p string, depth int) (bool, error) {
		if depth > 8 || files > 64 {
			return false, nil
		}
		files++
		raw, err := read(p)
		if err != nil {
			return false, err
		}
		sc := bufio.NewScanner(bytes.NewReader(raw))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || line[0] == '#' {
				continue
			}
			k, v := splitSSHDLine(line)
			k = strings.ToLower(k)
			switch k {
			case "match":
				return true, nil
			case "include":
				for _, pat := range strings.Fields(v) {
					if !strings.HasPrefix(pat, "/") {
						pat = filepath.Join(filepath.Dir(sshdConfigFile), pat)
					}
					matches, _ := glob(pat)
					sort.Strings(matches)
					for _, m := range matches {
						stop, err := load(m, depth+1)
						if err != nil && depth == 0 {
							continue
						}
						if stop {
							return true, nil
						}
					}
				}
				continue
			}
			multi := k == "port" || k == "allowusers" || k == "allowgroups" || k == "denyusers" || k == "denygroups"
			if seen[k] && !multi {
				continue
			}
			if !seen[k] && (k == "port" || k == "authorizedkeysfile") {
				// The first occurrence replaces the default.
				if k == "port" {
					rep.Ports = nil
				}
			}
			seen[k] = true
			applySSHD(rep, k, v)
		}
		return false, nil
	}
	if _, err := load(path, 0); err != nil {
		return nil, err
	}
	return rep, nil
}

// splitSSHDLine splits "Keyword value" or "Keyword=value".
func splitSSHDLine(line string) (string, string) {
	i := strings.IndexAny(line, " \t=")
	if i < 0 {
		return line, ""
	}
	k := line[:i]
	v := strings.TrimLeft(line[i:], " \t")
	v = strings.TrimPrefix(v, "=")
	v = strings.TrimSpace(v)
	return k, strings.Trim(v, `"`)
}

// ── Size ─────────────────────────────────────────────────────────────────────

// FitHostAccess trims the report until it encodes in max bytes: sudo rule
// text first (principals are kept), then accounts that cannot log in and
// hold neither keys nor privileged groups, then keys, then other accounts.
func FitHostAccess(ha *protocol.HostAccess, max int) {
	size := func() int {
		b, _ := json.Marshal(ha)
		return len(b)
	}
	for size() > max {
		switch {
		case ha.Sudo != nil && len(ha.Sudo.Rules) > 0:
			ha.Sudo.Rules = ha.Sudo.Rules[:len(ha.Sudo.Rules)/2]
			ha.Sudo.RulesTruncated = true
		case dropQuietUsers(ha):
			ha.UsersTruncated = true
		case len(ha.Keys) > 0:
			ha.Keys = ha.Keys[:len(ha.Keys)/2]
			ha.KeysTruncated = true
		case len(ha.Users) > 0:
			ha.Users = ha.Users[:len(ha.Users)/2]
			ha.UsersTruncated = true
		default:
			return
		}
	}
}

// dropQuietUsers removes accounts that cannot log in and have no keys and
// no privileged group. Reports whether it removed any.
func dropQuietUsers(ha *protocol.HostAccess) bool {
	hasKeys := map[string]bool{}
	for _, k := range ha.Keys {
		hasKeys[k.User] = true
	}
	kept := ha.Users[:0]
	removed := false
	for _, u := range ha.Users {
		if !u.Login && u.UID != 0 && !hasKeys[u.Name] && len(u.Groups) == 0 {
			removed = true
			continue
		}
		kept = append(kept, u)
	}
	ha.Users = kept
	return removed
}
