// Package facts collects a read-only inventory of the host: installed
// packages, pending updates, whether a reboot is required, systemd services,
// listening sockets, the ufw firewall and fail2ban.
//
// Nothing here changes system state. The package-manager queries read the
// local cache only (`apt list` without `apt update`, `dnf -C`), so a
// collection never touches the network or refreshes repository metadata.
package facts

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zenstier/agent/internal/protocol"
)

// MaxBytes keeps the encoded facts under the broker's 256 KiB
// message_size_limit (262144 bytes), leaving over 20 KB for the rest of the
// result envelope, which is a few hundred bytes. The server scans the package
// list for known vulnerabilities, so the budget is as large as is safe: a
// typical Ubuntu host (1500 to 2500 packages, about 70 bytes each with source
// names) fits whole.
const MaxBytes = 240_000

const stepTimeout = 30 * time.Second

// Collect gathers everything it can. It never returns an error: a section
// that fails is recorded in Facts.Errors and the rest still report.
func Collect(ctx context.Context) *protocol.Facts {
	f := &protocol.Facts{Errors: map[string]string{}}

	if err := collectPackages(ctx, f); err != nil {
		f.Errors["packages"] = err.Error()
	}
	if err := collectUpdates(ctx, f); err != nil {
		f.Errors["updates"] = err.Error()
	}
	if err := collectServices(ctx, f); err != nil {
		f.Errors["services"] = err.Error()
	}
	if err := collectListeners(ctx, f); err != nil {
		f.Errors["listeners"] = err.Error()
	}
	f.RebootRequired = rebootRequired(ctx, f.PackageManager)
	// Each reports its own failures, so an absent or broken tool never costs
	// the rest of the inventory.
	f.Firewall = collectFirewall(ctx)
	f.Fail2ban = collectFail2ban(ctx)
	f.HostAccess = collectHostAccess(ctx)
	if len(f.Errors) == 0 {
		f.Errors = nil
	}

	f.CollectedAt = time.Now().UTC()
	Fit(f, MaxBytes)
	return f
}

// Fit trims sections, least actionable first, until the encoded facts fit in
// max bytes. Services go first: the package list feeds the server's
// vulnerability scan, which reports a cut list as a partial scan. Updates and
// listeners are kept longest because they are what an operator acts on.
func Fit(f *protocol.Facts, max int) {
	size := func() int {
		b, _ := json.Marshal(f)
		return len(b)
	}
	for size() > max {
		switch {
		case len(f.Services) > 0:
			// Halve rather than pop one at a time: re-encoding is O(n).
			f.Services = f.Services[:len(f.Services)/2]
		case len(f.Packages) > 0:
			f.Packages = f.Packages[:len(f.Packages)/2]
		case len(f.Updates) > 0:
			f.Updates = f.Updates[:len(f.Updates)/2]
		case len(f.Listeners) > 0:
			f.Listeners = f.Listeners[:len(f.Listeners)/2]
		default:
			return
		}
		f.Truncated = true
	}
}

// run executes a query with a timeout and a stable locale, so the output
// format does not depend on the host's language settings.
func run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return runFor(ctx, stepTimeout, name, args...)
}

// runFor is run with its own timeout.
func runFor(ctx context.Context, timeout time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		// Some tools signal "updates available" with a non-zero exit (dnf
		// check-update exits 100), so the caller decides what an exit means.
		if ee, ok := err.(*exec.ExitError); ok {
			return out, &exitError{code: ee.ExitCode(), stderr: strings.TrimSpace(stderr.String())}
		}
		return nil, err
	}
	return out, nil
}

type exitError struct {
	code   int
	stderr string
}

func (e *exitError) Error() string {
	if e.stderr != "" {
		return fmt.Sprintf("exit %d: %s", e.code, firstLine(e.stderr))
	}
	return fmt.Sprintf("exit %d", e.code)
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func have(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// ── Packages ─────────────────────────────────────────────────────────────────

func collectPackages(ctx context.Context, f *protocol.Facts) error {
	var (
		out []byte
		err error
	)
	switch {
	case have("dpkg-query"):
		f.PackageManager = "dpkg"
		out, err = run(ctx, "dpkg-query", "-W", "-f", "${db:Status-Abbrev}\t${Package}\t${Version}\t${source:Package}\t${source:Version}\n")
		if err != nil {
			return err
		}
		f.Packages = ParseDpkg(out)
	case have("rpm"):
		f.PackageManager = "rpm"
		out, err = run(ctx, "rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{EPOCH}\t%{SOURCERPM}\n")
		if err != nil {
			return err
		}
		f.Packages = ParseRpm(out)
	case have("apk"):
		f.PackageManager = "apk"
		// The installed database carries each package's origin (its source
		// package), which Alpine's advisories are keyed on.
		if db, dbErr := os.ReadFile(apkInstalledDB); dbErr == nil {
			f.Packages = ParseApkInstalled(db)
		}
		if len(f.Packages) == 0 {
			out, err = run(ctx, "apk", "info", "-v")
			if err != nil {
				return err
			}
			f.Packages = ParseApk(out)
		}
	default:
		return fmt.Errorf("no supported package manager (dpkg, rpm, apk)")
	}
	sort.Slice(f.Packages, func(i, j int) bool { return f.Packages[i].Name < f.Packages[j].Name })
	f.PackagesTotal = len(f.Packages)
	return nil
}

const apkInstalledDB = "/lib/apk/db/installed"

// ParseDpkg keeps only installed packages ("ii"); dpkg also lists packages
// that were removed but still have config files ("rc"). Lines may carry the
// source package and version as two more fields.
func ParseDpkg(out []byte) []protocol.Package {
	var pkgs []protocol.Package
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		parts := strings.Split(sc.Text(), "\t")
		if len(parts) < 3 || !strings.HasPrefix(strings.TrimSpace(parts[0]), "ii") {
			continue
		}
		p := protocol.Package{Name: parts[1], Version: parts[2]}
		if len(parts) >= 5 {
			p.Source = differs(parts[3], p.Name)
			p.SourceVersion = differs(parts[4], p.Version)
		}
		pkgs = append(pkgs, p)
	}
	return pkgs
}

// ParseRpm reads "name\tversion-release\tepoch\tsourcerpm" lines. Version
// stays without the epoch, as dnf shows it; SourceVersion carries the
// epoch-qualified form advisories compare against, when there is an epoch.
func ParseRpm(out []byte) []protocol.Package {
	var pkgs []protocol.Package
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		parts := strings.Split(sc.Text(), "\t")
		if len(parts) < 2 || parts[0] == "" {
			continue
		}
		p := protocol.Package{Name: parts[0], Version: parts[1]}
		if len(parts) >= 3 {
			if e := strings.TrimSpace(parts[2]); e != "" && e != "(none)" && e != "0" {
				p.SourceVersion = e + ":" + p.Version
			}
		}
		if len(parts) >= 4 {
			p.Source = differs(SourceRPMName(parts[3]), p.Name)
		}
		pkgs = append(pkgs, p)
	}
	return pkgs
}

// SourceRPMName extracts the name from a source RPM file name:
// "openssl-3.0.7-24.el9.src.rpm" is "openssl". Empty when there is none
// (gpg-pubkey reports "(none)").
func SourceRPMName(srpm string) string {
	s := strings.TrimSpace(srpm)
	if !strings.HasSuffix(s, ".rpm") {
		return ""
	}
	s = strings.TrimSuffix(s, ".rpm")
	if i := strings.LastIndexByte(s, '.'); i >= 0 {
		s = s[:i] // architecture: src or nosrc
	}
	// Drop release, then version.
	for n := 0; n < 2; n++ {
		i := strings.LastIndexByte(s, '-')
		if i <= 0 {
			return ""
		}
		s = s[:i]
	}
	return s
}

// ParseApkInstalled reads apk's installed database: blank-line separated
// records of "X:value" lines, where P is the name, V the version and o the
// origin (source) package.
func ParseApkInstalled(db []byte) []protocol.Package {
	var (
		pkgs []protocol.Package
		cur  protocol.Package
	)
	flush := func() {
		if cur.Name != "" && cur.Version != "" {
			cur.Source = differs(cur.Source, cur.Name)
			pkgs = append(pkgs, cur)
		}
		cur = protocol.Package{}
	}
	sc := bufio.NewScanner(bytes.NewReader(db))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			continue
		}
		switch line[0] {
		case 'P':
			cur.Name = line[2:]
		case 'V':
			cur.Version = line[2:]
		case 'o':
			cur.Source = line[2:]
		}
	}
	flush()
	return pkgs
}

// differs returns v unless it is empty or the same as base, so unchanged
// source fields cost nothing on the wire.
func differs(v, base string) string {
	v = strings.TrimSpace(v)
	if v == "" || v == base {
		return ""
	}
	return v
}

// ParseApk splits "name-1.2.3-r0" into name and version. The version starts
// at the first "-" followed by a digit, since package names may contain
// hyphens ("py3-requests-2.31.0-r1").
func ParseApk(out []byte) []protocol.Package {
	var pkgs []protocol.Package
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		name, version := splitApk(line)
		pkgs = append(pkgs, protocol.Package{Name: name, Version: version})
	}
	return pkgs
}

func splitApk(s string) (string, string) {
	for i := 0; i < len(s)-1; i++ {
		if s[i] == '-' && s[i+1] >= '0' && s[i+1] <= '9' {
			return s[:i], s[i+1:]
		}
	}
	return s, ""
}

// ── Updates ──────────────────────────────────────────────────────────────────

func collectUpdates(ctx context.Context, f *protocol.Facts) error {
	switch f.PackageManager {
	case "dpkg":
		if !have("apt") {
			return fmt.Errorf("apt not found")
		}
		out, err := run(ctx, "apt", "list", "--upgradable")
		if err != nil {
			return err
		}
		f.Updates = ParseAptUpgradable(out)
	case "rpm":
		tool := "dnf"
		if !have(tool) {
			tool = "yum"
		}
		if !have(tool) {
			return fmt.Errorf("dnf/yum not found")
		}
		// -C: cache only. Without it check-update refreshes metadata over the
		// network, which can take minutes and is not what "read the
		// inventory" should do.
		out, err := run(ctx, tool, "-q", "-C", "check-update")
		if ee, ok := err.(*exitError); ok && ee.code == 100 {
			err = nil // 100 means "updates are available"
		}
		if err != nil {
			return err
		}
		updates := ParseDnfCheckUpdate(out)
		if sec, err := run(ctx, tool, "-q", "-C", "updateinfo", "list", "--security"); err == nil {
			markSecurity(updates, ParseDnfSecurity(sec))
		}
		f.Updates = updates
	case "apk":
		out, err := run(ctx, "apk", "version", "-l", "<")
		if err != nil {
			return err
		}
		f.Updates = ParseApkVersion(out)
	default:
		return fmt.Errorf("no package manager detected")
	}
	sort.Slice(f.Updates, func(i, j int) bool {
		if f.Updates[i].Security != f.Updates[j].Security {
			return f.Updates[i].Security
		}
		return f.Updates[i].Name < f.Updates[j].Name
	})
	return nil
}

// ParseAptUpgradable reads `apt list --upgradable`:
//
//	openssl/jammy-security 3.0.2-0ubuntu1.15 amd64 [upgradable from: 3.0.2-0ubuntu1.14]
//
// A package counts as a security update when the suite it comes from is a
// "-security" pocket, which is how both Debian and Ubuntu publish them.
func ParseAptUpgradable(out []byte) []protocol.Update {
	var updates []protocol.Update
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		slash := strings.IndexByte(line, '/')
		if slash <= 0 || !strings.Contains(line, "[upgradable from:") {
			continue
		}
		name := line[:slash]
		fields := strings.Fields(line[slash+1:])
		if len(fields) < 2 {
			continue
		}
		u := protocol.Update{
			Name:      name,
			Available: fields[1],
			Security:  strings.Contains(fields[0], "-security"),
		}
		if i := strings.Index(line, "[upgradable from: "); i >= 0 {
			u.Current = strings.TrimSuffix(line[i+len("[upgradable from: "):], "]")
		}
		updates = append(updates, u)
	}
	return updates
}

// ParseDnfCheckUpdate reads `dnf check-update` rows of "name.arch version repo".
// The listing ends at "Obsoleting Packages", whose rows are not updates.
func ParseDnfCheckUpdate(out []byte) []protocol.Update {
	var updates []protocol.Update
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "Obsoleting") {
			break
		}
		fields := strings.Fields(line)
		if len(fields) != 3 || strings.HasPrefix(line, " ") {
			continue
		}
		name := fields[0]
		if dot := strings.LastIndexByte(name, '.'); dot > 0 {
			name = name[:dot]
		}
		updates = append(updates, protocol.Update{Name: name, Available: fields[1]})
	}
	return updates
}

// ParseDnfSecurity reads `dnf updateinfo list --security` rows of
// "ADVISORY SEVERITY/Sec. name-version-release.arch" into a set of names.
func ParseDnfSecurity(out []byte) map[string]bool {
	names := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		nevra := fields[len(fields)-1]
		if dot := strings.LastIndexByte(nevra, '.'); dot > 0 {
			nevra = nevra[:dot]
		}
		// Strip "-version-release" from the right.
		for i := 0; i < 2; i++ {
			if dash := strings.LastIndexByte(nevra, '-'); dash > 0 {
				nevra = nevra[:dash]
			}
		}
		names[nevra] = true
	}
	return names
}

func markSecurity(updates []protocol.Update, security map[string]bool) {
	for i := range updates {
		if security[updates[i].Name] {
			updates[i].Security = true
		}
	}
}

// ParseApkVersion reads `apk version -l '<'` rows of
// "name-current < available".
func ParseApkVersion(out []byte) []protocol.Update {
	var updates []protocol.Update
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 3 || fields[1] != "<" {
			continue
		}
		name, current := splitApk(fields[0])
		updates = append(updates, protocol.Update{Name: name, Current: current, Available: fields[2]})
	}
	return updates
}

// ── Reboot required ──────────────────────────────────────────────────────────

// Paths are variables so tests can point them at a temporary directory.
var (
	// Written by Debian/Ubuntu package hooks (kernel, libc, dbus, ...) and
	// removed at boot, since /var/run is a tmpfs.
	rebootRequiredFile = "/var/run/reboot-required"
	// update-notifier-common's hook that writes the file. Ubuntu installs it
	// by default, Debian does not; only where it exists does a missing file
	// mean "no reboot needed" rather than "nobody would have said".
	rebootNotifyHook = "/usr/share/update-notifier/notify-reboot-required"
)

// rebootRequired reports whether installed updates need a reboot to take
// effect. It returns nil when the host has no reliable way to tell, so the
// dashboard can show "unknown" instead of a false "no".
func rebootRequired(ctx context.Context, packageManager string) *bool {
	if fileExists(rebootRequiredFile) {
		return boolPtr(true)
	}
	switch packageManager {
	case "dpkg":
		if fileExists(rebootNotifyHook) {
			return boolPtr(false)
		}
		if have("needrestart") {
			// -b batch output, -k kernel check only, -r l never restart
			// anything: this must stay read-only.
			out, err := run(ctx, "needrestart", "-b", "-k", "-r", "l")
			if err != nil {
				return nil
			}
			return ParseNeedrestartKernel(out)
		}
	case "rpm":
		// needs-restarting ships with yum-utils / dnf-utils.
		if have("needs-restarting") {
			out, err := run(ctx, "needs-restarting", "-r")
			return InterpretNeedsRestarting(exitCode(err), out)
		}
		if have("zypper") {
			_, err := run(ctx, "zypper", "--non-interactive", "needs-rebooting")
			return InterpretZypperNeedsRebooting(exitCode(err))
		}
	}
	return nil
}

// ParseNeedrestartKernel reads `needrestart -b -k`:
//
//	NEEDRESTART-KCUR: 5.15.0-91-generic
//	NEEDRESTART-KEXP: 5.15.0-94-generic
//	NEEDRESTART-KSTA: 3
//
// KSTA is 0 when unknown, 1 when the running kernel is current, and 2 or 3
// when a newer kernel (ABI-compatible or not) is installed.
func ParseNeedrestartKernel(out []byte) *bool {
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		value, ok := strings.CutPrefix(strings.TrimSpace(sc.Text()), "NEEDRESTART-KSTA:")
		if !ok {
			continue
		}
		switch strings.TrimSpace(value) {
		case "1":
			return boolPtr(false)
		case "2", "3":
			return boolPtr(true)
		}
		return nil
	}
	return nil
}

// InterpretNeedsRestarting reads `needs-restarting -r`, which exits 1 when a
// reboot is needed. Exit 1 is also how a missing dnf plugin fails, so the
// verdict must be confirmed by the message as well.
func InterpretNeedsRestarting(code int, out []byte) *bool {
	switch {
	case code == 0:
		return boolPtr(false)
	case code == 1 && bytes.Contains(out, []byte("Reboot is required")):
		return boolPtr(true)
	}
	return nil
}

// InterpretZypperNeedsRebooting maps `zypper needs-rebooting` exit codes:
// 0 none needed, 102 (ZYPPER_EXIT_INF_REBOOT_NEEDED) needed. Anything else,
// including an older zypper without the command, is unknown.
func InterpretZypperNeedsRebooting(code int) *bool {
	switch code {
	case 0:
		return boolPtr(false)
	case 102:
		return boolPtr(true)
	}
	return nil
}

// exitCode returns 0 for success, the process's exit code for a non-zero
// exit, and -1 when the command could not run at all.
func exitCode(err error) int {
	if err == nil {
		return 0
	}
	if ee, ok := err.(*exitError); ok {
		return ee.code
	}
	return -1
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func boolPtr(b bool) *bool { return &b }

// ── Services ─────────────────────────────────────────────────────────────────

func collectServices(ctx context.Context, f *protocol.Facts) error {
	if !have("systemctl") {
		return fmt.Errorf("systemctl not found (host does not use systemd)")
	}
	out, err := run(ctx, "systemctl", "list-units", "--type=service", "--all",
		"--no-legend", "--plain", "--no-pager")
	if err != nil {
		return err
	}
	f.Services = ParseSystemctl(out)
	return nil
}

// ParseSystemctl reads "UNIT LOAD ACTIVE SUB DESCRIPTION..." rows. Units that
// are not loaded (stale references) are skipped.
func ParseSystemctl(out []byte) []protocol.Service {
	var services []protocol.Service
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 || fields[1] != "loaded" {
			continue
		}
		services = append(services, protocol.Service{
			Name:        strings.TrimSuffix(fields[0], ".service"),
			Active:      fields[2],
			Sub:         fields[3],
			Description: strings.Join(fields[4:], " "),
		})
	}
	return services
}

// ── Listeners ────────────────────────────────────────────────────────────────

func collectListeners(ctx context.Context, f *protocol.Facts) error {
	if have("ss") {
		out, err := run(ctx, "ss", "-H", "-tulnp")
		if err == nil {
			f.Listeners = ParseSS(out)
			sortListeners(f.Listeners)
			return nil
		}
	}
	// Minimal images often lack iproute2; /proc has the same sockets, minus
	// the owning process.
	listeners, err := readProcNet()
	if err != nil {
		return err
	}
	f.Listeners = listeners
	sortListeners(f.Listeners)
	return nil
}

func sortListeners(l []protocol.Listener) {
	sort.Slice(l, func(i, j int) bool {
		if l[i].Port != l[j].Port {
			return l[i].Port < l[j].Port
		}
		if l[i].Proto != l[j].Proto {
			return l[i].Proto < l[j].Proto
		}
		return l[i].Address < l[j].Address
	})
}

// ParseSS reads `ss -H -tulnp`:
//
//	tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))
//	udp UNCONN 0 0    [::]:5353  [::]:*
func ParseSS(out []byte) []protocol.Listener {
	var listeners []protocol.Listener
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 5 {
			continue
		}
		addr, port, ok := splitHostPort(fields[4])
		if !ok {
			continue
		}
		l := protocol.Listener{Proto: fields[0], Address: addr, Port: port}
		for _, f := range fields[5:] {
			if strings.HasPrefix(f, "users:((\"") {
				rest := strings.TrimPrefix(f, "users:((\"")
				if end := strings.IndexByte(rest, '"'); end > 0 {
					l.Process = rest[:end]
				}
			}
		}
		listeners = append(listeners, l)
	}
	return listeners
}

// splitHostPort handles "0.0.0.0:22", "[::]:22", "*:22" and interface-scoped
// addresses like "127.0.0.53%lo:53".
func splitHostPort(s string) (string, int, bool) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return "", 0, false
	}
	port, err := strconv.Atoi(s[i+1:])
	if err != nil {
		return "", 0, false
	}
	host := strings.TrimSuffix(strings.TrimPrefix(s[:i], "["), "]")
	if pct := strings.IndexByte(host, '%'); pct >= 0 {
		host = host[:pct]
	}
	return host, port, true
}

// readProcNet lists listening TCP and bound UDP sockets from /proc/net.
func readProcNet() ([]protocol.Listener, error) {
	var listeners []protocol.Listener
	var firstErr error
	for _, src := range []struct{ file, proto, state string }{
		{"/proc/net/tcp", "tcp", "0A"}, // TCP_LISTEN
		{"/proc/net/tcp6", "tcp", "0A"},
		{"/proc/net/udp", "udp", "07"}, // TCP_CLOSE: an unconnected UDP socket
		{"/proc/net/udp6", "udp", "07"},
	} {
		raw, err := os.ReadFile(src.file)
		if err != nil {
			if firstErr == nil && !os.IsNotExist(err) {
				firstErr = err
			}
			continue
		}
		listeners = append(listeners, ParseProcNet(raw, src.proto, src.state)...)
	}
	if len(listeners) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return listeners, nil
}

// ParseProcNet reads one /proc/net/{tcp,udp}[6] table.
func ParseProcNet(raw []byte, proto, state string) []protocol.Listener {
	var listeners []protocol.Listener
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Scan() // header
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 || fields[3] != state {
			continue
		}
		colon := strings.IndexByte(fields[1], ':')
		if colon < 0 {
			continue
		}
		port, err := strconv.ParseUint(fields[1][colon+1:], 16, 16)
		if err != nil {
			continue
		}
		listeners = append(listeners, protocol.Listener{
			Proto:   proto,
			Address: decodeProcAddr(fields[1][:colon]),
			Port:    int(port),
		})
	}
	return listeners
}

// decodeProcAddr turns the kernel's hex, host-byte-order address into text.
// Each 32-bit word is little-endian on every architecture Zenstier builds for.
func decodeProcAddr(h string) string {
	b := make([]byte, 0, 16)
	for i := 0; i+8 <= len(h); i += 8 {
		word, err := strconv.ParseUint(h[i:i+8], 16, 32)
		if err != nil {
			return h
		}
		b = append(b, byte(word), byte(word>>8), byte(word>>16), byte(word>>24))
	}
	switch len(b) {
	case 4:
		return fmt.Sprintf("%d.%d.%d.%d", b[0], b[1], b[2], b[3])
	case 16:
		var parts []string
		for i := 0; i < 16; i += 2 {
			parts = append(parts, strconv.FormatUint(uint64(b[i])<<8|uint64(b[i+1]), 16))
		}
		return compressV6(parts)
	}
	return h
}

// compressV6 collapses the longest run of zero groups to "::".
func compressV6(groups []string) string {
	bestStart, bestLen := -1, 0
	for i := 0; i < len(groups); {
		if groups[i] != "0" {
			i++
			continue
		}
		j := i
		for j < len(groups) && groups[j] == "0" {
			j++
		}
		if j-i > bestLen {
			bestStart, bestLen = i, j-i
		}
		i = j
	}
	if bestLen < 2 {
		return strings.Join(groups, ":")
	}
	left := strings.Join(groups[:bestStart], ":")
	right := strings.Join(groups[bestStart+bestLen:], ":")
	return left + "::" + right
}
