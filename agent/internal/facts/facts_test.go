package facts

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zenstier/agent/internal/protocol"
)

func TestParseDpkgSkipsRemovedPackages(t *testing.T) {
	out := []byte("ii \topenssl\t3.0.2-0ubuntu1.15\nrc \told-thing\t1.0\nii \tlibc6\t2.35-0ubuntu3\n")
	got := ParseDpkg(out)
	if len(got) != 2 || got[0].Name != "openssl" || got[1].Version != "2.35-0ubuntu3" {
		t.Fatalf("unexpected %+v", got)
	}
}

func TestParseDpkgSourceFields(t *testing.T) {
	out := []byte("ii \tlibssl3\t3.0.2-0ubuntu1.15\topenssl\t3.0.2-0ubuntu1.15\n" +
		"ii \topenssl\t3.0.2-0ubuntu1.15\topenssl\t3.0.2-0ubuntu1.15\n" +
		"ii \tlibgcc-s1\t12.3.0-1ubuntu1~22.04\tgcc-12\t12.3.0-1ubuntu1~22.04\n" +
		"ii \tbinnmu\t1:2.0-1+b1\tbinnmu-src\t1:2.0-1\n" +
		"rc \tgone\t1.0\tgone\t1.0\n")
	got := ParseDpkg(out)
	want := []protocol.Package{
		{Name: "libssl3", Version: "3.0.2-0ubuntu1.15", Source: "openssl"},
		{Name: "openssl", Version: "3.0.2-0ubuntu1.15"},
		{Name: "libgcc-s1", Version: "12.3.0-1ubuntu1~22.04", Source: "gcc-12"},
		{Name: "binnmu", Version: "1:2.0-1+b1", Source: "binnmu-src", SourceVersion: "1:2.0-1"},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %+v want %+v", got, want)
	}
}

func TestParseRpmEpochAndSource(t *testing.T) {
	out := []byte("openssl-libs\t3.0.7-24.el9\t1\topenssl-3.0.7-24.el9.src.rpm\n" +
		"bash\t5.1.8-6.el9_1\t(none)\tbash-5.1.8-6.el9_1.src.rpm\n" +
		"gpg-pubkey\tfd431d51-4ae0493b\t(none)\t(none)\n" +
		"python3-libs\t3.9.18-1.el9\t0\tpython3.9-3.9.18-1.el9.src.rpm\n")
	got := ParseRpm(out)
	want := []protocol.Package{
		{Name: "openssl-libs", Version: "3.0.7-24.el9", Source: "openssl", SourceVersion: "1:3.0.7-24.el9"},
		{Name: "bash", Version: "5.1.8-6.el9_1"},
		{Name: "gpg-pubkey", Version: "fd431d51-4ae0493b"},
		{Name: "python3-libs", Version: "3.9.18-1.el9", Source: "python3.9"},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %+v want %+v", got, want)
	}
}

func TestParseApkInstalledOrigin(t *testing.T) {
	db := []byte("C:Q1abc=\nP:libssl3\nV:3.1.4-r1\nA:x86_64\no:openssl\n\nP:musl\nV:1.2.4-r2\no:musl\n\nP:broken\n")
	got := ParseApkInstalled(db)
	want := []protocol.Package{
		{Name: "libssl3", Version: "3.1.4-r1", Source: "openssl"},
		{Name: "musl", Version: "1.2.4-r2"},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %+v want %+v", got, want)
	}
}

func TestFitKeepsTypicalUbuntuInventoryWhole(t *testing.T) {
	f := &protocol.Facts{}
	// 2500 packages, about an Ubuntu desktop. Sizes follow a real Ubuntu
	// 24.04 host: about 70 encoded bytes per package, with a source name on
	// three in four.
	for i := 0; i < 2500; i++ {
		p := protocol.Package{Name: fmt.Sprintf("libpkg-%04d", i), Version: "2.38.0-1ubuntu0.2"}
		if i%4 != 0 {
			p.Source = fmt.Sprintf("src-%04d", i)
		}
		f.Packages = append(f.Packages, p)
	}
	for i := 0; i < 250; i++ {
		f.Services = append(f.Services, protocol.Service{Name: fmt.Sprintf("svc%03d.service", i), Active: "active", Sub: "running", Description: "An example service"})
	}
	f.PackagesTotal = len(f.Packages)
	Fit(f, MaxBytes)
	if f.Truncated || len(f.Packages) != 2500 {
		t.Fatalf("truncated=%v packages=%d", f.Truncated, len(f.Packages))
	}
}

func TestFitTrimsServicesBeforePackages(t *testing.T) {
	f := &protocol.Facts{}
	for i := 0; i < 3000; i++ {
		f.Packages = append(f.Packages, protocol.Package{Name: fmt.Sprintf("pkg-%05d", i), Version: "1.0.0-1ubuntu0.22.04.1", Source: fmt.Sprintf("src-%05d", i)})
	}
	for i := 0; i < 2000; i++ {
		f.Services = append(f.Services, protocol.Service{Name: fmt.Sprintf("svc-%05d.service", i), Active: "active", Sub: "running", Description: "A service with a long description to take up room"})
	}
	f.PackagesTotal = len(f.Packages)
	Fit(f, MaxBytes)
	if !f.Truncated || len(f.Packages) != 3000 || len(f.Services) >= 2000 {
		t.Fatalf("truncated=%v packages=%d services=%d", f.Truncated, len(f.Packages), len(f.Services))
	}
}

func TestSourceRPMName(t *testing.T) {
	for in, want := range map[string]string{
		"openssl-3.0.7-24.el9.src.rpm":        "openssl",
		"python3.9-3.9.18-1.el9.src.rpm":      "python3.9",
		"kernel-5.14.0-362.8.1.el9_3.src.rpm": "kernel",
		"(none)":                              "",
		"":                                    "",
	} {
		if got := SourceRPMName(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

func TestParseApkHyphenatedNames(t *testing.T) {
	got := ParseApk([]byte("py3-requests-2.31.0-r1\nmusl-1.2.4-r2\n"))
	want := []protocol.Package{{Name: "py3-requests", Version: "2.31.0-r1"}, {Name: "musl", Version: "1.2.4-r2"}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %+v want %+v", got, want)
	}
}

func TestParseAptUpgradable(t *testing.T) {
	out := []byte(`Listing... Done
openssl/jammy-security 3.0.2-0ubuntu1.15 amd64 [upgradable from: 3.0.2-0ubuntu1.14]
curl/jammy-updates 7.81.0-1ubuntu1.16 amd64 [upgradable from: 7.81.0-1ubuntu1.15]
`)
	got := ParseAptUpgradable(out)
	if len(got) != 2 {
		t.Fatalf("got %d updates", len(got))
	}
	if !got[0].Security || got[0].Current != "3.0.2-0ubuntu1.14" || got[0].Available != "3.0.2-0ubuntu1.15" {
		t.Fatalf("openssl: %+v", got[0])
	}
	if got[1].Security {
		t.Fatalf("curl from -updates must not be security: %+v", got[1])
	}
}

func TestParseDnf(t *testing.T) {
	updates := ParseDnfCheckUpdate([]byte(`
openssl.x86_64            1:3.0.7-27.el9     baseos
kernel.x86_64             5.14.0-427.el9     baseos
Obsoleting Packages
grub2-tools.x86_64        1:2.06-80.el9      baseos
`))
	if len(updates) != 2 || updates[0].Name != "openssl" || updates[1].Name != "kernel" {
		t.Fatalf("unexpected %+v", updates)
	}
	sec := ParseDnfSecurity([]byte("RHSA-2024:1234 Important/Sec. openssl-3.0.7-27.el9.x86_64\n"))
	markSecurity(updates, sec)
	if !updates[0].Security || updates[1].Security {
		t.Fatalf("security marking wrong: %+v", updates)
	}
}

func TestParseApkVersion(t *testing.T) {
	got := ParseApkVersion([]byte("Installed:                                Available:\nbusybox-1.36.1-r5          < 1.36.1-r7\n"))
	if len(got) != 1 || got[0].Name != "busybox" || got[0].Current != "1.36.1-r5" || got[0].Available != "1.36.1-r7" {
		t.Fatalf("unexpected %+v", got)
	}
}

func TestParseSystemctl(t *testing.T) {
	out := []byte(`ssh.service loaded active running OpenBSD Secure Shell server
gone.service not-found inactive dead gone.service
cron.service loaded failed failed Regular background program processing daemon
`)
	got := ParseSystemctl(out)
	if len(got) != 2 || got[0].Name != "ssh" || got[1].Active != "failed" {
		t.Fatalf("unexpected %+v", got)
	}
	if got[0].Description != "OpenBSD Secure Shell server" {
		t.Fatalf("description: %q", got[0].Description)
	}
}

func TestParseSS(t *testing.T) {
	out := []byte(`tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=812,fd=3))
tcp LISTEN 0 4096 [::]:443 [::]:*
udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=1,fd=13))
`)
	got := ParseSS(out)
	if len(got) != 3 {
		t.Fatalf("got %d", len(got))
	}
	if got[0].Address != "0.0.0.0" || got[0].Port != 22 || got[0].Process != "sshd" {
		t.Fatalf("sshd: %+v", got[0])
	}
	if got[1].Address != "::" || got[1].Port != 443 {
		t.Fatalf("v6: %+v", got[1])
	}
	if got[2].Address != "127.0.0.53" || got[2].Process != "systemd-resolve" {
		t.Fatalf("scoped: %+v", got[2])
	}
}

func TestParseProcNet(t *testing.T) {
	tcp := []byte(`  sl  local_address rem_address   st tx_queue rx_queue
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0
   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0
   2: 0100007F:A1B2 0100007F:1F90 01 00000000:00000000 00:00000000 00000000     0
`)
	got := ParseProcNet(tcp, "tcp", "0A")
	if len(got) != 2 || got[0].Address != "0.0.0.0" || got[0].Port != 22 ||
		got[1].Address != "127.0.0.1" || got[1].Port != 8080 {
		t.Fatalf("unexpected %+v", got)
	}

	tcp6 := []byte(`  sl  local_address rem_address st
   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A
   1: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A
`)
	got = ParseProcNet(tcp6, "tcp", "0A")
	if len(got) != 2 || got[0].Address != "::" || got[0].Port != 80 || got[1].Address != "::1" {
		t.Fatalf("v6 unexpected %+v", got)
	}
}

func TestFitTrimsPackagesFirstAndFlagsTruncation(t *testing.T) {
	f := &protocol.Facts{Updates: []protocol.Update{{Name: "openssl", Security: true}}}
	for i := 0; i < 20000; i++ {
		f.Packages = append(f.Packages, protocol.Package{Name: fmt.Sprintf("pkg-%05d", i), Version: "1.0.0-1"})
	}
	f.PackagesTotal = len(f.Packages)

	Fit(f, MaxBytes)

	b, _ := json.Marshal(f)
	if len(b) > MaxBytes {
		t.Fatalf("still %d bytes", len(b))
	}
	if !f.Truncated || f.PackagesTotal != 20000 || len(f.Updates) != 1 {
		t.Fatalf("truncated=%v total=%d updates=%d", f.Truncated, f.PackagesTotal, len(f.Updates))
	}
}

func TestParseNeedrestartKernel(t *testing.T) {
	for _, tc := range []struct {
		out  string
		want *bool
	}{
		{"NEEDRESTART-VER: 3.5\nNEEDRESTART-KCUR: 5.15.0-91-generic\nNEEDRESTART-KEXP: 5.15.0-94-generic\nNEEDRESTART-KSTA: 3\n", boolPtr(true)},
		{"NEEDRESTART-KSTA: 2\n", boolPtr(true)},
		{"NEEDRESTART-KCUR: 6.1.0-18-amd64\nNEEDRESTART-KSTA: 1\n", boolPtr(false)},
		{"NEEDRESTART-KSTA: 0\n", nil},
		{"", nil},
	} {
		if got := ParseNeedrestartKernel([]byte(tc.out)); !sameBool(got, tc.want) {
			t.Errorf("%q: got %v want %v", tc.out, show(got), show(tc.want))
		}
	}
}

func TestInterpretNeedsRestarting(t *testing.T) {
	required := []byte("Core libraries or services have been updated since boot-up:\n  * kernel\n\nReboot is required to fully utilize these updates.\n")
	if got := InterpretNeedsRestarting(1, required); !sameBool(got, boolPtr(true)) {
		t.Errorf("required: got %v", show(got))
	}
	if got := InterpretNeedsRestarting(0, []byte("Reboot should not be necessary.\n")); !sameBool(got, boolPtr(false)) {
		t.Errorf("not required: got %v", show(got))
	}
	// A missing dnf plugin also exits 1; without the message it is unknown.
	if got := InterpretNeedsRestarting(1, []byte("No such command: needs-restarting.\n")); got != nil {
		t.Errorf("plugin missing: got %v", show(got))
	}
	if got := InterpretNeedsRestarting(-1, nil); got != nil {
		t.Errorf("did not run: got %v", show(got))
	}
}

func TestInterpretZypperNeedsRebooting(t *testing.T) {
	if !sameBool(InterpretZypperNeedsRebooting(102), boolPtr(true)) ||
		!sameBool(InterpretZypperNeedsRebooting(0), boolPtr(false)) ||
		InterpretZypperNeedsRebooting(1) != nil {
		t.Fatal("unexpected zypper mapping")
	}
}

func TestRebootRequiredFromDebianMarkers(t *testing.T) {
	dir := t.TempDir()
	oldFile, oldHook := rebootRequiredFile, rebootNotifyHook
	t.Cleanup(func() { rebootRequiredFile, rebootNotifyHook = oldFile, oldHook })
	rebootRequiredFile = filepath.Join(dir, "reboot-required")
	rebootNotifyHook = filepath.Join(dir, "notify-reboot-required")

	// The marker file wins whatever the package manager.
	if err := os.WriteFile(rebootRequiredFile, []byte("*** System restart required ***\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := rebootRequired(context.Background(), "apk"); !sameBool(got, boolPtr(true)) {
		t.Fatalf("marker present: got %v", show(got))
	}

	// No marker, but the hook that would write it is installed: a real "no".
	if err := os.Remove(rebootRequiredFile); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rebootNotifyHook, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := rebootRequired(context.Background(), "dpkg"); !sameBool(got, boolPtr(false)) {
		t.Fatalf("hook present: got %v", show(got))
	}

	// Alpine has neither, so the answer is unknown rather than "no".
	if got := rebootRequired(context.Background(), "apk"); got != nil {
		t.Fatalf("apk without marker: got %v", show(got))
	}
}

func TestRebootRequiredOmittedWhenUnknown(t *testing.T) {
	b, _ := json.Marshal(&protocol.Facts{})
	if strings.Contains(string(b), "reboot_required") {
		t.Fatalf("unknown must be omitted: %s", b)
	}
	b, _ = json.Marshal(&protocol.Facts{RebootRequired: boolPtr(false)})
	if !strings.Contains(string(b), `"reboot_required":false`) {
		t.Fatalf("an explicit no must be sent: %s", b)
	}
}

func sameBool(a, b *bool) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func show(b *bool) string {
	if b == nil {
		return "unknown"
	}
	return fmt.Sprint(*b)
}
