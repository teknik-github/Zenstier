package facts

import (
	"encoding/json"
	"fmt"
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
