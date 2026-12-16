package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/zenstier/agent/internal/buildinfo"
	"github.com/zenstier/agent/internal/protocol"
)

// Pinned: scripts/agent-release.ts produces exactly these bytes.
func TestManifestGolden(t *testing.T) {
	got := string(Manifest("1.2.3", "amd64", "ABCDEF"))
	want := "zenstier-agent-release\nversion=1.2.3\narch=amd64\nsha256=abcdef\n"
	if got != want {
		t.Fatalf("manifest changed:\n%q\nwant\n%q", got, want)
	}
}

func TestIsNewer(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"0.2.0", "0.1.0", true},
		{"v1.0.0", "0.9.9", true},
		{"0.10.0", "0.9.0", true},
		{"0.1.0", "0.1.0", false},
		{"0.1.0", "0.2.0", false},
		{"0.2.0-rc1", "0.1.9", true},
	}
	for _, c := range cases {
		got, err := IsNewer(c.a, c.b)
		if err != nil || got != c.want {
			t.Errorf("IsNewer(%s, %s) = %v, %v", c.a, c.b, got, err)
		}
	}
	if _, err := IsNewer("0.2.0", "dev"); err == nil {
		t.Error("a dev build must not accept updates")
	}
}

type release struct {
	key    ed25519.PrivateKey
	binary []byte
	update *protocol.AgentUpdate
}

func newRelease(t *testing.T, version string) release {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	old := buildinfo.UpdatePublicKey
	buildinfo.UpdatePublicKey = base64.StdEncoding.EncodeToString(pub)
	t.Cleanup(func() { buildinfo.UpdatePublicKey = old })

	bin := []byte("#!/bin/sh\necho new agent " + version + "\n")
	sum := sha256.Sum256(bin)
	digest := hex.EncodeToString(sum[:])
	sig := ed25519.Sign(priv, Manifest(version, runtime.GOARCH, digest))
	return release{priv, bin, &protocol.AgentUpdate{
		Version: version, Arch: runtime.GOARCH, URL: "/api/v1/agent/releases/" + runtime.GOARCH,
		SHA256: digest, Signature: base64.StdEncoding.EncodeToString(sig),
	}}
}

func withVersion(t *testing.T, v string) {
	old := buildinfo.Version
	buildinfo.Version = v
	t.Cleanup(func() { buildinfo.Version = old })
}

func TestVerifyRejections(t *testing.T) {
	r := newRelease(t, "0.2.0")
	key, err := PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(key, r.update, "0.1.0"); err != nil {
		t.Fatalf("valid release refused: %v", err)
	}

	tampered := *r.update
	tampered.SHA256 = strings.Repeat("0", 64)
	if err := Verify(key, &tampered, "0.1.0"); err == nil {
		t.Error("digest swapped under a valid signature was accepted")
	}

	relabelled := *r.update
	relabelled.Version = "9.9.9"
	if err := Verify(key, &relabelled, "0.1.0"); err == nil {
		t.Error("version changed under a valid signature was accepted")
	}

	if err := Verify(key, r.update, "0.2.0"); err == nil {
		t.Error("reinstall of the running version was accepted")
	}
	if err := Verify(key, r.update, "0.3.0"); err == nil {
		t.Error("downgrade was accepted")
	}

	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := Verify(otherPub, r.update, "0.1.0"); err == nil {
		t.Error("release signed by another key was accepted")
	}
}

func TestNoEmbeddedKeyRefusesEverything(t *testing.T) {
	old := buildinfo.UpdatePublicKey
	buildinfo.UpdatePublicKey = ""
	defer func() { buildinfo.UpdatePublicKey = old }()
	if _, err := PublicKey(); err == nil {
		t.Fatal("missing key not reported")
	}
}

// withState moves the state dir to a temp dir and records guard launches
// instead of starting processes.
func withState(t *testing.T) *[]string {
	t.Helper()
	oldDir, oldArm := StateDir, armGuardHook
	StateDir = t.TempDir()
	var armed []string
	armGuardHook = func(prev string, expectRestart bool) error {
		armed = append(armed, prev)
		return nil
	}
	t.Cleanup(func() { StateDir, armGuardHook = oldDir, oldArm })
	return &armed
}

func TestApplyInstallsAndKeepsPrevious(t *testing.T) {
	r := newRelease(t, "0.2.0")
	withVersion(t, "0.1.0")
	armed := withState(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(r.binary) }))
	defer srv.Close()

	exe := filepath.Join(t.TempDir(), "zenstier")
	os.WriteFile(exe, []byte("old binary"), 0o755)

	if err := applyTo(context.Background(), srv.URL, r.update, exe); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(exe); string(got) != string(r.binary) {
		t.Fatalf("binary not replaced: %q", got)
	}
	if got, _ := os.ReadFile(exe + ".prev"); string(got) != "old binary" {
		t.Fatalf("previous binary not kept: %q", got)
	}
	if info, _ := os.Stat(exe); info.Mode().Perm() != 0o755 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}

	// On probation, watched by a guard running the previous binary.
	p, err := ReadProbation()
	if err != nil || p == nil {
		t.Fatalf("no probation marker: %v", err)
	}
	if p.From != "0.1.0" || p.To != "0.2.0" || p.Exe != exe || p.Prev != exe+".prev" || p.NewSHA256 != r.update.SHA256 {
		t.Fatalf("marker %+v", p)
	}
	if d := p.Deadline.Sub(p.InstalledAt); d != ProbationWindow {
		t.Fatalf("window %v", d)
	}
	if len(*armed) != 1 || (*armed)[0] != exe+".prev" {
		t.Fatalf("guard armed with %v", *armed)
	}

	// A second update while the first is on probation is refused.
	r2 := newRelease(t, "0.3.0")
	withVersion(t, "0.2.0")
	if err := applyTo(context.Background(), srv.URL, r2.update, exe); err == nil ||
		!strings.Contains(err.Error(), "probation") {
		t.Fatalf("second update during probation: %v", err)
	}
}

func TestApplyNotInstalledWhenGuardCannotStart(t *testing.T) {
	r := newRelease(t, "0.2.0")
	withVersion(t, "0.1.0")
	withState(t)
	armGuardHook = func(string, bool) error { return os.ErrPermission }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(r.binary) }))
	defer srv.Close()

	exe := filepath.Join(t.TempDir(), "zenstier")
	os.WriteFile(exe, []byte("old binary"), 0o755)
	if err := applyTo(context.Background(), srv.URL, r.update, exe); err == nil {
		t.Fatal("installed without a rollback guard")
	}
	if got, _ := os.ReadFile(exe); string(got) != "old binary" {
		t.Fatalf("binary was replaced: %q", got)
	}
	if p, _ := ReadProbation(); p != nil {
		t.Fatal("probation marker left behind")
	}
}

func TestApplyRejectsSwappedBinary(t *testing.T) {
	r := newRelease(t, "0.2.0")
	withVersion(t, "0.1.0")
	withState(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("malicious")) }))
	defer srv.Close()

	dir := t.TempDir()
	exe := filepath.Join(dir, "zenstier")
	os.WriteFile(exe, []byte("old binary"), 0o755)

	if err := applyTo(context.Background(), srv.URL, r.update, exe); err == nil {
		t.Fatal("binary that does not match the signed digest was installed")
	}
	if got, _ := os.ReadFile(exe); string(got) != "old binary" {
		t.Fatalf("binary was modified: %q", got)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("leftover files: %v", entries)
	}
}
