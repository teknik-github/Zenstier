// Package update replaces the agent binary with a signed release.
//
// Trust does not come from the dashboard. A release is accepted only if its
// manifest is signed by the ed25519 key compiled into this binary, so a
// compromised dashboard or broker can at most ask for an update to a release
// the key holder actually signed — never push its own code to every host.
// The private key stays offline with whoever builds releases.
package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/zenstier/agent/internal/buildinfo"
	"github.com/zenstier/agent/internal/protocol"
)

// Manifest is the exact byte string that is signed. Changing it breaks every
// existing signature, so it is pinned by a golden test and mirrored in
// scripts/agent-release.ts.
func Manifest(version, arch, sha256Hex string) []byte {
	return []byte("zenstier-agent-release\n" +
		"version=" + version + "\n" +
		"arch=" + arch + "\n" +
		"sha256=" + strings.ToLower(sha256Hex) + "\n")
}

// PublicKey returns the embedded release key, or an error when this build
// has none: such an agent cannot be updated remotely at all.
func PublicKey() (ed25519.PublicKey, error) {
	if buildinfo.UpdatePublicKey == "" {
		return nil, errors.New("this agent was built without a release signing key; update it by reinstalling")
	}
	raw, err := base64.StdEncoding.DecodeString(buildinfo.UpdatePublicKey)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("embedded release signing key is malformed")
	}
	return ed25519.PublicKey(raw), nil
}

// Verify checks a release description before anything is downloaded.
func Verify(key ed25519.PublicKey, u *protocol.AgentUpdate, current string) error {
	if u.Arch != runtime.GOARCH {
		return fmt.Errorf("release is for %s, this host is %s", u.Arch, runtime.GOARCH)
	}
	sig, err := base64.StdEncoding.DecodeString(u.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("malformed release signature")
	}
	if len(u.SHA256) != 64 {
		return errors.New("malformed release digest")
	}
	if !ed25519.Verify(key, Manifest(u.Version, u.Arch, u.SHA256), sig) {
		return errors.New("release signature does not verify against the embedded key")
	}
	// The signature covers the version, so a downgrade to an old signed
	// release (one with a known flaw) is the attack left; refuse it.
	newer, err := IsNewer(u.Version, current)
	if err != nil {
		return err
	}
	if !newer {
		return fmt.Errorf("release %s is not newer than the running %s", u.Version, current)
	}
	return nil
}

func parseVersion(v string) ([3]int, error) {
	var out [3]int
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return out, fmt.Errorf("version %q is not MAJOR.MINOR.PATCH", v)
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, fmt.Errorf("version %q is not MAJOR.MINOR.PATCH", v)
		}
		out[i] = n
	}
	return out, nil
}

// IsNewer reports whether candidate is a strictly higher release than current.
// Pre-release and build suffixes are ignored.
func IsNewer(candidate, current string) (bool, error) {
	a, err := parseVersion(candidate)
	if err != nil {
		return false, err
	}
	b, err := parseVersion(current)
	if err != nil {
		return false, fmt.Errorf("running version: %w", err)
	}
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i], nil
		}
	}
	return false, nil
}

// Apply downloads, verifies and installs the release over the running
// executable, and puts it on probation. The previous binary is kept beside
// it as <name>.prev, and a guard running that binary rolls back to it
// unless the new one confirms itself (see probation.go).
//
// client downloads the release; nil uses a plain client. The agent passes
// one that enforces the server's TLS pins.
func Apply(ctx context.Context, serverURL string, client *http.Client, u *protocol.AgentUpdate) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	return applyWith(ctx, client, serverURL, u, exe)
}

func applyTo(ctx context.Context, serverURL string, u *protocol.AgentUpdate, exe string) error {
	return applyWith(ctx, nil, serverURL, u, exe)
}

func applyWith(ctx context.Context, client *http.Client, serverURL string, u *protocol.AgentUpdate, exe string) error {
	key, err := PublicKey()
	if err != nil {
		return err
	}
	if err := Verify(key, u, buildinfo.Version); err != nil {
		return err
	}
	if !strings.HasPrefix(u.URL, "/") || strings.HasPrefix(u.URL, "//") {
		return fmt.Errorf("release url must be server-relative, got %q", u.URL)
	}
	if serverURL == "" {
		return errors.New("agent config has no server_url; re-enroll to enable updates")
	}

	// One update at a time: the running binary may itself be on probation,
	// and replacing it now would leave the guard watching the wrong release.
	// A marker past its deadline with no guard left is stale and dropped.
	if p, err := ReadProbation(); err != nil {
		return fmt.Errorf("read probation marker: %w", err)
	} else if p != nil {
		if guardRunning() || time.Now().Before(p.Deadline) {
			return fmt.Errorf("the update to %s is still on probation until %s", p.To, p.Deadline.UTC().Format(time.RFC3339))
		}
		if err := removeIfExists(ProbationPath()); err != nil {
			return err
		}
	}
	// Fail before downloading when the rollback state cannot be kept.
	if err := os.MkdirAll(updateDir(), 0o700); err != nil {
		return fmt.Errorf("state directory %s is not writable, so the update could not be rolled back: %w", StateDir, err)
	}

	dir := filepath.Dir(exe)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(serverURL, "/")+u.URL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "zenstier-agent/"+buildinfo.Version)
	if client == nil {
		client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download: server answered %s", resp.Status)
	}

	tmp, err := os.CreateTemp(dir, ".zenstier-update-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once renamed

	hash := sha256.New()
	const maxBinary = 256 << 20
	n, err := io.Copy(io.MultiWriter(tmp, hash), io.LimitReader(resp.Body, maxBinary+1))
	if err != nil {
		tmp.Close()
		return fmt.Errorf("download: %w", err)
	}
	if n > maxBinary {
		tmp.Close()
		return errors.New("release is implausibly large")
	}
	if got := hex.EncodeToString(hash.Sum(nil)); !strings.EqualFold(got, u.SHA256) {
		tmp.Close()
		return fmt.Errorf("downloaded binary does not match the signed digest (got %s)", got)
	}
	if err := tmp.Chmod(0o755); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	// Keep the running binary for the rollback. A hard link costs nothing;
	// copying is the fallback for filesystems without links.
	prev := exe + ".prev"
	os.Remove(prev)
	if err := os.Link(exe, prev); err != nil {
		if err := copyFile(exe, prev); err != nil {
			return fmt.Errorf("keep previous binary: %w", err)
		}
	}

	// The marker goes down and the guard is armed BEFORE the new binary is
	// in place, so there is no moment at which a bad release is installed
	// with nothing watching it. If either step fails, nothing is installed.
	now := time.Now().UTC()
	marker := &Probation{
		From:        buildinfo.Version,
		To:          u.Version,
		Exe:         exe,
		Prev:        prev,
		NewSHA256:   strings.ToLower(u.SHA256),
		Unit:        currentUnit(),
		InstalledAt: now,
		Deadline:    now.Add(ProbationWindow),
	}
	if err := writeJSON(ProbationPath(), marker); err != nil {
		return fmt.Errorf("write probation marker: %w", err)
	}
	if err := armGuardHook(prev, true); err != nil {
		removeIfExists(ProbationPath())
		return fmt.Errorf("could not start the rollback guard, so the update was not installed: %w", err)
	}
	if err := os.Rename(tmpName, exe); err != nil {
		// The guard sees the marker vanish and exits.
		removeIfExists(ProbationPath())
		return fmt.Errorf("install: %w", err)
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
