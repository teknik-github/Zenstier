package cmdsig

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func pubOf(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

var t0 = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

func TestUnsignedAndNoKeyAreRefused(t *testing.T) {
	release := newKey(t)
	k, _ := NewKeyring(pubOf(release), nil, nil, t0)
	if _, err := k.OpenCommand([]byte(`{"v":1,"id":"x","type":"exec","command":"id"}`), "dev-1", t0); !errors.Is(err, ErrNoKey) {
		t.Fatalf("no key: %v", err)
	}
	signer := newKey(t)
	if _, err := k.Install(IssueCert(release, pubOf(signer), 1, t0, time.Time{}), t0); err != nil {
		t.Fatal(err)
	}
	if _, err := k.OpenCommand([]byte(`{"v":1,"id":"x","type":"exec","command":"id"}`), "dev-1", t0); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("unsigned: %v", err)
	}
	if _, err := k.OpenCommand([]byte(`not json`), "dev-1", t0); !errors.Is(err, ErrMalformed) {
		t.Fatalf("garbage: %v", err)
	}
}

func installed(t *testing.T) (*Keyring, ed25519.PrivateKey, ed25519.PrivateKey) {
	t.Helper()
	release, signer := newKey(t), newKey(t)
	k, _ := NewKeyring(pubOf(release), nil, nil, t0)
	if _, err := k.Install(IssueCert(release, pubOf(signer), 1, t0, time.Time{}), t0); err != nil {
		t.Fatal(err)
	}
	return k, release, signer
}

func TestSignedCommandVerifiesOnlyForItsTarget(t *testing.T) {
	k, _, signer := installed(t)
	payload := []byte(`{"v":1,"id":"c1","type":"exec","command":"id"}`)
	raw := Wrap(Seal(signer, DomainCommand, "dev-1", payload))

	got, err := k.OpenCommand(raw, "dev-1", t0)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("valid: %v %s", err, got)
	}
	if _, err := k.OpenCommand(raw, "dev-2", t0); !errors.Is(err, ErrWrongTarget) {
		t.Fatalf("other device: %v", err)
	}
	if _, err := k.OpenCommand(raw, "group:g1", t0); !errors.Is(err, ErrWrongTarget) {
		t.Fatalf("group: %v", err)
	}
	// A frame signature never verifies as a command, even for the same text.
	frame := Wrap(Seal(signer, DomainFrame, "dev-1", payload))
	if _, err := k.OpenCommand(frame, "dev-1", t0); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("cross-domain: %v", err)
	}
}

func TestTamperedPayloadAndForeignKeyAreRefused(t *testing.T) {
	k, _, signer := installed(t)
	env := Seal(signer, DomainCommand, "dev-1", []byte(`{"v":1,"id":"c1","type":"exec","command":"id"}`))
	env.Payload = base64.StdEncoding.EncodeToString([]byte(`{"v":1,"id":"c1","type":"exec","command":"rm -rf /"}`))
	if _, err := k.OpenCommand(Wrap(env), "dev-1", t0); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered: %v", err)
	}

	// A key the attacker made themselves, presenting the right key id.
	forged := newKey(t)
	fenv := Seal(forged, DomainCommand, "dev-1", []byte(`{"v":1,"id":"c2","type":"exec","command":"id"}`))
	if _, err := k.OpenCommand(Wrap(fenv), "dev-1", t0); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("foreign kid: %v", err)
	}
	kid, _ := k.Current()
	fenv.KID = kid
	if _, err := k.OpenCommand(Wrap(fenv), "dev-1", t0); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("forged with our kid: %v", err)
	}
}

func TestCertificateRules(t *testing.T) {
	release, signer, other := newKey(t), newKey(t), newKey(t)
	k, _ := NewKeyring(pubOf(release), nil, nil, t0)

	// Signed by someone else's "release" key.
	if _, err := k.Install(IssueCert(newKey(t), pubOf(signer), 5, t0, time.Time{}), t0); err == nil {
		t.Fatal("certificate from a foreign release key accepted")
	}
	// Expired.
	if _, err := k.Install(IssueCert(release, pubOf(signer), 5, t0.Add(-48*time.Hour), t0.Add(-time.Hour)), t0); err == nil {
		t.Fatal("expired certificate accepted")
	}
	if changed, err := k.Install(IssueCert(release, pubOf(signer), 5, t0, time.Time{}), t0); err != nil || !changed {
		t.Fatalf("first install: %v %v", changed, err)
	}
	// Same cert again: no-op.
	if changed, err := k.Install(IssueCert(release, pubOf(signer), 5, t0, time.Time{}), t0); err != nil || changed {
		t.Fatalf("reinstall: %v %v", changed, err)
	}
	// Rollback to an older serial, even of a valid key.
	if _, err := k.Install(IssueCert(release, pubOf(other), 4, t0, time.Time{}), t0); err == nil {
		t.Fatal("older serial accepted")
	}
	// Same serial, different key.
	if _, err := k.Install(IssueCert(release, pubOf(other), 5, t0, time.Time{}), t0); err == nil {
		t.Fatal("serial reuse with another key accepted")
	}
	if changed, err := k.Install(IssueCert(release, pubOf(other), 6, t0, time.Time{}), t0); err != nil || !changed {
		t.Fatalf("rotation: %v %v", changed, err)
	}
	if kid, serial := k.Current(); kid != KeyID(pubOf(other)) || serial != 6 {
		t.Fatalf("current %s %d", kid, serial)
	}
	// The old key no longer verifies anything.
	raw := Wrap(Seal(signer, DomainCommand, "dev-1", []byte(`{}`)))
	if _, err := k.OpenCommand(raw, "dev-1", t0); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("old key after rotation: %v", err)
	}
}

func TestCertificateParsingIsStrict(t *testing.T) {
	release, signer := newKey(t), newKey(t)
	good := CertText(pubOf(signer), 1, t0, time.Time{})
	bad := map[string]string{
		"purpose":      strings.Replace(good, "purpose=command-signing", "purpose=release", 1),
		"extra field":  good + "admin=true\n",
		"duplicate":    good + "serial=2\n",
		"key id":       strings.Replace(good, "key_id=csk-", "key_id=csk-0", 1),
		"serial zero":  strings.Replace(good, "serial=1", "serial=0", 1),
		"serial sign":  strings.Replace(good, "serial=1", "serial=+1", 1),
		"no newline":   strings.TrimSuffix(good, "\n"),
		"header":       strings.Replace(good, CertHeader, "zenstier-agent-release", 1),
		"bad issuedat": strings.Replace(good, "issued_at=", "issued_at=x", 1),
	}
	for name, text := range bad {
		sc := SignedCert{Cert: text, Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(release, []byte(text)))}
		if _, err := VerifyCert(sc, pubOf(release), t0); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDevBuildTrustsOnlyTheConfigFile(t *testing.T) {
	signer := newKey(t)
	text := CertText(pubOf(signer), 1, t0, time.Time{})
	// No release key: the stored certificate is taken as is...
	k, err := NewKeyring(nil, &SignedCert{Cert: text}, nil, t0)
	if err != nil {
		t.Fatal(err)
	}
	if kid, _ := k.Current(); kid != KeyID(pubOf(signer)) {
		t.Fatalf("kid %s", kid)
	}
	// ...but nothing delivered remotely is.
	if _, err := k.Install(IssueCert(newKey(t), pubOf(newKey(t)), 9, t0, time.Time{}), t0); err == nil {
		t.Fatal("dev build accepted a remote certificate")
	}
	// With a release key, an unsigned stored certificate is refused.
	if _, err := NewKeyring(pubOf(newKey(t)), &SignedCert{Cert: text}, nil, t0); err == nil {
		t.Fatal("unsigned stored certificate accepted by a release build")
	}
}

func TestExpiredCertificateStopsCommands(t *testing.T) {
	release, signer := newKey(t), newKey(t)
	k, _ := NewKeyring(pubOf(release), nil, nil, t0)
	if _, err := k.Install(IssueCert(release, pubOf(signer), 1, t0, t0.Add(time.Hour)), t0); err != nil {
		t.Fatal(err)
	}
	raw := Wrap(Seal(signer, DomainCommand, "dev-1", []byte(`{}`)))
	if _, err := k.OpenCommand(raw, "dev-1", t0.Add(2*time.Hour)); !errors.Is(err, ErrKeyExpired) {
		t.Fatalf("after not_after: %v", err)
	}
}

func TestExpiryBounds(t *testing.T) {
	if err := CheckExpiry(time.Time{}, t0); err == nil {
		t.Fatal("missing expiry accepted")
	}
	if err := CheckExpiry(t0.Add(-time.Second), t0); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
	if err := CheckExpiry(t0.Add(MaxCommandLifetime+time.Second), t0); err == nil {
		t.Fatal("far-future expiry accepted")
	}
	if err := CheckExpiry(t0.Add(ServerCommandLifetime), t0); err != nil {
		t.Fatalf("normal: %v", err)
	}
}

func TestReplayCachePersistsAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "replay.json")
	c, err := NewReplayCache(path, 0, t0)
	if err != nil {
		t.Fatal(err)
	}
	if first, err := c.Add("c1", t0.Add(time.Minute), t0); !first || err != nil {
		t.Fatalf("first: %v %v", first, err)
	}
	if first, _ := c.Add("c1", t0.Add(time.Minute), t0); first {
		t.Fatal("replay accepted")
	}
	restarted, err := NewReplayCache(path, 0, t0.Add(10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if first, _ := restarted.Add("c1", t0.Add(time.Minute), t0.Add(10*time.Second)); first {
		t.Fatal("replay accepted after restart")
	}
	// Expired entries are dropped (the expiry check refuses them anyway).
	if first, _ := restarted.Add("c1", t0.Add(3*time.Minute), t0.Add(2*time.Minute)); !first {
		t.Fatal("expired entry kept")
	}
}

func TestReplayCacheRefusesWhenFull(t *testing.T) {
	c, _ := NewReplayCache("", 2, t0)
	c.Add("a", t0.Add(time.Minute), t0)
	c.Add("b", t0.Add(time.Minute), t0)
	if _, err := c.Add("c", t0.Add(time.Minute), t0); !errors.Is(err, ErrReplayFull) {
		t.Fatalf("full: %v", err)
	}
}

func TestFrameGuard(t *testing.T) {
	g := NewFrameGuard()
	base := t0.UnixMicro()
	if err := g.Accept("pty/d/s", base, t0); err != nil {
		t.Fatal(err)
	}
	if err := g.Accept("pty/d/s", base, t0); !errors.Is(err, ErrFrameReplay) {
		t.Fatalf("repeat: %v", err)
	}
	if err := g.Accept("pty/d/s", base+5, t0); err != nil {
		t.Fatal(err)
	}
	// Slightly out of order but unseen: accepted.
	if err := g.Accept("pty/d/s", base+3, t0); err != nil {
		t.Fatalf("reordered: %v", err)
	}
	if err := g.Accept("pty/d/s", base+3, t0); !errors.Is(err, ErrFrameReplay) {
		t.Fatalf("reordered repeat: %v", err)
	}
	// Older than the window.
	if err := g.Accept("pty/d/s", base+FrameWindow+10, t0); err != nil {
		t.Fatal(err)
	}
	if err := g.Accept("pty/d/s", base+4, t0); !errors.Is(err, ErrFrameReplay) {
		t.Fatalf("below window: %v", err)
	}
	// Another session has its own window.
	if err := g.Accept("pty/d/other", base+1, t0); err != nil {
		t.Fatal(err)
	}
	// Far from the clock.
	if err := g.Accept("pty/d/s", base+int64(time.Hour/time.Microsecond), t0); err == nil {
		t.Fatal("future seq accepted")
	}
	if err := g.Accept("pty/d/s", 0, t0); err == nil {
		t.Fatal("zero seq accepted")
	}
}

func TestFrameOpener(t *testing.T) {
	k, _, signer := installed(t)
	o := &FrameOpener{Keys: k, Guard: NewFrameGuard(), DeviceID: "dev-1"}
	seq := t0.UnixMicro()
	frame := func(target string, seq int64) []byte {
		payload := []byte(`{"t":"i","d":"aWQK","seq":` + strconv.FormatInt(seq, 10) + `}`)
		return Wrap(Seal(signer, DomainFrame, target, payload))
	}
	good := frame("pty/dev-1/session-1", seq)
	if _, err := o.Open(FramePty, "session-1", good, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := o.Open(FramePty, "session-1", good, t0); !errors.Is(err, ErrFrameReplay) {
		t.Fatalf("replayed frame: %v", err)
	}
	// Moved to another session, or to the log topic of the same session.
	if _, err := o.Open(FramePty, "session-2", frame("pty/dev-1/session-1", seq+1), t0); !errors.Is(err, ErrWrongTarget) {
		t.Fatalf("other session: %v", err)
	}
	if _, err := o.Open(FrameLogs, "session-1", frame("pty/dev-1/session-1", seq+2), t0); !errors.Is(err, ErrWrongTarget) {
		t.Fatalf("other kind: %v", err)
	}
	// Unsigned keystrokes.
	if _, err := o.Open(FramePty, "session-1", []byte(`{"t":"i","d":"aWQK"}`), t0); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("unsigned: %v", err)
	}
	// A command signature is not a frame signature.
	cmd := Wrap(Seal(signer, DomainCommand, "pty/dev-1/session-1", []byte(`{"seq":`+strconv.FormatInt(seq+3, 10)+`}`)))
	if _, err := o.Open(FramePty, "session-1", cmd, t0); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("command as frame: %v", err)
	}
}
