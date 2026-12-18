package dispatch

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/zenstier/agent/internal/cmdsig"
	"github.com/zenstier/agent/internal/config"
	"github.com/zenstier/agent/internal/protocol"
)

// The test release and signing keys. Every fakeMsg is sealed with
// testSigner unless it says otherwise.
var testRelease, testSigner = func() (ed25519.PrivateKey, ed25519.PrivateKey) {
	_, r, _ := ed25519.GenerateKey(rand.Reader)
	_, s, _ := ed25519.GenerateKey(rand.Reader)
	return r, s
}()

func testKeyring(t *testing.T, install bool) *cmdsig.Keyring {
	t.Helper()
	k, err := cmdsig.NewKeyring(testRelease.Public().(ed25519.PublicKey), nil, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if install {
		if _, err := k.Install(testCert(1), time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	return k
}

func testCert(serial uint64) cmdsig.SignedCert {
	return cmdsig.IssueCert(testRelease, testSigner.Public().(ed25519.PublicKey), serial, time.Now().Add(-time.Minute), time.Time{})
}

func withAuth(d *Dispatcher) {
	k, _ := cmdsig.NewKeyring(testRelease.Public().(ed25519.PublicKey), nil, nil, time.Now())
	k.Install(testCert(1), time.Now())
	replay, _ := cmdsig.NewReplayCache("", 0, time.Now())
	d.SetAuthentication(k, replay, func() []string { return []string{"grp-1"} }, nil)
}

func cmdBytes(t *testing.T, c protocol.Command) []byte {
	t.Helper()
	if c.V == 0 {
		c.V = protocol.Version
	}
	if c.IssuedAt.IsZero() {
		c.IssuedAt = time.Now()
	}
	if c.ExpiresAt.IsZero() {
		c.ExpiresAt = time.Now().Add(time.Minute)
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func stagerMustNotRun(t *testing.T, d *Dispatcher) {
	d.SetCredentialStager(func(string, string) error {
		t.Fatal("an unverified command reached the stager")
		return nil
	})
}

func rotation(t *testing.T, id string) []byte {
	return cmdBytes(t, protocol.Command{ID: id, Type: protocol.TypeRotateCredential, Credential: &protocol.Credential{Password: secret}})
}

func TestUnsignedCommandIsRefused(t *testing.T) {
	pub := &capture{}
	d := newDispatcher(pub)
	stagerMustNotRun(t, d)
	d.HandleMessage(nil, fakeMsg{payload: rotation(t, "cred-x"), unsigned: true})
	r := only(t, pub)
	if r.Status != protocol.StatusRejected || r.ErrorCode != protocol.ErrSignatureInvalid || r.ID != "cred-x" {
		t.Fatalf("got %+v", r)
	}
}

func TestCommandForAnotherDeviceIsRefused(t *testing.T) {
	pub := &capture{}
	d := newDispatcher(pub)
	stagerMustNotRun(t, d)
	d.HandleMessage(nil, fakeMsg{payload: rotation(t, "cred-x"), target: "dev-2"})
	if r := only(t, pub); r.ErrorCode != protocol.ErrSignatureInvalid {
		t.Fatalf("got %+v", r)
	}
}

func TestForgedSignatureIsRefused(t *testing.T) {
	pub := &capture{}
	d := newDispatcher(pub)
	stagerMustNotRun(t, d)
	_, forged, _ := ed25519.GenerateKey(rand.Reader)
	env := cmdsig.Seal(forged, cmdsig.DomainCommand, "dev-1", rotation(t, "cred-x"))
	kid, _ := d.keys.Current()
	env.KID = kid
	d.HandleMessage(nil, fakeMsg{payload: cmdsig.Wrap(env), unsigned: true})
	if r := only(t, pub); r.ErrorCode != protocol.ErrSignatureInvalid {
		t.Fatalf("got %+v", r)
	}
}

func TestRetainedCommandIsDropped(t *testing.T) {
	pub := &capture{}
	d := newDispatcher(pub)
	stagerMustNotRun(t, d)
	d.HandleMessage(nil, fakeMsg{payload: rotation(t, "cred-x"), retained: true})
	if len(pub.results) != 0 {
		t.Fatalf("got %+v", pub.results)
	}
}

func TestReplayedCommandRunsOnce(t *testing.T) {
	pub := &capture{}
	d := newDispatcher(pub)
	staged := 0
	d.SetCredentialStager(func(string, string) error { staged++; return nil })
	msg := fakeMsg{payload: rotation(t, "cred-1")}
	d.HandleMessage(nil, msg)
	d.HandleMessage(nil, msg)
	if staged != 1 {
		t.Fatalf("staged %d times", staged)
	}
	// The repeat sends nothing: a refusal could overwrite the real outcome.
	if len(pub.results) != 1 || pub.results[0].Status != protocol.StatusCompleted {
		t.Fatalf("got %+v", pub.results)
	}
}

func TestExpiryIsRequiredAndBounded(t *testing.T) {
	pub := &capture{}
	d := newDispatcher(pub)
	stagerMustNotRun(t, d)
	expired := cmdBytes(t, protocol.Command{ID: "cred-a", Type: protocol.TypeRotateCredential,
		ExpiresAt: time.Now().Add(-time.Second), Credential: &protocol.Credential{Password: secret}})
	future := cmdBytes(t, protocol.Command{ID: "cred-b", Type: protocol.TypeRotateCredential,
		ExpiresAt: time.Now().Add(time.Hour), Credential: &protocol.Credential{Password: secret}})
	d.HandleMessage(nil, fakeMsg{payload: expired})
	d.HandleMessage(nil, fakeMsg{payload: future})
	if len(pub.results) != 2 || pub.results[0].ErrorCode != protocol.ErrExpired || pub.results[1].ErrorCode != protocol.ErrInvalidCommand {
		t.Fatalf("got %+v", pub.results)
	}
}

func TestBroadcastNeedsMembershipAndAPlainCommand(t *testing.T) {
	pub := &capture{}
	d := newDispatcher(pub)
	ping := cmdBytes(t, protocol.Command{BatchID: "batch-1", Type: protocol.TypePing})

	// Group this device is not in: the topic is not one it listens to.
	d.HandleMessage(nil, fakeMsg{payload: ping, topic: protocol.BroadcastTopic("grp-2"), target: "group:grp-2"})
	// Signed for another group, delivered on ours.
	d.HandleMessage(nil, fakeMsg{payload: ping, topic: protocol.BroadcastTopic("grp-1"), target: "group:grp-2"})
	// A device command signed for the device, replayed onto the group topic.
	d.HandleMessage(nil, fakeMsg{payload: ping, topic: protocol.BroadcastTopic("grp-1"), target: "dev-1"})
	// A group-signed message naming a command id, or carrying a control type.
	d.HandleMessage(nil, fakeMsg{payload: cmdBytes(t, protocol.Command{ID: "x", BatchID: "b", Type: protocol.TypePing}),
		topic: protocol.BroadcastTopic("grp-1"), target: "group:grp-1"})
	d.HandleMessage(nil, fakeMsg{payload: cmdBytes(t, protocol.Command{BatchID: "b2", Type: protocol.TypeRotateCredential, Credential: &protocol.Credential{Password: secret}}),
		topic: protocol.BroadcastTopic("grp-1"), target: "group:grp-1"})
	for _, r := range pub.results {
		if r.Status != protocol.StatusRejected {
			t.Fatalf("expected only refusals, got %+v", r)
		}
	}

	pub.results = nil
	d.HandleMessage(nil, fakeMsg{payload: ping, topic: protocol.BroadcastTopic("grp-1"), target: "group:grp-1"})
	r := only(t, pub)
	if r.Kind != protocol.KindAccepted || r.ID != protocol.DeriveCommandID("batch-1", "dev-1") {
		t.Fatalf("got %+v", r)
	}
}

func TestKeyDeliveryIsTheOnlyUnsignedMessage(t *testing.T) {
	pub := &capture{}
	d := New("dev-1", config.Defaults().Exec, pub, slog.New(slog.NewTextHandler(io.Discard, nil)))
	k := testKeyring(t, false)
	replay, _ := cmdsig.NewReplayCache("", 0, time.Now())
	announced := make(chan struct{}, 1)
	d.SetAuthentication(k, replay, nil, func() { announced <- struct{}{} })
	staged := 0
	d.SetCredentialStager(func(string, string) error { staged++; return nil })

	// No key yet: a signed command is refused.
	d.HandleMessage(nil, fakeMsg{payload: rotation(t, "cred-1")})
	if staged != 0 || pub.results[0].ErrorCode != protocol.ErrSignatureInvalid {
		t.Fatalf("got %+v", pub.results)
	}

	// A certificate from someone else's release key is refused.
	_, otherRelease, _ := ed25519.GenerateKey(rand.Reader)
	bad := cmdsig.IssueCert(otherRelease, testSigner.Public().(ed25519.PublicKey), 1, time.Now(), time.Time{})
	d.HandleMessage(nil, fakeMsg{unsigned: true, payload: cmdBytes(t, protocol.Command{ID: "ckey-1", Type: protocol.TypeUpdateCommandKey,
		CommandKey: &protocol.CommandKeyCert{Cert: bad.Cert, Signature: bad.Signature}})})
	if r := pub.results[1]; r.ErrorCode != protocol.ErrCommandKeyInvalid {
		t.Fatalf("got %+v", r)
	}

	// The real certificate replayed under some command's id: not a delivery.
	good := testCert(1)
	d.HandleMessage(nil, fakeMsg{unsigned: true, payload: cmdBytes(t, protocol.Command{ID: "real-command-id", Type: protocol.TypeUpdateCommandKey,
		CommandKey: &protocol.CommandKeyCert{Cert: good.Cert, Signature: good.Signature}})})
	if r := pub.results[2]; r.ErrorCode != protocol.ErrSignatureInvalid {
		t.Fatalf("got %+v", r)
	}
	pub.results = pub.results[:2]
	if kid, _ := k.Current(); kid != "" {
		t.Fatal("certificate installed from a delivery without the ckey- prefix")
	}

	// The real one, unsigned: accepted, and the agent re-announces.
	d.HandleMessage(nil, fakeMsg{unsigned: true, payload: cmdBytes(t, protocol.Command{ID: "ckey-2", Type: protocol.TypeUpdateCommandKey,
		CommandKey: &protocol.CommandKeyCert{Cert: good.Cert, Signature: good.Signature}})})
	if r := pub.results[2]; r.Status != protocol.StatusCompleted {
		t.Fatalf("got %+v", r)
	}
	select {
	case <-announced:
	case <-time.After(time.Second):
		t.Fatal("no re-announce after the key changed")
	}

	d.HandleMessage(nil, fakeMsg{payload: rotation(t, "cred-2")})
	if staged != 1 {
		t.Fatal("signed command refused after the key arrived")
	}
}

func TestAllowListRefusesBeforeAnythingRuns(t *testing.T) {
	pub := &capture{}
	d := newDispatcher(pub)
	d.SetAllow(config.RestrictedAllow().Effective())
	for _, c := range []protocol.Command{
		{ID: "e1", Type: protocol.TypeExec, Command: "touch /tmp/should-not-exist"},
		{ID: "p1", Type: protocol.TypePtyOpen, Pty: &protocol.PtyOpen{SessionID: "session-1"}},
		{ID: "f1", Type: protocol.TypeFileGet, Transfer: &protocol.Transfer{URL: "/x", Token: "t", Path: "/tmp/x"}},
	} {
		d.HandleMessage(nil, fakeMsg{payload: cmdBytes(t, c)})
	}
	if len(pub.results) != 3 {
		t.Fatalf("got %+v", pub.results)
	}
	for _, r := range pub.results {
		if r.Status != protocol.StatusRejected || r.ErrorCode != protocol.ErrNotAllowed {
			t.Fatalf("got %+v", r)
		}
	}
	// Read-only and control-plane types still work.
	pub.results = nil
	d.SetCredentialStager(func(string, string) error { return nil })
	d.HandleMessage(nil, fakeMsg{payload: rotation(t, "cred-9")})
	if r := only(t, pub); r.Status != protocol.StatusCompleted {
		t.Fatalf("got %+v", r)
	}
}
