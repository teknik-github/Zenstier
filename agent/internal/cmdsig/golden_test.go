package cmdsig

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"testing"
	"time"
)

// Golden vectors shared with src/lib/command-signing.test.mjs. The server
// signs these exact bytes; if either side drifts, every agent refuses every
// command. Keys come from fixed seeds (0x00..0x1f signing, 0x20..0x3f release).
const (
	goldenSigningSeed = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	goldenReleaseSeed = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
	goldenSigningPub  = "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg="
	goldenReleasePub  = "Kay64UG8yvCyLhqU000LxzYeUm0L/hLIl5S8kyKWbdc="
	goldenKeyID       = "csk-56475aa75463474c"

	goldenCert = "zenstier-command-key-cert-v1\n" +
		"purpose=command-signing\n" +
		"key_id=csk-56475aa75463474c\n" +
		"public_key=A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=\n" +
		"serial=7\n" +
		"issued_at=2026-12-18T00:00:00Z\n" +
		"not_after=2036-12-18T00:00:00Z\n"
	goldenCertSig = "jlXkBVfSfxJOfeJb4GOg6GmX/d90SVX2uLTI8yqWm7vVnMh/24+BvlBCB7CliVqiNiXU6Q24Aq2D8SETIffjBA=="

	goldenCommand    = `{"v":1,"id":"golden-1","type":"exec","issued_at":"2026-12-18T00:00:00.000Z","expires_at":"2026-12-18T00:05:00.000Z","command":"uptime"}`
	goldenCommandSig = "gCL/RgwS8TIyGPlECvfENZ9dAfOADQLIH+2WyOB7ATa7OF4/ji4WD/FRAFDQJ+EXzYgcprRHS2wFfifm91BWDA=="

	goldenBroadcast    = `{"v":1,"batch_id":"batch-1","type":"exec","issued_at":"2026-12-18T00:00:00.000Z","expires_at":"2026-12-18T00:05:00.000Z","command":"id"}`
	goldenBroadcastSig = "lXUZ9QGbp3It5jCSBXXfxNMgIqY0AN8+5vDe/UtyJL3OY84zaA4aYk2Tw0W1DQDmidhwn9bAYvby5bbF6olkBg=="

	goldenFrame    = `{"t":"i","d":"bHMK","seq":1797552000000000}`
	goldenFrameSig = "3i/VJaUCA31eZcXRvf9h7R+0qAZTz26gNNUBEneYbMI7oCop92gQhHdWPuV2qyGOD1nEvWbBlEebGDlywB0ECw=="
)

func seedKey(t *testing.T, seedHex string) ed25519.PrivateKey {
	t.Helper()
	seed, err := hex.DecodeString(seedHex)
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.NewKeyFromSeed(seed)
}

var goldenNow = time.Date(2026, 12, 18, 0, 1, 0, 0, time.UTC)

func TestGoldenKeys(t *testing.T) {
	signing := seedKey(t, goldenSigningSeed)
	release := seedKey(t, goldenReleaseSeed)
	pub := signing.Public().(ed25519.PublicKey)
	if got := base64.StdEncoding.EncodeToString(pub); got != goldenSigningPub {
		t.Fatalf("signing pub %s", got)
	}
	if got := base64.StdEncoding.EncodeToString(release.Public().(ed25519.PublicKey)); got != goldenReleasePub {
		t.Fatalf("release pub %s", got)
	}
	if got := KeyID(pub); got != goldenKeyID {
		t.Fatalf("key id %s", got)
	}
	text := CertText(pub, 7, time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC), time.Date(2036, 12, 18, 0, 0, 0, 0, time.UTC))
	if text != goldenCert {
		t.Fatalf("cert text drifted:\n%s", text)
	}
}

func TestGoldenCertificateVerifies(t *testing.T) {
	rel, _ := ReleaseKey(goldenReleasePub)
	c, err := VerifyCert(SignedCert{Cert: goldenCert, Signature: goldenCertSig}, rel, goldenNow)
	if err != nil {
		t.Fatal(err)
	}
	if c.KeyID != goldenKeyID || c.Serial != 7 {
		t.Fatalf("parsed %+v", c)
	}
}

func goldenKeyring(t *testing.T) *Keyring {
	t.Helper()
	rel, _ := ReleaseKey(goldenReleasePub)
	k, err := NewKeyring(rel, &SignedCert{Cert: goldenCert, Signature: goldenCertSig}, nil, goldenNow)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func goldenEnvelope(target, payload, sig string) []byte {
	return Wrap(Envelope{
		KID: goldenKeyID, Target: target,
		Payload: base64.StdEncoding.EncodeToString([]byte(payload)), Sig: sig,
	})
}

func TestGoldenSignaturesVerify(t *testing.T) {
	k := goldenKeyring(t)
	cases := []struct {
		name, domain, target, payload, sig string
	}{
		{"command", DomainCommand, "dev-golden", goldenCommand, goldenCommandSig},
		{"broadcast", DomainCommand, "group:grp-1", goldenBroadcast, goldenBroadcastSig},
		{"frame", DomainFrame, "pty/dev-golden/session-0001", goldenFrame, goldenFrameSig},
	}
	for _, c := range cases {
		raw := goldenEnvelope(c.target, c.payload, c.sig)
		got, err := k.open(raw, c.domain, c.target, goldenNow)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if string(got) != c.payload {
			t.Fatalf("%s: payload %s", c.name, got)
		}
		// Go signs the same bytes (ed25519 is deterministic).
		env := Seal(seedKey(t, goldenSigningSeed), c.domain, c.target, []byte(c.payload))
		if env.Sig != c.sig {
			t.Fatalf("%s: Go signature %s differs from the golden one", c.name, env.Sig)
		}
	}
}
