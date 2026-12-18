// Package cmdsig authenticates what the server sends the agent.
//
// The broker only proves that a message came from some holder of a backend
// credential. Anyone who has one (a leaked .env, the CA key, a reachable
// broker with a weak password) could otherwise publish a command and get
// root on every host. So every command, and every terminal or log-follow
// input frame, is signed by the dashboard with a dedicated ed25519 key, and
// the agent refuses anything that does not verify.
//
// The agent learns that key from a command-signing key certificate, signed
// by the operator's offline release key (the one embedded at build time for
// self-update, buildinfo.UpdatePublicKey). A certificate is
// self-authenticating, so it can travel over any channel; a newer serial
// replaces an older one and nothing rolls back to a lower serial.
//
// Nothing here parses JSON before verifying: a signature covers the exact
// bytes of the payload, with a domain prefix and the target it is meant for.
// The formats are pinned by golden vectors shared with src/lib/command-signing.ts.
package cmdsig

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// CertHeader opens every certificate and separates it from every other
// message the release key signs (release manifests start with
// "zenstier-agent-release").
const CertHeader = "zenstier-command-key-cert-v1"

// PurposeCommandSigning is the only purpose this agent accepts.
const PurposeCommandSigning = "command-signing"

// SignedCert is a certificate as it travels and as it is stored: the exact
// text the release key signed, and the base64 signature over it.
type SignedCert struct {
	Cert      string `json:"cert" yaml:"cert"`
	Signature string `json:"signature" yaml:"signature"`
}

// Cert is a parsed certificate.
type Cert struct {
	KeyID     string
	PublicKey ed25519.PublicKey
	Serial    uint64
	IssuedAt  time.Time
	// NotAfter is zero when the certificate does not expire.
	NotAfter time.Time
}

// KeyID names a command-signing public key: "csk-" and the first 16 hex
// digits of its SHA-256. Derived, so a certificate cannot name one key and
// carry another.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "csk-" + hex.EncodeToString(sum[:8])
}

// ParseCert reads certificate text WITHOUT checking its signature. Use
// VerifyCert for anything that did not come from a trusted local source.
func ParseCert(text string) (*Cert, error) {
	if len(text) > 4096 {
		return nil, errors.New("certificate too long")
	}
	if !strings.HasSuffix(text, "\n") {
		return nil, errors.New("certificate must end with a newline")
	}
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(lines) == 0 || lines[0] != CertHeader {
		return nil, fmt.Errorf("not a %s certificate", CertHeader)
	}
	fields := map[string]string{}
	for _, line := range lines[1:] {
		k, v, ok := strings.Cut(line, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("malformed certificate line %q", line)
		}
		switch k {
		case "purpose", "key_id", "public_key", "serial", "issued_at", "not_after":
		default:
			return nil, fmt.Errorf("unknown certificate field %q", k)
		}
		if _, dup := fields[k]; dup {
			return nil, fmt.Errorf("duplicate certificate field %q", k)
		}
		fields[k] = v
	}
	if fields["purpose"] != PurposeCommandSigning {
		return nil, fmt.Errorf("certificate purpose is %q, want %q", fields["purpose"], PurposeCommandSigning)
	}
	raw, err := base64.StdEncoding.DecodeString(fields["public_key"])
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("certificate public_key is not a base64 ed25519 key")
	}
	pub := ed25519.PublicKey(raw)
	if fields["key_id"] != KeyID(pub) {
		return nil, fmt.Errorf("certificate key_id %q does not match its public key", fields["key_id"])
	}
	serial, err := strconv.ParseUint(fields["serial"], 10, 64)
	if err != nil || serial == 0 || fields["serial"] != strconv.FormatUint(serial, 10) {
		return nil, errors.New("certificate serial must be a positive decimal integer")
	}
	issued, err := time.Parse(time.RFC3339, fields["issued_at"])
	if err != nil {
		return nil, errors.New("certificate issued_at is not RFC 3339")
	}
	c := &Cert{KeyID: fields["key_id"], PublicKey: pub, Serial: serial, IssuedAt: issued}
	if v, ok := fields["not_after"]; ok {
		if c.NotAfter, err = time.Parse(time.RFC3339, v); err != nil {
			return nil, errors.New("certificate not_after is not RFC 3339")
		}
	}
	return c, nil
}

// VerifyCert checks the release key's signature, then parses.
func VerifyCert(sc SignedCert, releaseKey ed25519.PublicKey, now time.Time) (*Cert, error) {
	if len(releaseKey) != ed25519.PublicKeySize {
		return nil, errors.New("no release key to verify the certificate with")
	}
	sig, err := base64.StdEncoding.DecodeString(sc.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("malformed certificate signature")
	}
	if !ed25519.Verify(releaseKey, []byte(sc.Cert), sig) {
		return nil, errors.New("certificate signature does not verify against the release key")
	}
	c, err := ParseCert(sc.Cert)
	if err != nil {
		return nil, err
	}
	if c.Expired(now) {
		return nil, fmt.Errorf("certificate %s expired at %s", c.KeyID, c.NotAfter.Format(time.RFC3339))
	}
	return c, nil
}

// Expired reports whether the certificate's not_after has passed.
func (c *Cert) Expired(now time.Time) bool {
	return !c.NotAfter.IsZero() && now.After(c.NotAfter)
}

// CertText builds certificate text in the one accepted layout. Used by tests;
// scripts/agent-release.ts writes the same bytes.
func CertText(pub ed25519.PublicKey, serial uint64, issued, notAfter time.Time) string {
	var b strings.Builder
	b.WriteString(CertHeader + "\n")
	b.WriteString("purpose=" + PurposeCommandSigning + "\n")
	b.WriteString("key_id=" + KeyID(pub) + "\n")
	b.WriteString("public_key=" + base64.StdEncoding.EncodeToString(pub) + "\n")
	b.WriteString("serial=" + strconv.FormatUint(serial, 10) + "\n")
	b.WriteString("issued_at=" + issued.UTC().Format(time.RFC3339) + "\n")
	if !notAfter.IsZero() {
		b.WriteString("not_after=" + notAfter.UTC().Format(time.RFC3339) + "\n")
	}
	return b.String()
}

// IssueCert signs certificate text with a release private key. Tests only.
func IssueCert(release ed25519.PrivateKey, pub ed25519.PublicKey, serial uint64, issued, notAfter time.Time) SignedCert {
	text := CertText(pub, serial, issued, notAfter)
	return SignedCert{Cert: text, Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(release, []byte(text)))}
}
