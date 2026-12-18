package cmdsig

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// Domains. A signature made for one can never verify as the other.
const (
	DomainCommand = "zenstier-cmd-v1"
	DomainFrame   = "zenstier-frame-v1"
)

// MaxPayload bounds a signed payload (the broker caps messages at 256 KiB).
const MaxPayload = 192 << 10

// Envelope is the "zsig" member of a signed message:
//
//	{"zsig":{"kid":"csk-…","target":"dev-1","payload":"<base64>","sig":"<base64>"}, …}
//
// The signature is over Message(domain, target, kid, payload bytes). The
// payload is the exact JSON the agent acts on; any other members of the
// outer object are a plain copy for agents that predate signing and are
// never read by an agent that verifies.
type Envelope struct {
	KID     string `json:"kid"`
	Target  string `json:"target"`
	Payload string `json:"payload"`
	Sig     string `json:"sig"`
}

type wire struct {
	ZSig *Envelope `json:"zsig"`
}

// Message is the byte string that is signed.
//
//	domain "\n" target "\n" kid "\n" payload
//
// Target is the device id or "group:<id>" for a command, and
// "pty/<device>/<session>" or "logs/<device>/<session>" for a frame. None of
// the first three may contain a newline, so the split is unambiguous.
func Message(domain, target, kid string, payload []byte) []byte {
	out := make([]byte, 0, len(domain)+len(target)+len(kid)+3+len(payload))
	out = append(out, domain...)
	out = append(out, '\n')
	out = append(out, target...)
	out = append(out, '\n')
	out = append(out, kid...)
	out = append(out, '\n')
	return append(out, payload...)
}

// Errors from Open. Each is a refusal; none of them runs anything.
var (
	ErrUnsigned     = errors.New("message is not signed")
	ErrNoKey        = errors.New("this agent has no command-signing key yet")
	ErrUnknownKey   = errors.New("signed with a key this agent does not hold")
	ErrBadSignature = errors.New("signature does not verify")
	ErrWrongTarget  = errors.New("signed for a different target")
	ErrKeyExpired   = errors.New("command-signing certificate has expired")
	ErrMalformed    = errors.New("malformed signed envelope")
)

// ParseEnvelope extracts the envelope from a raw message, or ErrUnsigned.
func ParseEnvelope(raw []byte) (*Envelope, error) {
	var w wire
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, ErrMalformed
	}
	if w.ZSig == nil {
		return nil, ErrUnsigned
	}
	return w.ZSig, nil
}

// UnverifiedPayload is the inner payload of an envelope, or the raw message
// when it is not one. Never act on it: it exists to address a refusal and to
// recognise the self-authenticating key delivery.
func UnverifiedPayload(raw []byte) []byte {
	env, err := ParseEnvelope(raw)
	if err != nil {
		return raw
	}
	p, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return raw
	}
	return p
}

// verify checks one envelope against a key. expectTarget must be what this
// agent computed from the topic, not what the envelope claims.
func verify(env *Envelope, domain, expectTarget string, cert *Cert) ([]byte, error) {
	if env.KID == "" || env.Sig == "" || env.Payload == "" {
		return nil, ErrMalformed
	}
	if env.KID != cert.KeyID {
		return nil, fmt.Errorf("%w (%s, holding %s)", ErrUnknownKey, env.KID, cert.KeyID)
	}
	if env.Target != expectTarget {
		return nil, fmt.Errorf("%w (%q, expected %q)", ErrWrongTarget, env.Target, expectTarget)
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil || len(payload) == 0 || len(payload) > MaxPayload {
		return nil, ErrMalformed
	}
	sig, err := base64.StdEncoding.DecodeString(env.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, ErrMalformed
	}
	if !ed25519.Verify(cert.PublicKey, Message(domain, expectTarget, env.KID, payload), sig) {
		return nil, ErrBadSignature
	}
	return payload, nil
}

// Seal builds an envelope. The agent never signs anything; tests and the
// verify tooling use it.
func Seal(priv ed25519.PrivateKey, domain, target string, payload []byte) Envelope {
	kid := KeyID(priv.Public().(ed25519.PublicKey))
	sig := ed25519.Sign(priv, Message(domain, target, kid, payload))
	return Envelope{
		KID:     kid,
		Target:  target,
		Payload: base64.StdEncoding.EncodeToString(payload),
		Sig:     base64.StdEncoding.EncodeToString(sig),
	}
}

// Wrap returns {"zsig": env} as JSON. Tests only.
func Wrap(env Envelope) []byte {
	out, _ := json.Marshal(wire{ZSig: &env})
	return out
}
