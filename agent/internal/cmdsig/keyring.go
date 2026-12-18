package cmdsig

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Keyring holds the command-signing key this agent trusts.
type Keyring struct {
	mu      sync.RWMutex
	release ed25519.PublicKey
	cert    *Cert
	signed  *SignedCert
	persist func(*SignedCert) error
}

// ReleaseKey decodes the base64 release key embedded at build time. Empty
// input (a build without one) returns nil and no error.
func ReleaseKey(b64 string) (ed25519.PublicKey, error) {
	if b64 == "" {
		return nil, nil
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("embedded release key is malformed")
	}
	return ed25519.PublicKey(raw), nil
}

// NewKeyring starts from the certificate in the config file, if any.
//
// With a release key, the stored certificate must verify against it like any
// other. Without one (a development build) the config file is trusted as it
// is: it is root-owned and 0600, and whoever can write it can also replace
// the binary. An error means the stored certificate was refused; the keyring
// is still usable and holds no key, so the agent accepts only a delivery
// of a certificate it can verify.
func NewKeyring(release ed25519.PublicKey, stored *SignedCert, persist func(*SignedCert) error, now time.Time) (*Keyring, error) {
	k := &Keyring{release: release, persist: persist}
	if stored == nil || stored.Cert == "" {
		return k, nil
	}
	var (
		c   *Cert
		err error
	)
	if release != nil {
		c, err = VerifyCert(*stored, release, now)
	} else {
		c, err = ParseCert(stored.Cert)
	}
	if err != nil {
		return k, fmt.Errorf("stored command-signing certificate refused: %w", err)
	}
	cp := *stored
	k.cert, k.signed = c, &cp
	return k, nil
}

// HasReleaseKey reports whether certificates can be accepted remotely.
func (k *Keyring) HasReleaseKey() bool { return k.release != nil }

// Current returns the key id and serial in force; "" and 0 without one.
func (k *Keyring) Current() (string, uint64) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.cert == nil {
		return "", 0
	}
	return k.cert.KeyID, k.cert.Serial
}

// Install accepts a delivered certificate. It must verify against the release
// key and carry a serial at least the current one; the same serial is only
// accepted for the same key (a no-op). Returns whether the key changed.
func (k *Keyring) Install(sc SignedCert, now time.Time) (bool, error) {
	if k.release == nil {
		return false, errors.New("this build has no release key, so it cannot verify a delivered certificate; " +
			"re-enroll, or put the certificate in the config file")
	}
	c, err := VerifyCert(sc, k.release, now)
	if err != nil {
		return false, err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.cert != nil {
		switch {
		case c.Serial < k.cert.Serial:
			return false, fmt.Errorf("certificate serial %d is older than the current %d", c.Serial, k.cert.Serial)
		case c.Serial == k.cert.Serial && c.KeyID != k.cert.KeyID:
			return false, fmt.Errorf("certificate serial %d is already in use by key %s", c.Serial, k.cert.KeyID)
		case c.Serial == k.cert.Serial:
			return false, nil
		}
	}
	cp := sc
	if k.persist != nil {
		if err := k.persist(&cp); err != nil {
			return false, fmt.Errorf("persist certificate: %w", err)
		}
	}
	k.cert, k.signed = c, &cp
	return true, nil
}

func (k *Keyring) current(now time.Time) (*Cert, error) {
	k.mu.RLock()
	c := k.cert
	k.mu.RUnlock()
	if c == nil {
		return nil, ErrNoKey
	}
	if c.Expired(now) {
		return nil, ErrKeyExpired
	}
	return c, nil
}

// OpenCommand verifies a message from a command topic and returns the payload
// that was signed. target is the device id, or "group:<id>" for a broadcast
// topic of a group this agent belongs to.
func (k *Keyring) OpenCommand(raw []byte, target string, now time.Time) ([]byte, error) {
	return k.open(raw, DomainCommand, target, now)
}

// OpenFrame verifies a terminal or log-follow input frame.
func (k *Keyring) OpenFrame(raw []byte, target string, now time.Time) ([]byte, error) {
	return k.open(raw, DomainFrame, target, now)
}

func (k *Keyring) open(raw []byte, domain, target string, now time.Time) ([]byte, error) {
	cert, err := k.current(now)
	if err != nil {
		return nil, err
	}
	env, err := ParseEnvelope(raw)
	if err != nil {
		return nil, err
	}
	return verify(env, domain, target, cert)
}
