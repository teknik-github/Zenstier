// Package pins enforces SPKI pinning on the agent's TLS connections: to the
// broker, and to the dashboard for enrollment, file transfers and self-update
// downloads.
//
// Pinning is checked after, never instead of, normal certificate
// verification: the chain must still verify against the CA file or the system
// store and match the host name. A pinned endpoint then additionally requires
// a certificate somewhere in the verified chain (leaf, intermediate or root)
// whose public key is in the pin set.
//
// A pin is the base64 (standard alphabet, padded) SHA-256 of the DER-encoded
// SubjectPublicKeyInfo, the value HPKP called pin-sha256 and curl accepts as
// --pinnedpubkey sha256//<pin>. Print one with scripts/tls-pin.sh.
//
// # Rotation without bricking
//
// Pins change through update_pins, sent by the server over the device's own
// authenticated command topic. A delivered set is never enforced straight
// away. It is kept as pending beside the enforced set, and a connection is
// accepted if it matches either. The first verified connection whose chain
// matches a pending set promotes that set to enforced and drops the old one
// along with anything delivered before it. So:
//
//   - a set with a typo never matches and is never enforced: the device keeps
//     working on the old set and the dashboard shows it as pending;
//   - the usual rotation (push "current + next", then rotate the certificate)
//     promotes on the next connection, while the current key still matches;
//   - a set without the current key (only "next") waits, still pending, until
//     the certificate actually changes, and is promoted by that connection.
//
// The one way to lose a device is to move the endpoint to a key in no set the
// device holds, which is why the server reports, per device, which set is
// enforced and which are pending.
//
// Pins delivered at enrollment follow the same rule, so a misconfigured
// server cannot make a fresh device unable to connect. An empty delivered set
// unpins the endpoint and takes effect at once: it can only widen what is
// accepted, never lock the device out.
package pins

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/zenstier/agent/internal/config"
)

// Endpoint names a pinned peer.
type Endpoint string

const (
	Broker Endpoint = "broker"
	Server Endpoint = "server"
)

// MaxPending bounds the delivered sets kept per endpoint, newest first.
const MaxPending = 3

// MaxPins bounds the pins in one set.
const MaxPins = 16

// Parse validates a pin and returns it in canonical form. A "sha256/" or
// "sha256//" prefix (HPKP, curl) is accepted and removed.
func Parse(s string) (string, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "sha256//")
	s = strings.TrimPrefix(s, "sha256/")
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw) != sha256.Size {
		return "", fmt.Errorf("invalid pin %q: want base64 of a 32-byte SHA-256", s)
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// ParseList validates, canonicalises, de-duplicates and sorts pins.
func ParseList(in []string) ([]string, error) {
	if len(in) > MaxPins {
		return nil, fmt.Errorf("too many pins (%d, max %d)", len(in), MaxPins)
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		p, err := Parse(s)
		if err != nil {
			return nil, err
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out, nil
}

// SPKI returns the pin of a certificate's public key.
func SPKI(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(sum[:])
}

// MatchChains reports whether any certificate in any verified chain has a
// key in pins.
func MatchChains(chains [][]*x509.Certificate, pins []string) bool {
	if len(pins) == 0 {
		return false
	}
	want := make(map[string]bool, len(pins))
	for _, p := range pins {
		want[p] = true
	}
	for _, chain := range chains {
		for _, cert := range chain {
			if want[SPKI(cert)] {
				return true
			}
		}
	}
	return false
}

// ErrNoMatch is returned (wrapped) when a pinned endpoint presents a chain
// with no pinned key.
var ErrNoMatch = errors.New("certificate chain matches no pinned public key")

// Store holds the pin sets in force and persists every change. It is the only
// writer of config.TLSPins after enrollment.
type Store struct {
	mu    sync.Mutex
	state config.TLSPins
	// save persists a copy of the state, under the config file's own lock.
	save func(config.TLSPins) error
	// onPromote is told about every promotion, for logging.
	onPromote func(Endpoint, string)
}

// NewStore wraps the pins loaded from the config. save may be nil (tests).
func NewStore(initial config.TLSPins, save func(config.TLSPins) error) *Store {
	return &Store{state: clone(initial), save: save}
}

// OnPromote registers a callback for promotions. Must be set before use.
func (s *Store) OnPromote(fn func(Endpoint, string)) { s.onPromote = fn }

func (s *Store) endpoint(e Endpoint) *config.EndpointPins {
	if e == Broker {
		return &s.state.Broker
	}
	return &s.state.Server
}

// Snapshot returns a copy of the current state.
func (s *Store) Snapshot() config.TLSPins {
	s.mu.Lock()
	defer s.mu.Unlock()
	return clone(s.state)
}

// Pinned reports whether the endpoint has an enforced or pending set.
func (s *Store) Pinned(e Endpoint) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	ep := s.endpoint(e)
	return len(ep.Pins) > 0 || len(ep.Pending) > 0
}

// HasPending reports whether the endpoint has a delivered set not yet seen.
func (s *Store) HasPending(e Endpoint) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.endpoint(e).Pending) > 0
}

// Verify checks verified chains against an endpoint's pins, promoting a
// pending set that matched. It is the whole pinning decision:
//
//   - nothing enforced and nothing pending: accept (not pinned);
//   - a pending set matches: promote it, accept;
//   - the enforced set is empty or matches: accept;
//   - otherwise refuse.
func (s *Store) Verify(e Endpoint, chains [][]*x509.Certificate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ep := s.endpoint(e)
	if len(ep.Pins) == 0 && len(ep.Pending) == 0 {
		return nil
	}
	for i, set := range ep.Pending {
		if !MatchChains(chains, set.Pins) {
			continue
		}
		prev := *ep
		ep.ID, ep.Pins = set.ID, append([]string(nil), set.Pins...)
		// Sets delivered after the winner may still be needed; older ones
		// and the previous enforced set are superseded.
		ep.Pending = append([]config.PinSet(nil), ep.Pending[:i]...)
		if err := s.persistLocked(); err != nil {
			// Keep enforcing what is on disk, so a restart behaves the same.
			*ep = prev
			return nil
		}
		if s.onPromote != nil {
			s.onPromote(e, set.ID)
		}
		return nil
	}
	if len(ep.Pins) == 0 || MatchChains(chains, ep.Pins) {
		return nil
	}
	return fmt.Errorf("%s: %w (presented %s)", e, ErrNoMatch, describe(chains))
}

// Stage records a delivered pin set for both endpoints. A set equal to the
// enforced one only takes the new id; an empty set unpins at once; anything
// else becomes pending until a connection matches it. Staging the same id
// again is a no-op.
func (s *Store) Stage(id string, broker, server []string) error {
	if id == "" {
		return errors.New("pin set id is empty")
	}
	b, err := ParseList(broker)
	if err != nil {
		return fmt.Errorf("broker pins: %w", err)
	}
	sv, err := ParseList(server)
	if err != nil {
		return fmt.Errorf("server pins: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := clone(s.state)
	changed := stageOne(&s.state.Broker, id, b)
	changed = stageOne(&s.state.Server, id, sv) || changed
	if !changed {
		return nil
	}
	if err := s.persistLocked(); err != nil {
		s.state = prev
		return err
	}
	return nil
}

func stageOne(ep *config.EndpointPins, id string, pins []string) bool {
	if ep.ID == id {
		return false
	}
	if equal(ep.Pins, pins) || len(pins) == 0 {
		// Same keys under a new id, or unpinning: neither can refuse a
		// connection that works today.
		ep.ID, ep.Pins, ep.Pending = id, pins, nil
		return true
	}
	for i, p := range ep.Pending {
		if p.ID == id {
			if equal(p.Pins, pins) {
				return false
			}
			ep.Pending = append(ep.Pending[:i:i], ep.Pending[i+1:]...)
			break
		}
	}
	next := append([]config.PinSet{{ID: id, Pins: pins}}, ep.Pending...)
	if len(next) > MaxPending {
		next = next[:MaxPending]
	}
	ep.Pending = next
	return true
}

func (s *Store) persistLocked() error {
	if s.save == nil {
		return nil
	}
	return s.save(clone(s.state))
}

// VerifyConnection returns a tls.Config.VerifyConnection hook for e. Go runs
// it after its own chain and host name verification, so VerifiedChains is
// set.
func (s *Store) VerifyConnection(e Endpoint) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		return s.Verify(e, cs.VerifiedChains)
	}
}

func describe(chains [][]*x509.Certificate) string {
	if len(chains) == 0 || len(chains[0]) == 0 {
		return "no verified chain"
	}
	leaf := chains[0][0]
	return fmt.Sprintf("%q with key %s", leaf.Subject.CommonName, SPKI(leaf))
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func clone(p config.TLSPins) config.TLSPins {
	cp := func(e config.EndpointPins) config.EndpointPins {
		out := config.EndpointPins{ID: e.ID, Pins: append([]string(nil), e.Pins...)}
		for _, set := range e.Pending {
			out.Pending = append(out.Pending, config.PinSet{ID: set.ID, Pins: append([]string(nil), set.Pins...)})
		}
		return out
	}
	return config.TLSPins{Broker: cp(p.Broker), Server: cp(p.Server)}
}
