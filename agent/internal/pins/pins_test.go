package pins

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zenstier/agent/internal/config"
)

func newCert(t *testing.T, cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
	}
	signer, signerKey := tmpl, key
	if parent == nil {
		tmpl.IsCA = true
		tmpl.KeyUsage = x509.KeyUsageCertSign
	} else {
		signer, signerKey = parent, parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

type chainSet struct {
	ca, leaf, otherLeaf *x509.Certificate
}

func chains(t *testing.T) chainSet {
	ca, caKey := newCert(t, "ca", nil, nil)
	leaf, _ := newCert(t, "broker", ca, caKey)
	other, _ := newCert(t, "broker-next", ca, caKey)
	return chainSet{ca: ca, leaf: leaf, otherLeaf: other}
}

func TestParse(t *testing.T) {
	sum := sha256.Sum256([]byte("x"))
	pin := base64.StdEncoding.EncodeToString(sum[:])
	for _, in := range []string{pin, "sha256/" + pin, "sha256//" + pin, " " + pin + " "} {
		got, err := Parse(in)
		if err != nil || got != pin {
			t.Errorf("Parse(%q) = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "abc", base64.StdEncoding.EncodeToString(sum[:16]), strings.Repeat("0", 64)} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) accepted", bad)
		}
	}
	list, err := ParseList([]string{pin, "sha256//" + pin})
	if err != nil || len(list) != 1 {
		t.Errorf("ParseList dedupe = %v, %v", list, err)
	}
}

func TestMatchChainsAnyCertificateInChain(t *testing.T) {
	c := chains(t)
	chain := [][]*x509.Certificate{{c.leaf, c.ca}}
	if !MatchChains(chain, []string{SPKI(c.leaf)}) {
		t.Error("leaf pin should match")
	}
	if !MatchChains(chain, []string{SPKI(c.ca)}) {
		t.Error("CA pin should match")
	}
	if MatchChains(chain, []string{SPKI(c.otherLeaf)}) {
		t.Error("unrelated pin matched")
	}
	if MatchChains(chain, nil) {
		t.Error("empty pin set matched")
	}
}

func TestVerifyUnpinnedAcceptsAnything(t *testing.T) {
	c := chains(t)
	s := NewStore(config.TLSPins{}, nil)
	if err := s.Verify(Broker, [][]*x509.Certificate{{c.leaf, c.ca}}); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyMismatchRefused(t *testing.T) {
	c := chains(t)
	s := NewStore(config.TLSPins{Broker: config.EndpointPins{ID: "a", Pins: []string{SPKI(c.otherLeaf)}}}, nil)
	err := s.Verify(Broker, [][]*x509.Certificate{{c.leaf}})
	if !errors.Is(err, ErrNoMatch) {
		t.Fatalf("want ErrNoMatch, got %v", err)
	}
	// The server endpoint is independent.
	if err := s.Verify(Server, [][]*x509.Certificate{{c.leaf}}); err != nil {
		t.Fatalf("server endpoint is unpinned: %v", err)
	}
}

func TestRotationKeepsOldSetUntilNewOneSeen(t *testing.T) {
	c := chains(t)
	current, next := SPKI(c.leaf), SPKI(c.otherLeaf)
	var saved []config.TLSPins
	s := NewStore(config.TLSPins{Broker: config.EndpointPins{ID: "v1", Pins: []string{current}}},
		func(p config.TLSPins) error { saved = append(saved, p); return nil })

	// A set with only the next key: pending, the old key still works.
	if err := s.Stage("v2", []string{next}, nil); err != nil {
		t.Fatal(err)
	}
	snap := s.Snapshot()
	if snap.Broker.ID != "v1" || len(snap.Broker.Pending) != 1 || snap.Broker.Pending[0].ID != "v2" {
		t.Fatalf("staged state = %+v", snap.Broker)
	}
	if err := s.Verify(Broker, [][]*x509.Certificate{{c.leaf}}); err != nil {
		t.Fatalf("old certificate refused while new set pending: %v", err)
	}
	if s.Snapshot().Broker.ID != "v1" {
		t.Fatal("old set dropped before the new one was seen")
	}

	// The certificate rotates: the pending set matches and is promoted.
	if err := s.Verify(Broker, [][]*x509.Certificate{{c.otherLeaf}}); err != nil {
		t.Fatalf("new certificate refused: %v", err)
	}
	snap = s.Snapshot()
	if snap.Broker.ID != "v2" || len(snap.Broker.Pending) != 0 || snap.Broker.Pins[0] != next {
		t.Fatalf("after promotion = %+v", snap.Broker)
	}
	// And now the old key is refused.
	if err := s.Verify(Broker, [][]*x509.Certificate{{c.leaf}}); !errors.Is(err, ErrNoMatch) {
		t.Fatalf("old key still accepted after promotion: %v", err)
	}
	if len(saved) != 2 || saved[1].Broker.ID != "v2" {
		t.Fatalf("persisted %d times: %+v", len(saved), saved)
	}
}

func TestTypoSetNeverEnforced(t *testing.T) {
	c := chains(t)
	sum := sha256.Sum256([]byte("typo"))
	typo := base64.StdEncoding.EncodeToString(sum[:])
	s := NewStore(config.TLSPins{Broker: config.EndpointPins{ID: "v1", Pins: []string{SPKI(c.leaf)}}}, nil)
	if err := s.Stage("bad", []string{typo}, nil); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := s.Verify(Broker, [][]*x509.Certificate{{c.leaf}}); err != nil {
			t.Fatalf("connection %d refused: %v", i, err)
		}
	}
	if s.Snapshot().Broker.ID != "v1" {
		t.Fatal("typo set enforced")
	}
}

func TestCurrentPlusNextPromotesOnNextConnection(t *testing.T) {
	c := chains(t)
	current, next := SPKI(c.leaf), SPKI(c.otherLeaf)
	s := NewStore(config.TLSPins{}, nil)
	// Enrollment-style: nothing enforced yet, set pending.
	if err := s.Stage("v1", []string{current, next}, nil); err != nil {
		t.Fatal(err)
	}
	if s.Snapshot().Broker.ID != "" {
		t.Fatal("delivered set enforced before a connection matched it")
	}
	if err := s.Verify(Broker, [][]*x509.Certificate{{c.leaf}}); err != nil {
		t.Fatal(err)
	}
	if s.Snapshot().Broker.ID != "v1" {
		t.Fatal("matching connection did not promote the set")
	}
	if err := s.Verify(Broker, [][]*x509.Certificate{{c.otherLeaf}}); err != nil {
		t.Fatalf("next key refused: %v", err)
	}
}

func TestPromotionKeepsNewerPendingSets(t *testing.T) {
	c := chains(t)
	sum := sha256.Sum256([]byte("later"))
	later := base64.StdEncoding.EncodeToString(sum[:])
	s := NewStore(config.TLSPins{Broker: config.EndpointPins{ID: "v1", Pins: []string{later}}}, nil)
	_ = s.Stage("v2", []string{SPKI(c.leaf)}, nil)
	_ = s.Stage("v3", []string{later, SPKI(c.otherLeaf)}, nil)
	if err := s.Verify(Broker, [][]*x509.Certificate{{c.leaf}}); err != nil {
		t.Fatal(err)
	}
	b := s.Snapshot().Broker
	if b.ID != "v2" || len(b.Pending) != 1 || b.Pending[0].ID != "v3" {
		t.Fatalf("state = %+v", b)
	}
}

func TestEmptySetUnpinsImmediately(t *testing.T) {
	c := chains(t)
	s := NewStore(config.TLSPins{Broker: config.EndpointPins{ID: "v1", Pins: []string{SPKI(c.otherLeaf)}}}, nil)
	if err := s.Stage("v2", nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Verify(Broker, [][]*x509.Certificate{{c.leaf}}); err != nil {
		t.Fatalf("unpinned endpoint refused: %v", err)
	}
	if s.Snapshot().Broker.ID != "v2" {
		t.Fatal("unpin not recorded")
	}
}

func TestStageIdempotentAndBounded(t *testing.T) {
	s := NewStore(config.TLSPins{}, nil)
	pin := func(i int) string {
		sum := sha256.Sum256([]byte{byte(i)})
		return base64.StdEncoding.EncodeToString(sum[:])
	}
	for i := 0; i < 5; i++ {
		if err := s.Stage("v"+string(rune('0'+i)), []string{pin(i)}, nil); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.Stage("v4", []string{pin(4)}, nil)
	b := s.Snapshot().Broker
	if len(b.Pending) != MaxPending || b.Pending[0].ID != "v4" {
		t.Fatalf("pending = %+v", b.Pending)
	}
	if err := s.Stage("bad", []string{"nope"}, nil); err == nil {
		t.Fatal("invalid pin staged")
	}
}

func TestSaveFailureRollsBackStage(t *testing.T) {
	sum := sha256.Sum256([]byte("x"))
	pin := base64.StdEncoding.EncodeToString(sum[:])
	s := NewStore(config.TLSPins{}, func(config.TLSPins) error { return errors.New("disk full") })
	if err := s.Stage("v1", []string{pin}, nil); err == nil {
		t.Fatal("stage reported success without persisting")
	}
	if s.Pinned(Broker) {
		t.Fatal("unpersisted set kept in memory")
	}
}

// End to end through a real handshake: chain verification still happens, and
// the pin is checked after it.
func TestHTTPClientEnforcesServerPins(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	leaf := srv.Certificate()
	roots := x509.NewCertPool()
	roots.AddCert(leaf)

	client := func(s *Store) *http.Client {
		c := s.HTTPClient(5 * time.Second)
		c.Transport.(*http.Transport).TLSClientConfig.RootCAs = roots
		return c
	}

	good := NewStore(config.TLSPins{Server: config.EndpointPins{ID: "a", Pins: []string{SPKI(leaf)}}}, nil)
	resp, err := client(good).Get(srv.URL)
	if err != nil {
		t.Fatalf("pinned server refused: %v", err)
	}
	resp.Body.Close()

	sum := sha256.Sum256([]byte("other"))
	bad := NewStore(config.TLSPins{Server: config.EndpointPins{ID: "a", Pins: []string{base64.StdEncoding.EncodeToString(sum[:])}}}, nil)
	if _, err := client(bad).Get(srv.URL); err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Fatalf("mismatched pin accepted: %v", err)
	}

	// A matching pin does not excuse a chain that does not verify.
	untrusted := NewStore(config.TLSPins{Server: config.EndpointPins{ID: "a", Pins: []string{SPKI(leaf)}}}, nil)
	if _, err := untrusted.HTTPClient(5 * time.Second).Get(srv.URL); err == nil {
		t.Fatal("unverified chain accepted because its pin matched")
	}

	// The probe promotes a pending set.
	probe := NewStore(config.TLSPins{}, nil)
	_ = probe.Stage("v1", nil, []string{SPKI(leaf)})
	if probe.Snapshot().Server.ID == "v1" {
		t.Fatal("set enforced before the probe")
	}
	dialer := &tls.Dialer{Config: &tls.Config{RootCAs: roots, ServerName: "example.com", VerifyConnection: probe.VerifyConnection(Server)}}
	conn, err := dialer.DialContext(context.Background(), "tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("probe dial: %v", err)
	}
	conn.Close()
	if probe.Snapshot().Server.ID != "v1" {
		t.Fatal("probe connection did not promote the pending set")
	}
}
