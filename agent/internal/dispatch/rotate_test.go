package dispatch

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"

	"github.com/zenstier/agent/internal/cmdsig"
	"github.com/zenstier/agent/internal/config"
	"github.com/zenstier/agent/internal/protocol"
)

type capture struct {
	mu      sync.Mutex
	results []protocol.Result
}

func (c *capture) PublishResult(r *protocol.Result) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.results = append(c.results, *r)
	return nil
}

// fakeMsg is an inbound message. Payload() seals payload with the test
// signing key for the topic's target, as the dashboard would, unless
// unsigned is set; see sign_test.go.
type fakeMsg struct {
	mqtt.Message
	payload  []byte
	topic    string
	target   string
	retained bool
	unsigned bool
}

func (m fakeMsg) Payload() []byte {
	if m.unsigned {
		return m.payload
	}
	target := m.target
	if target == "" {
		target = "dev-1"
	}
	return cmdsig.Wrap(cmdsig.Seal(testSigner, cmdsig.DomainCommand, target, m.payload))
}

func (m fakeMsg) Topic() string {
	if m.topic == "" {
		return "zenstier/dev-1/command"
	}
	return m.topic
}

func (m fakeMsg) Retained() bool { return m.retained }

const secret = "s3cret-password-that-is-long-enough-xyz"

func rotateMsg(t *testing.T) mqtt.Message {
	t.Helper()
	raw, err := json.Marshal(protocol.Command{
		V: protocol.Version, ID: "cred-1", Type: protocol.TypeRotateCredential,
		IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Minute),
		Credential: &protocol.Credential{Password: secret},
	})
	if err != nil {
		t.Fatal(err)
	}
	return fakeMsg{payload: raw}
}

func newDispatcher(pub Publisher) *Dispatcher {
	d := New("dev-1", config.Defaults().Exec, pub, slog.New(slog.NewTextHandler(io.Discard, nil)))
	withAuth(d)
	return d
}

func only(t *testing.T, c *capture) protocol.Result {
	t.Helper()
	if len(c.results) != 1 {
		t.Fatalf("want one result, got %d", len(c.results))
	}
	raw, _ := json.Marshal(c.results[0])
	if strings.Contains(string(raw), secret) {
		t.Fatal("the password leaked into the result")
	}
	return c.results[0]
}

func TestRotateAcknowledgesOnlyAfterStaging(t *testing.T) {
	pub := &capture{}
	d := newDispatcher(pub)
	var stagedID, stagedPW string
	d.SetCredentialStager(func(id, pw string) error {
		if len(pub.results) != 0 {
			t.Fatal("acknowledged before the password was staged")
		}
		stagedID, stagedPW = id, pw
		return nil
	})
	d.HandleMessage(nil, rotateMsg(t))
	r := only(t, pub)
	if r.Status != protocol.StatusCompleted || r.ID != "cred-1" || r.Kind != protocol.KindResult {
		t.Fatalf("unexpected ack %+v", r)
	}
	if stagedID != "cred-1" || stagedPW != secret {
		t.Fatalf("staged %q %q", stagedID, stagedPW)
	}
}

func TestRotateStagingFailureIsNotAnAck(t *testing.T) {
	pub := &capture{}
	d := newDispatcher(pub)
	d.SetCredentialStager(func(string, string) error { return errors.New("disk full") })
	d.HandleMessage(nil, rotateMsg(t))
	r := only(t, pub)
	if r.Status == protocol.StatusCompleted || r.ErrorCode != protocol.ErrCredentialFailed {
		t.Fatalf("a failed stage must not read as an ack: %+v", r)
	}
}

func TestRotateWithoutStagerIsRejected(t *testing.T) {
	pub := &capture{}
	d := newDispatcher(pub)
	d.HandleMessage(nil, rotateMsg(t))
	if r := only(t, pub); r.Status != protocol.StatusRejected {
		t.Fatalf("got %+v", r)
	}
}

func TestRotateRequiresPassword(t *testing.T) {
	pub := &capture{}
	d := newDispatcher(pub)
	d.SetCredentialStager(func(string, string) error {
		t.Fatal("must not stage")
		return nil
	})
	raw, _ := json.Marshal(protocol.Command{
		V: protocol.Version, ID: "cred-2", Type: protocol.TypeRotateCredential,
		IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Minute),
	})
	d.HandleMessage(nil, fakeMsg{payload: raw})
	if r := only(t, pub); r.Status != protocol.StatusRejected || r.ErrorCode != protocol.ErrInvalidCommand {
		t.Fatalf("got %+v", r)
	}
}
