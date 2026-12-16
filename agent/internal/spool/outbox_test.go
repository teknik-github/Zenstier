package spool

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeDelivery struct {
	done chan struct{}
	err  error
}

func (d *fakeDelivery) Done() <-chan struct{} { return d.done }
func (d *fakeDelivery) Error() error          { return d.err }

func (d *fakeDelivery) complete(err error) {
	d.err = err
	close(d.done)
}

type fakePublisher struct {
	mu         sync.Mutex
	connected  bool
	sent       []string // ids, in publish order
	deliveries []*fakeDelivery
}

func (p *fakePublisher) Connected() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.connected
}

func (p *fakePublisher) Publish(payload []byte) Delivery {
	p.mu.Lock()
	defer p.mu.Unlock()
	var r struct{ ID string }
	_ = json.Unmarshal(payload, &r)
	d := &fakeDelivery{done: make(chan struct{})}
	p.sent = append(p.sent, r.ID)
	p.deliveries = append(p.deliveries, d)
	return d
}

func (p *fakePublisher) setConnected(v bool) {
	p.mu.Lock()
	p.connected = v
	p.mu.Unlock()
}

func (p *fakePublisher) sentIDs() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return strings.Join(p.sent, ",")
}

func (p *fakePublisher) last() *fakeDelivery {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.deliveries[len(p.deliveries)-1]
}

func newOutbox(t *testing.T, connected bool) (*Outbox, *fakePublisher) {
	t.Helper()
	pub := &fakePublisher{connected: connected}
	return NewOutbox(open(t, t.TempDir(), Limits{}), pub), pub
}

func TestOutboxHoldsResultsWhileDisconnected(t *testing.T) {
	o, pub := newOutbox(t, false)
	ctx := context.Background()
	if err := o.Submit("a", result("a")); err != nil {
		t.Fatal(err)
	}
	o.pass(ctx)
	if pub.sentIDs() != "" {
		t.Fatalf("published while disconnected: %s", pub.sentIDs())
	}
	if o.spool.Len() != 1 {
		t.Fatal("entry must stay spooled")
	}

	pub.setConnected(true)
	o.ConnectionUp()
	o.pass(ctx)
	if pub.sentIDs() != "a" {
		t.Fatalf("sent = %q, want a", pub.sentIDs())
	}
}

func TestOutboxDeletesOnlyAfterAck(t *testing.T) {
	o, pub := newOutbox(t, true)
	ctx := context.Background()
	_ = o.Submit("a", result("a"))

	o.pass(ctx)
	o.pass(ctx) // still in flight: must not be sent twice
	if pub.sentIDs() != "a" {
		t.Fatalf("sent = %q, want a once", pub.sentIDs())
	}
	if o.spool.Len() != 1 {
		t.Fatal("entry removed before acknowledgement")
	}

	pub.last().complete(nil)
	o.pass(ctx)
	if o.spool.Len() != 0 {
		t.Fatal("acknowledged entry should be removed")
	}
}

func TestOutboxRetriesFailedPublish(t *testing.T) {
	o, pub := newOutbox(t, true)
	ctx := context.Background()
	_ = o.Submit("a", result("a"))
	o.pass(ctx)
	pub.last().complete(errors.New("not Connected"))

	o.pass(ctx)
	if pub.sentIDs() != "a,a" {
		t.Fatalf("sent = %q, want a retried", pub.sentIDs())
	}
	if o.spool.Len() != 1 {
		t.Fatal("failed entry must stay spooled")
	}
}

func TestOutboxDoesNotTrustCompletionAcrossReconnect(t *testing.T) {
	o, pub := newOutbox(t, true)
	ctx := context.Background()
	_ = o.Submit("a", result("a"))
	o.pass(ctx)
	first := pub.last()

	// The link drops; paho resends on reconnect and completes the original
	// token before the broker's PUBACK.
	o.ConnectionDown()
	o.ConnectionUp()
	first.complete(nil)

	o.pass(ctx)
	if o.spool.Len() != 1 {
		t.Fatal("entry acknowledged on a previous connection must not be deleted")
	}
	if pub.sentIDs() != "a,a" {
		t.Fatalf("sent = %q, want a resent on the new connection", pub.sentIDs())
	}
	pub.last().complete(nil)
	o.pass(ctx)
	if o.spool.Len() != 0 {
		t.Fatal("ack on the current connection should delete")
	}
}

func TestOutboxRepublishesUnansweredAfterTimeout(t *testing.T) {
	o, pub := newOutbox(t, true)
	o.ackTimeout = 0
	ctx := context.Background()
	_ = o.Submit("a", result("a"))
	o.pass(ctx)
	o.pass(ctx)
	if pub.sentIDs() != "a,a" {
		t.Fatalf("sent = %q, want a republished after the ack timeout", pub.sentIDs())
	}
}

func TestOutboxReplaysBacklogInOrderWithinWindow(t *testing.T) {
	dir := t.TempDir()
	prev := open(t, dir, Limits{})
	for _, id := range []string{"a", "b", "c", "d"} {
		if _, err := prev.Put(id, result(id)); err != nil {
			t.Fatal(err)
		}
	}

	// A fresh process finds the backlog on disk.
	pub := &fakePublisher{connected: true}
	o := NewOutbox(open(t, dir, Limits{}), pub)
	o.maxInFlight = 2
	ctx := context.Background()

	o.pass(ctx)
	if pub.sentIDs() != "a,b" {
		t.Fatalf("sent = %q, want a,b (window of 2)", pub.sentIDs())
	}
	pub.deliveries[0].complete(nil)
	pub.deliveries[1].complete(nil)
	o.pass(ctx)
	if pub.sentIDs() != "a,b,c,d" {
		t.Fatalf("sent = %q, want a,b,c,d", pub.sentIDs())
	}
	pub.deliveries[2].complete(nil)
	pub.deliveries[3].complete(nil)
	o.pass(ctx)
	if o.spool.Len() != 0 {
		t.Fatalf("backlog not drained: %d left", o.spool.Len())
	}
}

func TestOutboxForgetsTrimmedFlights(t *testing.T) {
	pub := &fakePublisher{connected: true}
	o := NewOutbox(open(t, t.TempDir(), Limits{MaxEntries: 1}), pub)
	ctx := context.Background()
	_ = o.Submit("a", result("a"))
	o.pass(ctx)
	_ = o.Submit("b", result("b")) // evicts a while it is in flight
	o.pass(ctx)
	only := o.spool.Entries()
	if _, ok := o.inflight[only[0].Name]; !ok || len(o.inflight) != 1 {
		t.Fatalf("inflight = %v, want only b", o.inflight)
	}
	if pub.sentIDs() != "a,b" {
		t.Fatalf("sent = %q", pub.sentIDs())
	}
}

func TestOutboxRunDrainsAndFlushes(t *testing.T) {
	o, pub := newOutbox(t, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go o.Run(ctx)

	// Acknowledge every publish as it happens.
	go func() {
		for ctx.Err() == nil {
			pub.mu.Lock()
			for _, d := range pub.deliveries {
				select {
				case <-d.done:
				default:
					close(d.done)
				}
			}
			pub.mu.Unlock()
			time.Sleep(5 * time.Millisecond)
		}
	}()

	for _, id := range []string{"a", "b", "c"} {
		if err := o.Submit(id, result(id)); err != nil {
			t.Fatal(err)
		}
	}
	if !o.Flush(5 * time.Second) {
		t.Fatalf("Flush timed out with %d left", o.spool.Len())
	}
	if got := pub.sentIDs(); got != "a,b,c" {
		t.Fatalf("sent = %q, want a,b,c", got)
	}
}
