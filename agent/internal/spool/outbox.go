package spool

import (
	"context"
	"sync/atomic"
	"time"
)

// Delivery is an in-flight QoS 1 publish. paho's mqtt.Token satisfies it.
type Delivery interface {
	Done() <-chan struct{}
	Error() error
}

// Publisher is the broker side of the outbox.
type Publisher interface {
	// Connected reports whether a connection is open right now, not merely
	// whether the client intends to reconnect.
	Connected() bool
	// Publish starts a QoS 1 publish of a result payload.
	Publish(payload []byte) Delivery
}

const (
	defaultMaxInFlight = 16
	defaultAckTimeout  = 2 * time.Minute
	defaultRetry       = 30 * time.Second
)

type flight struct {
	d     Delivery
	epoch uint64
	at    time.Time
}

// Outbox drains a Spool to the broker from a single goroutine, oldest first,
// so neither a slow broker nor a replay backlog holds up command execution.
//
// An entry is deleted only when its publish completes without error on the
// connection it was sent on. paho resends unacknowledged publishes after a
// reconnect but completes the original token as soon as it resends, before the
// broker's PUBACK; the connection epoch makes such a completion count as "try
// again" instead of "delivered". The cost is an occasional duplicate, which
// the server ignores.
type Outbox struct {
	spool *Spool
	pub   Publisher
	kick  chan struct{}
	epoch atomic.Uint64

	// Owned by the Run goroutine.
	inflight map[string]flight

	maxInFlight int
	ackTimeout  time.Duration
	retry       time.Duration
}

func NewOutbox(s *Spool, pub Publisher) *Outbox {
	return &Outbox{
		spool:       s,
		pub:         pub,
		kick:        make(chan struct{}, 1),
		inflight:    make(map[string]flight),
		maxInFlight: defaultMaxInFlight,
		ackTimeout:  defaultAckTimeout,
		retry:       defaultRetry,
	}
}

// Submit spools a result and wakes the sender. On error nothing was stored and
// the caller should fall back to a direct publish.
func (o *Outbox) Submit(id string, result []byte) error {
	if _, err := o.spool.Put(id, result); err != nil {
		return err
	}
	o.Kick()
	return nil
}

// Kick asks the sender to make a pass soon. Never blocks.
func (o *Outbox) Kick() {
	select {
	case o.kick <- struct{}{}:
	default:
	}
}

// ConnectionUp is called on every (re)connect: it replays the backlog.
func (o *Outbox) ConnectionUp() {
	o.epoch.Add(1)
	o.Kick()
}

// ConnectionDown is called when the broker connection is lost. Publishes still
// in flight can no longer be acknowledged on their connection.
func (o *Outbox) ConnectionDown() { o.epoch.Add(1) }

// Run sends until ctx ends. A periodic pass backs up the kicks.
func (o *Outbox) Run(ctx context.Context) {
	t := time.NewTicker(o.retry)
	defer t.Stop()
	for {
		o.pass(ctx)
		select {
		case <-ctx.Done():
			return
		case <-o.kick:
		case <-t.C:
		}
	}
}

// Flush waits up to timeout for the spool to empty. Used at shutdown so a
// result produced just before a restart is not left for the next run.
func (o *Outbox) Flush(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for o.spool.Len() > 0 {
		if time.Now().After(deadline) {
			return false
		}
		o.Kick()
		time.Sleep(50 * time.Millisecond)
	}
	return true
}

func (o *Outbox) pass(ctx context.Context) {
	entries := o.spool.Entries()
	live := make(map[string]bool, len(entries))
	for _, e := range entries {
		live[e.Name] = true
	}
	// Forget flights whose entry was trimmed meanwhile.
	for name := range o.inflight {
		if !live[name] {
			delete(o.inflight, name)
		}
	}

	for _, e := range entries {
		if f, ok := o.inflight[e.Name]; ok {
			select {
			case <-f.d.Done():
				delete(o.inflight, e.Name)
				if f.d.Error() == nil && f.epoch == o.epoch.Load() {
					o.spool.Remove(e)
					continue
				}
				// Failed, or completed by a reconnect's resend: send again.
			default:
				if time.Since(f.at) < o.ackTimeout {
					continue
				}
				delete(o.inflight, e.Name) // never answered; send again
			}
		}
		if len(o.inflight) >= o.maxInFlight || !o.pub.Connected() {
			// Keep scanning: later entries may still have completed flights.
			continue
		}
		payload, err := o.spool.Read(e)
		if err != nil {
			continue // Read removed it
		}
		epoch := o.epoch.Load()
		d := o.pub.Publish(payload)
		o.inflight[e.Name] = flight{d: d, epoch: epoch, at: time.Now()}
		go func() {
			select {
			case <-d.Done():
			case <-ctx.Done():
			}
			o.Kick()
		}()
	}
}
