package sdnotify

import (
	"context"
	"log/slog"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Watchdog pings systemd only while the agent's main loops show they are
// alive, so a wedged agent is killed and restarted instead of lingering as
// a process that answers nothing.
//
// Two kinds of evidence count:
//
//   - Beats: a loop calls Beat(name) as it iterates. A beat older than the
//     watchdog interval means that loop is stuck.
//   - Probes: a function run every tick that touches the shared state a
//     component cannot work without (the dispatcher's dedupe lock, paho's
//     connection-state lock). A probe that does not return within half a
//     tick is stuck, and stays counted as stuck until it does return.
//
// Neither depends on reaching the broker: an agent that is healthy but
// offline keeps pinging, because a network outage must not get it killed.
type Watchdog struct {
	n        *Notifier
	interval time.Duration
	log      *slog.Logger

	mu     sync.Mutex
	beats  map[string]time.Time
	probes []*probe

	// now is replaced in tests.
	now func() time.Time
}

type probe struct {
	name     string
	fn       func()
	inflight atomic.Bool
}

// NewWatchdog builds a watchdog for n. It is inert when systemd did not ask
// for one (no WATCHDOG_USEC), and every method stays safe to call.
func NewWatchdog(n *Notifier, log *slog.Logger) *Watchdog {
	return &Watchdog{
		n:        n,
		interval: n.WatchdogInterval(),
		log:      log,
		beats:    map[string]time.Time{},
		now:      time.Now,
	}
}

// Enabled reports whether systemd expects pings.
func (w *Watchdog) Enabled() bool { return w.interval > 0 }

// Expect registers a loop that must Beat. It counts as alive from now.
func (w *Watchdog) Expect(name string) {
	w.mu.Lock()
	w.beats[name] = w.now()
	w.mu.Unlock()
}

// Beat records that the named loop just iterated.
func (w *Watchdog) Beat(name string) {
	w.mu.Lock()
	w.beats[name] = w.now()
	w.mu.Unlock()
}

// BeatEvery is how often a loop should Beat: well inside the interval, so
// a single slow iteration does not cost a ping. An hour when disabled, so
// callers can use it for a ticker unconditionally.
func (w *Watchdog) BeatEvery() time.Duration {
	if !w.Enabled() {
		return time.Hour
	}
	return w.interval / 4
}

// Probe registers a liveness check run every tick. fn must be cheap and
// must not wait on the network.
func (w *Watchdog) Probe(name string, fn func()) {
	w.mu.Lock()
	w.probes = append(w.probes, &probe{name: name, fn: fn})
	w.mu.Unlock()
}

// Run pings systemd at half the watchdog interval for as long as every
// beat is fresh and every probe returns. It returns at once when disabled.
func (w *Watchdog) Run(ctx context.Context) {
	if !w.Enabled() {
		return
	}
	tick := w.interval / 2
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		stuck := w.runProbes(ctx, tick/2)
		stale := w.stale(w.now())
		if len(stuck) == 0 && len(stale) == 0 {
			if err := w.n.Notify("WATCHDOG=1"); err != nil {
				w.log.Warn("watchdog ping failed", "err", err)
			}
			continue
		}
		// No ping: if this persists for the whole interval systemd kills
		// the agent with SIGABRT, which makes Go dump every goroutine's
		// stack into the journal for the post-mortem.
		w.log.Error("agent loop unresponsive, withholding watchdog ping",
			"stuck_probes", stuck, "stale_loops", stale)
	}
}

// runProbes runs every probe concurrently and returns the names of those
// that did not finish within timeout, or were still running from before.
func (w *Watchdog) runProbes(ctx context.Context, timeout time.Duration) []string {
	w.mu.Lock()
	probes := append([]*probe(nil), w.probes...)
	w.mu.Unlock()

	var stuck []string
	done := make(chan *probe, len(probes))
	started := 0
	for _, p := range probes {
		if !p.inflight.CompareAndSwap(false, true) {
			stuck = append(stuck, p.name)
			continue
		}
		started++
		go func(p *probe) {
			p.fn()
			p.inflight.Store(false)
			done <- p
		}(p)
	}

	finished := map[*probe]bool{}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
wait:
	for len(finished) < started {
		select {
		case p := <-done:
			finished[p] = true
		case <-deadline.C:
			break wait
		case <-ctx.Done():
			break wait
		}
	}
	for _, p := range probes {
		if p.inflight.Load() && !finished[p] && !contains(stuck, p.name) {
			stuck = append(stuck, p.name)
		}
	}
	sort.Strings(stuck)
	return stuck
}

// stale names the loops whose last beat is older than the interval.
func (w *Watchdog) stale(now time.Time) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []string
	for name, at := range w.beats {
		if now.Sub(at) > w.interval {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
