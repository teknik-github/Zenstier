// Package dispatch turns inbound MQTT messages into bounded concurrent work.
package dispatch

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"

	"github.com/zenstier/agent/internal/buildinfo"
	"github.com/zenstier/agent/internal/config"
	"github.com/zenstier/agent/internal/dedupe"
	"github.com/zenstier/agent/internal/executor"
	"github.com/zenstier/agent/internal/facts"
	"github.com/zenstier/agent/internal/logs"
	"github.com/zenstier/agent/internal/protocol"
	"github.com/zenstier/agent/internal/pty"
	"github.com/zenstier/agent/internal/transfer"
	"github.com/zenstier/agent/internal/update"
)

// Publisher sends a result message back to the broker.
type Publisher interface {
	PublishResult(r *protocol.Result) error
}

type job struct {
	cmd      protocol.Command
	received time.Time
}

// ResultSpooler durably queues a terminal result for delivery; see
// internal/spool. Submit returning nil means the result survives a restart.
type ResultSpooler interface {
	Submit(id string, result []byte) error
}

// GroupUpdater applies a new broadcast-group membership list.
type GroupUpdater func(groups []string) error

// CredentialStager durably records a rotated broker password as pending.
type CredentialStager func(id, password string) error

// PinStager durably records a delivered TLS pin set as pending.
type PinStager func(update *protocol.PinUpdate) error

type Dispatcher struct {
	queue    chan job
	cfg      config.ExecConfig
	deviceID string
	exec     *executor.Executor
	pub      Publisher
	seen     *dedupe.Cache
	log      *slog.Logger
	wg       sync.WaitGroup
	running  sync.Map // command id -> context.CancelFunc

	// Set after construction: the MQTT client needs this dispatcher's handler,
	// so the dependency has to be closed afterwards.
	onUpdateGroups GroupUpdater
	transfers      *transfer.Client
	serverURL      string
	updateClient   *http.Client
	onRestart      func()
	ptys           *pty.Manager
	spool          ResultSpooler
	stageCred      CredentialStager
	stagePins      PinStager
	integrity      func() *protocol.Integrity
	logRunner      *logs.Runner
	logFollows     *logs.Manager
	logSlots       chan struct{}
}

// MaxConcurrentLogQueries bounds log_query work beside the exec pool.
const MaxConcurrentLogQueries = 2

// SetLogs enables log_query (runner) and log_follow (follows, may be nil).
func (d *Dispatcher) SetLogs(runner *logs.Runner, follows *logs.Manager) {
	d.logRunner, d.logFollows = runner, follows
	d.logSlots = make(chan struct{}, MaxConcurrentLogQueries)
}

// SetPinStager enables update_pins.
func (d *Dispatcher) SetPinStager(fn PinStager) { d.stagePins = fn }

// SetIntegrityReporter attaches an integrity report to every facts result.
func (d *Dispatcher) SetIntegrityReporter(fn func() *protocol.Integrity) { d.integrity = fn }

// SetSpooler routes terminal results through a durable spool.
func (d *Dispatcher) SetSpooler(s ResultSpooler) { d.spool = s }

// SetCredentialStager enables rotate_credential.
func (d *Dispatcher) SetCredentialStager(fn CredentialStager) { d.stageCred = fn }

// SetPtyManager enables pty_open.
func (d *Dispatcher) SetPtyManager(m *pty.Manager) { d.ptys = m }

// SetUpdater enables update_agent. restart is called once a new binary is in
// place; it must stop the agent so the service manager starts the new one.
// client downloads the release (nil: a plain client).
func (d *Dispatcher) SetUpdater(serverURL string, client *http.Client, restart func()) {
	d.serverURL, d.updateClient, d.onRestart = serverURL, client, restart
}

// SetTransferClient enables file_get / file_put against the enrolled server.
func (d *Dispatcher) SetTransferClient(c *transfer.Client) { d.transfers = c }

// SetGroupUpdater wires the resubscribe hook used by update_groups commands.
func (d *Dispatcher) SetGroupUpdater(fn GroupUpdater) { d.onUpdateGroups = fn }

func New(
	deviceID string,
	cfg config.ExecConfig,
	pub Publisher,
	log *slog.Logger,
) *Dispatcher {
	return &Dispatcher{
		queue:    make(chan job, cfg.QueueDepth),
		cfg:      cfg,
		deviceID: deviceID,
		exec:     executor.New(cfg),
		pub:      pub,
		seen:     dedupe.New(1024, time.Hour),
		log:      log,
	}
}

// Start launches a fixed worker pool. A bounded pool converts a
// resource-exhaustion failure into a legible one: 5,000 queued commands would
// otherwise spawn 5,000 shells and OOM the host.
func (d *Dispatcher) Start(ctx context.Context) {
	for i := 0; i < d.cfg.MaxConcurrent; i++ {
		d.wg.Add(1)
		go func(worker int) {
			defer d.wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case j, ok := <-d.queue:
					if !ok {
						return
					}
					d.run(ctx, j)
				}
			}
		}(i)
	}
}

func (d *Dispatcher) Wait() { d.wg.Wait() }

// Probe returns once the state every inbound command needs is usable: the
// dedupe cache HandleMessage locks for each message. A deadlock there makes
// the agent deaf while it still looks alive; the watchdog turns that into a
// restart.
func (d *Dispatcher) Probe() { d.seen.Len() }

// HandleMessage is the paho callback. It MUST NOT BLOCK: blocking here lets
// inbound pressure translate directly into goroutine count.
func (d *Dispatcher) HandleMessage(_ mqtt.Client, msg mqtt.Message) {
	var cmd protocol.Command
	if err := json.Unmarshal(msg.Payload(), &cmd); err != nil {
		d.log.Error("malformed command", "topic", msg.Topic(), "err", err)
		return // no id, so nowhere to send a result
	}
	if cmd.Type == "" {
		cmd.Type = protocol.TypeExec
	}

	// A broadcast carries only the batch id. Derive our own command id so the
	// result maps to the row the server already inserted for this device.
	if cmd.ID == "" && cmd.BatchID != "" {
		cmd.ID = protocol.DeriveCommandID(cmd.BatchID, d.deviceID)
	}

	if err := cmd.Validate(); err != nil {
		d.reject(cmd.Type, cmd.ID, protocol.ErrInvalidCommand, err.Error())
		return
	}

	// Defence in depth: never run a command whose operational context has
	// expired, even if the broker delivers it late.
	if !cmd.ExpiresAt.IsZero() && time.Now().After(cmd.ExpiresAt) {
		d.reject(cmd.Type, cmd.ID, protocol.ErrExpired, "command expired before delivery")
		return
	}

	// Cancel bypasses the queue entirely — one that queued behind the job it
	// cancels would be useless.
	if cmd.Type == protocol.TypeCancel {
		d.cancel(cmd.TargetID)
		return
	}

	// A terminal lives for hours: it must not hold one of the bounded exec
	// workers, so it is started here and runs on its own goroutines.
	if cmd.Type == protocol.TypePtyOpen {
		if d.ptys == nil {
			d.reject(cmd.Type, cmd.ID, protocol.ErrUnsupportedType, "terminals not supported")
			return
		}
		if err := d.ptys.Open(cmd.Pty); err != nil {
			d.reject(cmd.Type, cmd.ID, protocol.ErrSpawnFailed, err.Error())
			return
		}
		d.finish(cmd.Type, &protocol.Result{
			V: protocol.Version, ID: cmd.ID, DeviceID: d.deviceID,
			Kind: protocol.KindResult, Status: protocol.StatusCompleted,
			AgentVersion: buildinfo.Version,
		})
		return
	}

	// Likewise a membership change: it is control-plane, and waiting behind a
	// long-running exec would leave the device deaf to its new group.
	if cmd.Type == protocol.TypeUpdateGroups {
		if d.onUpdateGroups == nil {
			d.reject(cmd.Type, cmd.ID, protocol.ErrUnsupportedType, "group updates not supported")
			return
		}
		if err := d.onUpdateGroups(cmd.Groups); err != nil {
			d.log.Error("group update failed", "err", err)
			d.reject(cmd.Type, cmd.ID, protocol.ErrInternal, err.Error())
			return
		}
		d.finish(cmd.Type, &protocol.Result{
			V: protocol.Version, ID: cmd.ID, DeviceID: d.deviceID,
			Kind: protocol.KindResult, Status: protocol.StatusCompleted,
			AgentVersion: buildinfo.Version,
		})
		return
	}

	// Control-plane too, and the server gives up on an acknowledgement that
	// takes more than a minute, so it must not queue behind long execs.
	if cmd.Type == protocol.TypeRotateCredential {
		d.rotateCredential(cmd)
		return
	}
	if cmd.Type == protocol.TypeUpdatePins {
		d.updatePins(cmd)
		return
	}

	// Log reads are read-only and bounded, and someone is waiting on them:
	// they run beside the exec pool, on their own small limit.
	if cmd.Type == protocol.TypeLogQuery {
		d.logQuery(cmd)
		return
	}
	if cmd.Type == protocol.TypeLogFollow {
		d.logFollow(cmd)
		return
	}

	if first := d.seen.Add(cmd.ID); !first {
		// A duplicate usually means the original result was lost, so replaying
		// it is the actively helpful response.
		if result, running, ok := d.seen.CachedResult(cmd.ID); ok {
			if running {
				d.publish(&protocol.Result{
					V: protocol.Version, ID: cmd.ID, DeviceID: d.deviceID,
					Kind: protocol.KindAccepted, Status: protocol.StatusRunning,
				})
			} else if result != nil {
				var cached protocol.Result
				if json.Unmarshal(result, &cached) == nil {
					d.publish(&cached)
				}
			}
		}
		d.log.Info("duplicate command suppressed", "command_id", cmd.ID)
		return
	}

	select {
	case d.queue <- job{cmd: cmd, received: time.Now()}:
		d.publish(&protocol.Result{
			V: protocol.Version, ID: cmd.ID, DeviceID: d.deviceID,
			Kind: protocol.KindAccepted, Status: protocol.StatusQueued,
		})
	default:
		// Overload: reject loudly. A silent drop produces unfalsifiable
		// "the command just didn't run?" reports.
		d.seen.Remove(cmd.ID)
		d.reject(cmd.Type, cmd.ID, protocol.ErrAgentBusy,
			fmt.Sprintf("queue full (%d queued, %d workers)",
				cap(d.queue), d.cfg.MaxConcurrent))
	}
}

func (d *Dispatcher) run(parent context.Context, j job) {
	ctx, cancel := context.WithCancel(parent)
	d.running.Store(j.cmd.ID, cancel)
	defer func() {
		d.running.Delete(j.cmd.ID)
		cancel()
	}()

	switch j.cmd.Type {
	case protocol.TypePing:
		d.finish(j.cmd.Type, &protocol.Result{
			V: protocol.Version, ID: j.cmd.ID, DeviceID: d.deviceID,
			Kind: protocol.KindResult, Status: protocol.StatusCompleted,
			Stdout: "pong", AgentVersion: buildinfo.Version,
		})
		return
	case protocol.TypeCollectFacts:
		startedAt := time.Now()
		collected := facts.Collect(ctx)
		if d.integrity != nil {
			collected.Integrity = d.integrity()
		}
		finishedAt := time.Now()
		duration := finishedAt.Sub(startedAt).Milliseconds()
		d.finish(j.cmd.Type, &protocol.Result{
			V: protocol.Version, ID: j.cmd.ID, DeviceID: d.deviceID,
			Kind: protocol.KindResult, Status: protocol.StatusCompleted,
			StartedAt: &startedAt, FinishedAt: &finishedAt, DurationMS: &duration,
			AgentVersion: buildinfo.Version, Facts: collected,
		})
		return
	case protocol.TypeFileGet, protocol.TypeFilePut:
		d.runTransfer(ctx, j.cmd)
		return
	case protocol.TypeUpdateAgent:
		d.runUpdate(ctx, j.cmd)
		return
	}

	d.publish(&protocol.Result{
		V: protocol.Version, ID: j.cmd.ID, DeviceID: d.deviceID,
		Kind: protocol.KindAccepted, Status: protocol.StatusRunning,
	})

	// Sequence numbers must be monotonic across BOTH streams: the backend's
	// uniqueness key is (command_id, seq).
	var seq int64
	var sink executor.ChunkSink
	if j.cmd.Stream {
		sink = func(stream, data string) {
			n := atomic.AddInt64(&seq, 1) - 1
			d.publish(&protocol.Result{
				V: protocol.Version, ID: j.cmd.ID, DeviceID: d.deviceID,
				Kind: protocol.KindChunk, Seq: int(n), Stream: stream,
				Data: data,
			})
		}
	}

	res, err := d.exec.Run(ctx, j.cmd, sink)
	if err != nil {
		d.finish(j.cmd.Type, &protocol.Result{
			V: protocol.Version, ID: j.cmd.ID, DeviceID: d.deviceID,
			Kind: protocol.KindResult, Status: protocol.StatusRejected,
			ErrorCode: protocol.ErrSpawnFailed, Error: err.Error(),
			AgentVersion: buildinfo.Version,
		})
		return
	}

	status := protocol.StatusCompleted
	errCode := ""
	switch {
	case res.TimedOut:
		status, errCode = protocol.StatusTimeout, protocol.ErrTimeout
	case res.Canceled:
		status = protocol.StatusCanceled
	case res.ExitCode != 0:
		status = protocol.StatusFailed
	}

	startedAt := res.StartedAt
	finishedAt := time.Now()
	exitCode := res.ExitCode
	duration := res.DurationMS

	d.finish(j.cmd.Type, &protocol.Result{
		V: protocol.Version, ID: j.cmd.ID, DeviceID: d.deviceID,
		Kind: protocol.KindResult, Status: status,
		ExitCode: &exitCode,
		Stdout:   string(res.Stdout), Stderr: string(res.Stderr),
		Truncated: res.Truncated, DroppedBytes: res.Dropped,
		StartedAt: &startedAt, FinishedAt: &finishedAt, DurationMS: &duration,
		AgentVersion: buildinfo.Version, ErrorCode: errCode,
	})
}

func (d *Dispatcher) cancel(targetID string) {
	if v, ok := d.running.Load(targetID); ok {
		if cancel, ok := v.(context.CancelFunc); ok {
			cancel()
			d.log.Info("command canceled", "command_id", targetID)
		}
	}
}

func (d *Dispatcher) reject(cmdType, id, code, message string) {
	if id == "" {
		return
	}
	d.deliver(cmdType, &protocol.Result{
		V: protocol.Version, ID: id, DeviceID: d.deviceID,
		Kind: protocol.KindResult, Status: protocol.StatusRejected,
		ErrorCode: code, Error: message, AgentVersion: buildinfo.Version,
	}, nil)
}

func (d *Dispatcher) finish(cmdType string, r *protocol.Result) {
	encoded, err := json.Marshal(r)
	if err == nil {
		d.seen.Complete(r.ID, encoded)
	}
	d.deliver(cmdType, r, encoded)
}

// durable reports whether a command type's final result is worth surviving an
// agent restart. Not spooled: an inventory snapshot (the server re-requests
// stale facts, and a replayed one would be old news), a terminal open (the
// session dies with the process) and a group push (the server re-pushes on
// every connect). Unknown types default to durable: they have a history row.
func durable(cmdType string) bool {
	switch cmdType {
	case protocol.TypeCollectFacts, protocol.TypePtyOpen, protocol.TypeUpdateGroups,
		// The server stops waiting for a rotation acknowledgement after a
		// minute, so a replayed one would only arrive for a closed rotation.
		protocol.TypeRotateCredential,
		// Re-sent on every connect until the agent reports holding it.
		protocol.TypeUpdatePins:
		return false
	}
	return true
}

// deliver sends a final result: through the spool when it is durable, so
// it survives a lost connection and a restart, otherwise directly. A spool
// that cannot take it (disk full, read-only) degrades to a direct publish.
func (d *Dispatcher) deliver(cmdType string, r *protocol.Result, encoded []byte) {
	if d.spool != nil && durable(cmdType) {
		var err error
		if encoded == nil {
			encoded, err = json.Marshal(r)
		}
		if err == nil {
			if err = d.spool.Submit(r.ID, encoded); err == nil {
				return
			}
		}
		d.log.Warn("could not spool result, publishing directly", "command_id", r.ID, "err", err)
	}
	d.publish(r)
}

func (d *Dispatcher) publish(r *protocol.Result) {
	if err := d.pub.PublishResult(r); err != nil {
		d.log.Error("publish result failed", "command_id", r.ID, "err", err)
	}
}

// runTransfer moves one file. The command's timeout bounds the whole HTTP
// exchange, defaulting to ten minutes.
func (d *Dispatcher) runTransfer(parent context.Context, cmd protocol.Command) {
	d.publish(&protocol.Result{
		V: protocol.Version, ID: cmd.ID, DeviceID: d.deviceID,
		Kind: protocol.KindAccepted, Status: protocol.StatusRunning,
	})

	timeout := 10 * time.Minute
	if cmd.TimeoutSec > 0 {
		timeout = time.Duration(cmd.TimeoutSec) * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	startedAt := time.Now()
	var (
		res *transfer.Result
		err error
	)
	switch {
	case d.transfers == nil:
		err = fmt.Errorf("file transfers are not available on this agent")
	case cmd.Type == protocol.TypeFileGet:
		res, err = d.transfers.Get(ctx, cmd.Transfer)
	default:
		res, err = d.transfers.Put(ctx, cmd.Transfer)
	}
	finishedAt := time.Now()
	duration := finishedAt.Sub(startedAt).Milliseconds()

	out := &protocol.Result{
		V: protocol.Version, ID: cmd.ID, DeviceID: d.deviceID,
		Kind:      protocol.KindResult,
		StartedAt: &startedAt, FinishedAt: &finishedAt, DurationMS: &duration,
		AgentVersion: buildinfo.Version,
	}
	switch {
	case err != nil && ctx.Err() == context.DeadlineExceeded:
		out.Status, out.ErrorCode, out.Error = protocol.StatusTimeout, protocol.ErrTimeout, err.Error()
	case err != nil:
		out.Status, out.ErrorCode, out.Error = protocol.StatusFailed, protocol.ErrTransferFailed, err.Error()
	default:
		exit := 0
		out.Status, out.ExitCode = protocol.StatusCompleted, &exit
		out.SHA256, out.Bytes = res.SHA256, res.Bytes
		verb := "wrote"
		if cmd.Type == protocol.TypeFilePut {
			verb = "sent"
		}
		out.Stdout = fmt.Sprintf("%s %d bytes, sha256 %s\n", verb, res.Bytes, res.SHA256)
	}
	if err != nil {
		d.log.Warn("file transfer failed", "id", cmd.ID, "type", cmd.Type, "err", err)
	}
	d.finish(cmd.Type, out)
}

// runUpdate installs a signed release, reports, then asks for a restart. The
// result is published before the restart so the dashboard sees the outcome;
// the new version shows up in the next status message.
func (d *Dispatcher) runUpdate(parent context.Context, cmd protocol.Command) {
	d.publish(&protocol.Result{
		V: protocol.Version, ID: cmd.ID, DeviceID: d.deviceID,
		Kind: protocol.KindAccepted, Status: protocol.StatusRunning,
	})
	ctx, cancel := context.WithTimeout(parent, 5*time.Minute)
	defer cancel()

	startedAt := time.Now()
	err := update.Apply(ctx, d.serverURL, d.updateClient, cmd.Update)
	finishedAt := time.Now()
	duration := finishedAt.Sub(startedAt).Milliseconds()

	out := &protocol.Result{
		V: protocol.Version, ID: cmd.ID, DeviceID: d.deviceID,
		Kind:      protocol.KindResult,
		StartedAt: &startedAt, FinishedAt: &finishedAt, DurationMS: &duration,
		AgentVersion: buildinfo.Version,
	}
	if err != nil {
		d.log.Warn("agent update refused", "id", cmd.ID, "err", err)
		out.Status, out.ErrorCode, out.Error = protocol.StatusFailed, protocol.ErrUpdateRefused, err.Error()
		d.finish(cmd.Type, out)
		return
	}
	exit := 0
	out.Status, out.ExitCode = protocol.StatusCompleted, &exit
	out.Stdout = fmt.Sprintf("installed %s (was %s); restarting\n", cmd.Update.Version, buildinfo.Version)
	d.log.Info("agent updated, restarting", "from", buildinfo.Version, "to", cmd.Update.Version)
	d.finish(cmd.Type, out)
	if d.onRestart != nil {
		d.onRestart()
	}
}

// rotateCredential stages a new broker password. The completed result is the
// acknowledgement that lets the server switch the broker over, so it is sent
// only after the password is on disk. Neither the result nor the log carries
// the password.
func (d *Dispatcher) rotateCredential(cmd protocol.Command) {
	if d.stageCred == nil {
		d.reject(cmd.Type, cmd.ID, protocol.ErrUnsupportedType, "credential rotation not supported")
		return
	}
	if err := d.stageCred(cmd.ID, cmd.Credential.Password); err != nil {
		d.log.Error("could not stage rotated credential", "id", cmd.ID, "err", err)
		d.publish(&protocol.Result{
			V: protocol.Version, ID: cmd.ID, DeviceID: d.deviceID,
			Kind: protocol.KindResult, Status: protocol.StatusFailed,
			ErrorCode: protocol.ErrCredentialFailed, Error: err.Error(),
			AgentVersion: buildinfo.Version,
		})
		return
	}
	d.log.Info("rotated credential staged", "id", cmd.ID)
	d.publish(&protocol.Result{
		V: protocol.Version, ID: cmd.ID, DeviceID: d.deviceID,
		Kind: protocol.KindResult, Status: protocol.StatusCompleted,
		AgentVersion: buildinfo.Version,
	})
}

// updatePins stages a delivered pin set. Nothing is enforced until a
// connection matches it (see internal/pins), so a wrong set cannot cut the
// device off.
func (d *Dispatcher) updatePins(cmd protocol.Command) {
	if d.stagePins == nil {
		d.reject(cmd.Type, cmd.ID, protocol.ErrUnsupportedType, "pin updates not supported")
		return
	}
	if err := d.stagePins(cmd.TLSPins); err != nil {
		d.log.Error("could not stage pin set", "id", cmd.TLSPins.ID, "err", err)
		d.publish(&protocol.Result{
			V: protocol.Version, ID: cmd.ID, DeviceID: d.deviceID,
			Kind: protocol.KindResult, Status: protocol.StatusFailed,
			ErrorCode: protocol.ErrPinsInvalid, Error: err.Error(),
			AgentVersion: buildinfo.Version,
		})
		return
	}
	d.log.Info("TLS pin set staged", "id", cmd.TLSPins.ID)
	d.publish(&protocol.Result{
		V: protocol.Version, ID: cmd.ID, DeviceID: d.deviceID,
		Kind: protocol.KindResult, Status: protocol.StatusCompleted,
		AgentVersion: buildinfo.Version,
	})
}

// logQuery answers a log_query on its own goroutine. The result goes out
// directly, never through the spool: it carries log content, which must not
// sit on disk, and the requester stops waiting after half a minute anyway.
func (d *Dispatcher) logQuery(cmd protocol.Command) {
	if d.logRunner == nil {
		d.publish(logFailure(cmd.ID, d.deviceID, protocol.StatusRejected, protocol.ErrUnsupportedType, "remote logs are not supported"))
		return
	}
	// An invalid request is refused as such, never as busy. Query validates
	// again with the runner's clock.
	if _, err := logs.Validate(cmd.Logs, time.Now(), false); err != nil {
		d.publish(logFailure(cmd.ID, d.deviceID, protocol.StatusRejected, protocol.ErrInvalidCommand, err.Error()))
		return
	}
	select {
	case d.logSlots <- struct{}{}:
	default:
		d.publish(logFailure(cmd.ID, d.deviceID, protocol.StatusRejected, protocol.ErrAgentBusy,
			fmt.Sprintf("%d log queries already running on this device", MaxConcurrentLogQueries)))
		return
	}
	go func() {
		defer func() { <-d.logSlots }()
		startedAt := time.Now()
		res, err := d.logRunner.Query(context.Background(), cmd.Logs)
		finishedAt := time.Now()
		duration := finishedAt.Sub(startedAt).Milliseconds()
		if err != nil {
			code, status := protocol.ErrInternal, protocol.StatusFailed
			switch {
			case logs.IsInvalid(err):
				code, status = protocol.ErrInvalidCommand, protocol.StatusRejected
			case logs.IsUnavailable(err):
				code = protocol.ErrLogsUnavailable
			}
			d.log.Info("log query failed", "id", cmd.ID, "err", err)
			out := logFailure(cmd.ID, d.deviceID, status, code, err.Error())
			out.StartedAt, out.FinishedAt, out.DurationMS = &startedAt, &finishedAt, &duration
			d.publish(out)
			return
		}
		exit := 0
		d.publish(&protocol.Result{
			V: protocol.Version, ID: cmd.ID, DeviceID: d.deviceID,
			Kind: protocol.KindResult, Status: protocol.StatusCompleted, ExitCode: &exit,
			StartedAt: &startedAt, FinishedAt: &finishedAt, DurationMS: &duration,
			AgentVersion: buildinfo.Version, Logs: res,
		})
	}()
}

// logFollow starts a live tail; its frames then use the session topics.
func (d *Dispatcher) logFollow(cmd protocol.Command) {
	if d.logFollows == nil {
		d.publish(logFailure(cmd.ID, d.deviceID, protocol.StatusRejected, protocol.ErrUnsupportedType, "live logs are not supported"))
		return
	}
	if err := d.logFollows.Open(cmd.Logs); err != nil {
		code, status := protocol.ErrInternal, protocol.StatusFailed
		switch {
		case logs.IsInvalid(err):
			code, status = protocol.ErrInvalidCommand, protocol.StatusRejected
		case logs.IsUnavailable(err):
			code = protocol.ErrLogsUnavailable
		case logs.IsBusy(err):
			code, status = protocol.ErrAgentBusy, protocol.StatusRejected
		}
		d.publish(logFailure(cmd.ID, d.deviceID, status, code, err.Error()))
		return
	}
	d.publish(&protocol.Result{
		V: protocol.Version, ID: cmd.ID, DeviceID: d.deviceID,
		Kind: protocol.KindResult, Status: protocol.StatusCompleted,
		AgentVersion: buildinfo.Version,
	})
}

func logFailure(id, deviceID, status, code, message string) *protocol.Result {
	return &protocol.Result{
		V: protocol.Version, ID: id, DeviceID: deviceID,
		Kind: protocol.KindResult, Status: status,
		ErrorCode: code, Error: message, AgentVersion: buildinfo.Version,
	}
}
