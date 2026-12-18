// Package mqttc owns the agent's broker connection.
package mqttc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"

	"github.com/zenstier/agent/internal/buildinfo"
	"github.com/zenstier/agent/internal/config"
	"github.com/zenstier/agent/internal/creds"
	"github.com/zenstier/agent/internal/metrics"
	"github.com/zenstier/agent/internal/osinfo"
	"github.com/zenstier/agent/internal/pins"
	"github.com/zenstier/agent/internal/protocol"
)

type Client struct {
	mqtt      mqtt.Client
	cfg       *config.Config
	creds     *creds.Store
	log       *slog.Logger
	sessionID string
	startedAt time.Time

	// Guards the broadcast subscription set, which the server can change at
	// runtime via an update_groups command.
	groupsMu  sync.Mutex
	groups    []string
	onCommand mqtt.MessageHandler
	onPty     func(sessionID string, payload []byte)
	onLogs    func(sessionID string, payload []byte)
	onLost    []func()

	// An automatic update rollback to report on the next online status, and
	// what to call once the broker has acknowledged it.
	rollbackMu          sync.Mutex
	rollback            *protocol.UpdateRollback
	onRollbackDelivered func(*protocol.UpdateRollback)
	// Called after each online status the broker acknowledged.
	onOnline func()
	onUp     func()
	onDown   func()
	// Builds the integrity report sent with each on-connect status.
	integrity func() *protocol.Integrity
	// The command-signing key held, for the on-connect status and heartbeats.
	commandKey   func() *protocol.CommandKeyReport
	capabilities []string
}

// New builds the broker client. onCommand is invoked for every inbound command
// message and must not block. store supplies the password for each attempt
// and persists every config change. pinStore, if not nil, checks the broker's
// chain against the broker pins after normal verification.
func New(
	cfg *config.Config,
	store *creds.Store,
	pinStore *pins.Store,
	onCommand mqtt.MessageHandler,
	log *slog.Logger,
) (*Client, error) {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: cfg.MQTT.Host,
	}
	if pinStore != nil {
		tlsCfg.VerifyConnection = pinStore.VerifyConnection(pins.Broker)
	}
	if cfg.MQTT.CAFile != "" {
		pem, err := os.ReadFile(cfg.MQTT.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("ca file contains no usable certificate")
		}
		tlsCfg.RootCAs = pool
	}

	c := &Client{
		cfg:       cfg,
		creds:     store,
		log:       log,
		sessionID: randomHex(16),
		startedAt: time.Now().UTC(),
		groups:    append([]string(nil), cfg.Groups...),
		onCommand: onCommand,
	}

	statusTopic := protocol.StatusTopic(cfg.DeviceID)
	will, _ := json.Marshal(protocol.Status{
		V:            protocol.Version,
		State:        "offline",
		DeviceID:     cfg.DeviceID,
		SessionID:    c.sessionID,
		AgentVersion: buildinfo.Version,
		Reason:       "lwt",
		TS:           time.Now().UTC(),
	})

	opts := mqtt.NewClientOptions()
	opts.AddBroker(fmt.Sprintf("ssl://%s:%d", cfg.MQTT.Host, cfg.MQTT.Port))
	opts.SetTLSConfig(tlsCfg)
	opts.SetClientID(cfg.DeviceID)
	// Asked on every attempt, so a rotated password is picked up on the next
	// reconnect and a refused one falls back to the previous. See creds.
	opts.SetCredentialsProvider(store.Credentials)
	opts.SetConnectionNotificationHandler(store.OnConnectionNotification)
	// Explicit, so a refused CONNECT is not retried as MQTT 3.1 with the
	// same password, which would count as two attempts.
	opts.SetProtocolVersion(4)

	// Retained will, so a dashboard subscribing at any moment sees real state.
	opts.SetBinaryWill(statusTopic, will, 1, true)

	// The supervisory loop below owns initial-connect backoff, so paho's
	// fixed-interval ConnectRetry is disabled to stop the two fighting.
	opts.SetConnectRetry(false)
	opts.SetAutoReconnect(true)
	// The 10-minute default is an unacceptable blind spot for an RMM agent.
	opts.SetMaxReconnectInterval(2 * time.Minute)
	opts.SetConnectTimeout(20 * time.Second)
	opts.SetKeepAlive(30 * time.Second)
	opts.SetPingTimeout(10 * time.Second)
	// Default is 0, which blocks forever on a black-holed connection.
	opts.SetWriteTimeout(30 * time.Second)

	// CleanSession=true is a safety decision, not a performance one: with
	// persistent sessions a device offline for six hours would reconnect and
	// immediately execute six hours of queued root commands whose operational
	// context is long gone. Durability belongs in the backend's database,
	// where an operator can still cancel.
	opts.SetCleanSession(true)
	opts.SetResumeSubs(false)
	opts.SetStore(mqtt.NewMemoryStore())
	opts.SetOrderMatters(false)

	opts.SetDefaultPublishHandler(func(_ mqtt.Client, m mqtt.Message) {
		log.Warn("message on unexpected topic", "topic", m.Topic())
	})
	opts.SetConnectionLostHandler(func(_ mqtt.Client, err error) {
		log.Error("broker connection lost", "err", err)
		if c.onDown != nil {
			c.onDown()
		}
		for _, fn := range c.onLost {
			fn()
		}
	})
	opts.SetReconnectingHandler(func(_ mqtt.Client, _ *mqtt.ClientOptions) {
		log.Info("reconnecting to broker")
	})

	// Fires on first connect AND every reconnect. With CleanSession the broker
	// has forgotten our subscriptions, so this is the only place they are set.
	opts.SetOnConnectHandler(func(client mqtt.Client) {
		// First, before anything else can fail: the password that worked is
		// the only one the broker accepts now.
		if id, err := store.Connected(); id != "" {
			log.Info("rotated broker credential is now active", "credential_id", id)
			if err != nil {
				log.Error("could not persist the active credential", "err", err)
			}
		}

		cmdTopic := protocol.CommandTopic(cfg.DeviceID)
		if t := client.Subscribe(cmdTopic, 1, onCommand); t.Wait() && t.Error() != nil {
			// Do not announce "online" if we cannot receive commands.
			log.Error("subscribe failed", "topic", cmdTopic, "err", t.Error())
			return
		}
		if c.onPty != nil {
			filter := protocol.PtyInFilter(cfg.DeviceID)
			if t := client.Subscribe(filter, 1, c.handlePty); t.Wait() && t.Error() != nil {
				log.Error("terminal subscribe failed", "topic", filter, "err", t.Error())
			}
		}
		if c.onLogs != nil {
			filter := protocol.LogsInFilter(cfg.DeviceID)
			if t := client.Subscribe(filter, 1, c.handleLogs); t.Wait() && t.Error() != nil {
				log.Error("log session subscribe failed", "topic", filter, "err", t.Error())
			}
		}
		for _, group := range c.currentGroups() {
			topic := protocol.BroadcastTopic(group)
			if t := client.Subscribe(topic, 1, onCommand); t.Wait() && t.Error() != nil {
				log.Error("group subscribe failed", "topic", topic, "err", t.Error())
			}
		}

		rollback := c.pendingRollback()
		if err := c.publishOnline(client, rollback); err != nil {
			// Not confirmed as delivered: keep the rollback report for the
			// next connect, and do not count this as being online.
			log.Warn("online status not acknowledged", "err", err)
			// Spooled results can still be replayed on this connection.
			if c.onUp != nil {
				c.onUp()
			}
			return
		}
		log.Info("connected and subscribed", "device_id", cfg.DeviceID)
		if rollback != nil {
			c.rollbackDelivered(rollback)
		}
		if c.onUp != nil {
			c.onUp()
		}
		if c.onOnline != nil {
			c.onOnline()
		}
	})

	c.mqtt = mqtt.NewClient(opts)
	return c, nil
}

// publishOnline sends the retained on-connect status and waits for the ack.
func (c *Client) publishOnline(client mqtt.Client, rollback *protocol.UpdateRollback) error {
	var integrity *protocol.Integrity
	if c.integrity != nil {
		integrity = c.integrity()
	}
	online, _ := json.Marshal(protocol.Status{
		V:            protocol.Version,
		State:        "online",
		DeviceID:     c.cfg.DeviceID,
		SessionID:    c.sessionID,
		BootID:       osinfo.BootID(),
		AgentVersion: buildinfo.Version,
		StartedAt:    c.startedAt.Format(time.RFC3339),
		TS:           time.Now().UTC(),
		OS:           osinfo.Cached(),
		Metrics:      snapshotMetrics(),
		Rollback:     rollback,
		CredentialID: c.creds.ActiveID(),
		Integrity:    integrity,
		Capabilities: c.capabilities,
		CommandKey:   c.keyReport(),
	})
	t := client.Publish(protocol.StatusTopic(c.cfg.DeviceID), 1, true, online)
	if !t.WaitTimeout(15 * time.Second) {
		return errors.New("timed out")
	}
	return t.Error()
}

// Reannounce publishes the on-connect status again, for a change the server
// acts on at connect: a newly installed command key, after which the server
// re-sends what the agent refused without it (groups, pins).
func (c *Client) Reannounce() {
	if !c.mqtt.IsConnectionOpen() {
		return
	}
	if err := c.publishOnline(c.mqtt, nil); err != nil {
		c.log.Warn("could not re-announce status", "err", err)
	}
}

// SetCommandKey reports the command-signing key and the capabilities in
// every status. Must be called before Connect.
func (c *Client) SetCommandKey(report func() *protocol.CommandKeyReport, capabilities []string) {
	c.commandKey, c.capabilities = report, capabilities
}

func (c *Client) keyReport() *protocol.CommandKeyReport {
	if c.commandKey == nil {
		return nil
	}
	return c.commandKey()
}

// Connect retries with exponential backoff and jitter. paho's own
// ConnectRetryInterval is a FIXED interval, which would make a fleet installed
// by one script retry in lockstep.
func (c *Client) Connect(ctx context.Context) error {
	backoff := 2 * time.Second
	const maxBackoff = 2 * time.Minute

	for {
		token := c.mqtt.Connect()
		done := make(chan struct{})
		go func() {
			token.Wait()
			close(done)
		}()

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-done:
		}

		if token.Error() == nil {
			return nil
		}

		c.log.Error("connect failed", "err", token.Error(), "retry_in", backoff)
		jitter := time.Duration(rand.Int63n(int64(backoff / 2)))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff/2 + jitter):
		}
		if backoff *= 2; backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func (c *Client) PublishResult(r *protocol.Result) error {
	payload, err := json.Marshal(r)
	if err != nil {
		return err
	}
	// Chunks are cosmetic progress; QoS 0 avoids amplifying a chatty stream
	// over a flaky link. The authoritative result always goes at QoS 1.
	qos := byte(1)
	if r.Kind == protocol.KindChunk {
		qos = 0
	}
	token := c.mqtt.Publish(protocol.ResultTopic(c.cfg.DeviceID), qos, false, payload)
	token.Wait()
	return token.Error()
}

// PublishResultPayload starts a QoS 1 publish of an already-encoded final
// result without waiting for it. The spool outbox owns the token: it deletes
// the spooled copy only once the token completes on the same connection.
func (c *Client) PublishResultPayload(payload []byte) mqtt.Token {
	return c.mqtt.Publish(protocol.ResultTopic(c.cfg.DeviceID), 1, false, payload)
}

// Connected reports whether a broker connection is open right now. Unlike
// IsConnected it is false while paho is reconnecting.
func (c *Client) Connected() bool { return c.mqtt.IsConnectionOpen() }

// SetConnectionHooks registers callbacks for every (re)connect and every lost
// connection. Must be called before Connect.
func (c *Client) SetConnectionHooks(up, down func()) { c.onUp, c.onDown = up, down }

// Heartbeat publishes non-retained liveness. Retaining it would rewrite the
// broker's retained store for every device every interval for no benefit.
func (c *Client) Heartbeat() {
	sample := metrics.Collect()
	payload, _ := json.Marshal(protocol.Status{
		V: protocol.Version, State: "online", DeviceID: c.cfg.DeviceID,
		SessionID: c.sessionID, AgentVersion: buildinfo.Version,
		TS:         time.Now().UTC(),
		CommandKey: c.keyReport(),
		Metrics: &protocol.Metrics{
			CPUPercent: sample.CPUPercent,
			MemTotalKB: sample.MemTotalKB, MemUsedKB: sample.MemUsedKB,
			MemPercent:  sample.MemPercent,
			DiskTotalKB: sample.DiskTotalKB, DiskUsedKB: sample.DiskUsedKB,
			DiskPercent: sample.DiskPercent,
			Load1:       sample.Load1, Load5: sample.Load5, Load15: sample.Load15,
			UptimeSec: sample.UptimeSec, Processes: sample.Processes,
		},
	})
	c.mqtt.Publish(protocol.StatusTopic(c.cfg.DeviceID), 0, false, payload)
}

// Disconnect publishes a retained "offline" with a shutdown reason first, so a
// planned stop is visually distinct from a crash.
func (c *Client) Disconnect() {
	payload, _ := json.Marshal(protocol.Status{
		V: protocol.Version, State: "offline", DeviceID: c.cfg.DeviceID,
		SessionID: c.sessionID, AgentVersion: buildinfo.Version,
		Reason: "shutdown", TS: time.Now().UTC(),
	})
	token := c.mqtt.Publish(protocol.StatusTopic(c.cfg.DeviceID), 1, true, payload)
	token.WaitTimeout(3 * time.Second)
	c.mqtt.Disconnect(250)
}

func (c *Client) IsConnected() bool { return c.mqtt.IsConnected() }

// Probe returns once paho's connection-state lock and the group set are
// usable, whether or not the broker is reachable: a watchdog liveness check
// that an offline agent passes.
func (c *Client) Probe() {
	c.mqtt.IsConnectionOpen()
	c.currentGroups()
}

// SetIntegrityReporter attaches a report to every on-connect status. Must be
// called before Connect.
func (c *Client) SetIntegrityReporter(fn func() *protocol.Integrity) { c.integrity = fn }

// SetOnOnline registers a callback run after every online status the broker
// acknowledged, on paho's goroutine. Must be called before Connect.
func (c *Client) SetOnOnline(fn func()) { c.onOnline = fn }

// ReportRollback attaches r to online statuses until one is acknowledged,
// then calls delivered. Must be called before Connect.
func (c *Client) ReportRollback(r *protocol.UpdateRollback, delivered func(*protocol.UpdateRollback)) {
	c.rollbackMu.Lock()
	c.rollback, c.onRollbackDelivered = r, delivered
	c.rollbackMu.Unlock()
}

func (c *Client) pendingRollback() *protocol.UpdateRollback {
	c.rollbackMu.Lock()
	defer c.rollbackMu.Unlock()
	return c.rollback
}

func (c *Client) rollbackDelivered(sent *protocol.UpdateRollback) {
	c.rollbackMu.Lock()
	fn := c.onRollbackDelivered
	if c.rollback == sent {
		c.rollback = nil
	}
	c.rollbackMu.Unlock()
	if fn != nil {
		fn(sent)
	}
}

// SetPtyHandler enables terminal sessions. Must be called before Connect.
func (c *Client) SetPtyHandler(h func(sessionID string, payload []byte)) { c.onPty = h }

func (c *Client) handlePty(_ mqtt.Client, m mqtt.Message) {
	if m.Retained() {
		c.log.Warn("refused retained terminal frame", "topic", m.Topic())
		return
	}
	// zenstier/{device}/pty/{session}/in
	parts := strings.Split(m.Topic(), "/")
	if len(parts) != 5 || parts[1] != c.cfg.DeviceID || parts[2] != "pty" || parts[4] != "in" {
		return
	}
	c.onPty(parts[3], m.Payload())
}

// PublishPty sends one terminal frame. Output goes at QoS 0: a single TCP
// connection keeps it ordered, and a frame lost to a dropped link is better
// than a stalled shell. The exit frame is QoS 1, since the server closes the
// session on it.
func (c *Client) PublishPty(sessionID string, f protocol.PtyFrame) error {
	payload, err := json.Marshal(f)
	if err != nil {
		return err
	}
	qos := byte(0)
	if f.T == "x" {
		qos = 1
	}
	token := c.mqtt.Publish(protocol.PtyOutTopic(c.cfg.DeviceID, sessionID), qos, false, payload)
	if !token.WaitTimeout(30 * time.Second) {
		return errors.New("publish timed out")
	}
	return token.Error()
}

// SetLogsHandler enables live log sessions. Must be called before Connect.
func (c *Client) SetLogsHandler(h func(sessionID string, payload []byte)) { c.onLogs = h }

// OnConnectionLost adds a hook run when the broker connection drops. Must be
// called before Connect.
func (c *Client) OnConnectionLost(fn func()) { c.onLost = append(c.onLost, fn) }

func (c *Client) handleLogs(_ mqtt.Client, m mqtt.Message) {
	if m.Retained() {
		c.log.Warn("refused retained log frame", "topic", m.Topic())
		return
	}
	// zenstier/{device}/logs/{session}/in
	parts := strings.Split(m.Topic(), "/")
	if len(parts) != 5 || parts[1] != c.cfg.DeviceID || parts[2] != "logs" || parts[4] != "in" {
		return
	}
	c.onLogs(parts[3], m.Payload())
}

// PublishLogs sends one log follow frame at QoS 1: frames are batched, so
// there are few, and a lost one would be a silent gap in the log.
func (c *Client) PublishLogs(sessionID string, f protocol.LogFrame) error {
	payload, err := json.Marshal(f)
	if err != nil {
		return err
	}
	token := c.mqtt.Publish(protocol.LogsOutTopic(c.cfg.DeviceID, sessionID), 1, false, payload)
	if !token.WaitTimeout(30 * time.Second) {
		return errors.New("publish timed out")
	}
	return token.Error()
}

func (c *Client) currentGroups() []string {
	c.groupsMu.Lock()
	defer c.groupsMu.Unlock()
	return append([]string(nil), c.groups...)
}

// UpdateGroups replaces the broadcast subscriptions and persists the change,
// so a membership edit in the dashboard takes effect without re-enrolling and
// survives a restart.
func (c *Client) UpdateGroups(groups []string) error {
	c.groupsMu.Lock()
	previous := append([]string(nil), c.groups...)
	c.groups = append([]string(nil), groups...)
	c.groupsMu.Unlock()

	inNew := make(map[string]bool, len(groups))
	for _, g := range groups {
		inNew[g] = true
	}
	inOld := make(map[string]bool, len(previous))
	for _, g := range previous {
		inOld[g] = true
	}

	for _, g := range previous {
		if inNew[g] {
			continue
		}
		topic := protocol.BroadcastTopic(g)
		if t := c.mqtt.Unsubscribe(topic); t.Wait() && t.Error() != nil {
			c.log.Warn("unsubscribe failed", "topic", topic, "err", t.Error())
		}
	}

	for _, g := range groups {
		if inOld[g] {
			continue
		}
		topic := protocol.BroadcastTopic(g)
		if t := c.mqtt.Subscribe(topic, 1, c.onCommand); t.Wait() && t.Error() != nil {
			return fmt.Errorf("subscribe %s: %w", topic, t.Error())
		}
	}

	if err := c.creds.Update(func(cfg *config.Config) {
		cfg.Groups = append([]string(nil), groups...)
	}); err != nil {
		return fmt.Errorf("persist groups: %w", err)
	}

	c.log.Info("broadcast groups updated", "groups", groups)
	return nil
}

func snapshotMetrics() *protocol.Metrics {
	s := metrics.Collect()
	return &protocol.Metrics{
		CPUPercent: s.CPUPercent,
		MemTotalKB: s.MemTotalKB, MemUsedKB: s.MemUsedKB, MemPercent: s.MemPercent,
		DiskTotalKB: s.DiskTotalKB, DiskUsedKB: s.DiskUsedKB, DiskPercent: s.DiskPercent,
		Load1: s.Load1, Load5: s.Load5, Load15: s.Load15,
		UptimeSec: s.UptimeSec, Processes: s.Processes,
	}
}

func randomHex(n int) string {
	const hexDigits = "0123456789abcdef"
	b := make([]byte, n*2)
	for i := range b {
		b[i] = hexDigits[rand.Intn(16)]
	}
	return string(b)
}

// Groups is the broadcast group membership right now.
func (c *Client) Groups() []string { return c.currentGroups() }
