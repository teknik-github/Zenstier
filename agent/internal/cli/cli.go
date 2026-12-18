// Package cli implements the zenstier subcommands.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/zenstier/agent/internal/buildinfo"
	"github.com/zenstier/agent/internal/config"
	"github.com/zenstier/agent/internal/creds"
	"github.com/zenstier/agent/internal/dispatch"
	"github.com/zenstier/agent/internal/enroll"
	"github.com/zenstier/agent/internal/integrity"
	"github.com/zenstier/agent/internal/logging"
	"github.com/zenstier/agent/internal/logs"
	"github.com/zenstier/agent/internal/mqttc"
	"github.com/zenstier/agent/internal/osinfo"
	"github.com/zenstier/agent/internal/pins"
	"github.com/zenstier/agent/internal/protocol"
	"github.com/zenstier/agent/internal/pty"
	"github.com/zenstier/agent/internal/sdnotify"
	"github.com/zenstier/agent/internal/spool"
	"github.com/zenstier/agent/internal/transfer"
	"github.com/zenstier/agent/internal/update"
)

// publisherFunc adapts a function to dispatch.Publisher. It exists to break the
// construction cycle: the dispatcher needs a publisher, and the MQTT client
// needs the dispatcher's message handler.
type publisherFunc func(*protocol.Result) error

func (f publisherFunc) PublishResult(r *protocol.Result) error { return f(r) }

// outboxPublisher adapts the broker client to the spool outbox.
type outboxPublisher struct{ c *mqttc.Client }

func (p outboxPublisher) Connected() bool { return p.c.Connected() }
func (p outboxPublisher) Publish(payload []byte) spool.Delivery {
	return p.c.PublishResultPayload(payload)
}

// listFlag collects a repeatable, comma-separable flag.
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		if part = strings.TrimSpace(part); part != "" {
			*l = append(*l, part)
		}
	}
	return nil
}

// Enroll registers this host and writes the agent config.
func Enroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	token := fs.String("token", "", "enrollment token from the dashboard")
	server := fs.String("server", "", "dashboard base URL, e.g. https://zenstier.example.com")
	cfgPath := fs.String("config", config.DefaultPath, "config file path")
	force := fs.Bool("force", false, "overwrite an existing configuration")
	var serverPins listFlag
	fs.Var(&serverPins, "server-pin", "SPKI pin (base64 SHA-256) the dashboard must present; repeatable")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *token == "" || *server == "" {
		fs.Usage()
		return fmt.Errorf("--token and --server are required")
	}
	flagPins, err := pins.ParseList(serverPins)
	if err != nil {
		return fmt.Errorf("--server-pin: %w", err)
	}
	if len(flagPins) > 0 && !pins.IsHTTPS(*server) {
		return fmt.Errorf("--server-pin needs an https:// --server: plain http cannot be pinned")
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("enroll must run as root (writes %s)", *cfgPath)
	}

	// Refusing a silent re-enroll stops an install-script re-run from rotating
	// credentials on a healthy device.
	if _, err := os.Stat(*cfgPath); err == nil && !*force {
		return fmt.Errorf("%s already exists; pass --force to re-enroll", *cfgPath)
	}

	fmt.Printf("Enrolling %s with %s...\n", osinfo.Cached().Hostname, *server)
	var client *http.Client
	if len(flagPins) > 0 {
		// The token and the returned credentials only travel to a server
		// presenting one of these keys.
		client = pins.NewStore(config.TLSPins{Server: config.EndpointPins{ID: "install", Pins: flagPins}}, nil).
			HTTPClient(30 * time.Second)
	}
	resp, err := enroll.Enroll(*server, *token, client)
	if err != nil {
		return err
	}
	tlsPins, err := enrollmentPins(resp, flagPins)
	if err != nil {
		return err
	}

	cfg := config.Defaults()
	cfg.DeviceID = resp.DeviceID
	cfg.ServerURL = *server
	cfg.Groups = resp.Groups
	cfg.MQTT = config.MQTTConfig{
		Host:     resp.MQTT.Host,
		Port:     resp.MQTT.Port,
		Username: resp.MQTT.Username,
		Password: resp.MQTT.Password,
	}
	cfg.TLSPins = tlsPins

	// A private CA is delivered inside the authenticated enrollment response,
	// never fetched over an unauthenticated channel.
	if resp.CAPem != "" {
		caPath := filepath.Join(filepath.Dir(*cfgPath), "ca.crt")
		if err := os.MkdirAll(filepath.Dir(caPath), 0o700); err != nil {
			return fmt.Errorf("create config dir: %w", err)
		}
		if err := os.WriteFile(caPath, []byte(resp.CAPem), 0o644); err != nil {
			return fmt.Errorf("write CA: %w", err)
		}
		cfg.MQTT.CAFile = caPath
	}

	if err := config.Save(*cfgPath, &cfg); err != nil {
		return err
	}

	fmt.Printf("✓ Enrolled as %s\n", resp.DeviceID)
	fmt.Printf("  config: %s (0600)\n", *cfgPath)
	fmt.Printf("  broker: %s:%d\n", resp.MQTT.Host, resp.MQTT.Port)
	fmt.Printf("  pins:   broker %s, server %s\n\n", describePins(tlsPins.Broker), describePins(tlsPins.Server))
	fmt.Println("Next: systemctl enable --now zenstier")
	return nil
}

// enrollmentPins decides the pins a new config starts with. Pins given with
// --server-pin were just enforced on the enrollment request, so they start
// enforced. The server's own set is staged like any update_pins: enforced
// once a connection presents a key in it. The server set is first checked
// against the key the enrollment connection presented, so a misconfigured
// server set fails here, loudly, rather than on every later transfer.
func enrollmentPins(resp *enroll.Response, flagPins []string) (config.TLSPins, error) {
	var initial config.TLSPins
	if len(flagPins) > 0 {
		initial.Server = config.EndpointPins{ID: "install", Pins: flagPins}
	}
	if resp.TLSPins == nil {
		return initial, nil
	}
	store := pins.NewStore(initial, nil)
	serverSet := resp.TLSPins.Server
	if len(serverSet) > 0 {
		if resp.TLS == nil {
			fmt.Println("  warning: the server sent dashboard pins but --server is plain http, which cannot be pinned; ignoring them")
			serverSet = nil
		} else {
			canonical, err := pins.ParseList(serverSet)
			if err != nil {
				return initial, fmt.Errorf("server sent invalid pins: %w", err)
			}
			if !pins.MatchChains(resp.TLS.VerifiedChains, canonical) {
				return initial, fmt.Errorf("the server's pin set (AGENT_TLS_SERVER_PINS) does not include the key it presented; fix it before enrolling")
			}
		}
	}
	if err := store.Stage(resp.TLSPins.ID, resp.TLSPins.Broker, serverSet); err != nil {
		return initial, fmt.Errorf("server sent invalid pins: %w", err)
	}
	if resp.TLS != nil {
		// Promotes the server set: the enrollment connection matched it.
		_ = store.Verify(pins.Server, resp.TLS.VerifiedChains)
	}
	return store.Snapshot(), nil
}

func describePins(e config.EndpointPins) string {
	switch {
	case len(e.Pins) > 0 && len(e.Pending) > 0:
		return fmt.Sprintf("%d pinned, %d set(s) pending", len(e.Pins), len(e.Pending))
	case len(e.Pins) > 0:
		return fmt.Sprintf("%d pinned", len(e.Pins))
	case len(e.Pending) > 0:
		return "pending first connection"
	default:
		return "not pinned"
	}
}

// Run is the daemon entry point invoked by systemd.
func Run(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultPath, "config file path")
	if err := fs.Parse(args); err != nil {
		return err
	}

	// First, before anything can spawn a child that would inherit it.
	notifier := sdnotify.FromEnv()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}

	log := logging.New(cfg.Agent.LogLevel)
	log.Info("zenstier agent starting",
		"version", buildinfo.Version,
		"device_id", cfg.DeviceID,
		"broker", fmt.Sprintf("%s:%d", cfg.MQTT.Host, cfg.MQTT.Port),
		"watchdog", notifier.WatchdogInterval(),
	)

	// An update on probation: make sure its guard (the previous binary) is
	// watching, even if the host rebooted or the container restarted since
	// it was armed. Only a confirmation further down ends probation.
	probation, err := update.ReadProbation()
	if err != nil {
		log.Error("unreadable probation marker", "err", err)
	}
	if probation != nil {
		log.Info("agent update on probation", "from", probation.From, "to", probation.To,
			"deadline", probation.Deadline)
		if probation.To == buildinfo.Version {
			if err := update.NoteStarted(buildinfo.Version, os.Getpid()); err != nil {
				log.Warn("could not record pid in probation marker", "err", err)
			}
		}
		if err := update.EnsureGuard(); err != nil {
			log.Error("update guard not running; this update cannot roll back by itself", "err", err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(),
		syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// Set by a successful self-update; makes the exit non-zero so even a
	// Restart=on-failure unit brings the new binary up.
	var restartRequested atomic.Bool

	// The dispatcher needs the client to publish; the client needs the
	// dispatcher's handler. Break the cycle with an indirection.
	var client *mqttc.Client
	pub := publisherFunc(func(r *protocol.Result) error {
		return client.PublishResult(r)
	})

	// Owns every later write of the config file: rotated credentials, group
	// membership and pins.
	store := creds.New(cfg, func(c *config.Config) error {
		return config.Save(*cfgPath, c)
	})

	pinStore := pins.NewStore(cfg.TLSPins, func(p config.TLSPins) error {
		return store.Update(func(c *config.Config) { c.TLSPins = p })
	})
	pinStore.OnPromote(func(e pins.Endpoint, id string) {
		log.Info("TLS pin set now enforced", "endpoint", e, "id", id)
	})
	if pinStore.Pinned(pins.Server) && !pins.IsHTTPS(cfg.ServerURL) {
		log.Warn("server pins are configured but server_url is plain http, which cannot be pinned", "server_url", cfg.ServerURL)
	}
	serverHTTP := pinStore.HTTPClient(0)
	probeServer := func() {
		if !pinStore.HasPending(pins.Server) {
			return
		}
		pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if err := pinStore.ProbeServer(pctx, cfg.ServerURL); err != nil {
			log.Warn("could not check the pending server pin set", "err", err)
		}
	}

	d := dispatch.New(cfg.DeviceID, cfg.Exec, pub, log)
	d.SetTransferClient(transfer.New(cfg.ServerURL).WithHTTPClient(serverHTTP))
	d.SetUpdater(cfg.ServerURL, serverHTTP, func() {
		restartRequested.Store(true)
		stop()
	})
	d.SetCredentialStager(store.Stage)
	d.SetPinStager(func(u *protocol.PinUpdate) error {
		server := u.Server
		if len(server) > 0 && !pins.IsHTTPS(cfg.ServerURL) {
			log.Warn("ignoring server pins: server_url is plain http", "server_url", cfg.ServerURL)
			server = nil
		}
		if err := pinStore.Stage(u.ID, u.Broker, server); err != nil {
			return err
		}
		go probeServer()
		return nil
	})

	reporter := &integrity.Reporter{ConfigPath: *cfgPath, Pins: pinStore.Snapshot}
	d.SetIntegrityReporter(reporter.Collect)

	client, err = mqttc.New(cfg, store, pinStore, d.HandleMessage, log)
	if err != nil {
		return err
	}
	client.SetIntegrityReporter(reporter.Collect)
	go probeServer()

	// After an automatic rollback, tell the server why this older version
	// is running again. The report is removed once the broker has it.
	if report, err := update.PendingRollback(); err != nil {
		log.Error("unreadable rollback report", "err", err)
	} else if report != nil {
		log.Warn("previous update was rolled back", "from", report.ToVersion,
			"to", report.FromVersion, "reason", report.Reason)
		client.ReportRollback(report, func(sent *protocol.UpdateRollback) {
			if err := update.ClearRollback(sent); err != nil {
				log.Warn("could not remove delivered rollback report", "err", err)
			}
		})
	}

	// Confirmation: connected, online published and acknowledged, and still
	// connected ConfirmAfter later. Retried on every reconnect until it holds.
	var onProbation, confirming atomic.Bool
	onProbation.Store(probation != nil && probation.To == buildinfo.Version)
	client.SetOnOnline(func() {
		notifier.Notify("STATUS=connected to " + cfg.MQTT.Host)
		if !onProbation.Load() || !confirming.CompareAndSwap(false, true) {
			return
		}
		go func() {
			defer confirming.Store(false)
			select {
			case <-ctx.Done():
				return
			case <-time.After(update.ConfirmAfter):
			}
			if !client.IsConnected() {
				return
			}
			ok, err := update.Confirm(buildinfo.Version)
			switch {
			case err != nil:
				log.Error("could not confirm agent update", "err", err)
			case ok:
				log.Info("agent update confirmed", "version", buildinfo.Version)
				onProbation.Store(false)
			}
		}()
	})

	// Final command results are spooled to disk until the broker acknowledges
	// them. The outbox runs on its own context so it can still drain during
	// shutdown, after the workers have stopped.
	var outbox *spool.Outbox
	results, err := spool.Open(cfg.Spool.Dir, spool.Limits{
		MaxEntries: cfg.Spool.MaxEntries,
		MaxBytes:   cfg.Spool.MaxBytes,
		MaxAge:     cfg.Spool.MaxAge.D,
	}, log)
	if err != nil {
		// Degrade rather than refuse to start: results are then only as
		// durable as the broker connection.
		log.Warn("result spool unavailable; results will not survive a restart", "dir", cfg.Spool.Dir, "err", err)
	} else {
		outbox = spool.NewOutbox(results, outboxPublisher{client})
		d.SetSpooler(outbox)
		client.SetConnectionHooks(outbox.ConnectionUp, outbox.ConnectionDown)
		outboxCtx, stopOutbox := context.WithCancel(context.Background())
		defer stopOutbox()
		go outbox.Run(outboxCtx)
	}

	terminals := pty.NewManager(4, func(sessionID string, f protocol.PtyFrame) error {
		return client.PublishPty(sessionID, f)
	}, log)
	d.SetPtyManager(terminals)
	client.SetPtyHandler(terminals.HandleInput)

	// Read-only journal and /var/log access. Live follows end with the
	// broker connection: nobody can be watching them any more.
	logRunner := &logs.Runner{}
	logFollows := logs.NewManager(logRunner, logs.MaxFollowSessions, func(sessionID string, f protocol.LogFrame) error {
		return client.PublishLogs(sessionID, f)
	}, log)
	d.SetLogs(logRunner, logFollows)
	client.SetLogsHandler(logFollows.HandleInput)
	client.OnConnectionLost(func() { logFollows.CloseAll("agent lost its broker connection") })

	// Closes the construction cycle: the client needed the dispatcher's
	// handler, and the dispatcher needs the client to resubscribe.
	d.SetGroupUpdater(func(groups []string) error {
		return client.UpdateGroups(groups)
	})

	d.Start(ctx)

	// Liveness for systemd's watchdog: the main loop below must keep
	// iterating, and the dispatcher, broker client and terminal manager must
	// answer their probes. None of it depends on reaching the broker.
	watchdog := sdnotify.NewWatchdog(notifier, log)
	watchdog.Expect("main")
	watchdog.Probe("dispatch", d.Probe)
	watchdog.Probe("mqtt", client.Probe)
	watchdog.Probe("pty", terminals.Probe)
	watchdog.Probe("logs", logFollows.Probe)
	go watchdog.Run(ctx)

	// Ready once the agent is set up, not once the broker answers: under
	// Type=notify a start that waits on the network would be killed by
	// TimeoutStartSec during an outage. No-op under Type=exec.
	if err := notifier.Notify("READY=1", "STATUS=connecting to "+cfg.MQTT.Host); err != nil {
		log.Warn("sd_notify failed", "err", err)
	}

	// The first connect retries until it succeeds, so it runs beside the
	// main loop: a loop that only started once the broker answered would
	// starve the watchdog during an outage. paho reconnects by itself after
	// that. Connect only fails when ctx is cancelled, handled below.
	go client.Connect(ctx)

	heartbeat := time.NewTicker(cfg.Agent.HeartbeatInterval.D)
	defer heartbeat.Stop()
	liveness := time.NewTicker(watchdog.BeatEvery())
	defer liveness.Stop()

	for {
		select {
		case <-ctx.Done():
			notifier.Notify("STOPPING=1")
			log.Info("shutting down")
			terminals.CloseAll()
			logFollows.CloseAll("agent stopped")
			// Give running commands a bounded window to finish; systemd's
			// TimeoutStopSec must exceed this.
			done := make(chan struct{})
			go func() { d.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				log.Warn("timed out waiting for running commands")
			}
			if outbox != nil && client.Connected() && !outbox.Flush(3*time.Second) {
				log.Warn("results still spooled at shutdown; they are sent on next start")
			}
			client.Disconnect()
			if restartRequested.Load() {
				return errors.New("exiting to restart into the updated binary")
			}
			return nil
		case <-heartbeat.C:
			if client.IsConnected() {
				client.Heartbeat()
			}
			watchdog.Beat("main")
		case <-liveness.C:
			watchdog.Beat("main")
		}
	}
}

// UpdateGuard watches an agent update on probation and rolls it back if it
// does not confirm itself. It is started by the agent, from the previous
// binary, never by hand.
func UpdateGuard(args []string) error {
	fs := flag.NewFlagSet("update-guard", flag.ExitOnError)
	expectRestart := fs.Bool("expect-restart", false, "the agent restarts once into the new binary")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("update-guard must run as root")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return update.RunGuard(ctx, update.GuardOptions{
		ExpectRestart: *expectRestart,
		Log:           logging.New("info"),
	})
}

// Status prints local agent state for support purposes.
func Status(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultPath, "config file path")
	if err := fs.Parse(args); err != nil {
		return err
	}

	facts := osinfo.Cached()
	fmt.Printf("zenstier %s (%s)\n", buildinfo.Version, buildinfo.Commit)
	fmt.Printf("host:    %s\n", facts.Hostname)
	fmt.Printf("os:      %s %s (%s)\n", facts.Distro, facts.VersionID, facts.Arch)
	fmt.Printf("kernel:  %s\n", facts.Kernel)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Printf("config:  NOT ENROLLED (%v)\n", err)
		return nil
	}
	fmt.Printf("config:  %s\n", *cfgPath)
	fmt.Printf("device:  %s\n", cfg.DeviceID)
	fmt.Printf("broker:  %s:%d\n", cfg.MQTT.Host, cfg.MQTT.Port)
	fmt.Printf("server:  %s\n", cfg.ServerURL)
	cred := "from enrollment"
	if cfg.MQTT.CredentialID != "" {
		cred = "rotated (" + cfg.MQTT.CredentialID + ")"
	}
	if n := len(cfg.MQTT.PendingPasswords); n > 0 {
		cred += fmt.Sprintf(", %d pending", n)
	}
	fmt.Printf("credential: %s\n", cred)
	fmt.Printf("pins:    broker %s, server %s\n", describePins(cfg.TLSPins.Broker), describePins(cfg.TLSPins.Server))
	return nil
}

// Uninstall removes local state. It deliberately does not stop on a failed
// deregistration: a half-uninstalled root agent is the worse outcome.
func Uninstall(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultPath, "config file path")
	yes := fs.Bool("yes", false, "do not prompt")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("uninstall must run as root")
	}
	if !*yes {
		fmt.Print("Remove Zenstier agent configuration? [y/N] ")
		var answer string
		fmt.Scanln(&answer)
		if answer != "y" && answer != "Y" {
			return fmt.Errorf("aborted")
		}
	}

	res, err := configRemover{passwdPath: "/etc/passwd"}.remove(*cfgPath)
	for _, p := range res.Removed {
		fmt.Printf("✓ Removed %s\n", p)
	}
	if err != nil {
		return err
	}
	if len(res.Removed) == 0 {
		fmt.Printf("Nothing to remove: no agent config at %s\n", *cfgPath)
	} else if res.Kept != "" {
		fmt.Printf("  Left the directory in place: %s\n", res.Kept)
	}
	fmt.Println("Now run: systemctl disable --now zenstier && rm /etc/systemd/system/zenstier.service")
	return nil
}
