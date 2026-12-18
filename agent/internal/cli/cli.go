// Package cli implements the zenstier subcommands.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/zenstier/agent/internal/buildinfo"
	"github.com/zenstier/agent/internal/cmdsig"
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
	tokenFlag := fs.String("token", "", "enrollment token, or - to read it from stdin (a value here is visible in ps; prefer --token-file, - or $"+TokenEnv+")")
	tokenFile := fs.String("token-file", "", "read the enrollment token from this file (first line)")
	server := fs.String("server", "", "dashboard base URL, e.g. https://zenstier.example.com")
	cfgPath := fs.String("config", config.DefaultPath, "config file path")
	force := fs.Bool("force", false, "overwrite an existing configuration")
	restricted := fs.Bool("restricted", false, "monitoring-only: switch off shell commands, terminals and file transfers in the local allow list")
	insecureHTTP := fs.Bool("insecure-http", false, "allow a plain http:// --server (anyone on the path can take over this host)")
	insecureNoPin := fs.Bool("insecure-no-pin", false, "allow an https:// --server without --server-pin (trusts every CA in the system store)")
	var serverPins listFlag
	fs.Var(&serverPins, "server-pin", "SPKI pin (base64 SHA-256) the dashboard must present; repeatable")
	if err := fs.Parse(args); err != nil {
		return err
	}

	src := tokenSource{flag: *tokenFlag, file: *tokenFile, stdin: os.Stdin, getenv: os.Getenv, warn: os.Stderr}
	restore := func() {}
	if src.flag == "-" && src.file == "" {
		src.isTTY, restore = stdinTerminal()
	}
	tokenValue, err := src.read()
	restore()
	if err != nil {
		return err
	}
	// Nothing enroll starts needs it, and it should not outlive its use.
	os.Unsetenv(TokenEnv)
	token := &tokenValue
	if *token == "" || *server == "" {
		fs.Usage()
		return fmt.Errorf("a token (--token-file, --token - or $%s) and --server are required", TokenEnv)
	}
	flagPins, err := pins.ParseList(serverPins)
	if err != nil {
		return fmt.Errorf("--server-pin: %w", err)
	}
	if err := checkEnrollTransport(*server, len(flagPins), *insecureHTTP, *insecureNoPin); err != nil {
		return err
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
	commandKey, keyID, err := enrollmentCommandKey(resp)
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
	cfg.CommandKey = commandKey
	if *restricted {
		cfg.Allow = config.RestrictedAllow()
	}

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
	fmt.Printf("  pins:   broker %s, server %s\n", describePins(tlsPins.Broker), describePins(tlsPins.Server))
	if keyID != "" {
		fmt.Printf("  commands: signed by %s\n", keyID)
	} else {
		fmt.Println("  commands: NO SIGNING KEY — every command will be refused until the dashboard sets COMMAND_SIGNING_KEY_FILE/CERT_FILE")
	}
	if *restricted {
		fmt.Println("  allow:  restricted (no shell commands, terminals or file transfers)")
	}
	fmt.Println()
	fmt.Println("Next: systemctl enable --now zenstier")
	return nil
}

// checkEnrollTransport refuses an enrollment channel an attacker on the path
// could take over. The response names the broker, its CA and the key that
// signs commands, so whoever answers it controls this host: plain http needs
// --insecure-http, and https without a pin needs --insecure-no-pin.
func checkEnrollTransport(server string, nPins int, insecureHTTP, insecureNoPin bool) error {
	switch {
	case strings.HasPrefix(server, "http://"):
		if nPins > 0 {
			return fmt.Errorf("--server-pin needs an https:// --server: plain http cannot be pinned")
		}
		if !insecureHTTP {
			return fmt.Errorf("refusing plain http://: anyone between this host and %s could answer with their own broker and signing key and get root here. "+
				"Use https:// with --server-pin, or pass --insecure-http for a lab", server)
		}
		fmt.Fprintln(os.Stderr, "WARNING: enrolling over plain http (--insecure-http). The enrollment answer is not authenticated: "+
			"anyone on the path can take over this host. Never do this outside a lab.")
	case strings.HasPrefix(server, "https://"):
		if nPins == 0 {
			if !insecureNoPin {
				return fmt.Errorf("refusing https:// without --server-pin: print the pin on the server with `pnpm tls:pin <cert>` " +
					"(or copy the install command from the dashboard), or pass --insecure-no-pin to trust every CA in the system store")
			}
			fmt.Fprintln(os.Stderr, "WARNING: enrolling without --server-pin (--insecure-no-pin): any certificate a system CA issued for this name is accepted.")
		}
	default:
		return fmt.Errorf("--server must start with https:// (or http:// with --insecure-http)")
	}
	return nil
}

// enrollmentCommandKey checks the command-signing certificate the server sent.
// A build with a release key requires it to verify, so a wrong server
// configuration fails here instead of leaving a deaf agent. A development
// build cannot verify it and keeps it as delivered over this channel.
func enrollmentCommandKey(resp *enroll.Response) (*config.CommandKeyCert, string, error) {
	if resp.CommandKey == nil || resp.CommandKey.Cert == "" {
		fmt.Fprintln(os.Stderr, "  warning: the server sent no command-signing certificate; this agent will refuse every command until it does")
		return nil, "", nil
	}
	sc := cmdsig.SignedCert{Cert: resp.CommandKey.Cert, Signature: resp.CommandKey.Signature}
	release, err := cmdsig.ReleaseKey(buildinfo.UpdatePublicKey)
	if err != nil {
		return nil, "", err
	}
	var cert *cmdsig.Cert
	if release != nil {
		if cert, err = cmdsig.VerifyCert(sc, release, time.Now()); err != nil {
			return nil, "", fmt.Errorf("the server's command-signing certificate is not valid for this build (%w); "+
				"issue it with `pnpm agent:release cert` using the release key this agent was built with", err)
		}
	} else {
		if cert, err = cmdsig.ParseCert(sc.Cert); err != nil {
			return nil, "", fmt.Errorf("the server sent a malformed command-signing certificate: %w", err)
		}
		fmt.Fprintln(os.Stderr, "  warning: this build has no release key, so the command-signing certificate is trusted as delivered by this enrollment")
	}
	return &config.CommandKeyCert{Cert: sc.Cert, Signature: sc.Signature}, cert.KeyID, nil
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
	d.SetTransferClient(transfer.New(cfg.ServerURL).WithHTTPClient(serverHTTP).WithMaxBytes(cfg.Transfer.MaxBytes), cfg.Transfer.MaxDuration.D)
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

	// Every command must be signed by the dashboard's command-signing key,
	// which the agent learns from a certificate signed by the release key.
	keys, err := newKeyring(cfg, store, log)
	if err != nil {
		return err
	}
	replayPath := filepath.Join(filepath.Dir(cfg.Spool.Dir), "replay.json")
	replay, err := cmdsig.NewReplayCache(replayPath, 0, time.Now())
	if err != nil {
		log.Warn("replay cache unavailable on disk; a restart reopens the replay window", "path", replayPath, "err", err)
		replay, _ = cmdsig.NewReplayCache("", 0, time.Now())
	}
	allow := cfg.Allow.Effective()
	d.SetAllow(allow)
	if !allow.IsDefault() {
		log.Info("local allow list in force", "exec", allow.Exec, "pty", allow.Pty,
			"file_transfer", allow.FileTransfer, "update", allow.Update, "logs", allow.Logs, "run_as", allow.RunAs)
	}
	keyReport := func() *protocol.CommandKeyReport {
		kid, serial := keys.Current()
		return &protocol.CommandKeyReport{KeyID: kid, Serial: serial}
	}

	reporter := &integrity.Reporter{ConfigPath: *cfgPath, Pins: pinStore.Snapshot, CommandKey: keyReport, Allow: &allow}
	d.SetIntegrityReporter(reporter.Collect)

	client, err = mqttc.New(cfg, store, pinStore, d.HandleMessage, log)
	if err != nil {
		return err
	}
	client.SetIntegrityReporter(reporter.Collect)
	client.SetCommandKey(keyReport, []string{protocol.CapabilitySignedCommands, protocol.CapabilityAllowList})
	d.SetAuthentication(keys, replay, client.Groups, client.Reannounce)
	frames := &cmdsig.FrameOpener{Keys: keys, Guard: cmdsig.NewFrameGuard(), DeviceID: cfg.DeviceID}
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

	terminals := pty.NewManager(pty.Limits{
		MaxSessions: cfg.Pty.MaxSessions,
		MaxIdle:     cfg.Pty.MaxIdle.D,
		MaxDuration: cfg.Pty.MaxDuration.D,
	}, func(sessionID string, f protocol.PtyFrame) error {
		return client.PublishPty(sessionID, f)
	}, log)
	d.SetPtyManager(terminals)
	client.SetPtyHandler(func(sessionID string, raw []byte) {
		payload, err := frames.Open(cmdsig.FramePty, sessionID, raw, time.Now())
		if err != nil {
			log.Warn("refused terminal input frame", "session", sessionID, "err", err)
			return
		}
		terminals.HandleInput(sessionID, payload)
	})

	// Read-only journal and /var/log access. Live follows end with the
	// broker connection: nobody can be watching them any more.
	logRunner := &logs.Runner{}
	logFollows := logs.NewManager(logRunner, logs.MaxFollowSessions, func(sessionID string, f protocol.LogFrame) error {
		return client.PublishLogs(sessionID, f)
	}, log)
	d.SetLogs(logRunner, logFollows)
	client.SetLogsHandler(func(sessionID string, raw []byte) {
		payload, err := frames.Open(cmdsig.FrameLogs, sessionID, raw, time.Now())
		if err != nil {
			log.Warn("refused log session frame", "session", sessionID, "err", err)
			return
		}
		logFollows.HandleInput(sessionID, payload)
	})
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

// newKeyring loads the command-signing key from the config. A certificate
// that does not verify leaves the agent with no key: it then accepts only a
// certificate delivery it can verify, and refuses every command.
func newKeyring(cfg *config.Config, store *creds.Store, log *slog.Logger) (*cmdsig.Keyring, error) {
	release, err := cmdsig.ReleaseKey(buildinfo.UpdatePublicKey)
	if err != nil {
		return nil, err
	}
	var stored *cmdsig.SignedCert
	if cfg.CommandKey != nil {
		stored = &cmdsig.SignedCert{Cert: cfg.CommandKey.Cert, Signature: cfg.CommandKey.Signature}
	}
	keys, err := cmdsig.NewKeyring(release, stored, func(sc *cmdsig.SignedCert) error {
		return store.Update(func(c *config.Config) {
			c.CommandKey = &config.CommandKeyCert{Cert: sc.Cert, Signature: sc.Signature}
		})
	}, time.Now())
	if err != nil {
		log.Error("command-signing certificate refused; every command will be refused until a valid one arrives", "err", err)
	}
	if kid, _ := keys.Current(); kid == "" {
		if release == nil {
			log.Error("no command-signing key and this build has no release key to verify a delivered one: " +
				"every command will be refused; re-enroll, or add command_key to the config")
		} else {
			log.Warn("no command-signing key yet; refusing every command until the dashboard delivers one")
		}
	}
	return keys, nil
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
	keyState := "none (every command is refused)"
	if cfg.CommandKey != nil {
		if c, err := cmdsig.ParseCert(cfg.CommandKey.Cert); err == nil {
			keyState = fmt.Sprintf("%s (serial %d)", c.KeyID, c.Serial)
		} else {
			keyState = "unreadable: " + err.Error()
		}
	}
	fmt.Printf("commands: signed, key %s\n", keyState)
	a := cfg.Allow.Effective()
	fmt.Printf("allow:   exec=%t pty=%t file_transfer=%t update=%t logs=%t\n", a.Exec, a.Pty, a.FileTransfer, a.Update, a.Logs)
	if len(a.RunAs) > 0 {
		fmt.Printf("run_as:  only %s\n", strings.Join(a.RunAs, ", "))
	}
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
