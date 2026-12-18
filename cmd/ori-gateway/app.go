// Copyright 2026 Ori Nexus Systems LTD
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"github.com/ori-platform/ori-gateway/internal/evidence/custody"
	"github.com/ori-platform/ori-gateway/internal/evidence/faults"
	"github.com/ori-platform/ori-gateway/internal/evidence/signingclock"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ori-platform/ori-gateway/internal/alertdelivery"
	"github.com/ori-platform/ori-gateway/internal/appnotice"
	"github.com/ori-platform/ori-gateway/internal/asynclog"
	"github.com/ori-platform/ori-gateway/internal/broker"
	"github.com/ori-platform/ori-gateway/internal/cloudhop"
	"github.com/ori-platform/ori-gateway/internal/config"
	"github.com/ori-platform/ori-gateway/internal/contracts"
	"github.com/ori-platform/ori-gateway/internal/dispatcher"
	"github.com/ori-platform/ori-gateway/internal/enrichment"
	"github.com/ori-platform/ori-gateway/internal/evidence/courier"
	"github.com/ori-platform/ori-gateway/internal/gatewaystate"
	"github.com/ori-platform/ori-gateway/internal/heartbeat"
	"github.com/ori-platform/ori-gateway/internal/lanapp"
	"github.com/ori-platform/ori-gateway/internal/lanpair"
	"github.com/ori-platform/ori-gateway/internal/lanrelay"
	"github.com/ori-platform/ori-gateway/internal/mqttauth"
	"github.com/ori-platform/ori-gateway/internal/nodestate"
	"github.com/ori-platform/ori-gateway/internal/operatorsocket"
	"github.com/ori-platform/ori-gateway/internal/posture"
	"github.com/ori-platform/ori-gateway/internal/provider"
	"github.com/ori-platform/ori-gateway/internal/reporting"
	"github.com/ori-platform/ori-gateway/internal/runtimeclient"
	"github.com/ori-platform/ori-gateway/internal/site"
	"github.com/ori-platform/ori-gateway/internal/transportsec"
	"github.com/ori-platform/ori-gateway/internal/webhookbridge"
	"golang.org/x/sync/errgroup"
)

const (
	defaultConfigPath          = "gateway.yaml"
	defaultClientID            = "ori-gateway"
	defaultEvidenceClientID    = "ori-gateway-evidence"
	defaultRequestFailureLimit = 5
)

type brokerClient interface {
	Connect(ctx context.Context) error
	Disconnect(ctx context.Context) error
	Subscribe(ctx context.Context, topic string, qos byte, handler broker.MessageHandler) error
	Publish(ctx context.Context, topic string, qos byte, retain bool, payload []byte) error
}

type heartbeatRunner interface {
	Run(ctx context.Context) error
	// Publishing reports whether heartbeats are going out, so site health
	// never shows the gateway healthy once its heartbeat has stopped (GW-6).
	Publishing() bool
}

type webhookBridgeRunner interface {
	Run(ctx context.Context) error
}

type weeklyReportRunner interface {
	Run(ctx context.Context) error
}

type cloudHopSender interface {
	Run(ctx context.Context) error
	SubmitWeeklyReport(payload []byte)
	// SubmitNodeState takes each node-state/v1 record the gateway accepts.
	SubmitNodeState(device string, record []byte)
	// TimeAssertion is the hop's time_assertion exchange, which pairing's
	// qualified clock challenges.
	TimeAssertion(ctx context.Context, nonce string) ([]byte, error)
}

type appDependencies struct {
	loadConfig                 func(path string) (config.Config, error)
	newProvider                func(cfg config.ProviderConfig) (provider.Provider, error)
	newTierCEnrichmentProvider func(cfg config.ReportingConfig) (enrichment.Provider, error)
	newReportingProvider       func(cfg config.ReportingConfig) (reporting.Provider, error)
	newBroker                  func(opts broker.Options) (brokerClient, error)
	newWebhookBridge           func(cfg config.WebhookBridgeConfig, opts webhookbridge.Options) (webhookBridgeRunner, error)
	// listenLanApp opens the LAN application listener; nil is a TCP listen.
	// Tests only.
	listenLanApp          lanapp.ListenFunc
	newRuntimeClient      func(b brokerClient, opts ...runtimeclient.MQTTClientOption) (runtimeclient.Client, error)
	newWeeklyReportRunner func(generator *reporting.WeeklyReportGenerator, req reporting.WeeklyReportRequest, schedule reporting.Schedule, opts reporting.RunnerOptions) (weeklyReportRunner, error)
	newSiteRegistry       func() *site.Registry
	// newCloudHop builds the gateway-cloud-hop/v1 sender. It is called only
	// while cloud_hop is enabled (GW-7).
	newCloudHop  func(opts cloudhop.Options) (cloudHopSender, error)
	newHeartbeat func(
		publish heartbeat.PublishFunc,
		prov heartbeat.ProviderStatus,
		opts heartbeat.Options,
	) (heartbeatRunner, error)
	// authorityTrustOwner is the one user besides root trusted to own a CA
	// bundle (the evidence authority's or the broker's) and the directories
	// above it: zero, root, outside tests.
	authorityTrustOwner int
	// signingMark, when set by a test, wraps the state directory's mark
	// before the signing clock uses it, as a slow disk would.
	signingMark func(mqttauth.DurableMark) mqttauth.DurableMark
	// retainedStore, when set by a test, wraps the state directory's
	// retained-critical store before it is read, as a slow disk would.
	retainedStore func(site.RetainedStore) site.RetainedStore
	// stateQuiescenceBound is how long stopping waits for an outstanding
	// write of the signing clock's mark before the process ends without
	// releasing the state directory (gateway-config/v2 rule 13).
	stateQuiescenceBound time.Duration
	// exitProcess ends the process; a test records the call instead.
	exitProcess func(code int)
	logger      *slog.Logger
	now         func() time.Time
}

func defaultDependencies() appDependencies {
	return appDependencies{
		loadConfig:  config.Load,
		newProvider: provider.NewFromConfig,
		newTierCEnrichmentProvider: func(config.ReportingConfig) (enrichment.Provider, error) {
			return nil, fmt.Errorf("tier C enrichment reporting provider is not wired")
		},
		newReportingProvider: func(cfg config.ReportingConfig) (reporting.Provider, error) {
			return reporting.NewProviderFromConfig(cfg, reporting.ProviderOptions{})
		},
		newBroker: func(opts broker.Options) (brokerClient, error) {
			return broker.New(opts)
		},
		newWebhookBridge: func(cfg config.WebhookBridgeConfig, opts webhookbridge.Options) (webhookBridgeRunner, error) {
			return webhookbridge.New(cfg, opts)
		},
		newRuntimeClient: func(b brokerClient, opts ...runtimeclient.MQTTClientOption) (runtimeclient.Client, error) {
			return runtimeclient.NewMQTTClient(b, opts...)
		},
		newWeeklyReportRunner: func(generator *reporting.WeeklyReportGenerator, req reporting.WeeklyReportRequest, schedule reporting.Schedule, opts reporting.RunnerOptions) (weeklyReportRunner, error) {
			return reporting.NewWeeklyReportRunner(generator, req, schedule, opts)
		},
		newSiteRegistry: site.NewRegistry,
		newCloudHop: func(opts cloudhop.Options) (cloudHopSender, error) {
			return cloudhop.NewSender(opts)
		},
		newHeartbeat: func(
			publish heartbeat.PublishFunc,
			prov heartbeat.ProviderStatus,
			opts heartbeat.Options,
		) (heartbeatRunner, error) {
			return heartbeat.NewPublisher(publish, prov, opts)
		},
		stateQuiescenceBound: defaultStateQuiescenceBound,
		exitProcess:          os.Exit,
		logger:               slog.Default(),
		now:                  time.Now,
	}
}

// defaultStateQuiescenceBound is this release's quiescence bound under
// gateway-config/v2 gateway.state_directory rule 13.
const defaultStateQuiescenceBound = 5 * time.Second

// errStateWriteOutstanding is why a stopping gateway ends its process: a
// write of the signing clock's mark or of the posture store is still
// outstanding.
var errStateWriteOutstanding = errors.New("a write to the gateway state directory is still outstanding")

// allClosed returns a channel that closes once every one of idles has.
func allClosed(idles ...<-chan struct{}) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		for _, idle := range idles {
			<-idle
		}
		close(done)
	}()
	return done
}

// abandonedOwners holds every state directory hold a run could not release,
// so nothing closes its lock before the process ends.
var (
	abandonedMu     sync.Mutex
	abandonedOwners []*gatewaystate.Owner
)

// awaitQuiescence waits for idle, the end of the outstanding write of the
// mark, until the quiescence bound has passed since started, and reports
// whether it ended (gateway-config/v2 gateway.state_directory rule 13).
// Shortly before the bound it warns, off this path, that the process will end
// unless the write completes, so the line has its chance to be written
// without ever delaying the exit.
func awaitQuiescence(deps appDependencies, idle <-chan struct{}, started time.Time) bool {
	bound := deps.stateQuiescenceBound
	deadline := time.NewTimer(time.Until(started.Add(bound)))
	defer deadline.Stop()
	warn := time.NewTimer(time.Until(started.Add(bound - quiescenceWarningLead(bound))))
	defer warn.Stop()
	for {
		select {
		case <-idle:
			return true
		case <-warn.C:
			go deps.logger.Warn("a write to the gateway state directory is still outstanding; the process ends at the quiescence bound unless it completes",
				"bound", bound)
		case <-deadline.C:
			select {
			case <-idle:
				return true
			default:
				return false
			}
		}
	}
}

// quiescenceWarningLead is how long before the quiescence bound the gateway
// warns that it will end the process.
func quiescenceWarningLead(bound time.Duration) time.Duration {
	return min(100*time.Millisecond, bound/10)
}

// abandonStateDirectory ends the process with a non-zero status while a write
// of the mark is still outstanding, without releasing the state directory:
// the lock ends with the process, so no second owner can take it while that
// write may still land (gateway-config/v2 gateway.state_directory rules 3
// and 13). No further run begins in this process. Nothing on this path waits
// on the logger: its error line is written off it, and may be lost.
func abandonStateDirectory(deps appDependencies, owner *gatewaystate.Owner, cause error) error {
	abandonedMu.Lock()
	abandonedOwners = append(abandonedOwners, owner)
	abandonedMu.Unlock()
	go deps.logger.Error("gateway state directory is not quiescent; ending the process without releasing it",
		"error", cause, "bound", deps.stateQuiescenceBound)
	deps.exitProcess(1)
	return fmt.Errorf("gateway state directory not quiescent: %w", cause)
}

func runCLI(args []string, stdout io.Writer, stderr io.Writer) int {
	return runCLIWith(args, stdout, stderr, defaultDependencies)
}

// runCLIWith is runCLI with the dependencies the run is given, so a test can
// drive the whole process path, its exit status included.
func runCLIWith(args []string, stdout io.Writer, stderr io.Writer, dependencies func() appDependencies) int {
	if len(args) > 0 && args[0] == "evidence" {
		return runEvidence(args[1:], stdout, stderr)
	}
	flags := flag.NewFlagSet("ori-gateway", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", defaultConfigPath, "path to gateway.yaml")
	showVersion := flags.Bool("version", false, "print version and build provenance, then exit")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		writeVersion(stdout, gatewayProvenance(debug.ReadBuildInfo()))
		return 0
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	deps := dependencies()
	if err := runGateway(ctx, *configPath, deps); err != nil {
		// The process exits whether or not stderr takes the line: a log
		// destination that blocks never keeps an escalation from ending it
		// (GW-6).
		writeWithin(stderr, fmt.Sprintf("ori-gateway: %v\n", err), asynclog.ExitFlushBound)
		return 1
	}
	writeWithin(stdout, "ori-gateway stopped\n", asynclog.ExitFlushBound)
	return 0
}

// writeWithin writes line to w, waiting at most bound for it; a writer that
// blocks is left to finish, or not, on its own.
func writeWithin(w io.Writer, line string, bound time.Duration) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.WriteString(w, line)
	}()
	timer := time.NewTimer(bound)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

func runGateway(ctx context.Context, configPath string, deps appDependencies) (runErr error) {
	deps = normalizeDependencies(deps)
	// Every record the gateway logs is written off its caller's path, so a log
	// destination that stops accepting writes never stalls startup, a
	// callback or an escalation on its way to ending the process (GW-6).
	// What is queued when the run ends gets a bounded chance to be written.
	queuedLog, logs := asynclog.New(deps.logger.Handler(), "gateway log lines dropped behind a logger that blocked")
	deps.logger = queuedLog
	defer logs.Flush(asynclog.ExitFlushBound)
	startedAt := deps.now()

	cfg, err := deps.loadConfig(configPath)
	if err != nil {
		return err
	}
	// The TLS policy and the trust come from the release and this
	// configuration alone: a GODEBUG setting that could change either stops
	// the gateway here, before anything starts. The policy follows
	// transport-security/v1 (Sources); the trust follows gateway-config/v2
	// (Broker connection), applied by the gateway to every link it verifies.
	// So does debug output that would write request headers or looked-up
	// host names to stderr (http2debug, netdns at a debug level).
	if err := transportsec.CheckGODEBUG(os.Getenv("GODEBUG")); err != nil {
		return err
	}
	gatewaySecrets, err := gatewayAuthSecretsFromConfig(cfg.Gateway.Auth)
	if err != nil {
		return err
	}
	// Export encryption keys from these secrets, so a secret too short to key
	// it, or one two libraries would trim apart, stops the gateway here,
	// before anything starts (gateway-api/v2 Export Encryption).
	if err := checkExportEncryptionSecrets(cfg.Gateway.Encryption, cfg.Gateway.Auth, gatewaySecrets); err != nil {
		return err
	}
	custodySecret, err := resolveCustodySecret(cfg.Gateway.Custody, gatewaySecrets)
	if err != nil {
		return err
	}
	// The broker password and trust are judged before anything starts, and
	// read once: a reconnect reuses them (gateway-config/v2 Broker
	// connection). A gateway that cannot meet them does not start.
	brokerConn, err := resolveBrokerConnection(cfg, deps.authorityTrustOwner, lookupEnv)
	if err != nil {
		return err
	}
	// The signer is built during startup so custody key material is validated
	// where a failure stops the gateway, rather than at the first envelope the
	// courier takes custody of. A gateway that cannot derive its own key_id has
	// no custody to offer, and reporting healthy while the runtime waits for
	// acknowledgements that can never arrive is the failure mode this ordering
	// removes. It is held rather than used: nothing routes an acknowledgement
	// outbound until the inbound path lands.
	var custodySigner *custody.Signer
	if custodySecret != "" {
		custodySigner, err = custody.NewSigner(custodySecret)
		if err != nil {
			return fmt.Errorf("construct custody signer: %w", err)
		}
	}

	// One signing clock for every envelope the gateway signs outside the
	// evidence path, so no two are signed at one value (gateway-api/v2
	// Envelope Freshness and Replay, Senders). A gateway that signs keeps its
	// mark in its own state directory, independent of evidence forwarding
	// (gateway-config/v2 gateway.state_directory). A directory that is not
	// private, not the gateway's, corrupt or not writable refuses the start,
	// before any optional module writes to disk. The run holds the state
	// directory exclusively: a second gateway on it is refused, and the hold
	// is released last, once every signer has stopped and no write of the
	// mark is outstanding. When that cannot be reached within the quiescence
	// bound, the process ends without releasing it (rule 13).
	// One count of size and volume refusals for every broker client, projected
	// as the site's mqtt_ingress posture. The posture receiver's own queue
	// counts its overflow here too.
	ingress := broker.NewIngressStats(deps.logger)

	// The shared signing clock, opened from its durable mark below.
	var signingClock *mqttauth.SigningClock
	stopSigning := func() {}
	// The posture receiver serves every configured device. With no key
	// pinned it holds no state and reads no store: every device is
	// unknown(no_pinned_key) and its records are only counted.
	postureOpts := posture.ServiceOptions{
		Pins:   posture.Pins{Devices: cfg.Gateway.DeviceIDs, Keys: cfg.Posture.RuntimeKeys},
		Logger: deps.logger,
		Now:    deps.now,
		Drop:   func(length int) { ingress.Drop(contracts.FamilyRuntimePosture, length) },
	}
	var postureService *posture.Service
	// Every gateway keeps a state directory (gateway-config/v2
	// gateway.state_directory, required): its retained-critical store lives
	// there whatever else is configured.
	if cfg.Gateway.StateDirectory == "" {
		return fmt.Errorf("gateway.state_directory is required")
	}
	siteRegistry := deps.newSiteRegistry()
	var retained *site.RetainedCritical
	// The gateway signs, so its mark is read under the lock (gateway-config/v2
	// gateway.state_directory).
	owner, err := gatewaystate.Acquire(cfg.Gateway.StateDirectory)
	if err != nil {
		return fmt.Errorf("open gateway state directory: %w", err)
	}
	var mark mqttauth.DurableMark = owner.Mark()
	if deps.signingMark != nil {
		mark = deps.signingMark(mark)
	}
	signingClock, err = mqttauth.NewDurableSigningClock(deps.now, mark, deps.logger)
	var stalled *mqttauth.StartWriteError
	switch {
	case errors.As(err, &stalled):
		// The bound runs from the decision to refuse.
		if !awaitQuiescence(deps, stalled.Done(), time.Now()) {
			return abandonStateDirectory(deps, owner, err)
		}
		_ = owner.Close()
		return fmt.Errorf("open gateway signing clock: %w", err)
	case err != nil:
		_ = owner.Close()
		return fmt.Errorf("open gateway signing clock: %w", err)
	}
	if len(cfg.Posture.RuntimeKeys) > 0 {
		// The posture store is read once here, under the lock; one that
		// cannot be read leaves the pinned devices unknown and is retried
		// off the receive path, and the gateway still starts.
		postureOpts.Store = owner.PostureStore()
		if postureService, err = posture.NewService(postureOpts); err != nil {
			signingClock.Stop()
			_ = owner.Close()
			return fmt.Errorf("open posture receiver: %w", err)
		}
	}
	// The retained-critical store is read once here, under the lock, and
	// what it holds is restored before any heartbeat can be accepted. One
	// that cannot be read leaves the gateway degraded and is retried off the
	// receive path; the gateway still starts (gateway-config/v2 The
	// retained-critical store).
	var retainedStore site.RetainedStore = owner.RetainedCriticalStore()
	if deps.retainedStore != nil {
		retainedStore = deps.retainedStore(retainedStore)
	}
	retained, err = site.NewRetainedCritical(site.RetainedCriticalOptions{
		Registry: siteRegistry,
		Store:    retainedStore,
		Devices:  cfg.Gateway.DeviceIDs,
		Logger:   deps.logger,
		Now:      deps.now,
	})
	if err != nil {
		signingClock.Stop()
		_ = owner.Close()
		return fmt.Errorf("open retained-critical store: %w", err)
	}
	// The LAN reply outbox lives in the state directory and is read once
	// here, under the lock. It is opened only while the LAN surface is
	// enabled; otherwise nothing of it is read or written.
	var lanOutbox *lanrelay.Outbox
	// The LAN pairing store holds lan-app-api/v1's durable wrong-code counts
	// and redemptions; it is read at the first pairing, not at start, and
	// its writes are joined before the state directory is released.
	var lanPairing *lanpair.Store
	if cfg.LanApp.Enabled {
		lanPairing = lanpair.NewStore(owner.LanPairingStore())
	}
	if cfg.LanApp.Enabled {
		dir, err := owner.LanReplyOutboxDirectory()
		if err == nil {
			lanOutbox, err = lanrelay.OpenOutbox(dir)
		}
		if err != nil {
			signingClock.Stop()
			_ = owner.Close()
			return fmt.Errorf("open lan reply outbox: %w", err)
		}
	}
	// The app-notice store lives in the state directory and is read once
	// here, under the lock, only while the LAN surface is enabled; otherwise
	// nothing of it is read or written. One whose notices cannot be read
	// opens unavailable and is read again at the next notice or LAN read;
	// the gateway still starts (app-notice/v1 The store).
	var appNotices *appnotice.Store
	if cfg.LanApp.Enabled {
		dir, err := owner.AppNoticeStoreDirectory()
		if err != nil {
			signingClock.Stop()
			_ = owner.Close()
			return fmt.Errorf("open app-notice store: %w", err)
		}
		appNotices = appnotice.Open(dir, deps.now)
	}
	// Deciding to stop stops the clock and the writes of the posture,
	// retained-critical, LAN reply outbox, LAN pairing and app-notice stores at once, and the quiescence bound runs from
	// that decision, once for the whole stop: past it with a write of any of
	// them outstanding, the process ends even while callbacks are still being
	// joined.
	quiescent := make(chan error, 1)
	var stopOnce sync.Once
	service := postureService
	stopSigning = func() {
		stopOnce.Do(func() {
			decided := time.Now()
			var idles []<-chan struct{}
			idles = append(idles, signingClock.Stop())
			if service != nil {
				idles = append(idles, service.Stop())
			}
			idles = append(idles, retained.Stop())
			if lanOutbox != nil {
				idles = append(idles, lanOutbox.Stop())
			}
			if lanPairing != nil {
				idles = append(idles, lanPairing.Stop())
			}
			if appNotices != nil {
				idles = append(idles, appNotices.Stop())
			}
			idle := allClosed(idles...)
			go func() {
				if awaitQuiescence(deps, idle, decided) {
					quiescent <- nil
					return
				}
				quiescent <- abandonStateDirectory(deps, owner, errStateWriteOutstanding)
			}()
		})
	}
	// Registered first, so it runs last: after every signer has stopped.
	defer func() {
		stopSigning()
		if err := <-quiescent; err != nil {
			runErr = errors.Join(runErr, err)
			return
		}
		_ = owner.Close()
	}()
	if postureService == nil {
		var err error
		if postureService, err = posture.NewService(postureOpts); err != nil {
			return fmt.Errorf("open posture receiver: %w", err)
		}
	}

	var evidenceQueue *courier.DurableQueue
	var evidenceFaults *faults.Recorder
	var evidenceWorker *courier.DeliveryWorker
	var authoritySink *courier.DurableAuthoritySink
	if cfg.Evidence.Enabled {
		if custodySigner == nil {
			return fmt.Errorf("evidence courier requires dedicated custody configuration")
		}
		channelConfig, err := resolveEvidenceChannel(cfg.Evidence, gatewaySecrets, custodySecret)
		if err != nil {
			return err
		}
		// Once any device declares gateway-evidence-carriage/v1, capacity is
		// reserved per configured device: each holds an equal share of
		// max_items and max_bytes, so one device cannot exhaust another's. A
		// site that declares nothing keeps one gateway-wide share. Stopped
		// custody is bounded apart from that capacity by the stopped-custody
		// bounds. The return store stages each device's authority artifacts
		// under its declared carriage, keeping outside every lane what that
		// declaration cannot carry.
		evidenceFaults = faults.NewRecorder()
		evidenceQueue, err = courier.OpenDurableQueue(outboundQueueOptions(cfg, evidenceFaults, deps.now))
		if err != nil {
			return fmt.Errorf("open evidence outbound queue: %w", err)
		}
		authoritySink, err = courier.OpenDurableAuthoritySink(returnQueueOptions(cfg, evidenceFaults, deps.now))
		if err != nil {
			return fmt.Errorf("open evidence return queue: %w", err)
		}
		var authorityCAs *x509.CertPool
		if cfg.Evidence.AuthorityCAFile != "" {
			authorityCAs, err = courier.LoadAuthorityTrust(cfg.Evidence.AuthorityCAFile, deps.authorityTrustOwner)
			if err != nil {
				return err
			}
		}
		channel, err := courier.NewHTTPChannel(courier.HTTPChannelOptions{
			Endpoint: channelConfig.endpoint, ClientID: channelConfig.clientID, Secret: channelConfig.secret, Now: deps.now,
			AuthorityCAs: authorityCAs,
		})
		if err != nil {
			return fmt.Errorf("construct independent evidence channel")
		}
		backoffBase, backoffBound := cfg.Evidence.Backoff()
		evidenceWorker, err = courier.NewDeliveryWorker(
			evidenceQueue, channel, authoritySink,
			courier.DeliveryWorkerOptions{
				RetryInterval: time.Duration(cfg.Evidence.RetryIntervalS) * time.Second,
				BackoffBase:   backoffBase,
				MaxBackoff:    backoffBound,
				Faults:        evidenceFaults,
				Logger:        deps.logger,
			},
		)
		if err != nil {
			return fmt.Errorf("construct evidence delivery worker: %w", err)
		}
	}

	// The alert-delivery custody store opens with the other stores: a queue
	// directory it cannot take refuses the start. Registered here, its
	// release runs only after every broker callback has been joined, so no
	// commit is outstanding (GW-15).
	var alertStore *alertdelivery.Store
	var alertForwarder *alertdelivery.Forwarder
	if cfg.AlertDelivery.Enabled {
		if err := checkForwardingSecret(cfg); err != nil {
			return err
		}
		alertStore, err = alertdelivery.Open(cfg.AlertDelivery.QueueDirectory, cfg.AlertDelivery.MaxRecordsPerDevice, deps.now)
		if err != nil {
			return fmt.Errorf("open alert-delivery custody store: %w", err)
		}
		defer func() { _ = alertStore.Close() }()
		if cfg.AlertDelivery.Forwarding() {
			// alert-delivery-transport/v1: settings it does not admit refuse
			// the start, naming no value.
			alertForwarder, err = alertdelivery.NewForwarder(alertdelivery.ForwarderOptions{
				Endpoint: strings.TrimSpace(os.Getenv(cfg.AlertDelivery.EndpointEnv)),
				ClientID: strings.TrimSpace(os.Getenv(cfg.AlertDelivery.ClientIDEnv)),
				Secret:   os.Getenv(cfg.AlertDelivery.SecretEnv),
				Store:    alertStore,
				Now:      deps.now,
				Logger:   deps.logger,
			})
			if err != nil {
				return fmt.Errorf("alert-delivery forwarding: %w", err)
			}
		}
	}

	reasoningProvider, err := deps.newProvider(cfg.Provider)
	if err != nil {
		return fmt.Errorf("construct provider: %w", err)
	}
	providerStatus := providerStatusFromProvider(reasoningProvider)

	var webhookBridge webhookBridgeRunner
	var webhookBridgeReady atomic.Bool
	webhookBridgeRefusals := webhookbridge.NewRefusals()
	// Every webhook request is admitted through its own gate, which the
	// decision to stop refuses with the broker callbacks (rule 13).
	webhookIngress := newCallbackGate()
	if cfg.WebhookBridge.Enabled {
		webhookBridge, err = deps.newWebhookBridge(cfg.WebhookBridge, webhookbridge.Options{
			Logger:   deps.logger,
			Now:      deps.now,
			Refusals: webhookBridgeRefusals,
			Admit:    webhookIngress.admit,
		})
		if err != nil {
			return fmt.Errorf("construct webhook bridge: %w", err)
		}
	}

	// The LAN application surface (gateway-config/v3 lan_app). Disabled, no
	// file of it is read, no socket opened and no goroutine started. Its
	// requests are admitted through their own gate, which the decision to
	// stop refuses.
	var lanApp *lanapp.Server
	lanIngress := newCallbackGate()
	// The runtime export client is built below; the surface's readings reach
	// it through this variable once its run has started.
	var runtimeExportClient runtimeclient.Client
	// The LAN relay (gateway-api/v2 LAN Tier C Reply Relay) signs every
	// envelope with the runtime-gateway secret. Its publisher is the broker
	// client, bound once it is built.
	var lanRelay *lanrelay.Relay
	var lanRelayPublish lanrelay.PublishFunc
	// The site's revocation set is the latest site_binding answer the LAN
	// pairing store holds (lan-app-api/v2 *Revocation across restart*); none
	// is ever stored without the hop.
	var lanIdentity lanapp.Identity
	// lanTimeAssertion is the cloud hop's time_assertion exchange, bound once
	// the hop is built; nil while it is not.
	var lanTimeAssertion lanpair.Exchange
	if cfg.LanApp.Enabled {
		identity, err := lanapp.LoadIdentity(cfg.LanApp)
		if err != nil {
			return fmt.Errorf("lan application surface: %w", err)
		}
		lanIdentity = identity
		lanRelay, err = lanrelay.New(lanrelay.Options{
			SiteID: cfg.LanApp.SiteID, DeviceID: cfg.LanApp.DeviceID,
			Secret: gatewaySecrets.CurrentSecret, PreviousSecret: gatewaySecrets.PreviousSecret,
			Clock: signingClock, QoS: broker.QoSLan, Now: deps.now, Logger: deps.logger,
			Publish: func(ctx context.Context, topic string, qos byte, retained bool, payload []byte) error {
				return lanRelayPublish(ctx, topic, qos, retained, payload)
			},
			Dropped: func(length int) { ingress.Drop(contracts.FamilyLanProposal, length) },
			Outbox:  lanOutbox,
		})
		if err != nil {
			return fmt.Errorf("lan relay: %w", err)
		}
		lanApp, err = lanapp.New(lanapp.Options{
			ListenAddr: cfg.LanApp.ListenAddr,
			SiteID:     cfg.LanApp.SiteID,
			DeviceID:   cfg.LanApp.DeviceID,
			Identity:   identity,
			Admit:      lanIngress.admit,
			Listen:     deps.listenLanApp,
			DeviceIDs:  cfg.Gateway.DeviceIDs,
			SiteHealth: lanSiteHealth(siteRegistry, retained, cfg.Gateway.DeviceIDs),
			Readings: func(ctx context.Context, req runtimeclient.SensorHistoryWindow, visit runtimeclient.PageVisitor) error {
				return runtimeExportClient.SensorHistoryPages(ctx, req, visit)
			},
			Proposals:       lanRelay,
			Replies:         lanRelay,
			GatewayID:       cfg.LanApp.GatewayID,
			PairingGrantKey: cfg.LanApp.PairingGrantKey,
			// The hop is built below; with it disabled the clock never
			// qualifies, and no pairing is admitted.
			Clock: lanpair.NewClock(cfg.LanApp.TimeAssertionKey, cfg.LanApp.SiteID, cfg.LanApp.GatewayID,
				func(ctx context.Context, nonce string) ([]byte, error) {
					if lanTimeAssertion == nil {
						return nil, lanpair.ErrNoTrustedTime
					}
					return lanTimeAssertion(ctx, nonce)
				}),
			Pairing: lanPairing,
			Notices: appNotices,
		})
		if err != nil {
			return fmt.Errorf("lan application surface: %w", err)
		}
	}

	// Every broker callback runs through one gate. The decision to stop
	// refuses any later callback at once; shutdown then waits for those
	// running, before any state they may sign or write is released (GW-15;
	// gateway-config/v2 gateway.state_directory rule 13).
	callbacks := newCallbackGate()

	rawClient, err := deps.newBroker(brokerConn.options(broker.Options{
		ClientID: defaultClientID,
		Logger:   deps.logger,
		Ingress:  ingress,
		Devices:  cfg.Gateway.DeviceIDs,
	}))
	if err != nil {
		return fmt.Errorf("construct broker: %w", err)
	}
	client := callbacks.wrap(rawClient)
	lanRelayPublish = client.Publish
	if err := client.Connect(ctx); err != nil {
		return fmt.Errorf("connect broker: %w", err)
	}
	disconnect := true
	defer func() {
		if disconnect {
			_ = client.Disconnect(context.Background())
		}
	}()
	var evidenceBroker brokerClient
	if cfg.Evidence.Enabled {
		rawEvidenceBroker, err := deps.newBroker(brokerConn.options(broker.Options{
			ClientID: defaultEvidenceClientID,
			Logger:   deps.logger, PersistentSession: true, Ingress: ingress,
			// Each evidence device, mapped firmware devices included, has its
			// own ingress rate (GW-21; gateway-evidence-carriage/v2, Firmware
			// devices).
			Devices: evidenceDevices(cfg),
		}))
		if err != nil {
			return fmt.Errorf("construct evidence broker: %w", err)
		}
		evidenceBroker = callbacks.wrap(rawEvidenceBroker)
		if err := evidenceBroker.Connect(ctx); err != nil {
			return fmt.Errorf("connect evidence broker: %w", err)
		}
		defer func() { _ = evidenceBroker.Disconnect(context.Background()) }()
	}

	// The site-health projection is built for the loopback server and for the
	// cloud hop's site_health kind, each on its own switch.
	siteProjection := cfg.SiteHealth.Enabled || cfg.CloudHop.SiteHealth
	if cfg.Reporting.WeeklyReport.Enabled || siteProjection || cfg.CloudHop.TierCDecisions || cfg.LanApp.Enabled {
		runtimeClientOptions, err := runtimeClientOptionsFromSecrets(cfg.Gateway.Encryption, gatewaySecrets, deps.now)
		if err != nil {
			return fmt.Errorf("construct runtime export client options: %w", err)
		}
		// The client's own background work ends with this run.
		clientLifetime, endClient := context.WithCancel(ctx)
		defer endClient()
		runtimeClientOptions = append(runtimeClientOptions, runtimeclient.WithLogger(deps.logger),
			runtimeclient.WithSigningClock(signingClock), runtimeclient.WithLifetime(clientLifetime))
		runtimeExportClient, err = deps.newRuntimeClient(client, runtimeClientOptions...)
		if err != nil {
			return fmt.Errorf("construct runtime export client: %w", err)
		}
	}

	// The cloud hop's settings are judged here, before anything is sent: a
	// value gateway-cloud-hop/v1 does not admit refuses the start, naming
	// none. Disabled, nothing of the hop is read or built (GW-7).
	var hop cloudHopSender
	var hopProjection func() ([]byte, error)
	var nodeStates *nodestate.Receiver
	if cfg.CloudHop.Enabled {
		if err := checkCloudHopSecret(cfg, lookupEnv); err != nil {
			return err
		}
		opts := cloudhop.Options{
			Endpoint:     os.Getenv(cfg.CloudHop.EndpointEnv),
			ClientID:     os.Getenv(cfg.CloudHop.ClientIDEnv),
			Secret:       os.Getenv(cfg.CloudHop.SecretEnv),
			WeeklyReport: cfg.CloudHop.WeeklyReport && cfg.Reporting.WeeklyReport.Enabled,
			NodeState:    cfg.CloudHop.NodeState,
			Now:          deps.now,
			Logger:       deps.logger,
		}
		if cfg.CloudHop.SiteHealth {
			// Assigned once the projector is built, before the sender runs.
			opts.SiteHealth = func() ([]byte, error) { return hopProjection() }
		}
		if cfg.CloudHop.TierCDecisions {
			exports := runtimeExportClient
			opts.Devices = cfg.Gateway.DeviceIDs
			opts.TierC = func(ctx context.Context, device string, sinceMS int64, visit func([]map[string]any, bool) bool) error {
				return exports.TierCDecisionPages(ctx, runtimeclient.TierCDecisionLogRequest{
					BoundedWindow: runtimeclient.BoundedWindow{DeviceID: device, SinceMS: sinceMS, Limit: runtimeclient.MaxLimit},
				}, visit)
			}
		}
		if cfg.LanApp.Enabled {
			// site_binding, and time_assertion when pairing asks for it,
			// are sent only while both cloud_hop and lan_app are enabled.
			opts.Binding = &cloudhop.Binding{
				GatewayID:         cfg.LanApp.GatewayID,
				GatewaySPKISHA256: lanIdentity.SPKISHA256,
				DeviceID:          cfg.LanApp.DeviceID,
				// Each stored answer is written to the pairing store and
				// replaces the set, then destroys every product session it
				// revokes. One the store cannot take revokes every grant
				// until one is written.
				OnRevocations: func(revocations []cloudhop.Revocation, complete bool) {
					applyLanAnswer(lanPairing, deps.logger, revocations, complete)
					if lanApp != nil {
						lanApp.DestroyRevokedSessions()
					}
				},
			}
		}
		hop, err = deps.newCloudHop(opts)
		if err != nil {
			return fmt.Errorf("cloud hop: %w", err)
		}
		if cfg.CloudHop.NodeState {
			// node-state/v1 Receiving: only a gateway that sends the kind
			// receives records, under the keys posture.runtime_keys pins,
			// holding each device's accepted record in memory only.
			nodeStates, err = nodestate.New(nodestate.Options{
				Pins:   posture.Pins{Devices: cfg.Gateway.DeviceIDs, Keys: cfg.Posture.RuntimeKeys},
				Send:   hop.SubmitNodeState,
				Logger: deps.logger,
			})
			if err != nil {
				return fmt.Errorf("node-state receiver: %w", err)
			}
		}
		if cfg.LanApp.Enabled {
			lanTimeAssertion = hop.TimeAssertion
		}
	}

	var weeklyReport weeklyReportRunner
	if cfg.Reporting.WeeklyReport.Enabled {
		reportingProvider, err := deps.newReportingProvider(cfg.Reporting)
		if err != nil {
			return fmt.Errorf("construct reporting provider: %w", err)
		}
		if cfg.Reporting.Provider == config.ReportingProviderEcho {
			deps.logger.Warn("weekly report: reporting.provider echo is a test provider, not a model; its reports are for development and proofs only, never production")
		}
		weeklyGenerator, err := reporting.NewWeeklyReportGenerator(runtimeExportClient, reportingProvider, reporting.WithNow(deps.now))
		if err != nil {
			return fmt.Errorf("construct weekly report generator: %w", err)
		}
		weeklySchedule, err := reporting.NewSchedule(cfg.Reporting.WeeklyReport.Day, cfg.Reporting.WeeklyReport.Time, cfg.Reporting.WeeklyReport.Timezone)
		if err != nil {
			return fmt.Errorf("construct weekly report schedule: %w", err)
		}
		deliverers := []reporting.Deliverer{&reporting.LogDeliverer{Logger: deps.logger}}
		if cfg.Reporting.WeeklyReport.Delivery.File.Enabled {
			fd, err := reporting.NewFileDeliverer(cfg.Reporting.WeeklyReport.Delivery.File.Path)
			if err != nil {
				return fmt.Errorf("weekly report file deliverer: %w", err)
			}
			deliverers = append(deliverers, fd)
		}
		if hop != nil && cfg.CloudHop.WeeklyReport {
			// The report reaches the cloud receiver only over the cloud hop
			// (gateway-config/v3 reporting.weekly_report.delivery).
			deliverers = append(deliverers, cloudHopReport{hop: hop})
		}
		weeklyReport, err = deps.newWeeklyReportRunner(
			weeklyGenerator,
			weeklyReportRequestFromConfig(cfg.Reporting.WeeklyReport),
			weeklySchedule,
			reporting.RunnerOptions{Logger: deps.logger, Now: deps.now, Deliverers: deliverers},
		)
		if err != nil {
			return fmt.Errorf("construct weekly report runner: %w", err)
		}
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Posture fetches run per device off the broker callback, and each signs
	// an export request from the durable signing clock. They are owned here:
	// once shutdown begins none starts, and runGateway never returns while
	// one is still running (GW-15).
	postureDebounce := newPostureDebouncer()
	// The operator socket's requests are refused stopping from the decision
	// on (gateway-operator-socket/v1).
	operatorRequests := newCallbackGate()
	decision := &stopDecision{callbacks: callbacks, webhook: webhookIngress, lan: lanIngress, operator: operatorRequests, posture: postureDebounce, stopSigning: stopSigning, cancel: cancel}
	decideStop := decision.decide
	defer func() {
		decideStop()
		cancel()
		callbacks.close()
		webhookIngress.close()
		lanIngress.close()
		postureDebounce.close()
		operatorRequests.close()
	}()
	runners := newSupervisedRunners(runCtx)
	// The stop is decided where it happens: when the runner group's context
	// ends, on the parent's cancellation or a runner's failure, before the
	// group cancels and joins its runners, not once that is noticed here.
	stopOnRunnersEnd := context.AfterFunc(runners.ctx, decideStop)
	defer stopOnRunnersEnd()
	shutdownRunners := func() {
		decideStop()
		cancel()
		postureDebounce.close()
		_ = runners.wait()
	}

	if weeklyReport != nil {
		runners.start("weekly report runner", weeklyReport.Run)
	}
	var evidenceIngress *courier.RuntimeIngress
	var returnPublisher *courier.ReturnPublisher
	if evidenceWorker != nil {
		evidenceCourier, err := courier.NewCourier(evidenceQueue, custodySigner)
		if err != nil {
			shutdownRunners()
			return fmt.Errorf("construct evidence courier: %w", err)
		}
		ackClock, err := signingclock.OpenAck(cfg.Evidence.QueueDirectory, deps.now)
		if err != nil {
			shutdownRunners()
			return fmt.Errorf("open evidence acknowledgement clock: %w", err)
		}
		evidenceIngress, err = courier.NewRuntimeIngress(
			evidenceCourier,
			authoritySink,
			ackClock,
			evidenceBroker.Publish,
			gatewaySecrets.CurrentSecret,
			deps.now,
		)
		if err != nil {
			shutdownRunners()
			return fmt.Errorf("construct evidence runtime ingress: %w", err)
		}
		returnClock, err := signingclock.OpenReturn(cfg.Evidence.ReturnQueueDirectory, deps.now)
		if err != nil {
			shutdownRunners()
			return fmt.Errorf("open evidence return signing clock: %w", err)
		}
		returnPublisher, err = courier.NewReturnPublisher(
			authoritySink, returnClock, evidenceBroker.Publish, gatewaySecrets.CurrentSecret, gatewaySecrets.PreviousSecret,
			deps.now, time.Duration(cfg.Evidence.RetryIntervalS)*time.Second,
		)
		if err != nil {
			shutdownRunners()
			return fmt.Errorf("construct evidence return publisher: %w", err)
		}
		returnPublisher.SetLogger(deps.logger)
		returnPublisher.SetDevices(evidenceDevices(cfg))
		evidenceIngress.SetReturnNotifier(returnPublisher.Notify)
		evidenceIngress.SetHandoff(courier.Handoff(evidenceWorker, returnPublisher))
		evidenceIngress.SetFaultRecorder(evidenceFaults)
		runners.start("evidence delivery worker", evidenceWorker.Run)
		// Each durable store was probed when it opened; these keep probing it,
		// independently of admissions and of health publication.
		probeInterval := cfg.Evidence.StoreProbeInterval()
		runners.start("evidence outbound store probe", func(ctx context.Context) error {
			return evidenceQueue.ProbeLoop(ctx, probeInterval)
		})
		runners.start("evidence return store probe", func(ctx context.Context) error {
			return authoritySink.ProbeLoop(ctx, probeInterval)
		})
		runners.start("evidence return publisher", returnPublisher.Run)
		// The operator socket (gateway-operator-socket/v1), bound once the
		// state directory's lock is held and the outbound store is open.
		// Cancelling the run closes it, and its runner returns only once
		// every accepted connection is answered, so an acknowledgement that
		// began completes or fails before the store and the state directory
		// are released. Where it cannot be bound the gateway runs without it:
		// no new acknowledgement can be made, and those already recorded stay
		// in effect.
		operatorServer := &operatorsocket.Server{Store: evidenceQueue.OperatorStore(), Now: deps.now, Admit: operatorRequests.admit}
		if listener, err := operatorsocket.Listen(filepath.Join(cfg.Gateway.StateDirectory, operatorsocket.SocketName), operatorServer); err != nil {
			deps.logger.Warn("the operator socket is not served; evidence incidents cannot be acknowledged", "error", err)
		} else {
			// A socket that stops accepting is a socket not served: the
			// gateway keeps running, as it does when the bind fails.
			runners.start("operator socket", func(ctx context.Context) error {
				if err := listener.Serve(ctx); err != nil {
					deps.logger.Warn("the operator socket stopped accepting; evidence incidents cannot be acknowledged", "error", err)
					<-ctx.Done()
				}
				return nil
			})
		}
	}
	if alertForwarder != nil {
		// The forwarding hop: its requests are cancelled with the run and
		// joined before the custody store is released.
		runners.start("alert-delivery forwarder", alertForwarder.Run)
	}
	if webhookBridge != nil {
		webhookBridgeReady.Store(true)
		runners.start("webhook bridge", func(ctx context.Context) error {
			defer webhookBridgeReady.Store(false)
			return webhookBridge.Run(ctx)
		})
	}
	if lanApp != nil {
		runners.start("lan application surface", lanApp.Run)
	}
	if lanRelay != nil {
		// The outbox's relays are published until each is acknowledged by
		// the broker; a relay committed in an earlier run is published again.
		runners.start("lan reply relay", lanRelay.RunReplies)
	}

	heartbeatAuth := heartbeatAuthFromSecrets(gatewaySecrets)

	runtimeHeartbeatHandler, err := runtimeHeartbeatHandlerFromSecrets(gatewaySecrets, siteRegistry, deps.now, deps.logger)
	if err != nil {
		shutdownRunners()
		return err
	}

	hb, err := deps.newHeartbeat(
		func(ctx context.Context, payload []byte) error {
			return client.Publish(ctx, contracts.GatewayHealthTopic, broker.QoSHeartbeat, false, payload)
		},
		providerStatus,
		heartbeat.Options{
			Interval:                         time.Duration(cfg.Gateway.HeartbeatIntervalS) * time.Second,
			StartedAt:                        deps.now(),
			Now:                              deps.now,
			Logger:                           deps.logger,
			Auth:                             heartbeatAuth,
			WebhookBridge:                    webhookBridgePostureProbe(cfg.WebhookBridge, webhookBridgeReady.Load),
			SigningClock:                     signingClock,
			PostureStoreUnavailable:          postureService.Unavailable,
			RetainedCriticalStoreUnavailable: retained.Unavailable,
			AlertDeliveryStoreUnavailable:    alertDeliveryUnavailable(alertStore),
			AppNoticeStoreUnavailable:        appNoticeUnavailable(appNotices),
		},
	)
	if err != nil {
		shutdownRunners()
		return fmt.Errorf("construct heartbeat: %w", err)
	}
	runners.start("heartbeat", hb.Run)
	runners.start("posture receiver", postureService.Run)
	if nodeStates != nil {
		runners.start("node-state receiver", nodeStates.Run)
	}
	runners.start("retained-critical store", retained.Run)

	// Supervised like every long-running task, so it stops with the others
	// and never outlives runGateway (GW-15).
	runners.start("site node eviction", func(ctx context.Context) error {
		evictStaleRuntimeNodes(ctx, siteRegistry, site.NodeTTL, deps.logger)
		<-ctx.Done()
		return ctx.Err()
	})

	dispatcherOptions := dispatcher.Options{ProviderTimeoutMS: cfg.Provider.TimeoutMS, Now: deps.now, SigningClock: signingClock, Logger: deps.logger}
	verifier, err := mqttauth.NewVerifier(mqttauth.Config{
		SharedSecret:         gatewaySecrets.CurrentSecret,
		PreviousSharedSecret: gatewaySecrets.PreviousSecret,
		Now:                  deps.now,
		Logger:               deps.logger,
	})
	if err != nil {
		shutdownRunners()
		return fmt.Errorf("construct reasoning verifier: %w", err)
	}
	dispatcherOptions.AuthVerifier = verifier
	dispatcherOptions.SigningSecret = gatewaySecrets.CurrentSecret
	reasoningDispatcher, err := dispatcher.New(client, reasoningProvider, dispatcherOptions)
	if err != nil {
		shutdownRunners()
		return fmt.Errorf("construct dispatcher: %w", err)
	}

	requestErr := make(chan error, 1)
	// stopCause is the request failure escalation when a callback decided
	// the stop on it, which ended the run's context: a later step that fails
	// for that reason reports the escalation, not its own cancellation.
	stopCause := func(err error) error {
		select {
		case escalation := <-requestErr:
			return escalation
		default:
			return err
		}
	}
	var requestFailureMu sync.Mutex
	requestFailures := 0
	reasoningRequests := newRequestPool(cfg.Gateway.DeviceIDs, callbacks, ingress, deps.logger, contracts.FamilyReasoningRequest)
	if err := reasoningRequests.subscribe(runCtx, client, contracts.GatewayReasoningRequestTopicFilter, broker.QoSReasoning, func(topic string, payload []byte) {
		if err := reasoningDispatcher.HandleRequest(runCtx, topic, payload); err != nil {
			deps.logger.Warn("reasoning request handling failed", "topic", topic, "error", err)
			// Only a reply that could not be delivered counts toward the
			// escalation (GW-6). A refused request, malformed, unauthenticated,
			// not fresh or with a request_id already in flight, neither counts
			// nor resets the count, so no sender can end the gateway or mask a
			// delivery failure by sending junk or repeating a request.
			if !errors.Is(err, dispatcher.ErrPublishResponse) {
				return
			}
			// A reply the run's own stop refused, by cancelling it or by
			// closing the signing clock, is not a delivery failure.
			if runCtx.Err() != nil || errors.Is(err, mqttauth.ErrSigningClockClosed) {
				return
			}
			requestFailureMu.Lock()
			requestFailures++
			failures := requestFailures
			requestFailureMu.Unlock()
			if failures >= defaultRequestFailureLimit {
				// The escalation is recorded first, so whatever the decision's
				// cancellation ends reports it. The stop is then decided here,
				// where it happens, not once the escalation is noticed;
				// refusing never waits, so it is safe from inside an admitted
				// callback.
				select {
				case requestErr <- fmt.Errorf("reasoning request failure limit reached: %w", err):
				default:
				}
				decideStop()
			}
			return
		}
		requestFailureMu.Lock()
		requestFailures = 0
		requestFailureMu.Unlock()
	}); err != nil {
		shutdownRunners()
		return stopCause(fmt.Errorf("subscribe reasoning requests: %w", err))
	}

	if evidenceIngress != nil {
		// A mapped firmware device is a configured device on its four
		// evidence topics, and on no other (gateway-evidence-carriage/v2,
		// Firmware devices).
		carriageDevices := evidenceDevices(cfg)
		// Each carriage's acknowledgement waits for its PUBACK, so carriages
		// are handled off the evidence client's delivery. Carriages and inbound
		// acknowledgements share one queue per device, so each device's are
		// handled in the order they arrived, as on the client.
		evidenceTraffic := newEvidencePool(carriageDevices, callbacks, ingress, deps.logger)
		if err := evidenceTraffic.subscribe(runCtx, evidenceBroker, contracts.EvidenceOutboundTopicFilter, broker.QoSReasoning, func(topic string, payload []byte) {
			deviceID, parseErr := contracts.DeviceIDFromEvidenceOutboundTopic(topic)
			if parseErr != nil {
				deps.logger.Warn("evidence outbound transport refused")
				return
			}
			// An unconfigured device is rejected before admission: nothing is
			// admitted, no custody is issued and no acknowledgement is
			// published, so the runtime keeps its bytes and retries
			// (gateway-api/v1). The observation raises device_unconfigured,
			// which never carries the device ID.
			// The pool's own device set decides admission, so the devices
			// admitted and the devices holding their own allowance are one.
			if !evidenceTraffic.configured[deviceID] {
				_ = evidenceQueue.NoteUnconfiguredDevice(deviceID)
				deps.logger.Warn("evidence outbound carriage for an unconfigured device refused")
				return
			}
			// An admission is a handoff, through the ingress's handoff hook; a
			// carriage it refuses, with or without an acknowledgement, is not.
			if err := evidenceIngress.Handle(runCtx, topic, payload); err != nil {
				deps.logger.Warn("evidence outbound transport refused")
			}
		}); err != nil {
			shutdownRunners()
			return stopCause(fmt.Errorf("subscribe outbound evidence: %w", err))
		}
		for _, deviceID := range carriageDevices {
			ackTopic, err := contracts.EvidenceInboundAckTopic(deviceID)
			if err != nil {
				shutdownRunners()
				return fmt.Errorf("evidence inbound acknowledgement topic: %w", err)
			}
			if err := evidenceTraffic.subscribe(runCtx, evidenceBroker, ackTopic, broker.QoSReasoning, func(topic string, payload []byte) {
				logInboundAckResult(deps.logger, returnPublisher.HandleAck(topic, payload))
			}); err != nil {
				shutdownRunners()
				return stopCause(fmt.Errorf("subscribe evidence inbound acknowledgements: %w", err))
			}
		}
	}

	// Each configured device's posture topic, retained under gateway-api/v2:
	// the broker's retained copy is judged like any other record.
	for _, deviceID := range cfg.Gateway.DeviceIDs {
		topic, err := contracts.RuntimePostureTopic(deviceID)
		if err != nil {
			shutdownRunners()
			return fmt.Errorf("runtime posture topic: %w", err)
		}
		if err := client.Subscribe(runCtx, topic, broker.QoSPosture, postureService.Handle); err != nil {
			shutdownRunners()
			return stopCause(fmt.Errorf("subscribe runtime posture records: %w", err))
		}
	}

	// Each configured device's node-state topic, retained under
	// gateway-api/v2, only while the cloud hop sends the node_state kind:
	// the broker's retained copy is judged like any other record.
	if nodeStates != nil {
		for _, deviceID := range cfg.Gateway.DeviceIDs {
			topic, err := contracts.RuntimeNodeStateTopic(deviceID)
			if err != nil {
				shutdownRunners()
				return fmt.Errorf("runtime node-state topic: %w", err)
			}
			if err := client.Subscribe(runCtx, topic, broker.QoSNodeState, nodeStates.Handle); err != nil {
				shutdownRunners()
				return stopCause(fmt.Errorf("subscribe runtime node-state records: %w", err))
			}
		}
	}

	for _, deviceID := range cfg.Gateway.DeviceIDs {
		topic, err := contracts.RuntimeNodeHeartbeatTopic(deviceID)
		if err != nil {
			shutdownRunners()
			return fmt.Errorf("runtime node heartbeat topic: %w", err)
		}
		if err := client.Subscribe(runCtx, topic, broker.QoSHeartbeat, func(topic string, payload []byte) {
			if err := runtimeHeartbeatHandler.Handle(topic, payload); err != nil {
				deps.logger.Warn("runtime node heartbeat rejected", "topic", topic, "error", err)
				return
			}
			if runtimeExportClient != nil && (siteProjection || cfg.Reporting.WeeklyReport.Enabled || cfg.LanApp.Enabled) {
				if id, err := contracts.DeviceIDFromRuntimeNodeHeartbeatTopic(topic); err == nil {
					if postureDebounce.tryStart(id) {
						go func() {
							defer postureDebounce.done(id)
							fetchAndUpsertPosture(runCtx, runtimeExportClient, siteRegistry, id, deps.logger)
						}()
					}
				}
			}
		}); err != nil {
			shutdownRunners()
			return stopCause(fmt.Errorf("subscribe runtime node heartbeats: %w", err))
		}
	}

	// Each configured device's alert-delivery topic. A record is committed
	// and acknowledged off the client's delivery, one device's records in
	// the order they arrived.
	var alertReceiver *alertdelivery.Receiver
	if alertStore != nil {
		alertReceiver, err = alertdelivery.NewReceiver(alertStore, cfg.Gateway.DeviceIDs, client.Publish, signingClock, gatewaySecrets.CurrentSecret, deps.now, deps.logger)
		if err != nil {
			shutdownRunners()
			return fmt.Errorf("construct alert-delivery receiver: %w", err)
		}
		alertRecords := newOrderedRequestPool(cfg.Gateway.DeviceIDs, callbacks, ingress, deps.logger, contracts.FamilyRuntimeAlertDelivery)
		for _, deviceID := range cfg.Gateway.DeviceIDs {
			topic, err := contracts.RuntimeAlertDeliveryTopic(deviceID)
			if err != nil {
				shutdownRunners()
				return fmt.Errorf("runtime alert-delivery topic: %w", err)
			}
			if err := alertRecords.subscribe(runCtx, client, topic, broker.QoSAlertDelivery, func(topic string, payload []byte) {
				if err := alertReceiver.Handle(runCtx, topic, payload); err != nil {
					deps.logger.Warn("alert-delivery acknowledgement not published")
				}
			}); err != nil {
				shutdownRunners()
				return stopCause(fmt.Errorf("subscribe runtime alert-delivery records: %w", err))
			}
		}
	}

	// Each configured device's app-notice topic, only while the LAN surface
	// is enabled (app-notice/v1 Judging a notice). A notice is committed and
	// acknowledged off the client's delivery, one device's notices in the
	// order they arrived.
	if appNotices != nil {
		noticeReceiver, err := appnotice.NewReceiver(appnotice.Options{
			Store: appNotices, Devices: cfg.Gateway.DeviceIDs,
			Secret: gatewaySecrets.CurrentSecret, PreviousSecret: gatewaySecrets.PreviousSecret,
			Clock: signingClock, Publish: client.Publish, Now: deps.now, Logger: deps.logger,
		})
		if err != nil {
			shutdownRunners()
			return fmt.Errorf("construct app-notice receiver: %w", err)
		}
		notices := newOrderedRequestPool(cfg.Gateway.DeviceIDs, callbacks, ingress, deps.logger, contracts.FamilyRuntimeAppNotice)
		for _, deviceID := range cfg.Gateway.DeviceIDs {
			topic, err := contracts.RuntimeAppNoticeTopic(deviceID)
			if err != nil {
				shutdownRunners()
				return fmt.Errorf("runtime app-notice topic: %w", err)
			}
			if err := notices.subscribe(runCtx, client, topic, broker.QoSAppNotice, func(topic string, payload []byte) {
				if err := noticeReceiver.Handle(runCtx, topic, payload); err != nil {
					deps.logger.Warn("app-notice acknowledgement not published")
				}
			}); err != nil {
				shutdownRunners()
				return stopCause(fmt.Errorf("subscribe runtime app notices: %w", err))
			}
		}
	}

	// The LAN relay's two runtime families, for the lan_app device alone.
	if lanRelay != nil {
		proposalTopic, err := contracts.LanProposalTopic(cfg.LanApp.DeviceID)
		if err != nil {
			shutdownRunners()
			return fmt.Errorf("lan proposal topic: %w", err)
		}
		if err := client.Subscribe(runCtx, proposalTopic, broker.QoSLan, lanRelay.HandleProposal); err != nil {
			shutdownRunners()
			return stopCause(fmt.Errorf("subscribe lan proposal projections: %w", err))
		}
		responseFilter, err := contracts.LanDisclosureResponseTopicFilter(cfg.LanApp.DeviceID)
		if err != nil {
			shutdownRunners()
			return fmt.Errorf("lan disclosure response topic: %w", err)
		}
		if err := client.Subscribe(runCtx, responseFilter, broker.QoSLan, lanRelay.HandleDisclosureResponse); err != nil {
			shutdownRunners()
			return stopCause(fmt.Errorf("subscribe lan disclosure responses: %w", err))
		}
	}

	if cfg.Reporting.TierCEnrichment.Enabled {
		enrichmentProvider, err := deps.newTierCEnrichmentProvider(cfg.Reporting)
		if err != nil {
			shutdownRunners()
			return fmt.Errorf("construct tier c enrichment provider: %w", err)
		}
		enrichmentOptions := enrichment.Options{Logger: deps.logger, Now: deps.now, SigningClock: signingClock}
		verifier, err := mqttauth.NewVerifier(mqttauth.Config{
			SharedSecret:         gatewaySecrets.CurrentSecret,
			PreviousSharedSecret: gatewaySecrets.PreviousSecret,
			Now:                  deps.now,
			Logger:               deps.logger,
		})
		if err != nil {
			shutdownRunners()
			return fmt.Errorf("construct tier c enrichment verifier: %w", err)
		}
		enrichmentOptions.AuthVerifier = verifier
		enrichmentOptions.SigningSecret = gatewaySecrets.CurrentSecret
		enrichmentHandler, err := enrichment.NewHandler(client, enrichmentProvider, enrichmentOptions)
		if err != nil {
			shutdownRunners()
			return fmt.Errorf("construct tier c enrichment handler: %w", err)
		}
		enrichmentRequests := newRequestPool(cfg.Gateway.DeviceIDs, callbacks, ingress, deps.logger, contracts.FamilyEnrichmentRequest)
		for _, deviceID := range cfg.Gateway.DeviceIDs {
			topic, err := contracts.TierCEnrichmentRequestTopic(deviceID)
			if err != nil {
				shutdownRunners()
				return fmt.Errorf("tier c enrichment request topic: %w", err)
			}
			if err := enrichmentRequests.subscribe(runCtx, client, topic, broker.QoSReasoning, func(topic string, payload []byte) {
				if err := enrichmentHandler.HandleRequest(runCtx, topic, payload); err != nil {
					deps.logger.Warn("tier c enrichment request handling failed", "topic", topic, "error", err)
				}
			}); err != nil {
				shutdownRunners()
				return stopCause(fmt.Errorf("subscribe tier c enrichment requests: %w", err))
			}
		}
	}

	if siteProjection {
		siteProjector := site.NewProjector(siteRegistry, site.ProjectOptions{
			ExpectedDeviceIDs: cfg.Gateway.DeviceIDs,
			NodeTTL:           site.NodeTTL,
			PostureRecords:    func() map[string]site.PostureRecord { return sitePostureRecords(postureService.States()) },
			AlertDelivery: func() map[string]site.AlertDelivery {
				return siteAlertDelivery(cfg.Gateway.DeviceIDs, alertStore, alertReceiver, alertForwarder)
			},
		})
		gatewayViewFn := func() site.GatewayView {
			status := site.SiteStatusHealthy
			evidenceDelivery := evidenceDeliveryView(evidenceWorker)
			if !providerStatus.Healthy(runCtx) || signingClock.Degraded() || !hb.Publishing() || postureService.Unavailable() || retained.Unavailable() ||
				(alertStore != nil && !alertStore.Available()) || (appNotices != nil && !appNotices.Available()) ||
				(evidenceDelivery != nil && (evidenceDelivery.Degraded || evidenceDelivery.Blocked)) {
				status = site.SiteStatusDegraded
			}
			return site.GatewayView{
				Status:               status,
				ProviderName:         providerStatus.Name(),
				UptimeS:              deps.now().Sub(startedAt).Seconds(),
				WebhookBridgeEnabled: cfg.WebhookBridge.Enabled,
				WebhookBridgeReady:   webhookBridgeReady.Load(),
				WebhookBridgeRefused: site.WebhookBridgeRefused{
					Sender: webhookBridgeRefusals.Sender(), Global: webhookBridgeRefusals.Global(),
				},
				EvidenceDelivery: evidenceDelivery,
				AppNotices:       siteAppNotices(cfg.Gateway.DeviceIDs, appNotices),
				MQTTIngress:      mqttIngressView(ingress),
			}
		}
		if cfg.SiteHealth.Enabled {
			runners.start("site health server", site.NewHealthHandler(
				siteProjector, gatewayViewFn, cfg.SiteHealth.ListenAddr, deps.now,
			).Run)
		}
		hopProjection = func() ([]byte, error) {
			return site.EncodeProjection(siteProjector.Project(deps.now(), gatewayViewFn()))
		}
	}
	if hop != nil {
		// The cloud hop: its requests are cancelled with the run and joined
		// before runGateway returns. It shares nothing with the evidence or
		// alert-delivery hops.
		runners.start("cloud hop sender", hop.Run)
	}

	select {
	case <-ctx.Done():
		shutdownRunners()
		// A stop a callback already decided on the escalation is reported as
		// that, even when the caller cancels before it is noticed.
		return stopCause(disconnectBroker(client, &disconnect))
	case err := <-runners.done():
		decideStop()
		cancel()
		postureDebounce.close()
		if escalation := stopCause(nil); escalation != nil {
			return escalation
		}
		if ctx.Err() != nil {
			return disconnectBroker(client, &disconnect)
		}
		if err != nil {
			return err
		}
		return fmt.Errorf("runner group stopped unexpectedly")
	case err := <-requestErr:
		shutdownRunners()
		return err
	}
}

func evidenceDeliveryView(worker *courier.DeliveryWorker) *site.GatewayEvidenceDeliveryView {
	if worker == nil {
		return nil
	}
	status := worker.Status()
	view := &site.GatewayEvidenceDeliveryView{
		Pending:   status.Pending,
		Degraded:  status.Degraded,
		Blocked:   status.Blocked,
		LastError: status.LastError,
	}
	if !status.LastFailureAt.IsZero() {
		view.LastFailureAtMS = status.LastFailureAt.UnixMilli()
	}
	view.Faults = append([]string{}, status.Faults...)
	view.Devices = make([]site.GatewayEvidenceDeliveryDevice, 0, len(status.Devices))
	for _, device := range status.Devices {
		entry := site.GatewayEvidenceDeliveryDevice{
			DeviceID: device.DeviceID, Lane: string(device.Lane), Pending: device.Pending, State: device.State,
		}
		if device.Held != nil {
			entry.Held = &site.GatewayEvidenceDeliveryHeld{
				QueueRecord: device.Held.QueueRecord, ArtifactDigest: device.Held.ArtifactDigest,
				ArtifactType: string(device.Held.ArtifactType), RefusalStatus: device.Held.RefusalStatus,
				Reason: device.Held.Reason, FirstHeldAtMS: device.Held.FirstHeldAt.UnixMilli(),
				Acknowledged: device.Held.Acknowledged,
			}
		}
		view.Devices = append(view.Devices, entry)
	}
	view.Incidents = make([]site.GatewayEvidenceDeliveryIncident, 0, len(status.Incidents))
	for _, incident := range status.Incidents {
		view.Incidents = append(view.Incidents, site.GatewayEvidenceDeliveryIncident{
			DeviceID: incident.DeviceID, AnchorEpochID: incident.AnchorEpochID,
			ArtifactType: string(incident.ArtifactType), RefusalStatus: incident.RefusalStatus, Reason: incident.Reason,
			Count: incident.Count, FirstRefusedAtMS: incident.FirstRefusedAtMS, LastRefusedAtMS: incident.LastRefusedAtMS,
			FirstDigest: incident.FirstDigest, LatestDigest: incident.LatestDigest,
		})
	}
	view.StoppedCustody = make([]site.GatewayEvidenceDeliveryStopped, 0, len(status.StoppedCustody))
	for _, stopped := range status.StoppedCustody {
		view.StoppedCustody = append(view.StoppedCustody, site.GatewayEvidenceDeliveryStopped{
			DeviceID: stopped.DeviceID, Lane: string(stopped.Lane), Scope: stopped.Scope, Count: stopped.Count,
		})
	}
	return view
}

func disconnectBroker(client brokerClient, disconnect *bool) error {
	err := client.Disconnect(context.Background())
	*disconnect = false
	if err != nil {
		return fmt.Errorf("disconnect broker: %w", err)
	}
	return nil
}

type supervisedRunners struct {
	ctx      context.Context
	group    *errgroup.Group
	count    int
	doneOnce sync.Once
	doneCh   chan error
}

func newSupervisedRunners(ctx context.Context) *supervisedRunners {
	group, groupCtx := errgroup.WithContext(ctx)
	return &supervisedRunners{ctx: groupCtx, group: group, doneCh: make(chan error, 1)}
}

func (r *supervisedRunners) start(name string, run func(context.Context) error) {
	if run == nil {
		return
	}
	r.count++
	r.group.Go(func() error {
		err := run(r.ctx)
		if errors.Is(err, context.Canceled) || r.ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s stopped: %w", name, err)
		}
		return fmt.Errorf("%s stopped unexpectedly", name)
	})
}

func (r *supervisedRunners) done() <-chan error {
	if r.count == 0 {
		return nil
	}
	r.doneOnce.Do(func() {
		go func() {
			r.doneCh <- r.group.Wait()
		}()
	})
	return r.doneCh
}

func (r *supervisedRunners) wait() error {
	if r.count == 0 {
		return nil
	}
	return <-r.done()
}

func evictStaleRuntimeNodes(
	ctx context.Context,
	registry *site.Registry,
	ttl time.Duration,
	logger *slog.Logger,
) {
	if registry == nil {
		return
	}
	if logger == nil {
		logger = slog.Default()
	}
	// Receipt age is measured on the registry's own monotonic clock. A node is
	// evicted at most a third of the TTL after it falls silent past it.
	ticker := time.NewTicker(ttl / 3)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			evicted, retained := registry.EvictStaleRetainingCritical(ttl)
			for _, node := range evicted {
				logger.Warn("runtime node heartbeat stale", "device_id", node.DeviceID, "last_seen_ms", node.LastSeenMS)
			}
			for _, node := range retained {
				if node.Status != site.NodeStatusCritical {
					logger.Error("runtime node silent after a critical health export; kept critical until its export reads otherwise",
						"device_id", node.DeviceID, "gateway_seen_ms", node.GatewaySeen, "last_seen_ms", node.LastSeenMS)
					continue
				}
				logger.Error("runtime node silent after a critical heartbeat; kept critical until it reports again",
					"device_id", node.DeviceID, "gateway_seen_ms", node.GatewaySeen, "last_seen_ms", node.LastSeenMS)
			}
		}
	}
}

// outboundQueueOptions are the evidence outbound queue's options from cfg.
func outboundQueueOptions(cfg config.Config, recorder *faults.Recorder, now func() time.Time) courier.QueueOptions {
	return courier.QueueOptions{
		Directory: cfg.Evidence.QueueDirectory, MaxItems: cfg.Evidence.MaxItems, MaxBytes: cfg.Evidence.MaxBytes,
		Devices: cfg.Gateway.DeviceIDs, ReserveDeviceShares: cfg.Evidence.DeclaresVersionedCarriage(),
		VersionedDevices: cfg.Evidence.VersionedDevices(), FirmwareDevices: cfg.Evidence.FirmwareDeviceIDs(),
		Faults: recorder, FaultSource: "outbound", Now: now,
		StoppedMaxItems: cfg.Evidence.StoppedMaxItems, StoppedMaxBytes: cfg.Evidence.StoppedMaxBytes,
		StoppedDeviceMaxItems: cfg.Evidence.StoppedDeviceMaxItems, StoppedDeviceMaxBytes: cfg.Evidence.StoppedDeviceMaxBytes,
	}
}

// returnQueueOptions are the evidence return queue's options from cfg: the
// configured devices and their declared carriage, which decides which of a
// device's authority artifacts enter its lane and which are kept outside
// every lane.
func returnQueueOptions(cfg config.Config, recorder *faults.Recorder, now func() time.Time) courier.QueueOptions {
	return courier.QueueOptions{
		Directory: cfg.Evidence.ReturnQueueDirectory, MaxItems: cfg.Evidence.MaxItems, MaxBytes: cfg.Evidence.MaxBytes,
		Devices: cfg.Gateway.DeviceIDs, VersionedDevices: cfg.Evidence.VersionedDevices(),
		FirmwareDevices: cfg.Evidence.FirmwareDeviceIDs(),
		Faults:          recorder, FaultSource: "return", Now: now,
	}
}

// evidenceDevices are the devices the evidence carriage serves: every
// configured runtime, then every mapped firmware device (gateway-config/v3
// evidence.firmware_devices).
func evidenceDevices(cfg config.Config) []string {
	return append(slices.Clone(cfg.Gateway.DeviceIDs), cfg.Evidence.FirmwareDeviceIDs()...)
}

func webhookBridgePostureProbe(cfg config.WebhookBridgeConfig, ready func() bool) func() *contracts.WebhookBridgePosture {
	if !cfg.Enabled {
		return nil
	}
	return func() *contracts.WebhookBridgePosture {
		sourceCIDRCount := len(cfg.ProviderSourceCIDRs)
		runtimeTargetConfigured := cfg.TargetURL != ""
		bridgeReady := false
		if ready != nil {
			bridgeReady = ready()
		}
		return &contracts.WebhookBridgePosture{
			Enabled:                 true,
			Ready:                   bridgeReady,
			LoopbackOnly:            sourceCIDRCount == 0,
			SourceCIDRsConfigured:   sourceCIDRCount > 0,
			ProviderCIDRCount:       sourceCIDRCount,
			RuntimeTargetConfigured: runtimeTargetConfigured,
			BodyLimitBytes:          cfg.MaxBodyBytes,
			RequestTimeoutMS:        cfg.RequestTimeoutMS,
		}
	}
}

func weeklyReportRequestFromConfig(cfg config.WeeklyReportConfig) reporting.WeeklyReportRequest {
	return reporting.WeeklyReportRequest{
		DeviceID:     cfg.DeviceID,
		CustomerName: cfg.CustomerName,
		SiteName:     cfg.SiteName,
		Timezone:     cfg.Timezone,
		SensorIDs:    append([]string(nil), cfg.SensorIDs...),
	}
}

type gatewayAuthSecrets struct {
	CurrentSecret  string
	PreviousSecret string
}

func heartbeatAuthFromConfig(auth config.GatewayAuthConfig) (heartbeat.AuthConfig, error) {
	secrets, err := gatewayAuthSecretsFromConfig(auth)
	if err != nil {
		return heartbeat.AuthConfig{}, err
	}
	return heartbeatAuthFromSecrets(secrets), nil
}

func heartbeatAuthFromSecrets(secrets gatewayAuthSecrets) heartbeat.AuthConfig {
	return heartbeat.AuthConfig{SharedSecret: secrets.CurrentSecret}
}

// gatewayAuthSecretsFromConfig reads the shared secrets. The gateway refuses
// to start when the current secret's variable, or its default, is unset or
// holds nothing once trimmed, and never signs or verifies with an empty
// secret (gateway-config/v3 gateway.auth, Startup).
func gatewayAuthSecretsFromConfig(auth config.GatewayAuthConfig) (gatewayAuthSecrets, error) {
	envName := strings.TrimSpace(auth.SharedSecretEnv)
	if envName == "" {
		envName = config.DefaultGatewayAuthSecretEnv
	}
	secret := strings.TrimSpace(os.Getenv(envName))
	if secret == "" {
		return gatewayAuthSecrets{}, fmt.Errorf("gateway.auth: environment variable %q is unset or empty", envName)
	}
	previousSecret := ""
	previousEnv := strings.TrimSpace(auth.PreviousSharedSecretEnv)
	if previousEnv != "" {
		previousSecret = strings.TrimSpace(os.Getenv(previousEnv))
		if previousSecret == "" {
			return gatewayAuthSecrets{}, fmt.Errorf("gateway.auth.previous_shared_secret_env is set but environment variable %q is empty", previousEnv)
		}
		if previousSecret == secret {
			return gatewayAuthSecrets{}, fmt.Errorf("gateway.auth.previous_shared_secret_env must reference a secret different from gateway.auth.shared_secret_env")
		}
	}
	return gatewayAuthSecrets{CurrentSecret: secret, PreviousSecret: previousSecret}, nil
}

// checkExportEncryptionSecrets refuses to start, while gateway.encryption is
// enabled, on a current or previous shared secret that cannot key export
// encryption. Its error names the variable, never the value.
func checkExportEncryptionSecrets(encryption config.GatewayEncryptionConfig, auth config.GatewayAuthConfig, secrets gatewayAuthSecrets) error {
	if !encryption.Enabled {
		return nil
	}
	currentEnv := strings.TrimSpace(auth.SharedSecretEnv)
	if currentEnv == "" {
		currentEnv = config.DefaultGatewayAuthSecretEnv
	}
	if err := mqttauth.CheckExportSecret(secrets.CurrentSecret); err != nil {
		return fmt.Errorf("gateway.encryption.enabled is true but environment variable %q cannot key export encryption: %w", currentEnv, err)
	}
	if secrets.PreviousSecret != "" {
		if err := mqttauth.CheckExportSecret(secrets.PreviousSecret); err != nil {
			return fmt.Errorf("gateway.encryption.enabled is true but environment variable %q cannot key export encryption: %w",
				strings.TrimSpace(auth.PreviousSharedSecretEnv), err)
		}
	}
	return nil
}

// resolveCustodySecret returns the secret this gateway signs custody
// acknowledgements with, or "" when custody is not configured.
//
// Separation from the envelope secret is enforced here on the resolved bytes.
// Configuration compares the variable names, which is necessary and not
// sufficient: two names can hold one value, and a name check would call that
// configuration correct while the courier signed custody with the same key it
// uses for ordinary traffic.
func resolveCustodySecret(
	custody config.GatewayCustodyConfig,
	envelope gatewayAuthSecrets,
) (string, error) {
	envName := strings.TrimSpace(custody.SecretEnv)
	if envName == "" {
		// Not configured is a choice: the courier simply issues no custody.
		return "", nil
	}
	// Read exactly as provisioned. The custody MAC keys from these bytes, so
	// trimming would key from bytes the operator did not set and derive an
	// identifier no conforming peer reproduces; custody.NewSigner
	// refuses surrounding whitespace instead.
	secret := os.Getenv(envName)
	if secret == "" {
		// Configured and empty is a broken credential, not a decision. Reporting
		// it as "custody not in use" would leave a gateway looking healthy while
		// the runtime waited for acknowledgements that never come.
		return "", fmt.Errorf("gateway.custody.secret_env names %q but that environment variable is empty", envName)
	}
	if secret == envelope.CurrentSecret || (envelope.PreviousSecret != "" && secret == envelope.PreviousSecret) {
		return "", fmt.Errorf("gateway.custody.secret_env resolves to a runtime-gateway envelope secret; custody requires key material of its own")
	}
	return secret, nil
}

type resolvedEvidenceChannel struct {
	endpoint string
	clientID string
	secret   string
}

func resolveEvidenceChannel(
	cfg config.EvidenceConfig,
	envelope gatewayAuthSecrets,
	custodySecret string,
) (resolvedEvidenceChannel, error) {
	values := map[string]string{
		"endpoint":  strings.TrimSpace(os.Getenv(cfg.EndpointEnv)),
		"client_id": strings.TrimSpace(os.Getenv(cfg.ClientIDEnv)),
		"secret":    os.Getenv(cfg.SecretEnv),
	}
	for field, value := range values {
		if value == "" {
			return resolvedEvidenceChannel{}, fmt.Errorf("evidence %s environment variable is empty", field)
		}
	}
	secret := values["secret"]
	if strings.TrimSpace(secret) != secret {
		return resolvedEvidenceChannel{}, fmt.Errorf("evidence ingest secret carries surrounding whitespace")
	}
	if secret == custodySecret || secret == envelope.CurrentSecret || (envelope.PreviousSecret != "" && secret == envelope.PreviousSecret) {
		return resolvedEvidenceChannel{}, fmt.Errorf("evidence ingest secret must be distinct from custody and MQTT envelope secrets")
	}
	return resolvedEvidenceChannel{endpoint: values["endpoint"], clientID: values["client_id"], secret: secret}, nil
}

func runtimeClientOptionsFromSecrets(
	encryption config.GatewayEncryptionConfig,
	secrets gatewayAuthSecrets,
	now func() time.Time,
) ([]runtimeclient.MQTTClientOption, error) {
	options := []runtimeclient.MQTTClientOption{
		runtimeclient.WithMessageAuth(secrets.CurrentSecret, secrets.PreviousSecret, now),
	}
	if encryption.Enabled {
		options = append(options, runtimeclient.WithMessageEncryption(secrets.CurrentSecret, secrets.PreviousSecret))
	}
	return options, nil
}

func runtimeHeartbeatHandlerFromSecrets(
	secrets gatewayAuthSecrets,
	registry *site.Registry,
	now func() time.Time,
	logger *slog.Logger,
) (*site.RuntimeHeartbeatHandler, error) {
	var verifier *mqttauth.Verifier
	var err error
	verifier, err = mqttauth.NewVerifier(mqttauth.Config{
		SharedSecret:         secrets.CurrentSecret,
		PreviousSharedSecret: secrets.PreviousSecret,
		Now:                  now,
		Logger:               logger,
	})
	if err != nil {
		return nil, err
	}
	return site.NewRuntimeHeartbeatHandler(registry, site.RuntimeHeartbeatHandlerOptions{
		AuthVerifier: verifier,
	})
}

func normalizeDependencies(deps appDependencies) appDependencies {
	defaults := defaultDependencies()
	if deps.loadConfig == nil {
		deps.loadConfig = defaults.loadConfig
	}
	if deps.newProvider == nil {
		deps.newProvider = defaults.newProvider
	}
	if deps.newTierCEnrichmentProvider == nil {
		deps.newTierCEnrichmentProvider = defaults.newTierCEnrichmentProvider
	}
	if deps.newReportingProvider == nil {
		deps.newReportingProvider = defaults.newReportingProvider
	}
	if deps.newBroker == nil {
		deps.newBroker = defaults.newBroker
	}
	if deps.newWebhookBridge == nil {
		deps.newWebhookBridge = defaults.newWebhookBridge
	}
	if deps.newRuntimeClient == nil {
		deps.newRuntimeClient = defaults.newRuntimeClient
	}
	if deps.stateQuiescenceBound <= 0 {
		deps.stateQuiescenceBound = defaults.stateQuiescenceBound
	}
	if deps.exitProcess == nil {
		deps.exitProcess = defaults.exitProcess
	}
	if deps.newWeeklyReportRunner == nil {
		deps.newWeeklyReportRunner = defaults.newWeeklyReportRunner
	}
	if deps.newSiteRegistry == nil {
		deps.newSiteRegistry = defaults.newSiteRegistry
	}
	if deps.newCloudHop == nil {
		deps.newCloudHop = defaults.newCloudHop
	}
	if deps.newHeartbeat == nil {
		deps.newHeartbeat = defaults.newHeartbeat
	}
	if deps.logger == nil {
		deps.logger = defaults.logger
	}
	if deps.now == nil {
		deps.now = defaults.now
	}
	return deps
}

type staticProviderStatus struct {
	name    string
	healthy func(ctx context.Context) bool
}

func (s staticProviderStatus) Name() string {
	return s.name
}

func (s staticProviderStatus) Healthy(ctx context.Context) bool {
	if s.healthy == nil {
		return false
	}
	return s.healthy(ctx)
}

// postureDebouncer ensures at most one posture-fetch goroutine runs per device
// at any time. Heartbeats that arrive while a fetch is already in flight are
// skipped; the next heartbeat after the fetch completes will trigger a new one.
type postureDebouncer struct {
	mu       sync.Mutex
	inflight map[string]bool
	closed   bool
	running  sync.WaitGroup
}

func newPostureDebouncer() *postureDebouncer {
	return &postureDebouncer{inflight: make(map[string]bool)}
}

// tryStart marks deviceID as in-flight and returns true if no fetch was already
// running and the debouncer is not closed. Returns false (and does nothing)
// otherwise. A true result must be paired with done.
func (d *postureDebouncer) tryStart(deviceID string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.inflight[deviceID] {
		return false
	}
	d.inflight[deviceID] = true
	d.running.Add(1)
	return true
}

func (d *postureDebouncer) done(deviceID string) {
	d.mu.Lock()
	delete(d.inflight, deviceID)
	d.mu.Unlock()
	d.running.Done()
}

// refuse refuses every later fetch, without waiting for those running.
func (d *postureDebouncer) refuse() {
	d.mu.Lock()
	d.closed = true
	d.mu.Unlock()
}

// close refuses every later fetch and waits for those running to finish. It
// may be called more than once.
func (d *postureDebouncer) close() {
	d.refuse()
	d.running.Wait()
}

// lanSiteHealth answers the LAN surface's site health from the registry:
// each configured device's entry, or false while the retained-critical store
// cannot be read, when the gateway cannot tell retained_critical from
// unknown. A store that only failed a write leaves the registry whole.
func lanSiteHealth(registry *site.Registry, retained *site.RetainedCritical, devices []string) func() ([]site.DeviceHealth, bool) {
	return func() ([]site.DeviceHealth, bool) {
		if retained.Unreadable() {
			return nil, false
		}
		return registry.DeviceHealth(devices), true
	}
}

func fetchAndUpsertPosture(ctx context.Context, rc runtimeclient.Client, registry *site.Registry, deviceID string, logger *slog.Logger) {
	snapshot, err := rc.Health(ctx, runtimeclient.HealthRequest{DeviceID: deviceID})
	if err != nil {
		logger.Warn("runtime health fetch failed for posture update", "device_id", deviceID, "error", err)
		registry.ForgetProjection(deviceID)
		return
	}
	registry.UpsertHealthExport(deviceID, sitePostureFromHealth(snapshot), snapshot.Projection)
}

func sitePostureFromHealth(h runtimeclient.HealthSnapshot) site.SiteNodePosture {
	posture := site.SiteNodePosture{ExportSeverity: siteExportSeverity(h.Status)}
	if h.GatewayBrokerPosture != nil {
		b := h.GatewayBrokerPosture
		posture.BrokerHardening = &site.SiteNodeBrokerPosture{
			Available:             b.Available,
			GatewayEnabled:        b.GatewayEnabled,
			DeploymentCheck:       b.DeploymentCheck,
			AnonymousAccess:       b.AnonymousAccess,
			ACLPolicy:             b.ACLPolicy,
			RequireCredentials:    b.RequireCredentials,
			CredentialsConfigured: b.CredentialsConfigured,
			RequiresACLHardening:  b.RequiresACLHardening,
		}
	}
	if h.StateStoreEncryption != nil {
		e := h.StateStoreEncryption
		posture.Encryption = &site.SiteNodeEncryptionPosture{
			Available:            e.Available,
			Mode:                 e.Mode,
			Satisfied:            e.Satisfied,
			MarkerConfigured:     e.MarkerConfigured,
			PathPrefixConfigured: e.PathPrefixConfigured,
		}
	}
	if h.AlertOutbox != nil {
		a := h.AlertOutbox
		posture.AlertOutbox = &site.SiteNodeAlertOutboxPosture{
			Available:                     a.Available,
			BacklogCount:                  a.BacklogCount,
			OldestQueuedOriginalMS:        a.OldestQueuedOriginalMS,
			OldestQueuedAgeMS:             a.OldestQueuedAgeMS,
			RetryIntervalMinutes:          a.RetryIntervalMinutes,
			MaxNonTierDAttempts:           a.MaxNonTierDAttempts,
			TierDCriticalWarningThreshold: a.TierDCriticalWarningThreshold,
			BatchSize:                     a.BatchSize,
		}
	}
	return posture
}

// siteExportSeverity carries the severity the runtime client read from a
// health export into the site projection. A value the client never returns is
// unknown, never ok.
func siteExportSeverity(status string) string {
	switch status {
	case runtimeclient.HealthStatusOK:
		return site.ExportSeverityOK
	case runtimeclient.HealthStatusDegraded:
		return site.ExportSeverityDegraded
	case runtimeclient.HealthStatusCritical:
		return site.ExportSeverityCritical
	default:
		return site.ExportSeverityUnknown
	}
}

func providerStatusFromProvider(reasoningProvider provider.Provider) heartbeat.ProviderStatus {
	if status, ok := reasoningProvider.(heartbeat.ProviderStatus); ok {
		return status
	}
	return staticProviderStatus{
		name: reasoningProvider.Name(),
		healthy: func(context.Context) bool {
			return false
		},
	}
}

// logInboundAckResult logs the outcome of a runtime's acknowledgement of a
// returned authority artifact. A held acknowledgement's outcome and reason are
// logged quoted and bounded.
func logInboundAckResult(logger *slog.Logger, err error) {
	var unrecognised *courier.UnrecognisedInboundReasonError
	switch {
	case errors.As(err, &unrecognised):
		logger.Warn("evidence inbound acknowledgement unrecognised; authority artifact held until a receiver state change", "outcome", unrecognised.Outcome, "reason", unrecognised.Reason)
	case err != nil:
		logger.Warn("evidence inbound acknowledgement refused", "error", err)
	}
}

// mqttIngressView projects the refusal counts by family; Project completes
// the family set.
func mqttIngressView(ingress *broker.IngressStats) map[string]site.MQTTIngressCount {
	counts := ingress.Snapshot()
	view := make(map[string]site.MQTTIngressCount, len(counts))
	for family, count := range counts {
		view[family] = site.MQTTIngressCount{PayloadTooLarge: count.PayloadTooLarge, VolumeDropped: count.VolumeDropped}
	}
	return view
}

// stopDecision is the decision to stop (gateway-config/v2
// gateway.state_directory rule 13): one step that stops admitting work, every
// broker callback, webhook request and posture fetch, stops issuing signing
// values, and cancels the run, before anything already admitted is joined.
// It may be taken more than once, and concurrently.
type stopDecision struct {
	callbacks   *callbackGate
	webhook     *callbackGate
	lan         *callbackGate
	operator    *callbackGate
	posture     *postureDebouncer
	stopSigning func()
	// cancel ends the run's context, so every supervised runner stops at
	// once, not when runGateway next looks.
	cancel func()
}

func (d *stopDecision) decide() {
	d.callbacks.refuse()
	d.webhook.refuse()
	d.lan.refuse()
	d.operator.refuse()
	d.posture.refuse()
	d.stopSigning()
	d.cancel()
}

// callbackGate admits broker callbacks while the gateway runs and joins them
// at shutdown. refuse stops admission at the decision to stop; close also
// returns only once every callback it admitted has returned.
type callbackGate struct {
	mu      sync.Mutex
	closed  bool
	running sync.WaitGroup
}

func newCallbackGate() *callbackGate { return &callbackGate{} }

func (g *callbackGate) enter() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return false
	}
	g.running.Add(1)
	return true
}

// refuse refuses every later callback, without waiting for those running.
func (g *callbackGate) refuse() {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
}

// refused reports whether the gate has stopped admitting: the decision to
// stop has been taken.
func (g *callbackGate) refused() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.closed
}

func (g *callbackGate) close() {
	g.refuse()
	g.running.Wait()
}

// admit is enter for a caller that releases what it was admitted to.
func (g *callbackGate) admit() (release func(), admitted bool) {
	if !g.enter() {
		return nil, false
	}
	return g.running.Done, true
}

// wrap returns b with every handler it subscribes run through the gate.
func (g *callbackGate) wrap(b brokerClient) brokerClient {
	return &gatedBroker{brokerClient: b, gate: g}
}

type gatedBroker struct {
	brokerClient
	gate *callbackGate
}

func (b *gatedBroker) Subscribe(ctx context.Context, topic string, qos byte, handler broker.MessageHandler) error {
	if broker.AdmitFrom(ctx) != nil {
		// The subscription's admission is the gate's: it entered the gate
		// before the member rule and holds it until the handler's work ends.
		return b.brokerClient.Subscribe(ctx, topic, qos, handler)
	}
	return b.brokerClient.Subscribe(ctx, topic, qos, func(topic string, payload []byte) {
		if !b.gate.enter() {
			return
		}
		defer b.gate.running.Done()
		handler(topic, payload)
	})
}

// checkForwardingSecret refuses, with forwarding configured, a forwarding
// secret whose value is empty or equal to the value of any variable
// alert_delivery's rule 8 names (gateway-config/v2 alert_delivery). Values
// are compared raw and trimmed, so neither form of the secret may be either
// form of another credential's. It names
// neither value nor variable.
func checkForwardingSecret(cfg config.Config) error {
	ad := cfg.AlertDelivery
	if !ad.Forwarding() {
		return nil
	}
	secret := os.Getenv(ad.SecretEnv)
	if strings.TrimSpace(secret) == "" {
		return fmt.Errorf("alert_delivery.secret_env names an empty value")
	}
	forms := []string{secret, strings.TrimSpace(secret)}
	for _, other := range append([]string{ad.EndpointEnv, ad.ClientIDEnv}, cfg.AlertDeliveryCredentialEnvs()...) {
		if other == "" {
			continue
		}
		value := os.Getenv(other)
		for _, form := range forms {
			if form == value || form == strings.TrimSpace(value) {
				return fmt.Errorf("alert_delivery.secret_env holds the value of another credential or forwarding key")
			}
		}
	}
	return nil
}

// checkCloudHopSecret refuses, with the cloud hop enabled, a secret whose
// value is empty or equal to the value of any variable cloud_hop's rule 5
// names (gateway-config/v3 cloud_hop): its own endpoint_env and
// client_id_env, and gateway.auth's two secrets, gateway.custody's,
// evidence's and alert_delivery's, each whether or not its section is
// enabled, read as rule 5 reads them, so a key holding no string names
// nothing. Values are compared raw and trimmed. It names neither value nor
// variable.
func checkCloudHopSecret(cfg config.Config, getenv func(string) (string, bool)) error {
	hop := cfg.CloudHop
	secret, _ := getenv(hop.SecretEnv)
	if secret == "" {
		return fmt.Errorf("cloud_hop.secret_env names an empty value")
	}
	others := append([]string{hop.EndpointEnv, hop.ClientIDEnv}, hop.OtherSecretEnvs...)
	forms := []string{secret, strings.TrimSpace(secret)}
	for _, other := range others {
		value, set := getenv(other)
		if !set || other == "" {
			continue
		}
		for _, form := range forms {
			if form != "" && (form == value || form == strings.TrimSpace(value)) {
				return fmt.Errorf("cloud_hop.secret_env holds the value of another credential or hop key")
			}
		}
	}
	return nil
}

// cloudHopReport hands each weekly report to the cloud hop as the bytes the
// file channel writes. Sending is the hop's, latest-wins, so delivery never
// waits on the cloud receiver.
type cloudHopReport struct{ hop cloudHopSender }

func (d cloudHopReport) Deliver(_ context.Context, artifact reporting.WeeklyReportArtifact) error {
	payload, err := reporting.MarshalWeeklyReportPayload(artifact)
	if err != nil {
		return err
	}
	d.hop.SubmitWeeklyReport(payload)
	return nil
}

// alertDeliveryUnavailable is the heartbeat's reading of the custody store:
// nil, read as available, when alert delivery is disabled.
func alertDeliveryUnavailable(store *alertdelivery.Store) func() bool {
	if store == nil {
		return nil
	}
	return func() bool { return !store.Available() }
}

// appNoticeUnavailable is the heartbeat's reading of the app-notice store:
// nil, read as available, while lan_app is disabled.
func appNoticeUnavailable(store *appnotice.Store) func() bool {
	if store == nil {
		return nil
	}
	return func() bool { return !store.Available() }
}

// siteAppNotices is each configured device's app-notice store state, or nil,
// carrying no app_notices member, while lan_app is disabled.
func siteAppNotices(devices []string, store *appnotice.Store) map[string]site.AppNoticeStore {
	if store == nil {
		return nil
	}
	out := make(map[string]site.AppNoticeStore, len(devices))
	for _, deviceID := range devices {
		out[deviceID] = site.AppNoticeStore{State: site.AppNoticeState(store.State(deviceID))}
	}
	return out
}

// siteAlertDelivery is each configured device's alert-delivery custody, every
// reason of every map present: disabled, holding nothing, while store is nil.
func siteAlertDelivery(devices []string, store *alertdelivery.Store, receiver *alertdelivery.Receiver, forwarder *alertdelivery.Forwarder) map[string]site.AlertDelivery {
	zeros := func(keys []string) map[string]int64 {
		m := make(map[string]int64, len(keys))
		for _, k := range keys {
			m[k] = 0
		}
		return m
	}
	out := make(map[string]site.AlertDelivery, len(devices))
	for _, deviceID := range devices {
		view := site.AlertDelivery{
			StoreState: site.AlertDeliveryDisabled, Refused: zeros(alertdelivery.CountedReasons),
			Rejected: zeros(alertdelivery.RejectReasons), RejectedEvicted: zeros(alertdelivery.RejectReasons),
			RejectedStoreState: site.AlertDeliveryDisabled, Held: zeros(alertdelivery.HeldReasons),
		}
		if store != nil {
			custody := store.Custody(deviceID)
			view.QueuedCount, view.OldestQueuedAgeMS, view.StoreState = custody.QueuedCount, custody.OldestQueuedAgeMS, custody.StoreState
			view.Held = custody.Held
			rejections := store.Rejections(deviceID)
			view.Rejected, view.RejectedEvicted, view.RejectedStoreState = rejections.Rejected, rejections.Evicted, rejections.StoreState
		}
		if receiver != nil {
			view.Refused = receiver.Refused(deviceID)
		}
		view.UnauthenticatedRefusals = forwarder.UnauthenticatedRefusals(deviceID)
		out[deviceID] = view
	}
	return out
}

// sitePostureRecords carries each device's posture view into the site
// projection unchanged.
func sitePostureRecords(views map[string]posture.View) map[string]site.PostureRecord {
	out := make(map[string]site.PostureRecord, len(views))
	for device, v := range views {
		out[device] = site.PostureRecord{
			State: v.State, Reason: v.Reason, RecordB64: v.RecordB64, ReceivedAtMS: v.ReceivedAtMS,
			LastRefusal: v.LastRefusal, LastRefusalAtMS: v.LastRefusalAtMS,
		}
	}
	return out
}

// applyLanAnswer writes a stored site_binding answer to the LAN pairing store.
// One the store cannot take is logged, since every LAN grant then reads
// revoked until one is written; one refused because the run's own stop
// stopped the store is not a failure (GW-6) and is not logged.
func applyLanAnswer(store *lanpair.Store, logger *slog.Logger, revocations []cloudhop.Revocation, complete bool) {
	if err := store.ApplyAnswer(revocations, complete); err != nil && !errors.Is(err, lanpair.ErrStoreStopped) {
		logger.Warn("lan pairing store: a site_binding answer was not stored; every LAN grant reads revoked until one is", "error", err)
	}
}
