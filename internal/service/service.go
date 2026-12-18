package service

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cedar2025/xboard-node/internal/cert"
	"github.com/cedar2025/xboard-node/internal/cert/dnsproviders"
	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/limiter"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/monitor"
	"github.com/cedar2025/xboard-node/internal/nlog"
	"github.com/cedar2025/xboard-node/internal/panel"
	"github.com/cedar2025/xboard-node/internal/tracker"
)

const (
	defaultWSReconcileInterval  = 5 * time.Minute
	globalDeviceRefreshInterval = 120 * time.Second
	globalDeviceRetryInterval   = 30 * time.Second
)

// Version is this build's version, reported to the panel with the node status.
// main sets it before any service starts.
var Version = "dev"

type Service struct {
	cfg          *config.Config
	source       controlplane.Source
	sink         controlplane.Sink
	kernel       kernel.Kernel
	kernelType   string
	devices      *limiter.DeviceManager
	tracker      *tracker.Tracker
	limiter      *limiter.Limiter
	speedTracker *limiter.SpeedTracker
	cert         *cert.Manager
	certTarget   *config.CertConfig
	certReady    *cert.Manager
	certInFlight bool
	certRetryAt  time.Time
	certResults  chan certificateResult

	kernelRetryHash     string
	kernelRetryAt       time.Time
	kernelRetryFailures int

	// Config, certificate and user rebuilds retry independently.
	rebuildRetry     rebuildBackoff
	certRenewRetry   rebuildBackoff
	userRebuildRetry rebuildBackoff

	lastConfig *model.NodeSpec
	lastUsers  []model.UserSpec
	// pendingConfig has not passed runtime preparation yet. Keep lastConfig
	// serving users while retrying this snapshot, including after HTTP 304.
	pendingConfig *model.NodeSpec
	// wsConfigRevision orders WS config events against in-flight polls.
	wsConfigRevision uint64

	// nodeLog is the logger with node context for this service instance.
	nodeLog *nlog.NodeLog

	// appliedState tracks the configuration and users that are currently
	// successfully running in the kernel.
	appliedState struct {
		Config *model.NodeSpec
		Users  []model.UserSpec
		TLS    kernel.TLSCert
		// CustomConfig is the custom_config snapshot the running kernel was
		// last built with; a failed build restores it on the kernel.
		CustomConfig map[string]any
	}

	// userRefetch asks the next poll for the panel's full user list. It is
	// set when a user change could not be applied: the panel is the source
	// of truth, so the node re-reads it instead of keeping its own retry
	// list, which could race newer WebSocket or REST updates.
	userRefetch bool

	pushInterval int // seconds
	pullInterval int // seconds
	// wsReconcileInterval is the minimum REST reconciliation interval while
	// WebSocket is connected. Disconnected polling still uses pullInterval.
	wsReconcileInterval time.Duration

	lastUserHash     string // hash of user list for change detection
	restUserHash     string // last accepted REST list, before any pushed changes
	lastConfigHash   string // hash of full config for change detection
	wsDeviceRevision uint64 // increments when a WS device snapshot is applied
	// restDeviceFetchRevision orders overlapping REST global-device snapshots.
	// Results are applied monotonically, while deviceFetchFloor fences reads that
	// began before a completed device report.
	restDeviceFetchRevision    atomic.Uint64
	deviceFetchFloor           atomic.Uint64
	appliedDeviceFetchRevision uint64
	pullBackoff                apiBackoff // backoff for panel pull failures
	pushBackoff                apiBackoff // backoff for panel push failures
	deviceBackoff              apiBackoff // backoff for REST device-report failures

	// Active flags prevent overlapping goroutines for each independent report.
	pushActive        atomic.Bool
	devicePushActive  atomic.Bool
	nextDeviceFetchAt atomic.Int64
	pullActive        atomic.Bool
	// The worker completing a REST device read and requests for a follow-up
	// update these together so a refresh cannot be lost as the worker exits.
	deviceFetchMu           sync.Mutex
	deviceFetchActive       bool
	deviceFetchPending      context.Context
	pendingDeviceWSRevision uint64
	// deviceSequence is shared by REST and WS reports. New panels reserve a
	// process-specific block; old panels fall back to a wall-clock seed.
	deviceSequence atomic.Int64
	// deviceWSResyncPending is set when a WS snapshot must wait for an
	// in-flight REST device report. Waiting for its response prevents an older
	// REST snapshot from arriving after and overwriting the reconnect snapshot.
	deviceWSResyncPending atomic.Bool
	// restDevicesSeeded is reset while WS is active. The first REST device
	// report after startup or a WS-to-REST transition is a full snapshot so
	// stale state from an earlier process is removed, including an empty node.
	restDevicesSeeded atomic.Bool
	// pullResults delivers async pullViaAPI results back to the main goroutine.
	pullResults chan pullResult
	// deviceReportDone wakes the main loop after a REST device report finishes,
	// so any deferred WS snapshot is sent in transport order.
	deviceReportDone  chan struct{}
	deviceHandoff     controlplane.DeviceHandoff
	deviceHandoffWake chan struct{}
	deviceWakeMu      sync.Mutex
	deviceWakeUsers   map[int]bool // users to answer about at the next wake
	// Requests whose samples are being sent.
	deviceAnswers         sync.WaitGroup
	deviceAnswersUnderWay atomic.Int64
	retryHandshake        func(context.Context) (controlplane.Bootstrap, error) // nil unless the first handshake failed
	// deviceSnapshotResults delivers the lightweight global-device refresh that
	// follows each successful REST device report back to the main goroutine.
	deviceSnapshotResults chan deviceSnapshotResult

	wsClient       controlplane.PushClient // Push client (nil if push is not enabled)
	wsCancel       context.CancelFunc      // cancels the WS client goroutine
	wsDisconnectAt time.Time               // when WS last disconnected (zero if connected)
	// wsResyncPending is set when pushed state may be incomplete. It stays set
	// until a complete poll that crossed no pushed user change is applied.
	wsResyncPending atomic.Bool
	// mailbox coalesces push events and connectivity for this node.
	mailbox *controlplane.NodeMailbox
	// kernelUsers is the list the running kernel was last given.
	kernelUsers []model.UserSpec
	// kernelStale is set within a sync pass when a hot update the kernel
	// could not take is left for the start, reload or rebuild that ends it.
	// staleRevokes: the refused update would have ended a credential.
	kernelStale, staleRevokes bool
	// pollTouched records pushed user changes applied during the poll in
	// flight. pollFollow asks for another poll once it completes.
	pollTouched pollUserChanges
	pollFollow  bool

	// metricsMu: kernel, lastUsers, lastConfig, wsClient, wsDisconnectAt (metrics vs main loop).
	metricsMu sync.RWMutex
}

// pullResult carries the outcome of an async pullViaAPI back to the main goroutine.
type pullResult struct {
	config              *model.NodeSpec
	users               []model.UserSpec
	configHash          string
	userHash            string
	wsDeviceRevision    uint64
	deviceFetchRevision uint64
	devices             panel.DevicesResponse
	// currentConfig is what the panel serves, even when this poll cannot apply it.
	currentConfig    *model.NodeSpec
	currentConfigErr error
	wsConfigRevision uint64
	partialPoll      bool
}

type deviceSnapshotResult struct {
	devices             panel.DevicesResponse
	wsDeviceRevision    uint64
	deviceFetchRevision uint64
}

// apiBackoff implements simple exponential backoff for API failures.
type apiBackoff struct {
	mu            sync.Mutex
	skipRemaining int
	maxSkip       int // 0 = default cap 8; <0 = no extra skips
}

func (b *apiBackoff) shouldSkip() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.skipRemaining > 0 {
		b.skipRemaining--
		return true
	}
	return false
}

func (b *apiBackoff) onSuccess() {
	b.mu.Lock()
	b.skipRemaining = 0
	b.mu.Unlock()
}

func (b *apiBackoff) onFailure() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.maxSkip < 0 {
		return
	}
	cap := b.maxSkip
	if cap == 0 {
		cap = 8
	}
	if b.skipRemaining <= 0 {
		b.skipRemaining = 1
		return
	}
	if b.skipRemaining < cap {
		b.skipRemaining *= 2
		if b.skipRemaining > cap {
			b.skipRemaining = cap
		}
	}
}

// deviceBackoffForInterval caps skip ticks so retries stay well under the
// panel's 300s device TTL. maxSkip < 0 means retry every tick.
func deviceBackoffForInterval(intervalSec int) apiBackoff {
	const maxGapSec = 90
	if intervalSec <= 0 {
		return apiBackoff{}
	}
	maxSkip := maxGapSec / intervalSec
	if maxSkip > 8 {
		maxSkip = 8
	}
	if maxSkip < 1 {
		return apiBackoff{maxSkip: -1}
	}
	return apiBackoff{maxSkip: maxSkip}
}

func (s *Service) nextDeviceSequence() int64 {
	for {
		current := s.deviceSequence.Load()
		next := current + 1
		if current == 0 {
			// Backward-compatible fallback for panels that do not yet reserve a
			// sequence block during handshake.
			next = time.Now().UnixNano()
		}
		if s.deviceSequence.CompareAndSwap(current, next) {
			return next
		}
	}
}

func New(cfg *config.Config) *Service {
	var cp controlplane.ControlPlane
	if cfg.IsStandalone() {
		cp = controlplane.NewLocalControlPlane(cfg)
	} else {
		cp = controlplane.NewPanelControlPlane(cfg.Panel, cfg.WS, cfg.Kernel)
	}
	return newService(cfg, cp)
}

// NewWithControlPlane creates a Service with an externally-provided
// ControlPlane. Used by the machine orchestrator to inject a
// MachinePanelControlPlane with WS mux routing.
func NewWithControlPlane(cfg *config.Config, cp controlplane.ControlPlane) *Service {
	return newService(cfg, cp)
}

func newService(cfg *config.Config, cp controlplane.ControlPlane) *Service {
	certMgr := cert.NewManager(cfg.Cert)

	devices := limiter.NewDeviceManager(time.Duration(cfg.Kernel.DeviceLimitCooldown) * time.Second)
	k := newKernel(cfg.Kernel, devices)

	l := limiter.New()
	st := limiter.NewSpeedTracker(l)

	return &Service{
		cfg:                   cfg,
		source:                cp,
		sink:                  cp,
		kernel:                k,
		kernelType:            cfg.Kernel.Type,
		devices:               devices,
		tracker:               tracker.New(),
		limiter:               l,
		speedTracker:          st,
		cert:                  certMgr,
		certResults:           make(chan certificateResult),
		mailbox:               controlplane.NewNodeMailbox(),
		pullResults:           make(chan pullResult, 1),
		deviceReportDone:      make(chan struct{}, 1),
		deviceHandoffWake:     make(chan struct{}, 1),
		deviceSnapshotResults: make(chan deviceSnapshotResult, 1),
		wsReconcileInterval:   defaultWSReconcileInterval,
		deviceBackoff:         deviceBackoffForInterval(cfg.Node.DeviceReportInterval),
	}
}

func (s *Service) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer s.setCertificateTarget(nil)
	// Start cert manager (handles auto-TLS or manual cert verification)
	if err := s.cert.Start(ctx); err != nil {
		return fmt.Errorf("cert manager: %w", err)
	}
	defer func() { s.cert.Stop() }()

	// Handshake: get WS config + initial data in one call
	if err := s.initialSetup(ctx); err != nil {
		return fmt.Errorf("initial setup: %w", err)
	}
	defer func() { s.kernel.Stop() }()
	s.startDeviceHandoff(ctx)
	var handshakes chan controlplane.Bootstrap
	if s.retryHandshake != nil {
		handshakes = make(chan controlplane.Bootstrap)
		go retryHandshake(ctx, s.retryHandshake, handshakes)
	}
	if syncer, ok := s.source.(controlplane.DeviceBanSync); ok {
		banCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		go s.syncDeviceBans(banCtx, syncer)
	}

	// Set up tickers
	trackTicker := time.NewTicker(time.Duration(s.cfg.Node.TrackInterval) * time.Second)
	pushInterval := time.Duration(math.Max(float64(s.pushInterval), 5)) * time.Second
	pullInterval := time.Duration(s.pullInterval) * time.Second
	wsReconcileInterval := s.wsReconcileInterval
	if wsReconcileInterval <= 0 {
		wsReconcileInterval = defaultWSReconcileInterval
	}
	if pullInterval > wsReconcileInterval {
		wsReconcileInterval = pullInterval
	}
	reportTicker := time.NewTicker(pushInterval)
	pullTicker := time.NewTicker(pullInterval)
	wsReconcileTicker := time.NewTicker(wsReconcileInterval)
	deviceReportTicker := time.NewTicker(time.Duration(s.cfg.Node.DeviceReportInterval) * time.Second)

	// WS discovery: when in REST-only mode, periodically re-handshake to check
	// if WS has been enabled. When WS is disconnected for too long, re-check
	// if it's still available.
	wsDiscoveryTicker := time.NewTicker(time.Duration(s.cfg.WS.DiscoveryInterval) * time.Second)

	defer trackTicker.Stop()
	defer reportTicker.Stop()
	defer pullTicker.Stop()
	defer wsReconcileTicker.Stop()
	defer deviceReportTicker.Stop()
	defer wsDiscoveryTicker.Stop()

	s.startWSClient(ctx)
	// REST-only nodes clear any device state left by an earlier process without
	// waiting for the first device-report tick. The request is asynchronous.
	if s.wsClient == nil {
		s.reportDevices(ctx)
	}

	for {
		select {
		case <-ctx.Done():
			s.pushReportSync()
			return nil

		case <-trackTicker.C:
			s.trackAndEnforce(ctx)

		case <-reportTicker.C:
			s.pushReportAsync()

		case <-deviceReportTicker.C:
			s.reportDevices(ctx)

		case <-pullTicker.C:
			s.handlePullTick(ctx)

		case <-wsReconcileTicker.C:
			if s.wsClient == nil || !s.wsClient.IsConnected() {
				continue
			}
			// Reconcile periodically even with a healthy WebSocket. This removes
			// users that become unavailable solely because time passes and repairs
			// state after a missed push event without polling the panel every minute.
			nlog.Core().Debug("periodic API reconciliation (ws connected)")
			s.pullViaAPIAsync(ctx)

		case result := <-s.pullResults:
			s.applyPullResult(ctx, result)

		case result := <-s.certResults:
			s.handleCertificateResult(ctx, result)

		case <-s.deviceReportDone:
			// Fence pre-report REST reads using the current transport revision.
			// A WebSocket snapshot may have arrived while the report was in flight.
			s.refreshGlobalDevicesAsync(ctx, s.wsDeviceRevision, true, true)
			if s.deviceWSResyncPending.Swap(false) {
				s.reportDevices(ctx)
			}

		case result := <-s.deviceSnapshotResults:
			if result.wsDeviceRevision == s.wsDeviceRevision &&
				result.deviceFetchRevision >= s.deviceFetchFloor.Load() &&
				result.deviceFetchRevision > s.appliedDeviceFetchRevision {
				s.applyGlobalDevices(result.devices)
				s.appliedDeviceFetchRevision = result.deviceFetchRevision
			} else {
				nlog.Core().Debug("discarding stale REST device snapshot")
			}

		case <-wsDiscoveryTicker.C:
			s.wsDiscovery(ctx)

		case handshake := <-handshakes:
			s.retryHandshake = nil
			s.applyHandshake(handshake)
			s.startDeviceHandoff(ctx)
			s.reportDevices(ctx)

		case <-s.mailbox.NotifyCh():
			s.drainMailbox(ctx)
		}
	}
}

func (s *Service) initialSetup(ctx context.Context) error {
	// Register speed limit lookup with kernel unconditionally (before push/poll branch).
	s.kernel.SetSpeedLimitFunc(s.speedTracker.GetLimiter)
	s.kernel.SetDeviceLimitFunc(s.limiter.GetDeviceLimitByUUID)
	s.devices.SetDeviceLimiter(s.limiter)

	bootstrap, err := s.source.Initial(ctx, s.wsMetrics)
	if err != nil {
		return err
	}
	s.applyHandshake(bootstrap)
	s.retryHandshake = bootstrap.RetryHandshake
	if bootstrap.Devices.Users != nil {
		s.applyGlobalDevices(bootstrap.Devices)
	}
	if syncer, ok := s.source.(controlplane.DeviceBanSync); ok {
		banCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		bans, err := syncer.SyncDeviceBans(banCtx, nil, 0)
		cancel()
		if err != nil {
			nlog.Core().Warn("initial device ban sync failed; continuing startup", "error", err)
			s.devices.ExpectDeviceBans()
		} else if bans != nil {
			s.devices.ApplyDeviceBans(bans.Bans)
			s.devices.SetBanDuration(bans.Duration)
		}
	}

	if s.cfg.Node.PushInterval == 0 && bootstrap.PushInterval > 0 {
		s.pushInterval = bootstrap.PushInterval
	} else {
		s.pushInterval = s.cfg.Node.PushInterval
	}
	if s.pushInterval == 0 {
		s.pushInterval = 60
	}

	if s.cfg.Node.PullInterval == 0 && bootstrap.PullInterval > 0 {
		s.pullInterval = bootstrap.PullInterval
	} else {
		s.pullInterval = s.cfg.Node.PullInterval
	}
	if s.pullInterval == 0 {
		s.pullInterval = 60
	}

	if bootstrap.Push != nil {
		s.wsClient = bootstrap.Push
	}
	if bootstrap.Mailbox != nil {
		s.mailbox = bootstrap.Mailbox
	}
	if bootstrap.Config == nil {
		if bootstrap.Push != nil {
			s.mailbox.MarkReady()
			// In machine mode a shared WS client may be available before the first
			// per-node snapshot arrives. In that case we wait for subsequent WS/REST
			// updates instead of failing startup.
			return nil
		}
		return fmt.Errorf("initial config is nil")
	}
	s.updateUserState(bootstrap.Users)
	s.restUserHash = s.lastUserHash
	// Pushes queued around the REST snapshot can only narrow it, including
	// those received while the kernel starts.
	s.mailbox.MarkReady()
	queued := s.drainBootstrap()
	if queued.HasUsers {
		s.updateUserState(queued.Users)
		queued.HasUsers = false
	}
	if err := s.applyNodeConfig(ctx, bootstrap.Config); err != nil {
		if !errors.Is(err, errCertificateUnavailable) {
			return err
		}
		s.pendingConfig = bootstrap.Config
		nlog.Core().Warn("waiting for a usable certificate before starting the kernel", "error", err)
	}
	s.syncPass(ctx, syncInput{batch: &queued})
	late := s.drainBootstrap()
	s.syncPass(ctx, syncInput{batch: &late})
	return nil
}

// startWSClient starts the push client goroutine if a client is configured.
func (s *Service) startWSClient(ctx context.Context) {
	if s.wsClient == nil {
		return
	}
	wsCtx, wsCancel := context.WithCancel(ctx)
	s.wsCancel = wsCancel
	go s.wsClient.Run(wsCtx)
}

func (s *Service) wsMetrics() map[string]interface{} {
	status := monitor.Collect()
	m := s.buildMetrics(status)
	s.metricsMu.RLock()
	k := s.kernel
	s.metricsMu.RUnlock()
	m["kernel_status"] = k.IsRunning()
	return m
}

// wsDiscovery periodically checks WS availability:
//
//  1. REST-only mode (wsClient == nil): Re-handshake to check if panel now has
//     WS enabled. If so, create and start a WS client. This handles the case
//     where WS was not enabled at startup but enabled later.
//
//  2. WS disconnected for >10 min: Re-handshake to check if WS config changed.
//     If WS is now disabled, stop the WS client and switch to REST-only.
//     If WS config changed (different URL/channel), restart with new config.
func (s *Service) wsDiscovery(ctx context.Context) {
	if !s.source.SupportsDiscovery() {
		return
	}

	needsCheck := false
	if s.wsClient == nil {
		needsCheck = true
		nlog.Core().Debug("push discovery: no push client, checking if control plane enabled push")
	} else if !s.wsDisconnectAt.IsZero() && time.Since(s.wsDisconnectAt) > 10*time.Minute {
		needsCheck = true
		nlog.Core().Debug("push discovery: push disconnected for >10min, re-checking")
	}
	if !needsCheck {
		return
	}

	pushClient, err := s.source.Discover(ctx, s.wsMetrics)
	if err != nil {
		nlog.Core().Debug("push discovery failed", "error", err)
		return
	}
	if s.source.SupportsPolling() {
		s.pullViaAPIAsync(ctx)
	}

	if pushClient != nil {
		if s.wsClient == nil {
			nlog.Core().Info("push discovery: control plane enabled push, creating client")
		} else {
			nlog.Core().Info("push discovery: push disconnected for >10min, replacing client")
			if s.wsCancel != nil {
				s.wsCancel()
			}
			s.wsCancel = nil
		}
		s.metricsMu.Lock()
		s.wsClient = pushClient
		s.wsDisconnectAt = time.Time{}
		s.metricsMu.Unlock()
		// wsDisconnectAt restarts with this client's first report.
		s.mailbox.ForgetStatus()
		s.startWSClient(ctx)
	} else if s.wsClient != nil {
		nlog.Core().Info("push discovery: control plane disabled push, switching to polling")
		if s.wsCancel != nil {
			s.wsCancel()
		}
		s.metricsMu.Lock()
		s.wsClient = nil
		s.wsDisconnectAt = time.Time{}
		s.metricsMu.Unlock()
		s.wsCancel = nil
	}
}

// pullViaAPIAsync fetches config/users from the panel API in a background
// goroutine and sends the result to pullResults for the main goroutine to apply.
func (s *Service) pullViaAPIAsync(ctx context.Context) {
	if !s.source.SupportsPolling() {
		return
	}
	if !s.pullActive.CompareAndSwap(false, true) {
		nlog.Core().Debug("pull already in progress, skipping")
		return
	}
	if s.pullBackoff.shouldSkip() {
		nlog.Core().Debug("skipping pull due to backoff")
		s.pullActive.Store(false)
		return
	}
	if s.userRefetch || s.wsResyncPending.Load() || s.lastUserHash != s.restUserHash {
		// A 304 confirms only the REST snapshot. Pushes can change what we
		// serve without changing that snapshot or requiring an earlier poll.
		if refetcher, ok := s.source.(controlplane.UserRefetcher); ok {
			refetcher.ForgetUserETag()
		}
	}

	currentConfigHash := s.lastConfigHash
	if s.pendingConfig != nil {
		// Do not discard a panel rollback to the still-active config: it
		// supersedes the pending snapshot just like any other new response.
		currentConfigHash = ""
	}
	currentWSConfigRevision := s.wsConfigRevision
	currentWSDeviceRevision := s.wsDeviceRevision
	currentDeviceFetchRevision := s.restDeviceFetchRevision.Add(1)
	s.pollTouched = pollUserChanges{}

	// The loop releases pullActive when it handles the result, so pushes it
	// applied meanwhile are compared against this poll only.
	go func() {
		snapshot, err := s.source.Poll(ctx)
		if err != nil {
			nlog.Core().Error("poll control plane failed", "error", err)
			if snapshot.Users == nil {
				s.pullBackoff.onFailure()
			}
		} else {
			s.pullBackoff.onSuccess()
		}

		result := pullResult{
			wsDeviceRevision:    currentWSDeviceRevision,
			deviceFetchRevision: currentDeviceFetchRevision,
			devices:             snapshot.Devices,
			wsConfigRevision:    currentWSConfigRevision,
			currentConfig:       snapshot.CurrentConfig,
			currentConfigErr:    snapshot.CurrentConfigErr,
			partialPoll:         err != nil,
		}
		if snapshot.Config != nil {
			result.config = snapshot.Config
			result.configHash = computeConfigHash(snapshot.Config)
			if result.configHash == currentConfigHash {
				result.config = nil
			}
		}
		if snapshot.Users != nil {
			result.users = snapshot.Users
			result.userHash = computeUserHash(snapshot.Users)
		}

		select {
		case s.pullResults <- result:
		case <-ctx.Done():
			s.pullActive.Store(false)
		}
	}()
}

// applyPullResult takes queued pushes first. The loop picks between a ready
// push and a ready poll result at random, and what the result may grant
// depends on the pushes and disconnects that arrived while it was read.
func (s *Service) applyPullResult(ctx context.Context, result pullResult) {
	s.drainMailbox(ctx)
	s.syncPass(ctx, syncInput{result: &result})
}

// handlePullTick polls the panel when the WebSocket is down. With a healthy
// WebSocket the panel is only reconciled periodically, but local recovery
// must not wait that long: a stopped kernel restarts with the state the node
// already has, and a node with unconfirmed state re-reads the panel now.
func (s *Service) handlePullTick(ctx context.Context) {
	s.syncPass(ctx, syncInput{tick: true})
	if s.userRefetch || s.wsResyncPending.Load() || s.wsClient == nil || !s.wsClient.IsConnected() {
		s.pullViaAPIAsync(ctx)
	}
}

func (s *Service) setPolledCandidate(spec *model.NodeSpec) {
	if s.pendingConfig == nil || computeConfigHash(s.pendingConfig) != computeConfigHash(spec) {
		// A result for an earlier ACME target must not apply this candidate
		// before its config and user snapshots are both available.
		s.setCertificateTarget(nil)
	}
	s.pendingConfig = spec
}

// clearWithdrawnCandidate drops a pending config that differs from the
// active one and reports whether nothing is left to apply. A pending re-apply
// of the active config (a certificate renewal that could not be applied yet)
// is not a withdrawn candidate and stays queued.
func (s *Service) clearWithdrawnCandidate() bool {
	if s.pendingConfig == nil {
		return true
	}
	if computeConfigHash(s.pendingConfig) != s.lastConfigHash {
		s.setCertificateTarget(nil)
		s.pendingConfig = nil
		return true
	}
	return false
}

// discardPendingConfig drops a candidate the panel has withdrawn or that no
// longer validates, and keeps the active config running.
func (s *Service) discardPendingConfig(cause error) {
	s.clearWithdrawnCandidate()
	nlog.Core().Error("panel config is invalid for this node; keeping active config", "error", cause)
}

func (s *Service) applyConfigUpdate(ctx context.Context, spec *model.NodeSpec) {
	s.syncPass(ctx, syncInput{config: spec})
}

// ─── User state helpers ─────────────────────────────────────────────────────

func (s *Service) updateUserState(users []model.UserSpec) {
	if users == nil {
		users = []model.UserSpec{}
	}
	s.limiter.UpdateUsers(users)
	s.speedTracker.UpdateBuckets()

	s.metricsMu.Lock()
	s.lastUsers = append([]model.UserSpec(nil), users...)
	s.metricsMu.Unlock()
	s.lastUserHash = computeUserHash(users)
}

func (s *Service) restoreUserState(users []model.UserSpec, hash string) {
	if users == nil {
		users = []model.UserSpec{}
	}
	s.limiter.UpdateUsers(users)
	s.speedTracker.UpdateBuckets()
	s.metricsMu.Lock()
	s.lastUsers = append([]model.UserSpec(nil), users...)
	s.metricsMu.Unlock()
	s.lastUserHash = hash
}

func (s *Service) applyGlobalDevices(devices panel.DevicesResponse) {
	s.devices.UpdateDeviceSnapshot(devices.Users, devices.LocalOnly)
}

// startKernel starts (or restarts) the kernel with the given config/users and
// records the successfully applied state. Returns false on error.
func (s *Service) startKernel(nc *model.NodeSpec, users []model.UserSpec) bool {
	// Same as applyNodeConfig: load custom_config as it is now, validated for
	// the kernel that will run, and hand the snapshot to it for this build.
	customConfig := s.appliedState.CustomConfig
	if s.cfg != nil {
		kcfg := s.cfg.Kernel
		kcfg.Type = s.kernelType
		loaded, err := model.LoadCustomConfigForKernel(kcfg.CustomConfig, kcfg.Type)
		if err != nil {
			nlog.Core().Error("refusing to start kernel", "error", err)
			return false
		}
		kcfg.CustomConfigData = loaded
		if err := model.ValidateNodeSpec(nc, kcfg); err != nil {
			nlog.Core().Error("refusing to start kernel", "error", err)
			return false
		}
		customConfig = loaded
		setKernelCustomConfig(s.kernel, customConfig)
	}
	tls := s.cert.TLSCert()
	if err := s.startOn(s.kernel, nc, users, tls); err != nil {
		setKernelCustomConfig(s.kernel, s.appliedState.CustomConfig)
		if errors.Is(err, errNoActiveUsers) {
			return true
		}
		nlog.Core().Error("failed to start kernel", "error", err)
		return false
	}

	s.appliedState.CustomConfig = customConfig
	s.recordKernelStarted(nc, users, tls)
	return true
}

func (s *Service) recordKernelStarted(nc *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) {
	s.appliedState.Config = nc
	s.appliedState.Users = users
	s.appliedState.TLS = tls
	s.lastConfigHash = computeConfigHash(nc)

	// Initialize node logger on first successful start
	if s.nodeLog == nil {
		s.nodeLog = nlog.ForNode(nc.Protocol, nc.ServerPort)
	}
	s.speedTracker.SetLogCallback(func(msg string) {
		fullMsg := fmt.Sprintf("speedtracker: %s active_limiters=%d", msg, s.speedTracker.LimitedUserCount())
		s.nodeLog.Info(fullMsg)
	})
	s.nodeLog.Info(fmt.Sprintf("started, %d users", len(users)))
}

func (s *Service) trackAndEnforce(ctx context.Context) {
	if !s.kernel.IsRunning() {
		return
	}

	traffic, aliveIPs, connCount, err := s.kernel.GetUserTraffic(ctx)
	if err != nil {
		nlog.Core().Debug("get user traffic failed", "error", err)
		return
	}

	s.tracker.Process(traffic, aliveIPs, connCount)

	// Only log stats if there's actual traffic or connections
	if connCount > 0 || len(traffic) > 0 {
		if s.nodeLog != nil {
			s.nodeLog.Debug(fmt.Sprintf("tracker: %d conns, %d users online", connCount, len(traffic)))
		} else {
			nlog.TrackerStats(connCount, len(traffic))
		}
	}
}

// pushReportAsync sends the report in a background goroutine so the select
// loop is never blocked by slow HTTP. Only one push runs at a time.
func (s *Service) pushReportAsync() {
	if !s.sink.SupportsReporting() {
		return
	}
	if !s.pushActive.CompareAndSwap(false, true) {
		nlog.Core().Debug("push already in progress, skipping")
		return
	}
	if s.pushBackoff.shouldSkip() {
		nlog.Core().Debug("skipping report due to backoff")
		s.pushActive.Store(false)
		return
	}

	traffic := s.tracker.FlushTraffic()
	online := s.tracker.CurrentOnline()
	status := monitor.Collect()
	metrics := s.buildMetrics(status)
	metrics["kernel_status"] = s.kernel.IsRunning()

	go func() {
		defer s.pushActive.Store(false)
		if err := s.sink.Report(controlplane.ReportPayload{Traffic: traffic, Online: online, CPU: status.CPU, Mem: [2]uint64{status.MemTotal, status.MemUsed}, Swap: [2]uint64{status.SwapTotal, status.SwapUsed}, Disk: [2]uint64{status.DiskTotal, status.DiskUsed}, Metrics: metrics}); err != nil {
			nlog.Core().Warn("failed to push report", "error", err)
			if len(traffic) > 0 {
				s.tracker.RestoreTraffic(traffic)
			}
			s.pushBackoff.onFailure()
			return
		}
		s.pushBackoff.onSuccess()
		nlog.ReportPushed(len(traffic), len(online))
	}()
}

// pushAliveReportAsync sends the REST device snapshot on its own bounded
// schedule. It deliberately does not share the normal status-report gate or
// backoff, so a slow/rare push_interval cannot let panel device state expire.
func (s *Service) pushAliveReportAsync(fullSnapshot bool) bool {
	if !s.sink.SupportsReporting() {
		return false
	}
	if !s.devicePushActive.CompareAndSwap(false, true) {
		nlog.Core().Debug("device report already in progress, skipping")
		return false
	}
	if s.deviceBackoff.shouldSkip() {
		nlog.Core().Debug("skipping device report due to backoff")
		s.devicePushActive.Store(false)
		return false
	}

	sequence := s.nextDeviceSequence()
	var aliveIPs map[int][]string
	if s.deviceHandoff != nil {
		live, _ := s.devices.Snapshot()
		if fullSnapshot {
			aliveIPs = tracker.CopyAliveIPs(live)
		} else {
			aliveIPs = s.tracker.FlushDeviceSnapshot(live)
		}
	} else if fullSnapshot {
		aliveIPs = s.tracker.SnapshotAliveIPs()
	} else {
		aliveIPs = s.tracker.FlushAliveIPs()
	}
	if aliveIPs == nil {
		s.devicePushActive.Store(false)
		return false
	}
	go func() {
		defer func() {
			s.devicePushActive.Store(false)
			select {
			case s.deviceReportDone <- struct{}{}:
			default:
			}
		}()
		if err := s.sink.ReportAlive(aliveIPs, sequence, fullSnapshot); err != nil {
			nlog.Core().Warn("failed to push device report", "error", err)
			if fullSnapshot {
				s.restDevicesSeeded.Store(false)
			} else {
				s.tracker.RestoreAliveIPs(aliveIPs)
			}
			s.deviceBackoff.onFailure()
			return
		}
		if fullSnapshot {
			s.tracker.CommitAliveIPsSnapshot(aliveIPs)
		}
		s.deviceBackoff.onSuccess()
		nlog.Core().Debug("REST device snapshot sent", "users", len(aliveIPs))
	}()
	return true
}

func (s *Service) refreshGlobalDevicesAsync(
	ctx context.Context,
	wsDeviceRevision uint64,
	fenceOlder bool,
	force bool,
) {
	deviceSource, ok := s.source.(controlplane.DeviceSnapshotSource)
	if !ok || ctx.Err() != nil {
		return
	}
	now := time.Now()
	if force {
		s.nextDeviceFetchAt.Store(now.Add(globalDeviceRefreshInterval).UnixNano())
	} else {
		nowUnixNano := now.UnixNano()
		for {
			nextFetchAt := s.nextDeviceFetchAt.Load()
			if nextFetchAt > nowUnixNano {
				return
			}
			if s.nextDeviceFetchAt.CompareAndSwap(
				nextFetchAt,
				now.Add(globalDeviceRefreshInterval).UnixNano(),
			) {
				break
			}
		}
	}
	deviceFetchRevision := s.restDeviceFetchRevision.Add(1)
	if fenceOlder {
		for {
			floor := s.deviceFetchFloor.Load()
			if floor >= deviceFetchRevision || s.deviceFetchFloor.CompareAndSwap(floor, deviceFetchRevision) {
				break
			}
		}
	}
	s.deviceFetchMu.Lock()
	if s.deviceFetchActive {
		if s.deviceFetchPending == nil || wsDeviceRevision >= s.pendingDeviceWSRevision {
			s.deviceFetchPending, s.pendingDeviceWSRevision = ctx, wsDeviceRevision
		}
		s.deviceFetchMu.Unlock()
		return
	}
	s.deviceFetchActive = true
	s.deviceFetchMu.Unlock()

	go func() {
		defer func() {
			s.deviceFetchMu.Lock()
			pending, revision := s.deviceFetchPending, s.pendingDeviceWSRevision
			s.deviceFetchActive, s.deviceFetchPending, s.pendingDeviceWSRevision = false, nil, 0
			s.deviceFetchMu.Unlock()
			if pending != nil {
				s.refreshGlobalDevicesAsync(
					pending,
					revision,
					false,
					true,
				)
			}
		}()
		devices, err := deviceSource.FetchDevices(ctx)
		if err != nil {
			s.nextDeviceFetchAt.Store(time.Now().Add(globalDeviceRetryInterval).UnixNano())
			nlog.Core().Warn("failed to refresh global devices", "error", err)
			return
		}
		s.nextDeviceFetchAt.Store(time.Now().Add(globalDeviceRefreshInterval).UnixNano())
		if devices.Users == nil {
			return
		}
		result := deviceSnapshotResult{
			devices:             devices,
			wsDeviceRevision:    wsDeviceRevision,
			deviceFetchRevision: deviceFetchRevision,
		}
		select {
		case s.deviceSnapshotResults <- result:
		case <-ctx.Done():
		}
	}()
}

// shutdownAliveIPsForHTTP returns a sequenced empty full snapshot after a
// successful handshake. This removes the stopped node immediately instead of
// refreshing its devices for another TTL window. It is also required in machine
// mode, where stopping one node does not close the shared WebSocket.
func (s *Service) shutdownAliveIPsForHTTP() map[int][]string {
	if s.retryHandshake != nil {
		return nil
	}
	return map[int][]string{}
}

// pushReportSync is used only during shutdown to ensure final data is sent.
func (s *Service) pushReportSync() {
	// First stop accepting connections and wait for the drain to finish. Both
	// kernels publish final cumulative counters after Stop; otherwise the
	// last tracking interval is never included in the final report.
	s.stopAndCollect(context.Background(), s.kernel)
	// A report already in flight may fail and restore its traffic. Do not
	// flush the final report until that restoration has completed.
	deadline := time.Now().Add(35 * time.Second) // Panel HTTP requests time out at 30s.
	for s.pushActive.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if s.pushActive.Load() {
		nlog.Core().Warn("previous report is still in flight; final traffic may need reconciliation")
	}
	if !s.sink.SupportsReporting() {
		return
	}
	traffic := s.tracker.FlushTraffic()
	aliveIPs := s.shutdownAliveIPsForHTTP()
	online := s.tracker.CurrentOnline()
	status := monitor.Collect()
	metrics := s.buildMetrics(status)
	metrics["kernel_status"] = s.kernel.IsRunning()

	if err := s.sink.Report(controlplane.ReportPayload{Traffic: traffic, Online: online, CPU: status.CPU, Mem: [2]uint64{status.MemTotal, status.MemUsed}, Swap: [2]uint64{status.SwapTotal, status.SwapUsed}, Disk: [2]uint64{status.DiskTotal, status.DiskUsed}, Metrics: metrics}); err != nil {
		nlog.Core().Warn("failed to push final report", "error", err)
	}
	if aliveIPs != nil {
		if err := s.sink.ReportAlive(aliveIPs, s.nextDeviceSequence(), true); err != nil {
			nlog.Core().Warn("failed to push final device report", "error", err)
		}
	}
}

// buildMetrics aggregates node-level metrics to be reported to the panel.
// This includes active connections, per-core CPU, GC stats, API call stats,
// WebSocket status, and limiter hit counts.
func (s *Service) buildMetrics(status monitor.Status) map[string]interface{} {
	s.metricsMu.RLock()
	lastUsers := s.lastUsers
	wsClient := s.wsClient
	s.metricsMu.RUnlock()

	m := make(map[string]interface{})
	online := s.tracker.CurrentOnline()

	m["version"] = Version
	m["uptime"] = status.Uptime
	m["goroutines"] = status.Goroutines

	// Active connections (last measured during tracker.Process()).
	m["active_connections"] = s.tracker.ActiveConnections()
	m["total_connections"] = s.tracker.TotalConnections()
	m["active_users"] = len(online)
	m["total_users"] = len(lastUsers)

	// Speed
	m["inbound_speed"] = s.tracker.InboundSpeed()
	m["outbound_speed"] = s.tracker.OutboundSpeed()

	// Per-core CPU usage (if available).
	if len(status.CPUPerCore) > 0 {
		m["cpu_per_core"] = status.CPUPerCore
	}

	m["load"] = map[string]interface{}{
		"load1":  status.Load1,
		"load5":  status.Load5,
		"load15": status.Load15,
	}

	// Speed Limiter metrics
	m["speed_limiter"] = map[string]interface{}{
		"has_limits":    s.speedTracker.HasLimits(),
		"limited_users": s.speedTracker.LimitedUserCount(),
	}

	// GC metrics.
	m["gc"] = map[string]interface{}{
		"num_gc":        status.NumGC,
		"last_pause_ms": status.LastPauseMS,
	}

	// API metrics.
	api := s.source.Metrics()
	m["api"] = map[string]interface{}{
		"success": api.Success,
		"failure": api.Failure,
	}

	// WebSocket status.
	wsEnabled := wsClient != nil
	wsConnected := wsEnabled && wsClient.IsConnected()
	m["ws"] = map[string]interface{}{
		"enabled":   wsEnabled,
		"connected": wsConnected,
	}

	// Limiter metrics.
	lm := s.limiter.SnapshotMetrics()
	m["limits"] = map[string]interface{}{
		"device_limit_events": lm.DeviceLimitEvents,
		"speed_limited_users": s.speedTracker.LimitedUserCount(),
	}

	return m
}

// computeConfigHash returns a deterministic hash of the node config.
// It uses JSON marshaling to ensure all fields are captured, ensuring that
// any configuration change correctly triggers a kernel reload.
func computeConfigHash(cfg *model.NodeSpec) string {
	if cfg == nil {
		return ""
	}
	h := sha256.New()
	// We marshal the entire config to be safe. Node config updates are low-frequency,
	// so the robustness of capturing all fields outweighs the micro-performance of manual hashing.
	data, _ := json.Marshal(cfg)
	h.Write(data)
	return fmt.Sprintf("%x", h.Sum(nil))
}

// computeUserHash returns a deterministic hash of the user list for change detection.
// Uses direct byte encoding instead of binary.Write to avoid reflection overhead.
func computeUserHash(users []model.UserSpec) string {
	sorted := make([]model.UserSpec, len(users))
	copy(sorted, users)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })

	h := sha256.New()
	var buf [8]byte
	for _, u := range sorted {
		binary.LittleEndian.PutUint64(buf[:], uint64(u.ID))
		h.Write(buf[:])
		io.WriteString(h, u.UUID)
		binary.LittleEndian.PutUint64(buf[:], uint64(u.SpeedLimit))
		h.Write(buf[:])
		binary.LittleEndian.PutUint64(buf[:], uint64(u.DeviceLimit))
		h.Write(buf[:])
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// ─── Device management ──────────────────────────────────────────────────

// sendDeviceBatch reports local device snapshot to panel via WS.
func (s *Service) sendDeviceBatch() {
	if s.wsClient == nil || !s.wsClient.IsConnected() {
		return
	}

	// Full snapshot every tick. The panel diffs and refreshes the 300s TTL;
	// a lost report is superseded by the next tick.
	sequence := s.nextDeviceSequence()
	var devices map[int][]string
	if s.deviceHandoff != nil {
		live, _ := s.devices.Snapshot()
		devices = tracker.CopyAliveIPs(live)
	} else {
		devices = s.tracker.SnapshotAliveIPs()
	}
	if !s.sink.ReportDevices(s.wsClient, devices, sequence) {
		nlog.Core().Warn("device snapshot not sent, next tick resends", "users", len(devices))
		return
	}
	nlog.Core().Debug("device snapshot sent", "users", len(devices))
}

// reportDevices periodically reports the device snapshot over WS when it is
// connected, otherwise through the REST report endpoint on the same bounded
// device_report_interval schedule.
func (s *Service) reportDevices(ctx context.Context) {
	// A node awaiting its first handshake is indistinguishable from a legacy
	// node to the panel. Publishing new IPs before then could trigger a ban.
	if s.retryHandshake != nil || !s.sink.SupportsReporting() {
		return
	}
	if s.sink.SupportsDeviceReports() && s.wsClient != nil && s.wsClient.IsConnected() {
		s.restDevicesSeeded.Store(false)
		if s.devicePushActive.Load() {
			s.deviceWSResyncPending.Store(true)
			nlog.Core().Debug("deferring WS device snapshot until REST report completes")
			return
		}
		s.deviceWSResyncPending.Store(false)
		s.sendDeviceBatch()
		return
	}

	if s.restDevicesSeeded.CompareAndSwap(false, true) {
		if !s.pushAliveReportAsync(true) {
			// An in-flight report or backoff did not queue this full snapshot.
			// Keep it pending for the next tick instead of sending only deltas.
			s.restDevicesSeeded.Store(false)
			if !s.devicePushActive.Load() {
				s.refreshGlobalDevicesAsync(ctx, s.wsDeviceRevision, false, false)
			}
		}
		return
	}
	if !s.pushAliveReportAsync(false) && !s.devicePushActive.Load() {
		s.refreshGlobalDevicesAsync(ctx, s.wsDeviceRevision, false, false)
	}
}

// ─── Runtime validation ─────────────────────────────────────────────────

func validateNodeRuntime(cfg *config.Config, kcfgSupported []string, spec *model.NodeSpec, tls kernel.TLSCert) error {
	if spec == nil {
		return fmt.Errorf("node spec is nil")
	}
	if !containsString(kcfgSupported, spec.Protocol) {
		return fmt.Errorf("protocol %q is not supported by kernel %q", spec.Protocol, cfg.Kernel.Type)
	}
	if err := validateTLSRequirements(spec, tls, cfgKernelType(cfg)); err != nil {
		return err
	}
	if requiresTLSCertificate(spec) {
		if err := validateRuntimeCertConfig(spec); err != nil {
			return fmt.Errorf("%w: %v", errCertificateUnavailable, err)
		}
	}
	return nil
}

func validateTLSRequirements(spec *model.NodeSpec, tls kernel.TLSCert, kernelType string) error {
	if requiresTLSCertificate(spec) && !hasUsableTLSConfig(spec, tls) {
		return fmt.Errorf("protocol %q requires TLS certificate files: %w", spec.Protocol, errCertificateUnavailable)
	}
	if spec.TLS == 2 {
		if err := validateRealityRequirements(spec, kernelType); err != nil {
			return err
		}
	}
	return nil
}

func requiresTLSCertificate(spec *model.NodeSpec) bool {
	if spec.TLS == 1 {
		return true
	}
	switch spec.Protocol {
	case "hysteria", "hysteria2", "tuic", "anytls":
		return true
	case "trojan":
		return spec.TLS != 2
	default:
		return false
	}
}

func hasUsableTLSConfig(spec *model.NodeSpec, tls kernel.TLSCert) bool {
	if tls.HasCert() {
		return true
	}
	if spec == nil || spec.CertConfig == nil {
		return false
	}
	mode := strings.ToLower(strings.TrimSpace(spec.CertConfig.CertMode))
	switch mode {
	case "self":
		return true
	case "content":
		return strings.TrimSpace(spec.CertConfig.CertContent) != "" && strings.TrimSpace(spec.CertConfig.KeyContent) != ""
	case "file":
		return strings.TrimSpace(spec.CertConfig.CertFile) != "" && strings.TrimSpace(spec.CertConfig.KeyFile) != ""
	case "http":
		return strings.TrimSpace(spec.CertConfig.Domain) != ""
	case "dns":
		return strings.TrimSpace(spec.CertConfig.Domain) != "" && strings.TrimSpace(spec.CertConfig.DNSProvider) != ""
	default:
		return false
	}
}

func validateRuntimeCertConfig(spec *model.NodeSpec) error {
	if spec == nil || spec.CertConfig == nil {
		return nil
	}
	mode := strings.ToLower(strings.TrimSpace(spec.CertConfig.CertMode))
	if mode != "dns" {
		return nil
	}
	provider := strings.TrimSpace(spec.CertConfig.DNSProvider)
	if provider == "" {
		return fmt.Errorf("dns cert mode requires cert_config.dns_provider")
	}
	if _, ok := dnsproviders.Get(provider); !ok {
		return fmt.Errorf("unsupported cert_config.dns_provider %q (supported: %s)", provider, strings.Join(dnsproviders.CanonicalNames(), ", "))
	}
	return nil
}

func validateRealityRequirements(spec *model.NodeSpec, kernelType string) error {
	if spec.TLSSettings == nil {
		return fmt.Errorf("reality tls requires tls_settings")
	}
	privateKey := strings.TrimSpace(stringValue(spec.TLSSettings["private_key"]))
	serverName := strings.TrimSpace(stringValue(spec.TLSSettings["server_name"]))
	dest := strings.TrimSpace(stringValue(spec.TLSSettings["dest"]))
	if privateKey == "" {
		return fmt.Errorf("reality tls requires tls_settings.private_key")
	}
	if serverName == "" && dest == "" {
		return fmt.Errorf("reality tls requires tls_settings.server_name or tls_settings.dest")
	}
	// Only Xray routes a comma-separated list; sing-box would start and then
	// fail every handshake dialing the whole list as one host name.
	if kernelType != "xray" && strings.Contains(serverName, ",") {
		return fmt.Errorf("reality tls_settings.server_name with multiple names requires the xray kernel")
	}
	return nil
}

func cfgKernelType(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(cfg.Kernel.Type))
}

func containsString(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

func stringValue(v any) string {
	switch value := v.(type) {
	case string:
		return value
	default:
		return ""
	}
}
