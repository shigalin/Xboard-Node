package xray

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
	xrayCore "github.com/xtls/xray-core/core"
	featurebandwidth "github.com/xtls/xray-core/features/bandwidth"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf/serial"
	xrayProxy "github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	ss2022 "github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vmess"
	"golang.org/x/time/rate"

	_ "github.com/xtls/xray-core/main/distro/all"
	hysteriaAccount "github.com/xtls/xray-core/proxy/hysteria/account"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/kernel/geodata"
	"github.com/cedar2025/xboard-node/internal/limiter"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
)

const (
	// drainTimeout is how long Stop waits for in-flight connections to finish
	// before hard-killing the instance. Skipped during hot-reload for speed.
	drainTimeout = 5 * time.Second
	// startTimeout caps how long instance.Start() may block.
	startTimeout = 30 * time.Second
)

// Xray implements kernel.Kernel by embedding xray-core as a Go library.
//
// Lifecycle:  Start  →  running  →  Stop / Reload
//
// Lock discipline:
//   - mu is held only for brief field swaps (microseconds).
//   - instance.Start() and instance.Close() run OUTSIDE the lock.
//   - running (atomic) gates fast-path checks in IsRunning / GetConnections.
type Xray struct {
	cfg config.KernelConfig

	// mu protects instance, limitDispatcher, users, protocol, inboundTag,
	// lastKernelHash, cumTraffic and draining. Never held during slow I/O.
	//
	// cumTraffic stays monotonic across restarts: the tracker bills the
	// difference to its previous value, so a reset would under-bill any user
	// whose new total passes the old one.
	mu              sync.Mutex
	instance        *xrayCore.Instance
	limitDispatcher *LimitDispatcher
	users           []model.UserSpec
	nodeConfig      *model.NodeSpec
	tls             kernel.TLSCert
	protocol        string
	inboundTag      string
	lastKernelHash  string
	metricsListen   string
	cumTraffic      map[int][2]int64
	// draining keeps replaced instances reachable until their connections
	// close and their final counters have been collected.
	draining        map[*xrayCore.Instance]*drainingInstance
	speedLimitFunc  func(string) *rate.Limiter
	deviceLimitFunc func(string) (int, bool)
	userManagerFunc func() (xrayProxy.UserManager, error) // test seam for core removal failures

	// devices is the admission state shared by every dispatcher this kernel
	// creates. Global snapshots and bans live here, so they need no replay
	// into a new instance, and draining connections keep their IP slots.
	devices *limiter.DeviceManager

	// running is set after a successful Start and cleared before shutdown.
	// Atomic so IsRunning / GetConnections never block.
	running atomic.Bool
}

type drainingInstance struct {
	done     chan struct{}
	stop     chan struct{}
	stopOnce sync.Once
}

func newDrainingInstance() *drainingInstance {
	return &drainingInstance{done: make(chan struct{}), stop: make(chan struct{})}
}

func New(cfg config.KernelConfig) *Xray {
	return NewWithDeviceManager(cfg, limiter.NewDeviceManager(time.Duration(cfg.DeviceLimitCooldown)*time.Second))
}

// NewWithDeviceManager preserves node admission state when switching kernels.
func NewWithDeviceManager(cfg config.KernelConfig, devices *limiter.DeviceManager) *Xray {
	return &Xray{
		cfg:        cfg,
		cumTraffic: make(map[int][2]int64),
		draining:   make(map[*xrayCore.Instance]*drainingInstance),
		devices:    devices,
	}
}

func (x *Xray) Name() string { return "xray" }

func (x *Xray) Capabilities() kernel.Capabilities {
	return kernel.Capabilities{
		PerUserSpeedLimit:    true,
		DeviceLimit:          true,
		BuiltInTrafficStats:  true,
		AliveIPTracking:      true,
		ForceCloseConnection: false, // lease IDs are not exposed to callers
		ForceCloseUser:       true,
	}
}

func (x *Xray) Protocols() []string {
	return []string{
		"vmess", "vless", "trojan", "shadowsocks",
		"hysteria",
	}
}

// ─── Lifecycle ──────────────────────────────────────────────────────────────

// Start builds a new xray-core instance and atomically replaces the old
// one. The method is organised in five non-overlapping phases so that the
// kernel mutex is never held during slow operations (Start / Close).
// Crucially, the old instance stays alive until the new one is confirmed
// running — if StartNew fails, the old instance is untouched.
//
//	Phase 1 – Build:      generate config and start optional SNI router (no lock)
//	Phase 2 – Create:     xrayCore.New + capture LD (brief global lock)
//	Phase 3 – StartNew:   instance.Start            (no lock, potentially slow)
//	Phase 4 – Swap:       store new, extract old     (brief kernel lock)
//	Phase 5 – RecycleOld: close old in background    (non-blocking)
func (x *Xray) Start(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	// ── Phase 1: Build config and prepare optional SNI routing ───────────
	x.ensureGeoData(nodeConfig)
	cfgMap := buildConfig(x.cfg, nodeConfig, users, tls)
	x.mu.Lock()
	var previousRouter *realitySNIRouter
	if x.instance != nil {
		if lease, ok := x.instance.GetFeature((*realitySNIRouterLease)(nil)).(*realitySNIRouterLease); ok {
			previousRouter = lease.realitySNIRouter
		}
	}
	x.mu.Unlock()
	sniRouter, err := prepareRealitySNIRouting(cfgMap, nodeConfig, x.cfg.RealityTargets, previousRouter)
	if err != nil {
		return err
	}
	// Until registered with the main instance, the router is owned here.
	routerRegistered := false
	defer func() {
		if sniRouter != nil && !routerRegistered {
			sniRouter.Close()
		}
	}()
	if sniRouter == nil {
		kernel.LogRealityTarget(nodeConfig, x.cfg.RealityTargets)
	}

	pbConfig, err := parseConfig(cfgMap)
	if err != nil {
		return err
	}
	if err := checkDialerProxies(pbConfig, nodeConfig.CustomOutbounds); err != nil {
		return err
	}

	// ── Phase 2: Create instance (global lock for LD capture) ───────────
	xrayCreationMu.Lock()
	inst, err := xrayCore.New(pbConfig)
	ld := globalLimitDispatcher.Load()
	if err != nil {
		finishXrayLoggerConstruction(nil)
	} else {
		finishXrayLoggerConstruction(inst)
	}
	xrayCreationMu.Unlock()
	if err != nil {
		return fmt.Errorf("create xray: %w", err)
	}
	if sniRouter != nil {
		if err := inst.AddFeature(sniRouter); err != nil {
			closeXrayInstance(inst)
			return fmt.Errorf("attach REALITY SNI router: %w", err)
		}
		routerRegistered = true
	}
	// Configure admission and speed limits before listeners can accept their
	// first connection; a connection dispatched earlier would stay unthrottled.
	x.attachDispatcher(ld)
	if ld != nil {
		ld.directTCP = nodeConfig.DirectTCP()
		ld.listenPort = uint16(nodeConfig.ServerPort)
		ld.proxyHeaders = inboundUsesProxyHeaders(cfgMap)
	}
	x.configureDispatcher(ld, users)
	x.configureBandwidth(inst, users)

	// ── Phase 3: Start new (no lock, potentially slow) ──────────────────
	if err := startWithTimeout(inst, startTimeout); err != nil {
		closeXrayInstance(inst)
		return err
	}

	// ── Phase 4: Swap old → new (brief kernel lock) ─────────────────────
	x.mu.Lock()
	old := x.instance
	oldLD := x.limitDispatcher
	if old != nil {
		x.draining[old] = newDrainingInstance()
	}
	x.instance = inst
	x.limitDispatcher = ld
	x.users = users
	x.nodeConfig = nodeConfig
	x.tls = tls
	x.protocol = nodeConfig.Protocol
	x.inboundTag = nodeConfig.Protocol + "-in"
	x.lastKernelHash = kernel.ComputeHash(nodeConfig, users)
	x.metricsListen = metricsListen(x.cfg.CustomConfigData)
	x.running.Store(true)
	x.mu.Unlock()

	// ── Phase 5: Recycle old (background, non-blocking) ─────────────────
	stopAccepting(old)
	x.closeOld(old, oldLD)
	x.devices.UpdateUsers(users)

	x.updateDispatcherLimits(users)
	x.updateBandwidthLimits(users)

	nlog.Core().Info("xray started",
		"users", len(users),
		"protocol", nodeConfig.Protocol,
	)
	return nil
}

func parseConfig(cfgMap M) (*xrayCore.Config, error) {
	data, err := marshalConfig(cfgMap)
	if err != nil {
		return nil, err
	}
	cfg, err := serial.LoadJSONConfig(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("parse xray config: %w", err)
	}
	return cfg, nil
}

// SetCustomConfig replaces the custom config snapshot used by later builds.
// The service calls it after validating the file for this kernel; a kernel
// that is rolled back keeps the snapshot it was running with.
func (x *Xray) SetCustomConfig(data map[string]any) {
	x.mu.Lock()
	x.cfg.CustomConfigData = data
	x.mu.Unlock()
}

// CanReplaceInPlace reports whether the old and new instances can coexist.
// Xray's proxy listeners support overlapping starts, but its metrics listener
// binds a normal TCP socket and cannot be opened twice.
func (x *Xray) CanReplaceInPlace(spec *model.NodeSpec) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.instance == nil {
		return true
	}
	port := func(address string) string {
		if address == "" {
			return ""
		}
		_, number, err := net.SplitHostPort(address)
		if err != nil {
			return address // Invalid addresses will fail CheckConfig; do not assume sharing is safe.
		}
		return number
	}
	oldMetrics, newMetrics := port(x.metricsListen), port(metricsListen(x.cfg.CustomConfigData))
	if oldMetrics != "" && (oldMetrics == newMetrics || oldMetrics == strconv.Itoa(spec.ServerPort)) {
		return false
	}
	if newMetrics != "" && x.nodeConfig != nil && newMetrics == strconv.Itoa(x.nodeConfig.ServerPort) {
		return false
	}
	return true
}

func metricsListen(custom map[string]any) string {
	for key, value := range custom {
		if !strings.EqualFold(key, "metrics") {
			continue
		}
		fields, ok := value.(map[string]any)
		if !ok {
			return ""
		}
		for field, address := range fields {
			if strings.EqualFold(field, "listen") {
				listen, _ := address.(string)
				return listen
			}
		}
	}
	return ""
}

// CheckConfig checks generated configuration without binding the proxy listener.
func (x *Xray) CheckConfig(spec *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	x.ensureGeoData(spec)
	cfg := buildConfig(x.cfg, spec, users, tls)
	reality, names, targets, err := resolveRealitySNIRouting(cfg, spec, x.cfg.RealityTargets)
	if err != nil {
		return err
	}
	if reality != nil {
		reality["dest"] = targets[names[0]]
		reality["serverNames"] = names
	}
	pbConfig, err := parseConfig(cfg)
	if err != nil {
		return err
	}
	return checkDialerProxies(pbConfig, spec.CustomOutbounds)
}

// Reload updates dispatcher limits and handles configuration changes.
// Since Xray does not support granular inbound reconstruction without an
// instance restart for most transport/TLS settings, it triggers a full restart
// if any kernel-affecting fields (hash mismatch) have changed.
func (x *Xray) Reload(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	x.updateDispatcherLimits(users)
	x.updateBandwidthLimits(users)

	newHash := kernel.ComputeHash(nodeConfig, users)

	x.mu.Lock()
	same := x.lastKernelHash == newHash && tlsEqual(x.tls, tls)
	if same {
		x.users = users
		x.mu.Unlock()
		x.devices.UpdateUsers(users)
		nlog.Core().Debug("xray: limits updated, kernel configuration unchanged")
		return nil
	}
	x.mu.Unlock()

	nlog.Core().Info("xray: configuration changed, performing full restart")
	return x.Start(nodeConfig, users, tls)
}

// Stop gracefully shuts down the kernel, draining active connections first.
func (x *Xray) Stop() {
	x.running.Store(false)

	x.mu.Lock()
	inst := x.instance
	ld := x.limitDispatcher
	if inst != nil {
		x.draining[inst] = newDrainingInstance()
	}
	x.instance = nil
	x.limitDispatcher = nil
	pending := make([]*drainingInstance, 0, len(x.draining))
	for _, state := range x.draining {
		pending = append(pending, state)
	}
	x.mu.Unlock()

	stopAccepting(inst)
	x.closeOld(inst, ld)
	// Stop covers both the current instance and any earlier hot reloads.
	// Share one grace period, then wait for hard close and final accounting.
	timer := time.NewTimer(drainTimeout)
	defer timer.Stop()
drain:
	for _, state := range pending {
		select {
		case <-state.done:
		case <-timer.C:
			break drain
		}
	}
	for _, state := range pending {
		state.stopOnce.Do(func() { close(state.stop) })
	}
	for _, state := range pending {
		<-state.done
	}
}

func (x *Xray) IsRunning() bool { return x.running.Load() }

func tlsEqual(a, b kernel.TLSCert) bool {
	return bytes.Equal(a.CertPEM, b.CertPEM) && bytes.Equal(a.KeyPEM, b.KeyPEM)
}

// ─── Observability ──────────────────────────────────────────────────────────

// GetUserTraffic returns per-user cumulative traffic from xray's built-in
// stats pipeline and connection state from the admission dispatcher when
// available. Admission tracks session lifetimes; byte accounting continues to
// use xray-core's built-in counters.
func (x *Xray) GetUserTraffic(_ context.Context) (traffic map[int][2]int64, aliveIPs map[int]map[string]bool, connCount int, err error) {
	x.mu.Lock()
	ld := x.limitDispatcher
	traffic, err = x.aggregateStats()
	x.mu.Unlock()
	if err != nil {
		return nil, nil, 0, err
	}

	if ld != nil {
		aliveIPs, connCount = ld.GetConnectionState()
	}
	return traffic, aliveIPs, connCount, nil
}

func (x *Xray) CloseConnection(_ context.Context, id string) error {
	x.mu.Lock()
	ld := x.limitDispatcher
	x.mu.Unlock()
	if ld != nil {
		ld.devices.CloseByID(id)
	}
	return nil
}

func (x *Xray) CloseUserConnections(_ context.Context, uuid string) error {
	x.mu.Lock()
	ld := x.limitDispatcher
	x.mu.Unlock()
	if ld != nil {
		ld.mu.RLock()
		uid := ld.emailToUID[uuid]
		ld.mu.RUnlock()
		if uid != 0 {
			ld.devices.CloseUser(uid)
		}
	}
	return nil
}

// SetSpeedLimitFunc wires xray's patched bandwidth feature to the shared
// per-user limiter callback used by the service layer. Unlike the old no-op
// behavior, xray now consumes this callback to support dynamic speed updates.
func (x *Xray) SetSpeedLimitFunc(fn func(string) *rate.Limiter) {
	x.mu.Lock()
	x.speedLimitFunc = fn
	x.mu.Unlock()
	x.updateBandwidthLimits(nil)
}

func (x *Xray) SetDeviceLimitFunc(fn func(string) (int, bool)) {
	x.mu.Lock()
	x.deviceLimitFunc = fn
	users := append([]model.UserSpec(nil), x.users...)
	x.mu.Unlock()
	x.updateDispatcherLimits(users)
}

func (x *Xray) UpdateGlobalDevices(users map[int][]string) {
	x.devices.UpdateGlobalDevices(users)
}

func (x *Xray) ClearGlobalDevices() { x.devices.ClearGlobalDevices() }

// ─── User management (non-disruptive where possible) ────────────────────────

// AddUsers adds new users to the running kernel via xray's UserManager API.
// For protocols that support UserManager (vmess, vless, trojan, shadowsocks),
// this is truly hitless — no restart, no connection disruption.
// For unsupported protocols (socks, http), falls back to full restart.
//
// Delta "add" events also carry property updates (speed/device limits) for
// existing users, so this method always merges properties and refreshes the
// dispatcher limits — even when no brand-new users need to be added.
func (x *Xray) AddUsers(users []model.UserSpec) (int, error) {
	x.mu.Lock()
	if x.instance == nil {
		x.mu.Unlock()
		return 0, fmt.Errorf("not running")
	}

	// Merge: overwrite existing users' properties, collect truly new ones.
	userMap := make(map[int]model.UserSpec, len(x.users))
	for _, u := range x.users {
		userMap[u.ID] = u
	}
	var toAdd []model.UserSpec
	rekey := false
	for _, u := range users {
		if old, exists := userMap[u.ID]; !exists {
			toAdd = append(toAdd, u)
		} else if old.UUID != u.UUID {
			rekey = true
		}
		userMap[u.ID] = u // always overwrite properties
	}
	merged := make([]model.UserSpec, 0, len(userMap))
	for _, u := range userMap {
		merged = append(merged, u)
	}
	if rekey {
		x.mu.Unlock()
		added, _, err := x.UpdateUsers(merged)
		return added, err
	}

	if len(toAdd) == 0 {
		// No new kernel users, but properties (limits) may have changed.
		x.users = merged
		x.mu.Unlock()
		x.updateDispatcherLimits(merged)
		x.updateBandwidthLimits(merged)
		x.devices.UpdateUsers(merged)
		return 0, nil
	}

	um, err := x.getUserManager()
	if err != nil {
		// Protocol doesn't support UserManager → full restart
		nc, t := x.nodeConfig, x.tls
		x.mu.Unlock()
		nlog.Core().Debug("xray: AddUsers fallback to restart", "reason", err)
		if err := x.Start(nc, merged, t); err != nil {
			return 0, err
		}
		return len(toAdd), nil
	}

	proto := x.protocol
	nc := x.nodeConfig
	x.mu.Unlock()

	// Build all accounts before changing the authenticator, and undo earlier
	// additions if the core rejects a later user. Keep admission/bookkeeping
	// unchanged on failure so the service can reconcile with UpdateUsers.
	if err := applyUserChanges(um, proto, nc, toAdd, nil); err != nil {
		return 0, fmt.Errorf("add users: %w", err)
	}

	// Update bookkeeping with full merged list (new users + updated properties).
	x.mu.Lock()
	x.users = merged
	x.mu.Unlock()
	x.updateDispatcherLimits(merged)
	x.updateBandwidthLimits(merged)
	x.devices.UpdateUsers(merged)

	nlog.Core().Info("xray: users added via UserManager", "added", len(toAdd), "total", len(merged))
	return len(toAdd), nil
}

// RemoveUsers removes users from the running kernel via xray's UserManager API.
// Truly hitless for supported protocols — remaining connections unaffected.
func (x *Xray) RemoveUsers(users []model.UserSpec) (int, error) {
	x.mu.Lock()
	if x.instance == nil {
		x.mu.Unlock()
		return 0, fmt.Errorf("not running")
	}
	removeSet := make(map[int]struct{}, len(users))
	for _, u := range users {
		removeSet[u.ID] = struct{}{}
	}
	var kept, toRemove []model.UserSpec
	for _, u := range x.users {
		if _, rm := removeSet[u.ID]; rm {
			toRemove = append(toRemove, u)
		} else {
			kept = append(kept, u)
		}
	}
	removed := len(toRemove)
	if removed == 0 {
		x.mu.Unlock()
		return 0, nil
	}

	if len(kept) == 0 {
		x.mu.Unlock()
		x.devices.UpdateUsers(nil)
		x.updateDispatcherLimits(nil)
		x.Stop()
		x.mu.Lock()
		x.users = nil
		x.mu.Unlock()
		return removed, nil
	}

	um, err := x.getUserManager()
	if err != nil {
		nc, t := x.nodeConfig, x.tls
		x.mu.Unlock()
		nlog.Core().Debug("xray: RemoveUsers fallback to restart", "reason", err)
		if err := x.Start(nc, kept, t); err != nil {
			return 0, err
		}
		return removed, nil
	}
	x.mu.Unlock()

	actualRemoved := 0
	for _, u := range toRemove {
		if um.GetUser(context.Background(), userEmail(u.ID)) != nil {
			actualRemoved++
		}
	}
	// Roll back any earlier removals on failure so the full-update fallback
	// can diff against the unchanged authenticator and bookkeeping.
	if err := applyUserChanges(um, x.protocol, x.nodeConfig, nil, toRemove); err != nil {
		return 0, fmt.Errorf("remove users: %w", err)
	}

	x.mu.Lock()
	x.users = kept
	x.mu.Unlock()
	x.updateDispatcherLimits(kept)
	x.updateBandwidthLimits(kept)
	x.dropBandwidthLimits(toRemove, kept)
	x.devices.UpdateUsers(kept)

	nlog.Core().Info("xray: users removed via UserManager", "removed", actualRemoved, "total", len(kept))
	return actualRemoved, nil
}

// UpdateUsers replaces the entire user set. If only speed/device limits
// changed, updates the dispatcher without restarting. Otherwise uses
// UserManager for hitless add/remove where supported.
func (x *Xray) UpdateUsers(users []model.UserSpec) (added, removed int, err error) {
	x.mu.Lock()
	if x.instance == nil {
		x.mu.Unlock()
		return 0, 0, fmt.Errorf("not running")
	}
	toAdd, toRemove := kernel.UserDiff(x.users, users)
	replacements := make(map[int]string, len(toAdd))
	for _, next := range toAdd {
		replacements[next.ID] = next.UUID
	}
	for _, old := range x.users {
		if next, ok := replacements[old.ID]; ok && old.UUID != next {
			toRemove = append(toRemove, old)
		}
	}
	added, removed = len(toAdd), len(toRemove)

	if added == 0 && removed == 0 {
		// Only limits changed — update dispatcher without restart.
		x.users = users
		x.mu.Unlock()
		x.updateDispatcherLimits(users)
		x.updateBandwidthLimits(users)
		x.devices.UpdateUsers(users)
		nlog.Core().Info("xray: limits updated, kernel unchanged")
		return 0, 0, nil
	}

	um, umErr := x.getUserManager()
	if umErr != nil {
		// Protocol doesn't support UserManager → full restart
		nc, t := x.nodeConfig, x.tls
		x.mu.Unlock()
		nlog.Core().Debug("xray: UpdateUsers fallback to restart", "reason", umErr)
		if err = x.Start(nc, users, t); err != nil {
			return 0, 0, err
		}
		return
	}

	proto := x.protocol
	nc := x.nodeConfig
	x.mu.Unlock()

	if err = applyUserChanges(um, proto, nc, toAdd, toRemove); err != nil {
		return 0, 0, err
	}

	x.mu.Lock()
	x.users = users
	x.mu.Unlock()
	x.updateDispatcherLimits(users)
	x.updateBandwidthLimits(users)
	x.dropBandwidthLimits(toRemove, users)
	x.devices.UpdateUsers(users)

	nlog.Core().Info("xray: users updated via UserManager", "added", added, "removed", removed, "total", len(users))
	return
}

var _ kernel.Kernel = (*Xray)(nil)

// ─── Internal helpers ───────────────────────────────────────────────────────

// getUserManager extracts the UserManager from the running xray instance's
// inbound handler. Must be called with x.mu held.
// Returns error for protocols that don't support UserManager (socks, http).
func (x *Xray) getUserManager() (xrayProxy.UserManager, error) {
	if x.userManagerFunc != nil {
		return x.userManagerFunc()
	}
	if x.instance == nil {
		return nil, fmt.Errorf("instance is nil")
	}

	im := x.instance.GetFeature(inbound.ManagerType())
	if im == nil {
		return nil, fmt.Errorf("inbound manager not available")
	}
	inboundMgr, ok := im.(inbound.Manager)
	if !ok {
		return nil, fmt.Errorf("inbound manager type assertion failed")
	}

	handler, err := inboundMgr.GetHandler(context.Background(), x.inboundTag)
	if err != nil {
		return nil, fmt.Errorf("get handler %q: %w", x.inboundTag, err)
	}

	gi, ok := handler.(xrayProxy.GetInbound)
	if !ok {
		return nil, fmt.Errorf("handler does not implement GetInbound")
	}

	um, ok := gi.GetInbound().(xrayProxy.UserManager)
	if !ok {
		return nil, fmt.Errorf("protocol %q does not support UserManager", x.protocol)
	}

	return um, nil
}

// toMemoryUser converts a model.UserSpec into an xray protocol.MemoryUser for the
// given protocol. Each protocol needs a different Account type.
func toMemoryUser(proto string, nc *model.NodeSpec, u model.UserSpec) (*protocol.MemoryUser, error) {
	email := userEmail(u.ID)
	mu := &protocol.MemoryUser{Email: email, Level: 0}

	switch proto {
	case "hysteria":
		account, err := (&hysteriaAccount.Account{Auth: u.UUID}).AsAccount()
		if err != nil {
			return nil, fmt.Errorf("build hysteria account: %w", err)
		}
		mu.Account = account
	case "vmess":
		id, err := uuid.ParseString(u.UUID)
		if err != nil {
			return nil, fmt.Errorf("parse vmess UUID: %w", err)
		}
		mu.Account = &vmess.MemoryAccount{
			ID:       protocol.NewID(id),
			Security: protocol.SecurityType_AUTO,
		}

	case "vless":
		id, err := uuid.ParseString(u.UUID)
		if err != nil {
			return nil, fmt.Errorf("parse vless UUID: %w", err)
		}
		account := &vless.MemoryAccount{
			ID:         protocol.NewID(id),
			Encryption: "none",
		}
		if nc.Flow != "" {
			account.Flow = nc.Flow
		}
		mu.Account = account

	case "trojan":
		mu.Account = &trojan.MemoryAccount{
			Password: u.UUID,
			Key:      trojanHexSha224(u.UUID),
		}

	case "shadowsocks":
		if method, ok := ss2022Methods[nc.Cipher]; ok {
			// 2022-blake3 multi-user mode
			mu.Account = &ss2022.MemoryAccount{Key: ss2022UserKey(u.UUID, method.size)}
		} else {
			// Traditional SS — build via getCipher path
			ct := parseCipherType(nc.Cipher)
			if ct == shadowsocks.CipherType_UNKNOWN {
				return nil, fmt.Errorf("shadowsocks cipher %q is not supported by xray-core", nc.Cipher)
			}
			cipherObj, err := (&shadowsocks.Account{CipherType: ct, Password: u.UUID}).AsAccount()
			if err != nil {
				return nil, fmt.Errorf("build ss account: %w", err)
			}
			mu.Account = cipherObj
		}

	default:
		return nil, fmt.Errorf("protocol %q does not support MemoryUser", proto)
	}

	return mu, nil
}

// parseCipherType maps a cipher name to the xray CipherType enum. It accepts
// the names the Xray config accepts and nothing else: a name the config would
// refuse is UNKNOWN, which callers reject, never a different cipher.
func parseCipherType(cipher string) shadowsocks.CipherType {
	switch model.CanonicalCipher(cipher) {
	case "aes-128-gcm":
		return shadowsocks.CipherType_AES_128_GCM
	case "aes-256-gcm":
		return shadowsocks.CipherType_AES_256_GCM
	case "chacha20-ietf-poly1305":
		return shadowsocks.CipherType_CHACHA20_POLY1305
	case "xchacha20-ietf-poly1305":
		return shadowsocks.CipherType_XCHACHA20_POLY1305
	default:
		return shadowsocks.CipherType_UNKNOWN
	}
}

// trojanHexSha224 computes the SHA-224 hex key used by trojan protocol.
func trojanHexSha224(password string) []byte {
	// Replicates the exact logic from xray-core/proxy/trojan/config.go hexSha224
	h := sha256.New224()
	h.Write([]byte(password))
	buf := make([]byte, 56)
	hexEncode(buf, h.Sum(nil))
	return buf
}

// hexEncode is a minimal hex encoder (avoids importing encoding/hex).
func hexEncode(dst, src []byte) {
	const hextable = "0123456789abcdef"
	for i, v := range src {
		dst[i*2] = hextable[v>>4]
		dst[i*2+1] = hextable[v&0x0f]
	}
}

// ensureGeoData downloads geo databases when routes reference geoip/geosite.
func (x *Xray) ensureGeoData(nc *model.NodeSpec) {
	needIP, needSite := kernel.NeedsGeoIP(nc.Routes), kernel.NeedsGeoSite(nc.Routes)
	if !needIP && !needSite {
		return
	}
	dir := x.cfg.GeoDataDir
	if err := geodata.Ensure(dir, needIP, needSite, "xray"); err != nil {
		nlog.Core().Warn("geo database unavailable", "error", err)
	}
	os.Setenv("XRAY_LOCATION_ASSET", dir)
}

// marshalConfig returns the generated Xray configuration as JSON.
func marshalConfig(cfgMap M) ([]byte, error) {
	data, err := json.MarshalIndent(cfgMap, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal config: %w", err)
	}
	nlog.Core().Debug("xray config generated", "len", len(data))
	return data, nil
}

// startWithTimeout runs instance.Start() with a bounded deadline.
func startWithTimeout(inst *xrayCore.Instance, timeout time.Duration) error {
	done := make(chan error, 1)
	go func() { done <- inst.Start() }()

	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("start xray: %w", err)
		}
		return nil
	case <-time.After(timeout):
		go closeXrayInstance(inst)
		return fmt.Errorf("start xray: timeout after %v", timeout)
	}
}

// stopAccepting makes a replaced instance refuse new connections. Inbounds
// share their port through SO_REUSEPORT, so an open old listener would keep
// taking new connections with stale users and limits while it drains.
// Established stream connections keep running. UDP-based listeners (Hysteria,
// mKCP, XHTTP over HTTP/3, Shadowsocks UDP) carry every flow on one socket, so
// Xray-core closes them and their clients reconnect to the new instance.
func stopAccepting(inst *xrayCore.Instance) {
	if inst == nil {
		return
	}
	im, ok := inst.GetFeature(inbound.ManagerType()).(inbound.Manager)
	if !ok {
		return
	}
	for _, h := range im.ListHandlers(context.Background()) {
		if s, ok := h.(interface{ StopAccepting() error }); ok {
			if err := s.StopAccepting(); err != nil {
				nlog.Core().Warn("xray: old inbound may keep accepting until closed", "tag", h.Tag(), "error", err)
			}
		}
	}
}

// closeOld shuts down a previously running instance and its dispatcher.
// Recycling happens in a background goroutine to prevent the main thread
// from blocking on slow connection draining, enabling "hitless" reload.
// The instance must be registered in x.draining; its final traffic is
// collected after the hard close.
func (x *Xray) closeOld(inst *xrayCore.Instance, ld *LimitDispatcher) {
	if inst == nil {
		return
	}
	x.mu.Lock()
	state := x.draining[inst]
	x.mu.Unlock()
	go func() {
		defer close(state.done)
		// 1. Drain connections gracefully (best effort, e.g. 5 minutes)
		// We use a much longer timeout here than the default Stop() because
		// it's running in background and doesn't block new user connections.
		// Stop can end this grace period to finalize all replaced instances.
		if ld != nil {
			drainConns(ld, 5*time.Minute, state.stop)
		}
		// 2. Hard close
		closeXrayInstance(inst)
		if ld != nil {
			ld.ResetConns()
		}
		x.mu.Lock()
		x.collectStats(inst)
		delete(x.draining, inst)
		x.mu.Unlock()
		nlog.Core().Debug("xray: old instance recycled")
	}()
}

// drainConns waits for connections to finish, bounded by timeout or Stop.
func drainConns(ld *LimitDispatcher, timeout time.Duration, stop <-chan struct{}) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for ld.devices.ActiveCount() > 0 {
		select {
		case <-timer.C:
			return
		case <-stop:
			return
		case <-ticker.C:
		}
	}
}

// aggregateStats reads xray's built-in user counters of the running instance
// and of replaced instances still draining, and returns per-user cumulative
// traffic. Users no longer configured keep their totals, so traffic their
// draining connections carry is still reported. Must be called with x.mu held.
func (x *Xray) aggregateStats() (map[int][2]int64, error) {
	x.collectStats(x.instance)
	for inst := range x.draining {
		x.collectStats(inst)
	}
	traffic := make(map[int][2]int64, len(x.cumTraffic))
	for uid, cum := range x.cumTraffic {
		if cum[0] > 0 || cum[1] > 0 {
			traffic[uid] = cum
		}
	}
	return traffic, nil
}

// collectStats moves inst's per-user counters into cumTraffic. Must be called
// with x.mu held.
func (x *Xray) collectStats(inst *xrayCore.Instance) {
	if inst == nil {
		return
	}
	mgr, ok := inst.GetFeature(stats.ManagerType()).(stats.Manager)
	if !ok {
		return
	}
	// Counters can outlive the account that created them. Read the kernel's
	// registered counters so revocation cannot hide the account's last bytes.
	mgr.VisitCounters(func(name string, counter stats.Counter) bool {
		encoded, managed := strings.CutPrefix(name, "user>>>"+userEmailPrefix)
		if !managed {
			return true
		}
		id, direction, found := strings.Cut(encoded, ">>>traffic>>>")
		if !found {
			return true
		}
		uid, err := strconv.Atoi(id)
		if err != nil || strconv.Itoa(uid) != id {
			return true
		}
		var index int
		switch direction {
		case "uplink":
		case "downlink":
			index = 1
		default:
			return true
		}
		if delta := counter.Set(0); delta > 0 {
			cum := x.cumTraffic[uid]
			cum[index] += delta
			x.cumTraffic[uid] = cum
		}
		return true
	})
}

// updateBandwidthLimits configures the patched xray-core bandwidth feature of
// the running instance with per-user speed limits in bytes per second.
func (x *Xray) updateBandwidthLimits(users []model.UserSpec) {
	x.mu.Lock()
	inst := x.instance
	currentUsers := x.users
	x.mu.Unlock()
	if users == nil {
		users = currentUsers
	}
	x.configureBandwidth(inst, users)
}

// configureBandwidth sets the limiters of inst. Dispatch reads them per
// connection and keeps what it got, so a user must never be absent while
// being reconfigured: entries are overwritten in place instead of Reset.
// Removed users are deleted afterwards by dropBandwidthLimits.
func (x *Xray) configureBandwidth(inst *xrayCore.Instance, users []model.UserSpec) {
	bm := bandwidthManager(inst)
	if bm == nil {
		return
	}
	x.mu.Lock()
	fn := x.speedLimitFunc
	x.mu.Unlock()
	for _, u := range users {
		email := userEmail(u.ID)
		if fn != nil {
			bm.SetUserLimiter(email, fn(u.UUID))
			continue
		}
		bps := int64(u.SpeedLimit) * 1_000_000 / 8
		bm.SetUserLimit(email, bps)
	}
}

// dropBandwidthLimits deletes the limiters of removed users that are absent from
// current, so user churn does not grow the running instance's limiter map. A
// removed ID that is re-added (UUID change) keeps the entry just configured.
func (x *Xray) dropBandwidthLimits(removed, current []model.UserSpec) {
	x.mu.Lock()
	inst := x.instance
	x.mu.Unlock()
	bm := bandwidthManager(inst)
	if bm == nil {
		return
	}
	kept := make(map[int]struct{}, len(current))
	for _, u := range current {
		kept[u.ID] = struct{}{}
	}
	for _, u := range removed {
		if _, ok := kept[u.ID]; !ok {
			bm.SetUserLimiter(userEmail(u.ID), nil)
		}
	}
}

func bandwidthManager(inst *xrayCore.Instance) featurebandwidth.Manager {
	if inst == nil {
		return nil
	}
	feat := inst.GetFeature(featurebandwidth.ManagerType())
	if feat == nil {
		return nil
	}
	bm, _ := feat.(featurebandwidth.Manager)
	return bm
}

// updateDispatcherLimits configures the LimitDispatcher with per-user
// device-limit admission metadata only. Speed limits are enforced by the
// patched xray-core bandwidth feature.
func (x *Xray) updateDispatcherLimits(users []model.UserSpec) {
	x.mu.Lock()
	ld := x.limitDispatcher
	x.mu.Unlock()
	if ld == nil {
		return
	}
	x.configureDispatcher(ld, users)
}

// attachDispatcher points a newly created dispatcher at this kernel's shared
// admission state. It must run before the instance starts accepting.
func (x *Xray) attachDispatcher(ld *LimitDispatcher) {
	if ld != nil {
		ld.devices = x.devices.NewScope()
	}
}

func (x *Xray) configureDispatcher(ld *LimitDispatcher, users []model.UserSpec) {
	if ld == nil {
		return
	}
	x.mu.Lock()
	fn := x.deviceLimitFunc
	x.mu.Unlock()

	emailToUID := make(map[string]int, len(users)*2)
	deviceLimits := make(map[string]int)
	uuids := make(map[int]string, len(users))

	for _, u := range users {
		email := userEmail(u.ID)
		emailToUID[email] = u.ID
		emailToUID[u.UUID] = u.ID
		uuids[u.ID] = u.UUID
		if u.DeviceLimit > 0 {
			deviceLimits[email] = u.DeviceLimit
			deviceLimits[u.UUID] = u.DeviceLimit
		}
	}

	ld.SetDeviceLimitFunc(fn, uuids)
	ld.UpdateLimits(emailToUID, deviceLimits, nil)
}

// xrayCreationMu serializes core construction and dispatcher capture.
var xrayCreationMu sync.Mutex
