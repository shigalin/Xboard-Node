package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/kernel/singbox"
	"github.com/cedar2025/xboard-node/internal/kernel/xray"
	"github.com/cedar2025/xboard-node/internal/limiter"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
)

// errKernelSwitchDeferred means a failed same-port switch is backing off.
var errKernelSwitchDeferred = errors.New("kernel switch is waiting before retrying")

// kernelSwitchRetryDelays grow because a same-port retry briefly stops the
// listener that is currently serving users.
var kernelSwitchRetryDelays = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour}

func newKernel(cfg config.KernelConfig, devices *limiter.DeviceManager) kernel.Kernel {
	switch cfg.Type {
	case "", "xray":
		return xray.NewWithDeviceManager(cfg, devices)
	case "singbox":
		return singbox.NewWithDeviceManager(cfg, devices)
	default:
		nlog.Core().Warn("unsupported kernel type, defaulting to xray", "type", cfg.Type)
		return xray.NewWithDeviceManager(cfg, devices)
	}
}

// applyNodeConfig publishes a config only after the selected kernel accepts it.
func (s *Service) applyNodeConfig(ctx context.Context, spec *model.NodeSpec) error {
	if spec == nil {
		return fmt.Errorf("node spec is nil")
	}
	kcfg := s.cfg.Kernel
	if !s.cfg.IsStandalone() {
		kcfg.Type = model.ResolveKernelForNode(spec, kcfg.Type)
	}
	if spec.KernelLogLevel != "" {
		kcfg.LogLevel = spec.KernelLogLevel
	}
	// Load custom_config as it is now, validated for the kernel that will run
	// this config, and hand the content to that kernel. The kernel never reads
	// the file itself, so a restart or rollback reuses the validated snapshot.
	customConfig, err := model.LoadCustomConfigForKernel(kcfg.CustomConfig, kcfg.Type)
	if err != nil {
		return err
	}
	kcfg.CustomConfigData = customConfig
	if err := model.ValidateNodeSpec(spec, kcfg); err != nil {
		return err
	}
	next := s.kernel
	if kcfg.Type != s.kernelType {
		next = newKernel(kcfg, s.devices)
	}
	cfg := *s.cfg
	cfg.Kernel = kcfg
	if err := validateNodeRuntime(&cfg, next.Protocols(), spec, s.cert.TLSCert()); err != nil {
		return err
	}
	nextCert, certConfig, err := s.prepareNodeCertificate(ctx, spec)
	if err != nil {
		return err
	}
	defer func() {
		if nextCert != s.cert && nextCert != s.certReady {
			nextCert.Stop()
		}
	}()
	tls := nextCert.TLSCert()
	if requiresTLSCertificate(spec) && !tls.HasCert() {
		return errCertificateUnavailable
	}

	configHash := computeConfigHash(spec)
	unchanged := next == s.kernel && s.kernel.IsRunning() && sameKernelConfig(spec, s.appliedState.Config) &&
		bytes.Equal(tls.CertPEM, s.appliedState.TLS.CertPEM) &&
		bytes.Equal(tls.KeyPEM, s.appliedState.TLS.KeyPEM) &&
		sameCustomConfig(customConfig, s.appliedState.CustomConfig)
	if next != s.kernel {
		if err := s.switchKernel(ctx, next, kcfg.Type, spec, tls, customConfig); err != nil {
			return err
		}
	} else if len(s.withoutQueuedRevocations(s.lastUsers)) == 0 {
		if len(s.lastUsers) > 0 && !unchanged {
			setKernelCustomConfig(s.kernel, customConfig)
			if err := checkCandidate(s.kernel, s.kernelType, spec, s.lastUsers, tls); err != nil {
				setKernelCustomConfig(s.kernel, s.appliedState.CustomConfig)
				return err
			}
		}
		if s.kernel.IsRunning() {
			s.stopAndCollect(ctx, s.kernel)
		}
		if !unchanged {
			s.appliedState.CustomConfig = customConfig
		}
	} else if s.kernel.IsRunning() {
		if !unchanged {
			if err := s.reloadRunningKernel(ctx, spec, tls, customConfig, &s.rebuildRetry); err != nil {
				if errors.Is(err, errKernelSwitchDeferred) {
					return errKernelSwitchDeferred
				}
				return fmt.Errorf("reload kernel: %w", err)
			}
		}
	} else {
		setKernelCustomConfig(s.kernel, customConfig)
		if err := s.startOn(s.kernel, spec, s.lastUsers, tls); err != nil {
			if errors.Is(err, errNoActiveUsers) {
				if err := checkCandidate(s.kernel, s.kernelType, spec, s.lastUsers, tls); err != nil {
					setKernelCustomConfig(s.kernel, s.appliedState.CustomConfig)
					return err
				}
				s.appliedState.CustomConfig = customConfig
			} else {
				setKernelCustomConfig(s.kernel, s.appliedState.CustomConfig)
				return fmt.Errorf("start kernel: %w", err)
			}
		}
	}

	s.commitCertificate(nextCert, certConfig)
	s.cfg.Kernel.LogLevel = kcfg.LogLevel
	if spec.CertConfig == nil {
		s.cfg.Cert.AutoTLS = spec.AutoTLS
		if spec.Domain != "" {
			s.cfg.Cert.Domain = spec.Domain
		}
	}
	s.metricsMu.Lock()
	s.lastConfig = spec
	s.metricsMu.Unlock()
	s.lastConfigHash = configHash
	s.appliedState.Config = spec
	if !unchanged {
		// A different config now works: earlier failures no longer say
		// anything about the next attempt. A no-op re-apply proves nothing.
		s.kernelRetryHash, s.kernelRetryFailures, s.kernelRetryAt = "", 0, time.Time{}
		s.rebuildRetry, s.certRenewRetry, s.userRebuildRetry = rebuildBackoff{}, rebuildBackoff{}, rebuildBackoff{}
	}
	if s.kernel.IsRunning() {
		if !unchanged {
			s.appliedState.CustomConfig = customConfig
			s.recordKernelStarted(spec, s.lastUsers, tls)
		}
	} else {
		s.appliedState.Users = nil
	}
	return nil
}

func (s *Service) reloadRunningKernel(ctx context.Context, spec *model.NodeSpec, tls kernel.TLSCert, customConfig map[string]any, retry *rebuildBackoff) error {
	if retry.deferred(rebuildKey(spec, customConfig)) {
		return errKernelSwitchDeferred
	}
	// Port moves go straight to a rebuild so the new port can be opened
	// before releasing the listener that is serving.
	if s.appliedState.Config != nil && spec.ServerPort == s.appliedState.Config.ServerPort &&
		sameCustomConfig(customConfig, s.appliedState.CustomConfig) {
		if err := s.reloadOn(spec, tls); err == nil {
			return nil
		} else if !errors.Is(err, errNoActiveUsers) {
			nlog.Core().Info("hot reload not possible, rebuilding kernel", "reason", err)
		}
	}
	return s.rebuildKernel(ctx, spec, s.lastUsers, s.lastUsers, tls, customConfig, retry)
}

func sameKernelConfig(a, b *model.NodeSpec) bool {
	if a == nil || b == nil {
		return a == b
	}
	// The kernels consume the resolved PEM, not the panel's certificate policy.
	left, right := *a, *b
	left.CertConfig, right.CertConfig = nil, nil
	return computeConfigHash(&left) == computeConfigHash(&right)
}

// CheckConfig may require a nonempty user list even when all current
// credentials are queued for removal. This input is only for preflight.
// startOn and reloadOn always filter again before opening a listener.
func checkCandidate(k kernel.Kernel, kind string, spec *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	if checker, ok := k.(interface {
		CheckConfig(*model.NodeSpec, []model.UserSpec, kernel.TLSCert) error
	}); ok && len(users) != 0 {
		if err := checker.CheckConfig(spec, users, tls); err != nil {
			return fmt.Errorf("check %s configuration: %w", kind, err)
		}
	}
	return nil
}

func (s *Service) switchKernel(ctx context.Context, next kernel.Kernel, kind string, spec *model.NodeSpec, tls kernel.TLSCert, customConfig map[string]any) error {
	old := s.kernel
	previous := s.appliedState.Config
	handoff := old.IsRunning() && previous != nil && previous.ServerPort == spec.ServerPort
	retryKey := rebuildKey(spec, customConfig)
	if handoff && retryKey == s.kernelRetryHash && time.Now().Before(s.kernelRetryAt) {
		return errKernelSwitchDeferred
	}
	next.SetSpeedLimitFunc(s.speedTracker.GetLimiter)
	next.SetDeviceLimitFunc(s.limiter.GetDeviceLimitByUUID)
	if handoff {
		checkUsers := s.withoutQueuedRevocations(s.lastUsers)
		if len(checkUsers) == 0 {
			checkUsers = s.lastUsers
		}
		if err := checkCandidate(next, kind, spec, checkUsers, tls); err != nil {
			return err
		}
		s.stopAndCollect(ctx, old)
	}
	err := s.startOn(next, spec, s.lastUsers, tls)
	if errors.Is(err, errNoActiveUsers) {
		// With different ports Start normally validates the candidate while
		// the old listener is still serving. No Start means we must check it.
		if !handoff {
			if err := checkCandidate(next, kind, spec, s.lastUsers, tls); err != nil {
				return err
			}
		}
	} else if err != nil {
		next.Stop()
		if previous != nil && !old.IsRunning() {
			if restoreErr := s.startOn(old, previous, s.lastUsers, s.appliedState.TLS); restoreErr != nil && !errors.Is(restoreErr, errNoActiveUsers) {
				return fmt.Errorf("start %s: %w; restore %s: %w", kind, err, s.kernelType, restoreErr)
			}
		}
		if handoff {
			// Each attempt interrupts the restored listener, so back off.
			if retryKey != s.kernelRetryHash {
				s.kernelRetryFailures = 0
			}
			delay := kernelSwitchRetryDelays[min(s.kernelRetryFailures, len(kernelSwitchRetryDelays)-1)]
			s.kernelRetryFailures++
			s.kernelRetryHash = retryKey
			s.kernelRetryAt = time.Now().Add(delay)
			nlog.Core().Warn("kernel switch failed; previous kernel restored",
				"to", kind, "failures", s.kernelRetryFailures, "retry_after", delay)
		}
		return fmt.Errorf("start %s: %w", kind, err)
	}
	if !handoff {
		// Also when old is already stopped: a failed rebuild stops it without
		// collecting, and the tracker's deltas make a second collection free.
		s.stopAndCollect(ctx, old)
	}
	s.tracker.ResetCounters()
	nlog.Core().Info("switched kernel", "from", s.kernelType, "to", kind,
		"protocol", spec.Protocol, "version", spec.Version, "transport", spec.Network)
	s.metricsMu.Lock()
	s.kernel = next
	s.metricsMu.Unlock()
	s.kernelType = kind
	s.kernelRetryHash = ""
	s.kernelRetryFailures = 0
	return nil
}

// rebuildKey identifies the requested configuration. Changes to users or
// renewed PEM must not reset the backoff of a pending config that keeps failing.
func rebuildKey(spec *model.NodeSpec, customConfig map[string]any) string {
	h := sha256.New()
	io.WriteString(h, computeConfigHash(spec))
	custom, _ := json.Marshal(customConfig)
	h.Write(custom)
	return fmt.Sprintf("%x", h.Sum(nil))
}

type rebuildBackoff struct {
	key      string
	retryAt  time.Time
	failures int
}

func (r *rebuildBackoff) deferred(key string) bool {
	return key == r.key && time.Now().Before(r.retryAt)
}

func (r *rebuildBackoff) failed(key string) time.Duration {
	if key != r.key {
		r.failures = 0
	}
	delay := kernelSwitchRetryDelays[min(r.failures, len(kernelSwitchRetryDelays)-1)]
	r.failures++
	r.key = key
	r.retryAt = time.Now().Add(delay)
	return delay
}

// rebuildKernel replaces the running kernel's configuration with a full
// rebuild of the same kernel. The new configuration is checked before the
// running listener is touched. A kernel that can bind its ports twice is
// replaced in place. Otherwise the running instance releases its listeners
// (existing connections drain in the background), the new configuration
// starts, and if it fails the previous one (restoreUsers, the applied config,
// TLS and custom_config snapshot) is started again. Interrupting attempts back
// off like kernel switches do.
func (s *Service) rebuildKernel(ctx context.Context, spec *model.NodeSpec, users, restoreUsers []model.UserSpec, tls kernel.TLSCert, customConfig map[string]any, retry *rebuildBackoff) error {
	k := s.kernel
	activeUsers := s.withoutQueuedRevocations(users)
	restoreSnapshot := func() { setKernelCustomConfig(k, s.appliedState.CustomConfig) }
	retryKey := rebuildKey(spec, customConfig)
	if len(activeUsers) != 0 && retry.deferred(retryKey) {
		return errKernelSwitchDeferred
	}
	setKernelCustomConfig(k, customConfig)
	checkUsers := activeUsers
	if len(checkUsers) == 0 {
		checkUsers = users
	}
	if err := checkCandidate(k, s.kernelType, spec, checkUsers, tls); err != nil {
		restoreSnapshot()
		return err
	}
	if len(activeUsers) == 0 {
		s.stopAndCollect(ctx, k)
		s.appliedState.CustomConfig = customConfig
		return nil
	}
	// A kernel that can replace its listener in place keeps serving throughout.
	inPlace := true
	if probe, ok := k.(interface{ CanReplaceInPlace(*model.NodeSpec) bool }); ok {
		inPlace = probe.CanReplaceInPlace(spec)
	}
	if inPlace {
		err := s.startOn(k, spec, users, tls)
		if err == nil {
			s.appliedState.CustomConfig = customConfig
			return nil
		}
		if errors.Is(err, errNoActiveUsers) {
			s.stopAndCollect(ctx, k)
			s.appliedState.CustomConfig = customConfig
			return nil
		}
		// The new config cannot start even next to the running one, so
		// stopping the running one would not help: leave it serving.
		restoreSnapshot()
		delay := retry.failed(retryKey)
		nlog.Core().Warn("kernel rebuild failed; previous configuration still running",
			"kernel", s.kernelType, "failures", retry.failures, "retry_after", delay)
		return fmt.Errorf("start %s: %w", s.kernelType, err)
	}

	released := false
	if releaser, ok := k.(interface{ ReleaseListeners() bool }); ok {
		released = releaser.ReleaseListeners()
	}
	if !released {
		k.Stop()
	}
	err := s.startOn(k, spec, users, tls)
	if err == nil {
		s.appliedState.CustomConfig = customConfig
		if retry.key == retryKey {
			*retry = rebuildBackoff{}
		}
		return nil
	}
	if errors.Is(err, errNoActiveUsers) {
		s.stopAndCollect(ctx, k)
		s.appliedState.CustomConfig = customConfig
		return nil
	}
	restoreSnapshot()
	delay := retry.failed(retryKey)
	previous := s.appliedState.Config
	if previous == nil || len(s.withoutQueuedRevocations(restoreUsers)) == 0 {
		// Nothing to restore: do not report a kernel without listeners as running.
		k.Stop()
		return fmt.Errorf("start %s: %w", s.kernelType, err)
	}
	// Restore at once: the usual cause is the new config itself, and the
	// previous listener should be back within milliseconds.
	restoreErr := s.startOn(k, previous, restoreUsers, s.appliedState.TLS)
	if restoreErr != nil && released {
		// The previous config cannot start either, so the released instance
		// still holds something besides its listeners. Free everything, then
		// try the new config once more and fall back to the previous one.
		k.Stop()
		setKernelCustomConfig(k, customConfig)
		if retryErr := s.startOn(k, spec, users, tls); retryErr == nil {
			s.appliedState.CustomConfig = customConfig
			*retry = rebuildBackoff{}
			return nil
		}
		restoreSnapshot()
		restoreErr = s.startOn(k, previous, restoreUsers, s.appliedState.TLS)
	}
	if restoreErr != nil {
		// Stop for real so later polls see a stopped kernel and retry.
		k.Stop()
		return fmt.Errorf("start %s: %w; restore previous config: %w", s.kernelType, err, restoreErr)
	}
	nlog.Core().Warn("kernel rebuild failed; previous configuration restored",
		"kernel", s.kernelType, "failures", retry.failures, "retry_after", delay)
	return fmt.Errorf("start %s: %w", s.kernelType, err)
}

// setKernelCustomConfig hands a validated custom_config snapshot to a kernel
// that supports snapshots. Other kernels keep reading the file themselves.
func setKernelCustomConfig(k kernel.Kernel, data map[string]any) {
	if setter, ok := k.(interface{ SetCustomConfig(map[string]any) }); ok {
		setter.SetCustomConfig(data)
	}
}

// sameCustomConfig treats "no file" and "not loaded yet" alike.
func sameCustomConfig(a, b map[string]any) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	return reflect.DeepEqual(a, b)
}

func (s *Service) stopAndCollect(ctx context.Context, old kernel.Kernel) {
	old.Stop()
	traffic, _, _, err := old.GetUserTraffic(ctx)
	if err != nil {
		nlog.Core().Warn("failed to collect final kernel traffic", "error", err)
	} else {
		s.tracker.Process(traffic, nil, 0)
	}
}
