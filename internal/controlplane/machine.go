package controlplane

import (
	"context"
	"fmt"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
	"github.com/cedar2025/xboard-node/internal/panel"
)

// MachinePanelControlPlane implements ControlPlane for a single node running
// under the machine orchestrator. REST calls go through a per-node panel.Client
// with machine-level auth; WS events are delivered via an externally-managed
// PushClient supplied by the machine WS mux.
type MachinePanelControlPlane struct {
	client *panel.Client
	kcfg   config.KernelConfig
	push   PushClient // virtual push client from WS mux (may be nil)

	registerFn func(statuses chan<- StatusChange) *NodeMailbox
}

// NewMachinePanelControlPlane creates a per-node control plane for machine mode.
// push may be nil if WS is unavailable.
// registerFn is called during Initial() to wire machine mailbox access and status
// updates into the service loop. It may be nil when WS is not used.
func NewMachinePanelControlPlane(
	client *panel.Client,
	kcfg config.KernelConfig,
	push PushClient,
	registerFn func(statuses chan<- StatusChange) *NodeMailbox,
) *MachinePanelControlPlane {
	return &MachinePanelControlPlane{
		client:     client,
		kcfg:       kcfg,
		push:       push,
		registerFn: registerFn,
	}
}

func (p *MachinePanelControlPlane) ForgetUserETag() { p.client.ForgetUserETag() }

func (p *MachinePanelControlPlane) SupportsPolling() bool       { return true }
func (p *MachinePanelControlPlane) SupportsDiscovery() bool     { return false }
func (p *MachinePanelControlPlane) SupportsReporting() bool     { return true }
func (p *MachinePanelControlPlane) SupportsDeviceReports() bool { return p.push != nil }

func (p *MachinePanelControlPlane) Initial(
	ctx context.Context,
	metricsFn func() map[string]interface{},
	events chan<- Event,
	statuses chan<- StatusChange,
) (Bootstrap, error) {
	// In machine mode the orchestrator handles the shared WS handshake, but each
	// node service still needs one initial REST snapshot so newly discovered nodes
	// can start immediately instead of waiting for a subsequent WS full-sync.
	bootstrap, err := p.handshake()
	if err != nil {
		nlog.Core().Warn("machine node handshake failed, using REST until a retry succeeds", "error", err)
		bootstrap.RetryHandshake = p.handshake
	}

	configSnapshot, err := p.client.GetConfig()
	if err != nil {
		return Bootstrap{}, fmt.Errorf("machine initial config: %w", err)
	}
	if configSnapshot == nil {
		return Bootstrap{}, fmt.Errorf("machine initial config is nil")
	}
	users, err := p.client.GetUsers()
	if err != nil {
		return Bootstrap{}, fmt.Errorf("machine initial users: %w", err)
	}
	bootstrap.Config, err = model.NodeSpecFromPanelValidated(configSnapshot, p.kcfg)
	if err != nil {
		return Bootstrap{}, fmt.Errorf("machine initial config normalize: %w", err)
	}
	bootstrap.Users = model.UserSpecsFromPanel(users)
	bootstrap.DeviceUsers, err = p.client.GetDevices()
	if err != nil {
		return Bootstrap{}, fmt.Errorf("machine initial devices: %w", err)
	}

	// Register mailbox access after the initial snapshot is prepared, so the
	// Service can start the kernel immediately and only then drain coalesced WS
	// state from the machine mailbox.
	if p.push != nil {
		if p.registerFn != nil {
			bootstrap.Mailbox = p.registerFn(statuses)
		}
		bootstrap.Push = p.push
	}

	return bootstrap, nil
}

func (p *MachinePanelControlPlane) handshake() (Bootstrap, error) {
	hs, err := p.client.HandshakeWithDeviceSequence()
	if err != nil {
		return Bootstrap{}, err
	}
	return Bootstrap{
		PushInterval:       hs.Settings.PushInterval,
		PullInterval:       hs.Settings.PullInterval,
		DeviceSequenceBase: hs.DeviceSequenceBase,
		DeviceHandoff:      hs.DeviceHandoff,
	}, nil
}

func (p *MachinePanelControlPlane) Poll(ctx context.Context) (Snapshot, error) {
	return pollPanel(ctx, p.client, p.kcfg)
}

func (p *MachinePanelControlPlane) FetchDevices(ctx context.Context) (map[int][]string, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	return p.client.GetDevices()
}

func (p *MachinePanelControlPlane) AdmitDevice(ctx context.Context, userID int, ip string, local []string) (panel.DeviceHandoffDecision, error) {
	return p.client.AdmitDevice(ctx, userID, ip, local)
}

func (p *MachinePanelControlPlane) CheckDevices(ctx context.Context) (panel.DeviceHandoffChecks, error) {
	return p.client.CheckDevices(ctx)
}

func (p *MachinePanelControlPlane) AnswerDeviceChecks(ctx context.Context, answers []panel.DeviceHandoffAnswer, sampled panel.DeviceSampleTime) error {
	return p.client.AnswerDeviceChecks(ctx, answers, sampled)
}

func (p *MachinePanelControlPlane) SyncDeviceBans(ctx context.Context, reports map[int]int64, duration time.Duration) (*panel.DeviceBans, error) {
	return p.client.SyncDeviceBans(ctx, reports, duration)
}

func (p *MachinePanelControlPlane) Discover(
	ctx context.Context,
	metricsFn func() map[string]interface{},
	events chan<- Event,
	statuses chan<- StatusChange,
) (PushClient, error) {
	return nil, nil
}

func (p *MachinePanelControlPlane) Report(payload ReportPayload) error {
	return p.client.Report(
		payload.Traffic, payload.Alive, payload.Online,
		payload.CPU, payload.Mem, payload.Swap, payload.Disk,
		payload.Metrics,
	)
}

func (p *MachinePanelControlPlane) ReportAlive(alive map[int][]string, sequence int64, fullSnapshot bool) error {
	return p.client.ReportAlive(alive, sequence, fullSnapshot)
}

func (p *MachinePanelControlPlane) ReportDevices(push PushClient, devices map[int][]string, sequence int64) bool {
	return push != nil && push.SendDeviceReport(devices, sequence)
}

func (p *MachinePanelControlPlane) Metrics() APIMetrics {
	api := p.client.SnapshotMetrics()
	return APIMetrics{Success: api.Success, Failure: api.Failure}
}
