package controlplane

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
	"github.com/cedar2025/xboard-node/internal/panel"
)

type PanelControlPlane struct {
	cfg    config.PanelConfig
	wsCfg  config.WSConfig
	kcfg   config.KernelConfig
	client *panel.Client
	// One mailbox per node outlives each push client, so a client created
	// by discovery keeps the history of the one it replaces.
	mailbox *NodeMailbox

	// Serialize replacement with the last mailbox write of the old client.
	// Cancellation alone cannot withdraw a callback already in progress.
	pushMu      sync.Mutex
	currentPush *panelPushClient
}

type panelPushClient struct {
	inner *panel.WSClient
}

func NewPanelControlPlane(panelCfg config.PanelConfig, wsCfg config.WSConfig, kcfg config.KernelConfig) *PanelControlPlane {
	return &PanelControlPlane{
		cfg:     panelCfg,
		wsCfg:   wsCfg,
		kcfg:    kcfg,
		client:  panel.NewClient(panelCfg),
		mailbox: NewNodeMailbox(),
	}
}

func (p *PanelControlPlane) SupportsPolling() bool       { return true }
func (p *PanelControlPlane) SupportsDiscovery() bool     { return true }
func (p *PanelControlPlane) SupportsReporting() bool     { return true }
func (p *PanelControlPlane) SupportsDeviceReports() bool { return true }

func (p *PanelControlPlane) Initial(ctx context.Context, metricsFn func() map[string]interface{}) (Bootstrap, error) {
	hs, err := p.client.HandshakeWithDeviceSequence()
	if err != nil {
		return Bootstrap{}, fmt.Errorf("handshake: %w", err)
	}

	bootstrap := Bootstrap{
		PushInterval:       hs.Settings.PushInterval,
		PullInterval:       hs.Settings.PullInterval,
		DeviceSequenceBase: hs.DeviceSequenceBase,
		DeviceHandoff:      hs.DeviceHandoff,
		Mailbox:            p.mailbox,
	}
	if hs.WebSocket.Enabled && hs.WebSocket.WSURL != "" {
		bootstrap.Push = p.newPushClient(metricsFn, hs.WebSocket.WSURL)
		return bootstrap, nil
	}

	nlog.Core().Info("websocket disabled, using REST API")
	configSnapshot, err := p.client.GetConfig()
	if err != nil {
		return Bootstrap{}, fmt.Errorf("initial config fetch: %w", err)
	}
	if configSnapshot == nil {
		return Bootstrap{}, fmt.Errorf("initial config is nil")
	}
	users, err := p.client.GetUsers()
	if err != nil {
		return Bootstrap{}, fmt.Errorf("initial user fetch: %w", err)
	}
	bootstrap.Config, err = model.NodeSpecFromPanelValidated(configSnapshot, p.kcfg)
	if err != nil {
		return Bootstrap{}, fmt.Errorf("initial config normalize: %w", err)
	}
	bootstrap.Users = model.UserSpecsFromPanel(users)
	bootstrap.Devices, err = p.client.GetDevices(ctx)
	if err != nil {
		return Bootstrap{}, fmt.Errorf("initial devices fetch: %w", err)
	}
	return bootstrap, nil
}

func (p *PanelControlPlane) Poll(ctx context.Context) (Snapshot, error) {
	return pollPanel(ctx, p.client, p.kcfg)
}

func pollPanel(ctx context.Context, client *panel.Client, kcfg config.KernelConfig) (Snapshot, error) {
	configSnapshot, configErr := client.GetConfig()
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	users, userErr := client.GetUsers()
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}

	snapshot := Snapshot{Users: model.UserSpecsFromPanel(users)}
	var invalid *panel.InvalidConfigError
	switch {
	case errors.As(configErr, &invalid):
		snapshot.CurrentConfigErr = invalid
	case configErr != nil:
		configErr = fmt.Errorf("poll config: %w", configErr)
	case configSnapshot == nil:
		snapshot.CurrentConfig, snapshot.CurrentConfigErr = cachedConfig(client, kcfg)
	default:
		snapshot.Config, snapshot.CurrentConfig, snapshot.CurrentConfigErr = resolveConfig(configSnapshot, kcfg)
	}
	if userErr != nil {
		// A new config may supersede the pending one even when the user
		// fetch failed. Report it as known, but not yet applicable.
		if snapshot.Config != nil {
			snapshot.CurrentConfig, snapshot.Config = snapshot.Config, nil
		}
		userErr = fmt.Errorf("poll users: %w", userErr)
	}
	if invalid != nil {
		configErr = nil
	}
	return snapshot, errors.Join(configErr, userErr)
}

func (p *PanelControlPlane) ForgetUserETag() { p.client.ForgetUserETag() }

func (p *PanelControlPlane) FetchDevices(ctx context.Context) (panel.DevicesResponse, error) {
	return p.client.GetDevices(ctx)
}

func (p *PanelControlPlane) AdmitDevice(ctx context.Context, userID int, ip string, local []string, ordered bool) (panel.DeviceHandoffDecision, error) {
	return p.client.AdmitDevice(ctx, userID, ip, local, ordered)
}

func (p *PanelControlPlane) CheckDevices(ctx context.Context) (panel.DeviceHandoffChecks, error) {
	return p.client.CheckDevices(ctx)
}

func (p *PanelControlPlane) AnswerDeviceChecks(ctx context.Context, answers []panel.DeviceHandoffAnswer, sampled panel.DeviceSampleTime) error {
	return p.client.AnswerDeviceChecks(ctx, answers, sampled)
}

func (p *PanelControlPlane) SyncDeviceBans(ctx context.Context, reports map[int]int64, duration time.Duration) (*panel.DeviceBans, error) {
	return p.client.SyncDeviceBans(ctx, reports, duration)
}

func (p *PanelControlPlane) Discover(ctx context.Context, metricsFn func() map[string]interface{}) (PushClient, error) {
	hs, err := p.client.Handshake()
	if err != nil {
		return nil, fmt.Errorf("handshake: %w", err)
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	if !hs.WebSocket.Enabled {
		hs.WebSocket.WSURL = ""
	}
	return p.newPushClient(metricsFn, hs.WebSocket.WSURL), nil
}

func (p *PanelControlPlane) Report(payload ReportPayload) error {
	return p.client.Report(payload.Traffic, payload.Alive, payload.Online, payload.CPU, payload.Mem, payload.Swap, payload.Disk, payload.Metrics)
}

func (p *PanelControlPlane) ReportAlive(alive map[int][]string, sequence int64, fullSnapshot bool) error {
	return p.client.ReportAlive(alive, sequence, fullSnapshot)
}

func (p *PanelControlPlane) ReportDevices(push PushClient, devices map[int][]string, sequence int64) bool {
	return push != nil && push.SendDeviceReport(devices, sequence)
}

func (p *PanelControlPlane) Metrics() APIMetrics {
	api := p.client.SnapshotMetrics()
	return APIMetrics{Success: api.Success, Failure: api.Failure}
}

func (p *PanelControlPlane) newPushClient(metricsFn func() map[string]interface{}, wsURL string) PushClient {
	p.pushMu.Lock()
	defer p.pushMu.Unlock()
	if wsURL == "" {
		p.currentPush = nil
		return nil
	}
	client := &panelPushClient{}
	cfg := panel.WSClientConfig{
		StatusInterval:   time.Duration(p.wsCfg.StatusInterval) * time.Second,
		HandshakeTimeout: time.Duration(p.wsCfg.HandshakeTimeout) * time.Second,
		BackoffInitial:   time.Duration(p.wsCfg.BackoffInitial) * time.Second,
		BackoffMax:       time.Duration(p.wsCfg.BackoffMax) * time.Second,
	}
	client.inner = panel.NewWSClient(
		wsURL,
		p.cfg.Token,
		p.cfg.NodeID,
		cfg,
		func(event panel.WSEvent) {
			translated, err := TranslateWSEvent(event, p.kcfg)
			if err != nil {
				nlog.Core().Warn("invalid ws event config, dropping event", "type", event.Type, "error", err)
				return
			}
			p.pushMu.Lock()
			defer p.pushMu.Unlock()
			if p.currentPush == client {
				p.mailbox.Apply(translated)
			}
		},
		func(status panel.WSStatusChange) {
			p.pushMu.Lock()
			defer p.pushMu.Unlock()
			if p.currentPush == client {
				p.mailbox.ApplyStatus(StatusChange{Connected: status.Connected})
			}
		},
		metricsFn,
	)
	p.currentPush = client
	return client
}

func TranslateWSEvent(event panel.WSEvent, kcfg config.KernelConfig) (Event, error) {
	translated := Event{
		Type: EventType(event.Type), DeltaAction: event.DeltaAction, Devices: event.Devices,
		FetchDevices: event.FetchDevices, DeviceBans: event.DeviceBans, DeviceReview: event.DeviceReview,
	}
	if event.Config != nil {
		var err error
		translated.Config, _, err = resolveConfig(event.Config, kcfg)
		if err != nil {
			// The service must still learn that the panel moved on: an
			// earlier candidate is stale even though this one is unusable.
			translated.ConfigErr = fmt.Errorf("translate node config: %w", err)
		}
	}
	if event.Users != nil {
		translated.Users = model.UserSpecsFromPanel(event.Users)
	}
	if event.DeltaUsers != nil {
		translated.DeltaUsers = model.UserSpecsFromPanel(event.DeltaUsers)
	}
	return translated, nil
}

func (p *panelPushClient) Run(ctx context.Context) { p.inner.Run(ctx) }
func (p *panelPushClient) IsConnected() bool       { return p.inner.IsConnected() }
func (p *panelPushClient) SendDeviceReport(devices map[int][]string, sequence int64) bool {
	return p.inner.SendDeviceReport(devices, sequence)
}

// resolveConfig normalizes a panel config for the selected kernel. A valid
// config is returned as applicable; one that fails validation is returned
// as the config the panel currently serves, together with the error, so the
// caller can tell that the panel replaced its config with one this node
// cannot run.
func resolveConfig(nc *panel.NodeConfig, kcfg config.KernelConfig) (applicable, current *model.NodeSpec, err error) {
	spec, kcfg := model.NodeSpecFromPanelResolved(nc, kcfg)
	if err := model.ValidateNodeSpec(spec, kcfg); err != nil {
		return nil, spec, err
	}
	return spec, nil, nil
}

// cachedConfig resolves an HTTP 304 to the config behind the client's ETag.
func cachedConfig(client *panel.Client, kcfg config.KernelConfig) (*model.NodeSpec, error) {
	cached, err := client.CachedConfig()
	if err != nil || cached == nil {
		return nil, err
	}
	applicable, current, err := resolveConfig(cached, kcfg)
	if err != nil {
		return current, err
	}
	return applicable, nil
}
