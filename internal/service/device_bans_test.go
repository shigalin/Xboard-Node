package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/limiter"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
	"net/netip"
)

type recoveringBanControlPlane struct {
	*kernelTestControlPlane
	calls int
}

func (p *recoveringBanControlPlane) SyncDeviceBans(context.Context, map[int]int64, time.Duration) (*panel.DeviceBans, error) {
	p.calls++
	if p.calls == 1 {
		return nil, errors.New("device ban API unavailable")
	}
	return &panel.DeviceBans{Bans: map[int]int64{42: time.Now().Add(3 * time.Minute).UnixMilli()}, Duration: 7 * time.Minute}, nil
}

// A panel that cannot be reached at startup still gets the violations from
// before the first answer. One without device bans leaves the node on its own.
func TestViolationsBeforeTheFirstBanSyncAreReported(t *testing.T) {
	for name, test := range map[string]struct {
		first error
		want  bool
	}{"failed": {errors.New("unavailable"), true}, "not supported": {nil, false}} {
		cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox"}}
		cp := &coldBanControlPlane{kernelTestControlPlane: &kernelTestControlPlane{node: panel.NodeConfig{Protocol: "vless"}, kcfg: cfg.Kernel}, first: test.first}
		s := NewWithControlPlane(cfg, cp)
		if err := s.initialSetup(context.Background()); err != nil {
			t.Fatal(err)
		}
		spendReplacements(t, s.devices, 42)
		if _, err := s.devices.Acquire(42, "", "192.0.2.1", 1); err != nil {
			t.Fatal(err)
		}
		if _, err := s.devices.Acquire(42, "", "192.0.2.2", 1); !errors.Is(err, limiter.ErrDeviceLimit) {
			t.Fatalf("%s: second device: %v", name, err)
		}
		if reports, _ := s.devices.PendingDeviceBans(); (reports[42] > 0) != test.want {
			t.Errorf("%s: pending reports %v", name, reports)
		}
	}
}

// A panel that turns out to have no device bans after a first request that
// failed leaves the node with its own cooldown.
func TestFailedFirstBanSyncDoesNotOutliveAnUnsupportedPanel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox", DeviceLimitCooldown: 30}}
		cp := &coldBanControlPlane{kernelTestControlPlane: &kernelTestControlPlane{node: panel.NodeConfig{Protocol: "vless"}, kcfg: cfg.Kernel}, first: errors.New("unavailable")}
		s := NewWithControlPlane(cfg, cp)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if err := s.initialSetup(ctx); err != nil {
			t.Fatal(err)
		}
		cp.first = nil
		violate := func(user int) {
			spendReplacements(t, s.devices, user)
			for _, ip := range []string{"192.0.2.1", "192.0.2.2"} {
				s.devices.Acquire(user, "", ip, 1)
			}
		}
		refused := func(user int) bool {
			lease, err := s.devices.Acquire(user, "", "192.0.2.1", 1)
			if err == nil {
				lease.Release()
			}
			return err != nil
		}
		// Not user 1: the panel of this test lists an IP of it on another node.
		violate(3) // before the panel answers that it has none
		go s.syncDeviceBans(ctx, cp)
		synctest.Wait()
		violate(2)
		time.Sleep(29 * time.Second)
		if !refused(3) || !refused(2) {
			t.Error("the node's own cooldown ended early")
		}
		time.Sleep(2 * time.Second)
		if refused(3) || refused(2) {
			t.Error("the node kept the panel's duration")
		}
	})
}

type coldBanControlPlane struct {
	*kernelTestControlPlane
	first error
}

func (p *coldBanControlPlane) SyncDeviceBans(context.Context, map[int]int64, time.Duration) (*panel.DeviceBans, error) {
	return nil, p.first
}

func TestDeviceBanSyncFailureDoesNotAbortStartupAndCanRecover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox"}}
		cp := &recoveringBanControlPlane{
			kernelTestControlPlane: &kernelTestControlPlane{node: panel.NodeConfig{Protocol: "vless"}, kcfg: cfg.Kernel},
		}
		s := NewWithControlPlane(cfg, cp)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if err := s.initialSetup(ctx); err != nil || s.lastConfig == nil {
			t.Fatalf("failed to start after optional API failure: %v", err)
		}
		lease, err := s.devices.Acquire(42, "", "192.0.2.1", 1)
		if err != nil {
			t.Fatal(err)
		}
		closed := make(chan struct{})
		lease.Bind(func() { close(closed) })
		go s.syncDeviceBans(ctx, cp)
		synctest.Wait()
		time.Sleep(time.Minute)
		synctest.Wait()
		select {
		case <-closed:
		default:
			t.Fatal("background recovery did not apply the ban")
		}
		if _, duration := s.devices.PendingDeviceBans(); duration != 7*time.Minute {
			t.Fatalf("background recovery kept a ban duration of %v", duration)
		}
	})
}

func TestDeviceBanReporterSendsLocalBreachImmediately(t *testing.T) {
	const uid = 42
	sent := make(chan int64, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var report struct {
			NodeID int           `json:"node_id"`
			Bans   map[int]int64 `json:"device_bans"`

			Duration int64 `json:"device_ban_duration_ms"`
		}
		if r.Method != http.MethodPost || r.URL.Path != "/api/v2/server/device-bans" {
			t.Errorf("unexpected device ban request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil || report.NodeID != 1 || len(report.Bans) != 1 || report.Duration != 600000 {
			t.Errorf("incorrect local ban report: node=%d bans=%v error=%v", report.NodeID, report.Bans, err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"device_bans": report.Bans})
		sent <- report.Bans[uid]
	}))
	defer server.Close()
	cp := controlplane.NewPanelControlPlane(config.PanelConfig{URL: server.URL, NodeID: 1}, config.WSConfig{}, config.KernelConfig{})
	s := &Service{devices: limiter.NewDeviceManager(0)}
	s.devices.ApplyDeviceBans(map[int]int64{})
	s.devices.SetBanDuration(10 * time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.syncDeviceBans(ctx, cp)
	}()
	defer func() { cancel(); <-done }()

	spendReplacements(t, s.devices, uid)
	lease, err := s.devices.Acquire(uid, "", "192.0.2.1", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	start := time.Now()
	if _, err := s.devices.Acquire(uid, "", "198.51.100.2", 1); !errors.Is(err, limiter.ErrDeviceLimit) {
		t.Fatalf("could not trigger local ban: %v", err)
	}
	select {
	case deadline := <-sent:
		if deadline < start.Add(600*time.Second).UnixMilli() ||
			deadline > time.Now().Add(600*time.Second).UnixMilli() {
			t.Fatalf("reported deadline %d is outside the expected 600-second window", deadline)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("device ban was not reported immediately")
	}
}

func TestDeviceBanDurationFromThePanelIsUsedFromStartup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox"}}
		cp := &recoveringBanControlPlane{
			kernelTestControlPlane: &kernelTestControlPlane{node: panel.NodeConfig{Protocol: "vless"}, kcfg: cfg.Kernel},
			calls:                  1,
		}
		s := NewWithControlPlane(cfg, cp)
		if err := s.initialSetup(context.Background()); err != nil {
			t.Fatal(err)
		}
		if _, duration := s.devices.PendingDeviceBans(); duration != 7*time.Minute {
			t.Fatalf("ban duration = %v", duration)
		}
	})
}

// settingPanel decides reports like the panel does: its setting counts from the
// violation, and one that would already be over is not a ban.
type settingPanel struct {
	mu      sync.Mutex
	setting time.Duration
	down    bool
	bans    map[int]int64
}

func (p *settingPanel) SyncDeviceBans(_ context.Context, reports map[int]int64, sent time.Duration) (*panel.DeviceBans, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.down {
		return nil, errors.New("panel is down")
	}
	now := time.Now()
	for uid, until := range reports {
		if end := time.UnixMilli(until).Add(p.setting - sent); end.After(now) {
			p.bans[uid] = end.UnixMilli()
		}
	}
	active := make(map[int]int64)
	for uid, until := range p.bans {
		if until > now.UnixMilli() {
			active[uid] = until
		}
	}
	return &panel.DeviceBans{Bans: active, Duration: p.setting}, nil
}

func (p *settingPanel) set(down bool, setting time.Duration) {
	p.mu.Lock()
	p.down, p.setting = down, setting
	p.mu.Unlock()
}

func TestDeviceBanFollowsASettingChangedWhileThePanelWasDown(t *testing.T) {
	for _, test := range []struct{ before, after, outage, banned time.Duration }{
		{24 * time.Hour, time.Minute, 0, time.Minute},
		{24 * time.Hour, time.Minute, 30 * time.Second, time.Minute},
		{24 * time.Hour, time.Minute, 2 * time.Minute, 2*time.Minute + 10*time.Second}, // until it is back
		{24 * time.Hour, 24 * time.Hour, 2 * time.Minute, 24 * time.Hour},
		{time.Minute, 10 * time.Minute, 30 * time.Second, 10 * time.Minute},
		{time.Minute, 10 * time.Minute, 5 * time.Minute, 10 * time.Minute},
		{time.Minute, time.Minute, 5 * time.Minute, time.Minute},
	} {
		synctest.Test(t, func(t *testing.T) {
			p := &settingPanel{setting: test.before, bans: make(map[int]int64)}
			s := &Service{devices: limiter.NewDeviceManager(0)}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s.devices.ApplyDeviceBans(map[int]int64{})
			s.devices.SetBanDuration(test.before)
			go s.syncDeviceBans(ctx, p)
			time.Sleep(time.Second)
			synctest.Wait()

			p.set(test.outage > 0, test.after)
			start := time.Now()
			spendReplacements(t, s.devices, 1)
			_, _ = s.devices.Acquire(1, "", "192.0.2.1", 1)
			if _, err := s.devices.Acquire(1, "", "198.51.100.2", 1); !errors.Is(err, limiter.ErrDeviceLimit) {
				t.Fatal(err)
			}
			time.Sleep(test.outage)
			p.set(false, test.after)
			// Until the node has retried, its own setting still applies.
			time.Sleep(11 * time.Second)
			synctest.Wait()
			if remaining := test.banned - time.Since(start); remaining > 2*time.Second {
				time.Sleep(remaining - 2*time.Second)
				if _, err := s.devices.Acquire(1, "", "192.0.2.1", 1); !errors.Is(err, limiter.ErrDeviceLimit) {
					t.Fatalf("%+v: accepted after %v: %v", test, time.Since(start), err)
				}
				time.Sleep(4 * time.Second)
			}
			lease, err := s.devices.Acquire(1, "", "192.0.2.1", 1)
			if err != nil {
				t.Fatalf("%+v: still refused after %v: %v", test, time.Since(start), err)
			}
			lease.Release()
			cancel()
			synctest.Wait()
		})
	}
}

// Limits reach the kernels through the limiter, also where a kernel has nothing
// else to update. A client that returns is judged by the same ones.
func TestReturningClientIsJudgedByTheLimitOfTheLastUserUpdate(t *testing.T) {
	for _, test := range []struct {
		before, after int
		kept          bool
	}{{1, 2, true}, {2, 1, false}} {
		cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox"}}
		s := NewWithControlPlane(cfg, &coldBanControlPlane{kernelTestControlPlane: &kernelTestControlPlane{node: panel.NodeConfig{Protocol: "vless"}, kcfg: cfg.Kernel}})
		if err := s.initialSetup(context.Background()); err != nil {
			t.Fatal(err)
		}
		users := func(limit int) []model.UserSpec { return []model.UserSpec{{ID: 42, UUID: "u", DeviceLimit: limit}} }
		s.prepareUserState(users(test.before))
		lease, err := s.devices.Acquire(42, "u", "192.0.2.1", test.before)
		if err != nil {
			t.Fatal(err)
		}
		closed := make(chan struct{})
		lease.Bind(func() { close(closed) })
		source := limiter.TCPSource{Port: 443, Client: netip.MustParseAddrPort("192.0.2.1:1000")}
		lease.SetSource(source)
		s.devices.UpdatePeers(limiter.TCPPeers{source: {Silent: time.Minute, Unanswered: 3}})
		s.prepareUserState(users(test.after))
		if _, err := s.devices.Acquire(42, "u", "198.51.100.2", test.after); err != nil {
			t.Fatal(err)
		}
		s.devices.UpdatePeers(limiter.TCPPeers{source: {}})
		select {
		case <-closed:
			if test.kept {
				t.Errorf("limit %d, then %d: closed", test.before, test.after)
			}
		case <-time.After(50 * time.Millisecond):
			if !test.kept {
				t.Errorf("limit %d, then %d: kept", test.before, test.after)
			}
		}
	}
}

func TestLargeWebSocketSnapshotFetchesIPAndSourceTogether(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var reads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/server/devices" || r.URL.Query().Get("device_sources_v1") != "1" {
			http.NotFound(w, r)
			return
		}
		if reads.Add(1) == 1 {
			close(started)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			// Before the new hint the same IP was also reported remotely.
			json.NewEncoder(w).Encode(panel.DevicesResponse{Users: map[int][]string{42: {"198.51.100.2"}}})
			return
		}
		json.NewEncoder(w).Encode(panel.DevicesResponse{
			Users: map[int][]string{42: {"198.51.100.2"}}, LocalOnly: map[int][]string{42: {"198.51.100.2"}},
		})
	}))
	defer server.Close()
	cfg := &config.Config{Panel: config.PanelConfig{URL: server.URL, NodeID: 1}}
	s := NewWithControlPlane(cfg, controlplane.NewPanelControlPlane(cfg.Panel, cfg.WS, cfg.Kernel))
	lease, err := s.devices.Acquire(42, "u", "192.0.2.1", 1)
	if err != nil {
		t.Fatal(err)
	}
	peer := limiter.TCPSource{Port: 443, Client: netip.MustParseAddrPort("192.0.2.1:1000")}
	lease.SetSource(peer)
	s.devices.UpdatePeers(limiter.TCPPeers{peer: {Silent: time.Minute, Unanswered: 3}})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	hint := controlplane.Event{Type: controlplane.EventSyncDevices, FetchDevices: true}
	s.handleWSEvent(ctx, hint)
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("no initial REST request")
	}
	s.handleWSEvent(ctx, hint)
	close(release)
	for range 2 {
		select {
		case result := <-s.deviceSnapshotResults:
			s.applyGlobalDevices(result.devices)
		case <-ctx.Done():
			t.Fatal("hint received during a REST request did not refresh the snapshot")
		}
	}
	peers := limiter.TCPPeers{peer: {}}
	s.devices.UpdatePeers(peers)
	if ips, _, _, _ := s.devices.ObserveUser(42, peers); len(ips) != 1 || ips[0] != "192.0.2.1" {
		t.Fatalf("local-only stale IP kept the returning client out: %v", ips)
	}
}

// spendReplacements has two IPs take each other's place as often as an account
// may, and closes their connections. The next IP that does not fit is then
// banned at once, which the tests of what a ban does rely on.
func spendReplacements(t *testing.T, devices *limiter.DeviceManager, uid int) {
	t.Helper()
	var leases []*limiter.DeviceLease
	for i := range 3 {
		lease, err := devices.Acquire(uid, "", []string{"203.0.113.251", "203.0.113.252"}[i%2], 1)
		if err != nil {
			t.Fatal(err)
		}
		leases = append(leases, lease)
	}
	for _, lease := range leases {
		lease.Release()
	}
}
