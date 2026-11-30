package xray

import (
	"context"
	"errors"
	stdnet "net"
	"net/netip"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/limiter"
	"github.com/cedar2025/xboard-node/internal/model"
)

func TestXrayConfiguresSharedAdmissionBeforeStart(t *testing.T) {
	x := New(config.KernelConfig{Type: "xray", DeviceLimitCooldown: 120})
	users := []model.UserSpec{{ID: 1, UUID: "uuid-1", DeviceLimit: 3}}
	lookupCalled := false
	x.SetDeviceLimitFunc(func(uuid string) (int, bool) {
		if uuid != "uuid-1" {
			t.Fatalf("lookup used %q instead of user UUID", uuid)
		}
		lookupCalled = true
		return 1, true
	})
	global := map[int][]string{1: {"9.9.9.9"}}
	x.UpdateGlobalDevices(global)
	global[1][0] = "8.8.8.8" // The cached bootstrap must own a copy.
	ld := newTestDispatcher()
	x.attachDispatcher(ld)
	x.configureDispatcher(ld, users)
	link, raw := testLink()
	ld.innerDisp = &testInnerDispatcher{link: link}
	if _, err := ld.Dispatch(userContext(1, "9.9.9.9"), target(true)); err != nil {
		t.Fatalf("bootstrap IP was not restored: %v", err)
	}
	if !lookupCalled {
		t.Fatal("shared service lookup was not consulted")
	}
	if _, err := ld.Dispatch(userContext(1, "1.1.1.1"), target(true)); !errors.Is(err, limiter.ErrDeviceLimit) {
		t.Fatal("dynamic limit ignored in favor of user-spec fallback")
	}
	waitWriter(t, raw)
}

func TestXrayDrainingDispatcherUsesCurrentUnlimitedLimit(t *testing.T) {
	x := New(config.KernelConfig{Type: "xray"})
	limits := limiter.New()
	users := []model.UserSpec{{ID: 1, UUID: "uuid-1", DeviceLimit: 1}}
	limits.UpdateUsers(users)
	x.SetDeviceLimitFunc(limits.GetDeviceLimitByUUID)
	draining := newTestDispatcher()
	x.attachDispatcher(draining)
	x.configureDispatcher(draining, users)
	first, _, _, err := draining.acquire(userContext(1, "192.0.2.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer first.Release()
	users = []model.UserSpec{{ID: 1, UUID: "uuid-1"}}
	limits.UpdateUsers(users)
	current := newTestDispatcher()
	x.attachDispatcher(current)
	x.configureDispatcher(current, users)
	second, _, _, err := current.acquire(userContext(1, "198.51.100.2"))
	if err != nil {
		t.Fatal(err)
	}
	defer second.Release()
	next, _, _, err := draining.acquire(userContext(1, "192.0.2.1"))
	if err != nil {
		t.Fatalf("new stream on the draining instance after removing the limit: %v", err)
	}
	next.Release()
}

func TestXrayGlobalStateAndForceCloseAdapters(t *testing.T) {
	x := New(config.KernelConfig{Type: "xray"})
	ld := newTestDispatcher()
	x.attachDispatcher(ld)
	x.limitDispatcher = ld
	x.users = []model.UserSpec{{ID: 1, UUID: "uuid-1", DeviceLimit: 1}, {ID: 2, UUID: "uuid-2"}}
	x.updateDispatcherLimits(x.users)
	x.UpdateGlobalDevices(map[int][]string{1: {"8.8.8.8", "9.9.9.9"}})
	x.ClearGlobalDevices()
	first, writer1 := testLink()
	ld.innerDisp = &testInnerDispatcher{link: first}
	if _, err := ld.Dispatch(userContext(1, "1.1.1.1"), target(false)); err != nil {
		t.Fatal(err)
	}
	second, writer2 := testLink()
	ld.innerDisp = &testInnerDispatcher{link: second}
	if _, err := ld.Dispatch(userContext(2, "2.2.2.2"), target(true)); err != nil {
		t.Fatal(err)
	}
	if err := x.CloseUserConnections(context.Background(), "uuid-1"); err != nil {
		t.Fatal(err)
	}
	waitWriter(t, writer1)
	select {
	case <-writer2.closed:
		t.Fatal("closing one user affected another")
	default:
	}
	leaseID := second.Writer.(*closeTrackingWriter).lease.ID()
	if err := x.CloseConnection(context.Background(), leaseID); err != nil {
		t.Fatal(err)
	}
	waitWriter(t, writer2)
	if ld.devices.ActiveCount() != 0 {
		t.Fatal("force-close adapters left live IP slots")
	}
}

func TestXrayRestartKeepsDrainingSessionsAndLateSnapshots(t *testing.T) {
	x := New(config.KernelConfig{Type: "xray"})
	users := []model.UserSpec{{ID: 1, UUID: "uuid-1", DeviceLimit: 1}}
	old := newTestDispatcher()
	x.attachDispatcher(old)
	x.configureDispatcher(old, users)
	spendReplacements(t, x.devices, 1, "uuid-1")
	link, _ := testLink()
	old.innerDisp = &testInnerDispatcher{link: link}
	if _, err := old.Dispatch(userContext(1, "1.1.1.1"), target(false)); err != nil {
		t.Fatal(err)
	}

	// The replacement is configured before it is swapped in; the old instance
	// keeps draining its session meanwhile.
	next := newTestDispatcher()
	x.attachDispatcher(next)
	x.configureDispatcher(next, users)
	if _, err := next.Dispatch(userContext(1, "2.2.2.2"), target(false)); !errors.Is(err, limiter.ErrDeviceLimit) {
		t.Fatalf("draining session's IP was not counted after restart: %v", err)
	}
	if old.devices.ActiveCount() != 0 || next.devices.ActiveCount() != 0 {
		t.Fatal("breach on the new instance did not kick the draining session")
	}

	// A snapshot arriving before the swap must reach the replacement.
	x.devices.CloseUser(1)
	other := New(config.KernelConfig{Type: "xray"})
	fresh := newTestDispatcher()
	other.attachDispatcher(fresh)
	other.configureDispatcher(fresh, users)
	other.UpdateGlobalDevices(map[int][]string{1: {"9.9.9.9"}})
	if _, err := fresh.Dispatch(userContext(1, "3.3.3.3"), target(false)); !errors.Is(err, limiter.ErrDeviceLimit) {
		t.Fatalf("snapshot received before swap was lost: %v", err)
	}
}

func TestClientSourceIsOnlyKnownForSessionsOverTCP(t *testing.T) {
	address := net.ParseAddress("192.0.2.1")
	for _, test := range []struct {
		source net.Destination
		direct bool
		want   limiter.TCPSource
	}{
		{net.TCPDestination(address, 5000), true, limiter.TCPSource{Port: 443, Client: netip.MustParseAddrPort("192.0.2.1:5000")}},
		{net.UDPDestination(address, 5000), true, limiter.TCPSource{}},
		{net.TCPDestination(address, 5000), false, limiter.TCPSource{}}, // possibly a CDN
	} {
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Source: test.source, Local: net.TCPDestination(net.AnyIP, 443)})
		if got := (&LimitDispatcher{directTCP: test.direct}).clientSource(ctx); got != test.want {
			t.Errorf("%v, direct=%v: source = %v, want %v", test.source, test.direct, got, test.want)
		}
	}
}

func TestSourcesAreOnlyKnownOnPlainTCPTransports(t *testing.T) {
	for network, want := range map[string]bool{"tcp": true, "raw": true, "ws": false, "grpc": false, "httpupgrade": false, "xhttp": false} {
		x := New(config.KernelConfig{Type: "xray", LogLevel: "error"})
		port := testTCPListener(t)
		number := port.Addr().(*stdnet.TCPAddr).Port
		port.Close()
		node := &model.NodeSpec{Protocol: "vless", Network: network, ListenIP: "127.0.0.1", ServerPort: number}
		if err := x.Start(node, []model.UserSpec{{ID: 1, UUID: "11111111-1111-4111-8111-111111111111"}}, kernel.TLSCert{}); err != nil {
			t.Fatal(err)
		}
		if got := x.limitDispatcher.directTCP; got != want {
			t.Errorf("%s: sources known = %v", network, got)
		}
		x.Stop()
	}
}

func TestXrayReportsProxyHeaderSupportFromTheRunningListener(t *testing.T) {
	for _, test := range []struct {
		protocol string
		settings map[string]any
		want     bool
	}{
		{"vmess", nil, false},
		{"vmess", map[string]any{"acceptProxyProtocol": true}, true},
		{"vmess", map[string]any{"proxyProtocolTrustedIPs": []string{"192.0.2.100/32"}}, true},
		{"vmess", map[string]any{"acceptProxyProtocol": "false"}, false},
		{"socks", map[string]any{"acceptProxyProtocol": true}, false}, // not applied to this listener
	} {
		x := New(config.KernelConfig{Type: "xray", LogLevel: "error"})
		port := testTCPListener(t)
		number := port.Addr().(*stdnet.TCPAddr).Port
		port.Close()
		node := &model.NodeSpec{Protocol: test.protocol, Network: "tcp", ListenIP: "127.0.0.1", ServerPort: number,
			NetworkSettings: test.settings}
		if err := x.Start(node, []model.UserSpec{{ID: 1, UUID: "11111111-1111-4111-8111-111111111111"}}, kernel.TLSCert{}); err != nil {
			t.Fatal(err)
		}
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{
			Source: net.TCPDestination(net.ParseAddress("192.0.2.1"), 5000), Local: net.TCPDestination(net.AnyIP, net.Port(number)),
		})
		source := x.limitDispatcher.clientSource(ctx)
		x.Stop()
		if source.ProxyHeaders != test.want {
			t.Errorf("%s %v: source = %v, want PROXY headers %v", test.protocol, test.settings, source, test.want)
		}
	}
}

// spendReplacements has two IPs take each other's place as often as an account
// may, and closes their connections. The next IP that does not fit is then
// banned at once, which the tests of what a ban does rely on.
func spendReplacements(t *testing.T, devices *limiter.DeviceManager, uid int, uuid string) {
	t.Helper()
	var leases []*limiter.DeviceLease
	for i := range 3 {
		lease, err := devices.Acquire(uid, uuid, []string{"203.0.113.251", "203.0.113.252"}[i%2], 1)
		if err != nil {
			t.Fatal(err)
		}
		leases = append(leases, lease)
	}
	for _, lease := range leases {
		lease.Release()
	}
}

// A session from a new IP takes the place, and the link of the earlier IP ends.
func TestXrayNewSourceTakesThePlaceOfTheEarlierOne(t *testing.T) {
	for _, udp := range []bool{false, true} {
		ld := newTestDispatcher()
		ld.UpdateLimits(map[string]int{userEmail(1): 1}, map[string]int{userEmail(1): 1}, nil)
		earlier, raw := testLink()
		ld.innerDisp = &testInnerDispatcher{link: earlier}
		if _, err := ld.Dispatch(userContext(1, "9.9.9.9"), target(udp)); err != nil {
			t.Fatal(err)
		}
		newer, kept := testLink()
		ld.innerDisp = &testInnerDispatcher{link: newer}
		if _, err := ld.Dispatch(userContext(1, "1.1.1.1"), target(udp)); err != nil {
			t.Fatalf("udp %v: the new source was refused: %v", udp, err)
		}
		waitWriter(t, raw)
		select {
		case <-kept.closed:
			t.Fatalf("udp %v: the new session was closed", udp)
		default:
		}
		if ips, count := ld.GetConnectionState(); count != 1 || len(ips[1]) != 1 || !ips[1]["1.1.1.1"] {
			t.Fatalf("udp %v: online %v, %d sessions", udp, ips, count)
		}
	}
}
