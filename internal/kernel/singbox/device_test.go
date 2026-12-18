package singbox

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	shadowsocks "github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing-shadowsocks/shadowaead"
	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	"github.com/sagernet/sing/common/buf"
	singM "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/limiter"
	"github.com/cedar2025/xboard-node/internal/model"
)

type devicePacketConn struct {
	once   sync.Once
	closed chan struct{}
}

func (*devicePacketConn) ReadPacket(*buf.Buffer) (singM.Socksaddr, error) {
	return singM.Socksaddr{}, io.EOF
}
func (*devicePacketConn) WritePacket(b *buf.Buffer, _ singM.Socksaddr) error { b.Release(); return nil }
func (c *devicePacketConn) Close() error                                     { c.once.Do(func() { close(c.closed) }); return nil }
func (*devicePacketConn) LocalAddr() net.Addr                                { return &net.UDPAddr{} }
func (*devicePacketConn) SetDeadline(time.Time) error                        { return nil }
func (*devicePacketConn) SetReadDeadline(time.Time) error                    { return nil }
func (*devicePacketConn) SetWriteDeadline(time.Time) error                   { return nil }

func TestSingBoxUDPAdmissionKicksAndPunishes(t *testing.T) {
	tracker := NewConnTracker(nil)
	tracker.SetUserMap(map[string]int{"user-1": 1})
	tracker.SetDeviceLimitFunc(func(string) (int, bool) { return 1, true })
	spendReplacements(t, tracker.devices, 1, "user-1")
	first := &devicePacketConn{closed: make(chan struct{})}
	wrapped := tracker.RoutedPacketConnection(context.Background(), first, testInboundContext("user-1", "9.9.9.9"), nil, nil)
	if wrapped == first {
		t.Fatal("first UDP source was not admitted")
	}
	_, ips, count := tracker.GetUserTraffic()
	if count != 1 || !ips[1]["9.9.9.9"] {
		t.Fatalf("UDP not counted: %v, %d", ips, count)
	}
	second := &devicePacketConn{closed: make(chan struct{})}
	tracker.RoutedPacketConnection(context.Background(), second, testInboundContext("user-1", "1.1.1.1"), nil, nil)
	for _, c := range []*devicePacketConn{first, second} {
		select {
		case <-c.closed:
		case <-time.After(time.Second):
			t.Fatal("UDP session escaped the kick")
		}
	}
	retry := &devicePacketConn{closed: make(chan struct{})}
	tracker.RoutedPacketConnection(context.Background(), retry, testInboundContext("user-1", "9.9.9.9"), nil, nil)
	select {
	case <-retry.closed:
	default:
		t.Fatal("old UDP IP bypassed cooldown")
	}
	wrapped.Close()
	if tracker.ActiveCount() != 0 {
		t.Fatal("kicked UDP connection leaked a reference")
	}
}

func TestSingBoxRestartKeepsDrainingConnsAndSnapshots(t *testing.T) {
	s := New(config.KernelConfig{})
	s.UpdateGlobalDevices(map[int][]string{1: {"9.9.9.9"}})
	old := NewConnTracker(s.devices.NewScope())
	next := NewConnTracker(s.devices.NewScope())
	for _, tr := range []*ConnTracker{old, next} {
		tr.SetUserMap(map[string]int{"user-1": 1})
		tr.SetDeviceLimitFunc(func(string) (int, bool) { return 2, true })
	}
	first := &devicePacketConn{closed: make(chan struct{})}
	if old.RoutedPacketConnection(context.Background(), first, testInboundContext("user-1", "1.1.1.1"), nil, nil) == first {
		t.Fatal("first source was not admitted")
	}
	second := &devicePacketConn{closed: make(chan struct{})}
	next.RoutedPacketConnection(context.Background(), second, testInboundContext("user-1", "2.2.2.2"), nil, nil)
	select {
	case <-second.closed:
	case <-time.After(time.Second):
		t.Fatal("restart ignored the draining connection or the panel snapshot")
	}
	if old.ActiveCount() != 0 {
		t.Fatal("breach did not kick the draining connection")
	}
}

func TestSingBoxUplinkActivityForDeviceHandoff(t *testing.T) {
	tracker := NewConnTracker(nil)
	tracker.devices.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) { return "", nil })
	tracker.SetUserMap(map[string]int{"user-1": 1})
	tracker.SetDeviceLimitFunc(func(string) (int, bool) { return 1, true })
	raw, peer := net.Pipe()
	defer peer.Close()
	tcp := tracker.RoutedConnection(context.Background(), raw, testInboundContext("user-1", "192.0.2.1"), nil, nil).(*trackedConn)
	defer tcp.Close()
	udp := tracker.RoutedPacketConnection(context.Background(),
		&devicePacketConn{closed: make(chan struct{})}, testInboundContext("user-1", "192.0.2.1"), nil, nil).(*trackedPacketConn)
	defer udp.Close()

	_, tcpDown := tcp.UnwrapWriter()
	tcpDown[0](1)
	if _, active, _, _ := tracker.devices.ObserveUser(1, nil); len(active) != 0 {
		t.Fatalf("downlink was counted as client activity: %v", active)
	}

	_, tcpUp := tcp.UnwrapReader()
	tcpUp[0](1)
	if _, active, _, _ := tracker.devices.ObserveUser(1, nil); !slices.Equal(slices.Collect(maps.Keys(active)), []string{"192.0.2.1"}) {
		t.Fatalf("TCP client activity was missed: %v", active)
	}
	tcp.Close()

	if _, _, live, _ := tracker.devices.ObserveUser(1, limiter.TCPPeers{
		tcpSource("192.0.2.1:4000"): {}, tcpSource("192.0.2.1:4001"): {},
	}); len(live) != 0 {
		t.Fatalf("session was tied to another connection: %v", live)
	}
	tracker.SetListener(&model.NodeSpec{ServerPort: 443})
	for _, packet := range []bool{false, true} {
		metadata := testInboundContext("user-1", "192.0.2.1")
		metadata.InboundType = "vmess"
		metadata.Source.Port = 5000
		if packet {
			metadata.Source.Port = 5001
			defer tracker.RoutedPacketConnection(context.Background(), &devicePacketConn{closed: make(chan struct{})}, metadata, nil, nil).Close()
		} else {
			raw, peer := net.Pipe()
			defer peer.Close()
			defer tracker.RoutedConnection(context.Background(), raw, metadata, nil, nil).Close()
		}
		peers := limiter.TCPPeers{{Port: 443, Client: metadata.Source.AddrPort()}: {}}
		if _, _, live, _ := tracker.devices.ObserveUser(1, peers); !slices.Equal(live, []string{"192.0.2.1"}) {
			t.Fatalf("packet=%v: session was not tied to its client's connection: %v", packet, live)
		}
	}

	_, udpUp := udp.UnwrapPacketReader()
	udpUp[0](1)
	if _, active, _, _ := tracker.devices.ObserveUser(1, nil); !slices.Equal(slices.Collect(maps.Keys(active)), []string{"192.0.2.1"}) {
		t.Fatalf("UDP client activity was missed: %v", active)
	}
}

func TestListenersNoticeClientsThatAreGone(t *testing.T) {
	for _, nc := range []*model.NodeSpec{
		{Protocol: "socks", ServerPort: 1080}, {Protocol: "anytls", ServerPort: 1080}, {Protocol: "snell", Version: 5, ServerPort: 1080},
		{Protocol: "snell", Version: 5, PSKMode: "user", ServerPort: 1080, ShadowTLSServer: "example.com"},
	} {
		inbound := buildInbounds(nc, nil, kernel.TLSCert{})[0]
		if inbound["listen_port"] != 1080 || inbound["tcp_keep_alive"] != "30s" || inbound["tcp_keep_alive_interval"] != "10s" || inbound["tcp_keep_alive_count"] != 27 {
			t.Fatalf("%s: listen options = %v", nc.Protocol, inbound)
		}
	}
}

func TestOnlySessionsOverTCPAreTiedToATCPConnection(t *testing.T) {
	for inbound, want := range map[string][2]bool{ // connections, packets
		"vmess": {true, true}, "vless": {true, true}, "trojan": {true, true}, "anytls": {true, true},
		"snell": {true, true}, "mieru TCP": {true, true}, "mieru tcp": {true, true}, "mieru UDP": {false, false}, "mieru": {false, false},
		"shadowsocks": {true, false}, "socks": {true, false}, "mixed": {true, false}, "http": {true, false},
		"hysteria": {false, false}, "hysteria2": {false, false}, "tuic": {false, false}, "naive": {false, false},
	} {
		inboundType, transport, _ := strings.Cut(inbound, " ")
		for i, packet := range []bool{false, true} {
			tracker := NewConnTracker(nil)
			tracker.SetListener(&model.NodeSpec{ServerPort: 443, Transport: transport})
			tracker.SetUserMap(map[string]int{"user-1": 1})
			tracker.SetDeviceLimitFunc(func(string) (int, bool) { return 1, true })
			metadata := testInboundContext("user-1", "192.0.2.1")
			metadata.InboundType = inboundType
			metadata.Source.Port = 5000
			ctx := t.Context()
			if inboundType == "naive" {
				// Naive routes by numeric username with the grant from CONNECT.
				metadata.User = "1"
				ctx = context.WithValue(ctx, httpAuthKey{}, &httpGrant{id: 1, uuid: "user-1"})
			}
			closed := make(chan struct{})
			if packet {
				tracker.RoutedPacketConnection(ctx, &devicePacketConn{closed: closed}, metadata, nil, nil)
			} else {
				raw, peer := net.Pipe()
				go func() { io.Copy(io.Discard, peer); close(closed) }()
				tracker.RoutedConnection(ctx, raw, metadata, nil, nil)
			}
			if tracker.ActiveCount() != 1 {
				t.Fatalf("%s, packet=%v: session was not admitted", inbound, packet)
			}
			source := limiter.TCPSource{Port: 443, Client: metadata.Source.AddrPort()}
			_, _, live, _ := tracker.devices.ObserveUser(1, limiter.TCPPeers{source: {}})
			if tied := len(live) == 1; tied != want[i] {
				t.Errorf("%s, packet=%v: tied to the client's TCP connection = %v", inbound, packet, tied)
			}
			// The client's TCP connection from the same port is dead.
			tracker.devices.UpdatePeers(limiter.TCPPeers{source: {Silent: time.Hour, Unanswered: 3}})
			select {
			case <-closed:
				if !want[i] {
					t.Errorf("%s, packet=%v: closed a session that does not use that connection", inbound, packet)
				}
			case <-time.After(50 * time.Millisecond):
				if want[i] {
					t.Errorf("%s, packet=%v: kept a session whose client is gone", inbound, packet)
				}
			}
		}
	}
}

func TestShadowsocksPacketSourceFollowsItsActualTransport(t *testing.T) {
	// The sing-box fork wraps an SS2022 UoT stream in its own connection
	// before the UoT router sees it.
	for _, cipher := range []string{"aes-128-gcm", "2022-blake3-aes-128-gcm"} {
		t.Run(cipher, func(t *testing.T) { testShadowsocksPacketSource(t, cipher) })
	}
}

func testShadowsocksPacketSource(t *testing.T, cipher string) {
	user := model.UserSpec{ID: 1, UUID: "11111111-1111-4111-8111-111111111111"}
	kernelInstance := New(config.KernelConfig{
		Type: "singbox", ConfigDir: t.TempDir(), LogLevel: "error",
		CustomRoute: []map[string]any{
			{"action": "sniff", "sniffer": []string{"dns"}},
			{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "direct"},
		},
	})
	defer kernelInstance.Stop()
	spec := &model.NodeSpec{Protocol: "shadowsocks", ListenIP: "127.0.0.1", ServerPort: freePort(t), Cipher: cipher}
	ss2022 := strings.HasPrefix(cipher, "2022-")
	if ss2022 {
		spec.ServerKey = base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	}
	if err := kernelInstance.Start(spec, []model.UserSpec{user}, kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	defer kernelInstance.devices.CloseUser(user.ID)
	var method shadowsocks.Method
	var err error
	if ss2022 {
		userKey := make([]byte, 16) // as buildShadowsocks derives it
		copy(userKey, user.UUID)
		method, err = shadowaead_2022.NewWithPassword(cipher, spec.ServerKey+":"+base64.StdEncoding.EncodeToString(userKey), nil)
	} else {
		method, err = shadowaead.New(cipher, nil, user.UUID)
	}
	if err != nil {
		t.Fatal(err)
	}
	target, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	destination := singM.SocksaddrFromNet(target.LocalAddr())
	server := netip.AddrPortFrom(netip.MustParseAddr(spec.ListenIP), uint16(spec.ServerPort))

	for _, transport := range []string{"udp", "tcp"} {
		t.Run(transport, func(t *testing.T) {
			raw, err := net.DialTimeout(transport, server.String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			deadline := time.Now().Add(3 * time.Second)
			raw.SetDeadline(deadline)
			target.SetDeadline(deadline)

			var packets N.NetPacketConn
			if transport == "tcp" {
				stream, err := method.DialConn(raw, uot.RequestDestination(uot.Version))
				if err != nil {
					t.Fatal(err)
				}
				packets, err = (&uot.Client{}).DialConn(stream, false, destination)
				if err != nil {
					t.Fatal(err)
				}
			} else {
				packets = method.DialPacketConn(raw)
			}
			const payload = "packet"
			if _, err := packets.WriteTo([]byte(payload), target.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			data := make([]byte, 64)
			n, client, err := target.ReadFrom(data)
			if err != nil || string(data[:n]) != payload {
				t.Fatalf("UDP destination received %q, %v", data[:n], err)
			}

			// Replies go back through the tracked connection. Since sing
			// de294b3, a UoT connection writes its header into the buffer's
			// front headroom.
			before, _, _, _ := kernelInstance.GetUserTraffic(context.Background())
			var replied int64
			for _, reply := range []string{"reply", strings.Repeat("r", 1200)} {
				if _, err := target.WriteTo([]byte(reply), client); err != nil {
					t.Fatal(err)
				}
				back := make([]byte, 2048)
				n, _, err := packets.ReadFrom(back)
				if err != nil || string(back[:n]) != reply {
					t.Fatalf("client received %d bytes, %v; want %d bytes", n, err, len(reply))
				}
				replied += int64(len(reply))
			}
			// sing counts a packet after writing it, so the client can read
			// the last reply before it is counted.
			var grew int64
			for wait := time.Now().Add(2 * time.Second); ; time.Sleep(5 * time.Millisecond) {
				after, _, _, _ := kernelInstance.GetUserTraffic(context.Background())
				grew = after[user.ID][1] - before[user.ID][1]
				if grew >= replied || time.Now().After(wait) {
					break
				}
			}
			if grew != replied {
				t.Fatalf("download counter grew by %d, want %d", grew, replied)
			}

			peer := netip.MustParseAddrPort(raw.LocalAddr().String())
			source := limiter.TCPSource{Port: server.Port(), Client: peer}
			ips, _, live, _ := kernelInstance.devices.ObserveUser(user.ID, limiter.TCPPeers{source: {}})
			if !slices.Equal(ips, []string{peer.Addr().String()}) {
				t.Fatalf("device IPs = %v, want %v", ips, peer.Addr())
			}
			var wantLive []string
			if transport == "tcp" {
				wantLive = ips
			}
			if !slices.Equal(live, wantLive) {
				t.Fatalf("live IPs = %v, want %v", live, wantLive)
			}
		})
	}
}

func tcpSource(client string) limiter.TCPSource {
	return limiter.TCPSource{Port: 443, Client: netip.MustParseAddrPort(client)}
}

func TestSourceIsTheNodesPortAndTheClient(t *testing.T) {
	tracker := NewConnTracker(nil)
	metadata := testInboundContext("user-1", "192.0.2.1")
	metadata.InboundType = "vless"
	metadata.Source.Port = 5000
	if got := tracker.source(metadata, nil); got != (limiter.TCPSource{}) {
		t.Fatalf("source without a known listener = %v", got)
	}
	for network, want := range map[string]limiter.TCPSource{
		"": tcpSource("192.0.2.1:5000"), "tcp": tcpSource("192.0.2.1:5000"), "ws": {}, "grpc": {}, "httpupgrade": {}, "h2": {},
	} {
		tracker.SetListener(&model.NodeSpec{ServerPort: 443, Network: network})
		if got := tracker.source(metadata, nil); got != want {
			t.Errorf("%q: source = %v, want %v", network, got, want)
		}
	}
	// FakeIP puts the requested destination into the metadata.
	tracker.SetListener(&model.NodeSpec{ServerPort: 443})
	metadata.OriginDestination.Port, metadata.FakeIP = 80, true
	if got := tracker.source(metadata, nil); got != tcpSource("192.0.2.1:5000") {
		t.Errorf("source of a FakeIP request = %v", got)
	}
}

// Sessions from before and after a reload that moves the listener are looked
// up under the port they arrived on while the earlier ones drain.
func TestReloadedPortKeepsBothSources(t *testing.T) {
	users := []model.UserSpec{{ID: 1, UUID: "11111111-1111-4111-8111-111111111111"}}
	open := func(s *SingBox) {
		metadata := testInboundContext(users[0].UUID, "192.0.2.1")
		metadata.InboundType = "anytls" // does not pass on the port
		metadata.Source.Port = 5000
		raw, peer := net.Pipe()
		t.Cleanup(func() { peer.Close() })
		s.connTracker.RoutedConnection(context.Background(), raw, metadata, nil, nil)
	}
	// Both ports come from freePort, which another listener can take before
	// sing-box binds it (see startOnFreePort). A bind failure starts over on
	// a new instance: a failed Reload restores the previous inbound, and if
	// that fails too, the instance is not worth reusing.
	var s *SingBox
	var ports []uint16
	for attempt := 1; ; attempt++ {
		var err error
		s, err = startOnFreePort(t, users, func() *SingBox {
			s := New(config.KernelConfig{Type: "singbox", ConfigDir: t.TempDir(), LogLevel: "error", CustomConfigData: map[string]any{}})
			s.SetDeviceLimitFunc(func(string) (int, bool) { return 5, true })
			return s
		})
		if err != nil {
			t.Fatal(err)
		}
		open(s)
		moved := *s.nodeConfig
		moved.ServerPort = freePort(t)
		ports = []uint16{uint16(s.nodeConfig.ServerPort), uint16(moved.ServerPort)}
		err = s.Reload(&moved, users, kernel.TLSCert{})
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EADDRINUSE) || attempt == 3 {
			t.Fatal(err)
		}
	}
	open(s)
	slices.Sort(ports)
	if got := s.devices.SourcePorts(); !slices.Equal(got, ports) {
		t.Errorf("source ports = %v, want %v", got, ports)
	}
}

// Sessions inside connections from before the change must not be taken for
// sessions over plain TCP, so the running instance is replaced.
func TestTransportChangeReplacesTheInstance(t *testing.T) {
	for name, specs := range map[string][2]model.NodeSpec{
		"to tcp":   {{Protocol: "vmess", Network: "ws"}, {Protocol: "vmess", Network: "tcp"}},
		"from tcp": {{Protocol: "vmess", Network: "tcp"}, {Protocol: "vmess", Network: "ws"}},
		"mieru":    {{Protocol: "mieru", Transport: "UDP"}, {Protocol: "mieru", Transport: "TCP"}},
	} {
		s := New(config.KernelConfig{Type: "singbox", ConfigDir: t.TempDir(), LogLevel: "error", CustomConfigData: map[string]any{}})
		users := []model.UserSpec{{ID: 1, UUID: "11111111-1111-4111-8111-111111111111"}}
		port := freePort(t)
		for i := range specs {
			specs[i].ListenIP, specs[i].ServerPort = "127.0.0.1", port
		}
		if err := s.Start(&specs[0], users, kernel.TLSCert{}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := s.Reload(&specs[1], users, kernel.TLSCert{}); !errors.Is(err, errRestartRequired) {
			t.Errorf("%s: reload = %v", name, err)
		}
		if err := s.Reload(&specs[0], users, kernel.TLSCert{}); err != nil {
			t.Errorf("%s: unchanged transport: %v", name, err)
		}
		s.Stop()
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

// UDP has no connection the node could ask about, and needs none: the new
// source takes the place and the earlier session is closed.
func TestSingBoxNewSourceTakesThePlaceOfTheEarlierOne(t *testing.T) {
	tracker := NewConnTracker(nil)
	tracker.SetUserMap(map[string]int{"user-1": 1})
	tracker.SetDeviceLimitFunc(func(string) (int, bool) { return 1, true })
	first := &devicePacketConn{closed: make(chan struct{})}
	tracker.RoutedPacketConnection(context.Background(), first, testInboundContext("user-1", "9.9.9.9"), nil, nil)
	second := &devicePacketConn{closed: make(chan struct{})}
	if tracker.RoutedPacketConnection(context.Background(), second, testInboundContext("user-1", "1.1.1.1"), nil, nil) == second {
		t.Fatal("the new source was refused")
	}
	select {
	case <-first.closed:
	case <-time.After(time.Second):
		t.Fatal("the earlier session stayed open")
	}
	select {
	case <-second.closed:
		t.Fatal("the new session was closed")
	default:
	}
	if _, ips, count := tracker.GetUserTraffic(); count != 1 || len(ips[1]) != 1 || !ips[1]["1.1.1.1"] {
		t.Fatalf("online %v, %d sessions", ips, count)
	}
}
