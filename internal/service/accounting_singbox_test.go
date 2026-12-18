package service

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/kernel/singbox"
	"github.com/cedar2025/xboard-node/internal/model"
	"golang.org/x/net/proxy"
)

// Traffic and device occupancy across the listener changes of the sync flow
// (acceptance 7-10), on a real sing-box instance. Each user's payload must be
// reported exactly once, whichever instance carried it. A revoked user's
// connections and device slots are released when the listener changes; a
// legitimate user keeps one slot per IP across the old and the new listener,
// and releases it when the last connection closes.
func TestSingBoxListenerChangeAccountsTrafficAndDevices(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(spec *model.NodeSpec, busyPort int) *model.NodeSpec
		failed bool
	}{
		// Same-port rebuild: the old instance drains next to the new one.
		{name: "rebuild", change: func(spec *model.NodeSpec, _ int) *model.NodeSpec {
			next := *spec
			next.CustomOutbounds = []model.OutboundConfig{{Tag: "spare", Protocol: "http", Settings: map[string]any{"server": "127.0.0.1", "server_port": 2}}}
			return &next
		}},
		// Failed move: the previous config is started again.
		{name: "failed rebuild", failed: true, change: func(spec *model.NodeSpec, busyPort int) *model.NodeSpec {
			next := *spec
			next.ServerPort = busyPort
			return &next
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testListenerChangeAccounting(t, tc.change, tc.failed)
		})
	}
}

func testListenerChangeAccounting(t *testing.T, change func(*model.NodeSpec, int) *model.NodeSpec, failed bool) {
	ctx := context.Background()
	const uuidA, uuidB = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	target := echoTarget(t)
	reserve, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := reserve.Addr().(*net.TCPAddr).Port
	reserve.Close()
	busy, err := net.Listen("tcp", "[::]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox", ConfigDir: t.TempDir(), LogLevel: "error",
		CustomRoute: []map[string]any{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "direct"}}}}
	s := NewWithControlPlane(cfg, &kernelTestControlPlane{})
	hooked := &preflightHook{SingBox: s.kernel.(*singbox.SingBox)}
	s.kernel = hooked
	defer s.kernel.Stop()
	s.mailbox.MarkReady()
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: uuidA}, {ID: 2, UUID: uuidB}})
	spec := &model.NodeSpec{Protocol: "socks", ListenIP: "127.0.0.1", ServerPort: port}
	s.applyConfigUpdate(ctx, spec)
	if !s.kernel.IsRunning() {
		t.Fatal("node did not start")
	}
	dial := func(uuid string) net.Conn {
		t.Helper()
		d, _ := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", port), &proxy.Auth{User: uuid, Password: uuid}, &net.Dialer{Timeout: time.Second})
		c, err := d.Dial("tcp", target)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	// echo sends n bytes and reads them back: n up and n down.
	echo := func(c net.Conn, n int) error {
		c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(make([]byte, n)); err != nil {
			return err
		}
		_, err := io.ReadFull(c, make([]byte, n))
		return err
	}
	devices := func() (map[int]map[string]bool, int) {
		alive, conns := s.devices.Snapshot()
		return alive, conns
	}
	// waitFor bounds every wait and names what it waited for.
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				alive, conns := devices()
				t.Fatalf("timed out waiting for %s (devices=%v conns=%d)", what, alive, conns)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	want := map[int]int64{}
	send := func(c net.Conn, uid, n int) {
		t.Helper()
		if err := echo(c, n); err != nil {
			t.Fatalf("user %d tunnel: %v", uid, err)
		}
		want[uid] += int64(n)
	}

	oldA, oldB := dial(uuidA), dial(uuidB)
	defer oldA.Close()
	defer oldB.Close()
	send(oldA, 1, 1000)
	send(oldB, 2, 2000)
	s.trackAndEnforce(ctx) // part of the traffic is sampled before the change
	if alive, conns := devices(); conns != 2 || len(alive[1]) != 1 || len(alive[2]) != 1 {
		t.Fatalf("before the change: devices=%v conns=%d", alive, conns)
	}

	// B is revoked while the change checks the new config.
	hooked.onCheck = func() {
		hooked.onCheck = nil
		s.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "remove",
			DeltaUsers: []model.UserSpec{{ID: 2, UUID: uuidB}}})
	}
	next := change(spec, busy.Addr().(*net.TCPAddr).Port)
	s.applyConfigUpdate(ctx, next)
	if (s.pendingConfig != nil) != failed || s.lastConfig.ServerPort != port || !s.kernel.IsRunning() {
		t.Fatalf("change outcome: pending=%v port=%d", s.pendingConfig != nil, s.lastConfig.ServerPort)
	}
	s.drainMailbox(ctx)

	// The device slot is released before the asynchronous connection close.
	waitFor("the revoked user's slot to be released", func() bool {
		alive, conns := devices()
		return conns == 1 && len(alive[2]) == 0
	})
	requireRevokedTunnelClosed(t, oldB)

	// A keeps using the old tunnel and opens one on the serving listener:
	// two connections, one device.
	send(oldA, 1, 500)
	newA := dial(uuidA)
	send(newA, 1, 300)
	if alive, conns := devices(); conns != 2 || len(alive[1]) != 1 {
		t.Fatalf("legitimate user across listeners: devices=%v conns=%d", alive, conns)
	}

	oldA.Close()
	newA.Close()
	waitFor("every slot to be released", func() bool {
		alive, conns := devices()
		return conns == 0 && len(alive[1]) == 0
	})

	// The old instance finishes its drain once its last connection closed.
	// Collect until the totals stop changing, then once more.
	got := map[int][2]int64{}
	collect := func() {
		s.trackAndEnforce(ctx)
		for uid, v := range s.tracker.FlushTraffic() {
			cur := got[uid]
			got[uid] = [2]int64{cur[0] + v[0], cur[1] + v[1]}
		}
	}
	collect()
	waitFor("the reported traffic to reach the payload sent", func() bool {
		collect()
		return got[1][0] >= want[1] && got[1][1] >= want[1] && got[2][0] >= want[2] && got[2][1] >= want[2]
	})
	time.Sleep(300 * time.Millisecond) // past the old instance's recycle poll
	collect()
	for uid, n := range want {
		if got[uid] != [2]int64{n, n} {
			t.Fatalf("user %d reported %v, sent %d each way (all users: %v)", uid, got[uid], n, got)
		}
	}
}

// A write racing the asynchronous close can count as an extra upload even
// when the reply never arrives. Wait for the peer to close without sending.
func requireRevokedTunnelClosed(t *testing.T, c net.Conn) {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var buf [1]byte
	n, err := c.Read(buf[:])
	if n != 0 || !(errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET)) {
		t.Fatalf("waiting for revoked tunnel to close: read %d bytes, err=%v", n, err)
	}
}

// dialVLESS opens a VLESS (no flow, no TLS) TCP tunnel through Xray.
func dialVLESS(port int, uuid, target string) (net.Conn, error) {
	host, p, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	targetPort, _ := strconv.Atoi(p)
	id, err := hex.DecodeString(strings.ReplaceAll(uuid, "-", ""))
	if err != nil {
		return nil, err
	}
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		return nil, err
	}
	req := append([]byte{0}, id...)
	req = append(req, 0, 1, byte(targetPort>>8), byte(targetPort), 1)
	req = append(req, net.ParseIP(host).To4()...)
	if _, err := c.Write(req); err != nil {
		c.Close()
		return nil, err
	}
	return &vlessConn{Conn: c}, nil
}

// vlessConn strips the response header (version, addons) from the first read.
type vlessConn struct {
	net.Conn
	header bool
}

func (c *vlessConn) Read(b []byte) (int, error) {
	if !c.header {
		var h [2]byte
		if _, err := io.ReadFull(c.Conn, h[:]); err != nil {
			return 0, err
		}
		if _, err := io.CopyN(io.Discard, c.Conn, int64(h[1])); err != nil {
			return 0, err
		}
		c.header = true
	}
	return c.Conn.Read(b)
}

// A kernel switch moves the node between sing-box (SOCKS) and Xray (VLESS)
// through the sync flow. The old kernel drains in stopAndCollect, so each
// user's traffic on both kernels must be reported exactly once. A user
// revoked in the switching batch loses its tunnel and slot at once; a user
// with tunnels on both kernels holds one slot per IP, released when both
// close.
func TestKernelSwitchAccountsTrafficAndDevices(t *testing.T) {
	for _, tc := range []struct {
		name     string
		from, to string
		samePort bool
	}{
		{"sing-box to Xray, same port", "socks", "vless", true},
		{"Xray to sing-box, same port", "vless", "socks", true},
		{"sing-box to Xray, new port", "socks", "vless", false},
		{"Xray to sing-box, new port", "vless", "socks", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testKernelSwitchAccounting(t, tc.from, tc.to, tc.samePort)
		})
	}
}

func testKernelSwitchAccounting(t *testing.T, from, to string, samePort bool) {
	ctx := context.Background()
	const uuidA, uuidB = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	target := echoTarget(t)
	freePort := func() int {
		t.Helper()
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().(*net.TCPAddr).Port
	}
	// Route the echo target directly, in the running kernel's own format.
	// Xray's direct outbound also needs a firewall exception for loopback.
	_, echoPort, _ := net.SplitHostPort(target)
	routeTo := func(kcfg *config.KernelConfig, protocol string) {
		if protocol == "vless" {
			kcfg.CustomRoute = []map[string]any{{"type": "field", "ip": []string{"127.0.0.1/32"}, "outboundTag": "direct"}}
			kcfg.CustomOutbound = []map[string]any{{"tag": "direct", "protocol": "freedom", "settings": map[string]any{
				"finalRules": []map[string]any{{"action": "allow", "ip": []string{"127.0.0.1/32"}, "port": echoPort}}}}}
			return
		}
		kcfg.CustomRoute = []map[string]any{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "direct"}}
		kcfg.CustomOutbound = nil
	}
	oldPort, newPort := freePort(), 0
	if samePort {
		newPort = oldPort
	} else {
		newPort = freePort()
	}
	cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox", ConfigDir: t.TempDir(), LogLevel: "error"}}
	routeTo(&cfg.Kernel, from)
	s := NewWithControlPlane(cfg, &kernelTestControlPlane{})
	s.mailbox.MarkReady()
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: uuidA}, {ID: 2, UUID: uuidB}})
	s.applyConfigUpdate(ctx, &model.NodeSpec{Protocol: from, Network: "tcp", ListenIP: "127.0.0.1", ServerPort: oldPort})
	if !s.kernel.IsRunning() || s.kernelType != model.ResolveKernelForNode(&model.NodeSpec{Protocol: from}, "singbox") {
		t.Fatalf("node did not start on the %s kernel (kernel %s)", from, s.kernelType)
	}
	defer func() { s.kernel.Stop() }()
	dial := func(protocol string, port int, uuid string) (net.Conn, error) {
		if protocol == "vless" {
			return dialVLESS(port, uuid, target)
		}
		d, _ := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", port), &proxy.Auth{User: uuid, Password: uuid}, &net.Dialer{Timeout: time.Second})
		return d.Dial("tcp", target)
	}
	echo := func(c net.Conn, n int) error {
		c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(make([]byte, n)); err != nil {
			return err
		}
		_, err := io.ReadFull(c, make([]byte, n))
		return err
	}
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				alive, conns := s.devices.Snapshot()
				t.Fatalf("timed out waiting for %s (devices=%v conns=%d)", what, alive, conns)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	want := map[int]int64{}
	mustDial := func(protocol string, port int, uuid string) net.Conn {
		t.Helper()
		c, err := dial(protocol, port, uuid)
		if err != nil {
			t.Fatalf("%s tunnel: %v", protocol, err)
		}
		return c
	}
	send := func(c net.Conn, uid, n int) {
		t.Helper()
		if err := echo(c, n); err != nil {
			t.Fatalf("user %d tunnel: %v", uid, err)
		}
		want[uid] += int64(n)
	}

	// More than A sends on the old kernel: without a counter reset on the
	// switch, the new kernel's total would be taken as a continuation.
	const newBytes = 3000
	oldA, oldB := mustDial(from, oldPort, uuidA), mustDial(from, oldPort, uuidB)
	defer oldA.Close()
	defer oldB.Close()
	send(oldA, 1, 1000)
	send(oldB, 2, 2000)
	s.trackAndEnforce(ctx)
	if alive, conns := s.devices.Snapshot(); conns != 2 || len(alive[1]) != 1 || len(alive[2]) != 1 {
		t.Fatalf("before the switch: devices=%v conns=%d", alive, conns)
	}

	// While the old kernel drains, A finishes its old tunnel. On a new port
	// the new kernel already serves, so A uses both kernels at once.
	stopStarted := make(chan struct{})
	s.kernel = &stopSignalKernel{Kernel: s.kernel, stopStarted: stopStarted}
	type drained struct {
		err        error
		newA       net.Conn
		conns, ips int
	}
	during := make(chan drained, 1)
	go func() {
		var d drained
		defer func() { during <- d }()
		select {
		case <-stopStarted:
		case <-time.After(5 * time.Second):
			d.err = fmt.Errorf("old kernel never stopped")
			return
		}
		if !samePort {
			if d.newA, d.err = dial(to, newPort, uuidA); d.err != nil {
				return
			}
			if d.err = echo(d.newA, newBytes); d.err != nil {
				return
			}
			alive, conns := s.devices.Snapshot()
			d.conns, d.ips = conns, len(alive[1])
		}
		d.err = echo(oldA, 500)
		oldA.Close()
	}()
	routeTo(&s.cfg.Kernel, to)
	s.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncConfig, Config: &model.NodeSpec{Protocol: to, Network: "tcp", ListenIP: "127.0.0.1", ServerPort: newPort}})
	s.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{{ID: 2, UUID: uuidB}}})
	start := time.Now()
	s.drainMailbox(ctx)
	switched := time.Since(start)
	d := <-during
	if d.err != nil {
		t.Fatalf("during the drain: %v", d.err)
	}
	want[1] += 500
	if s.pendingConfig != nil || s.lastConfig.Protocol != to || s.kernelType != model.ResolveKernelForNode(&model.NodeSpec{Protocol: to}, "singbox") {
		t.Fatalf("switch to %s did not complete (kernel %s)", to, s.kernelType)
	}
	if switched > 3*time.Second {
		t.Fatalf("switch waited %v: the old kernel drained to its timeout", switched)
	}
	newA := d.newA
	if samePort {
		newA = mustDial(to, newPort, uuidA)
		if err := echo(newA, newBytes); err != nil {
			t.Fatal(err)
		}
	} else if d.conns != 2 || d.ips != 1 {
		t.Fatalf("A on both kernels: conns=%d ips=%d, want 2 connections on 1 slot", d.conns, d.ips)
	}
	want[1] += newBytes
	defer newA.Close()

	// B was revoked in the switching batch.
	waitFor("the revoked user's slot to be released", func() bool {
		alive, _ := s.devices.Snapshot()
		return len(alive[2]) == 0
	})
	requireRevokedTunnelClosed(t, oldB)
	if c, err := dial(to, newPort, uuidB); err == nil {
		err = echo(c, 1)
		c.Close()
		if err == nil {
			t.Fatal("revoked user reached the new kernel")
		}
	}

	newA.Close()
	waitFor("every slot to be released", func() bool {
		alive, conns := s.devices.Snapshot()
		return conns == 0 && len(alive[1]) == 0 && len(alive[2]) == 0
	})
	got := map[int][2]int64{}
	collect := func() {
		s.trackAndEnforce(ctx)
		for uid, v := range s.tracker.FlushTraffic() {
			cur := got[uid]
			got[uid] = [2]int64{cur[0] + v[0], cur[1] + v[1]}
		}
	}
	waitFor("the reported traffic to reach the payload sent", func() bool {
		collect()
		return got[1][0] >= want[1] && got[1][1] >= want[1] && got[2][0] >= want[2] && got[2][1] >= want[2]
	})
	time.Sleep(300 * time.Millisecond)
	collect()
	for uid, n := range want {
		if got[uid] != [2]int64{n, n} {
			t.Fatalf("user %d reported %v, sent %d each way (all users: %v)", uid, got[uid], n, got)
		}
	}
}

// Removing the last user stops the listener. Its last bytes are still
// reported, its device slot is released, and traffic after it is granted
// again is counted once. The same holds when the removal arrives together
// with a config change, which stops the listener on another path.
func TestSingBoxLastUserRemovalAccountsTrafficAndDevices(t *testing.T) {
	t.Run("removal", func(t *testing.T) { testLastUserRemovalAccounting(t, false) })
	t.Run("removal with a config change", func(t *testing.T) { testLastUserRemovalAccounting(t, true) })
}

func testLastUserRemovalAccounting(t *testing.T, withConfig bool) {
	ctx := context.Background()
	const uuid = "11111111-1111-4111-8111-111111111111"
	target := echoTarget(t)
	reserve, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := reserve.Addr().(*net.TCPAddr).Port
	reserve.Close()
	cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox", ConfigDir: t.TempDir(), LogLevel: "error",
		CustomRoute: []map[string]any{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "direct"}}}}
	s := NewWithControlPlane(cfg, &kernelTestControlPlane{})
	defer func() { s.kernel.Stop() }()
	s.mailbox.MarkReady()
	user := model.UserSpec{ID: 1, UUID: uuid}
	s.updateUserState([]model.UserSpec{user})
	s.applyConfigUpdate(ctx, &model.NodeSpec{Protocol: "socks", ListenIP: "127.0.0.1", ServerPort: port})
	if !s.kernel.IsRunning() {
		t.Fatal("node did not start")
	}
	echo := func(n int) net.Conn {
		d, _ := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", port), &proxy.Auth{User: uuid, Password: uuid}, &net.Dialer{Timeout: time.Second})
		c, err := d.Dial("tcp", target)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(make([]byte, n)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, make([]byte, n)); err != nil {
			t.Fatal(err)
		}
		return c
	}
	var reported [2]int64
	sample := func() {
		s.trackAndEnforce(ctx)
		v := s.tracker.FlushTraffic()[1]
		reported[0], reported[1] = reported[0]+v[0], reported[1]+v[1]
	}
	c := echo(1000)
	defer c.Close()
	sample()
	if s.tracker.CurrentOnline()[1] != 1 {
		t.Fatal("fixture: the user is not online before the removal")
	}
	if _, err := c.Write(make([]byte, 700)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 700)); err != nil {
		t.Fatal(err)
	}
	if withConfig {
		reserve, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port = reserve.Addr().(*net.TCPAddr).Port
		reserve.Close()
		s.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncConfig, Config: &model.NodeSpec{Protocol: "socks", ListenIP: "127.0.0.1", ServerPort: port}})
	}
	s.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{user}})
	s.drainMailbox(ctx)
	sample()
	if s.kernel.IsRunning() || reported != [2]int64{1700, 1700} || s.tracker.CurrentOnline()[1] != 0 || len(s.tracker.SnapshotAliveIPs()[1]) != 0 {
		t.Fatalf("after removing the last user: running=%v reported=%v online=%d", s.kernel.IsRunning(), reported, s.tracker.CurrentOnline()[1])
	}
	s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "add", DeltaUsers: []model.UserSpec{user}})
	// More than before the stop, so a counter that restarted from zero
	// would show as missing traffic.
	defer echo(3000).Close()
	sample()
	if reported != [2]int64{4700, 4700} {
		t.Fatalf("traffic after the next grant: reported %v, want [4700 4700]", reported)
	}
}
