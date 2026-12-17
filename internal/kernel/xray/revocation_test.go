package xray

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/cedar2025/xboard-node/internal/limiter"
	"io"
	stdnet "net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
)

func TestRevokedMuxIdentityCannotDispatch(t *testing.T) {
	ld := newTestDispatcher()
	ld.UpdateLimits(map[string]int{userEmail(1): 1}, nil, nil)
	oldContext := userContext(1, "1.1.1.1")
	ld.UpdateLimits(map[string]int{userEmail(2): 2}, nil, nil)
	link, _ := testLink()
	ld.innerDisp = &testInnerDispatcher{link: link}
	if _, err := ld.Dispatch(oldContext, target(false)); err == nil {
		t.Fatal("revoked Mux identity dispatched a new session")
	}
}

func TestMuxWorkerRejectsRevokedOuterIdentity(t *testing.T) {
	for _, transition := range []string{"removed", "draining instance", "changed UUID"} {
		t.Run(transition, func(t *testing.T) {
			old := model.UserSpec{ID: 1, UUID: "11111111-1111-4111-8111-111111111111"}
			next := model.UserSpec{ID: 1, UUID: "22222222-2222-4222-8222-222222222222"}
			ld, ctx := liveTestDispatcher(t)
			ld.SetDeviceLimitFunc(nil, map[int]string{old.ID: old.UUID})
			ld.devices.UpdateUsers([]model.UserSpec{old})
			user, err := toMemoryUser("vless", &model.NodeSpec{}, old)
			if err != nil {
				t.Fatal(err)
			}
			si := *session.InboundFromContext(ctx)
			si.User = user
			ctx = session.ContextWithInbound(ctx, &si)
			reader, writer := pipe.New()
			worker := multiplex.NewServerWorker(ctx, ld.DispatchLink, &buf.Link{Reader: reader, Writer: buf.Discard}, ld)
			t.Cleanup(func() { worker.Close(); writer.Close() })
			listener := testTCPListener(t)
			listener.(*stdnet.TCPListener).SetDeadline(time.Now().Add(3 * time.Second))
			dest := net.DestinationFromAddr(listener.Addr())
			send := func(id uint16) {
				const payload = "hello"
				meta := multiplex.FrameMetadata{SessionID: id, Target: dest, SessionStatus: multiplex.SessionStatusNew}
				meta.Option.Set(multiplex.OptionData)
				frame := buf.New()
				if err := meta.WriteTo(frame); err != nil {
					frame.Release()
					t.Fatal(err)
				}
				binary.BigEndian.PutUint16(frame.Extend(2), uint16(len(payload)))
				frame.WriteString(payload)
				if err := writer.WriteMultiBuffer(buf.MultiBuffer{frame}); err != nil {
					t.Fatal(err)
				}
			}
			send(1)
			conn, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			payload := make([]byte, 5)
			if _, err := io.ReadFull(conn, payload); err != nil || string(payload) != "hello" {
				t.Fatalf("initial Mux session did not work: %q, %v", payload, err)
			}
			switch transition {
			case "removed":
				ld.UpdateLimits(nil, nil, nil)
				ld.devices.UpdateUsers(nil)
			case "draining instance":
				ld.devices.UpdateUsers(nil) // old dispatcher's identity map stays stale
			case "changed UUID":
				ld.SetDeviceLimitFunc(nil, map[int]string{next.ID: next.UUID})
				ld.devices.UpdateUsers([]model.UserSpec{next})
			}
			if _, err := conn.Read(payload); err != io.EOF {
				t.Fatalf("old session survived revocation: %v", err)
			}
			// Send a real new Mux frame on the original authenticated carrier.
			send(2)
			awaitSignal(t, worker.WaitClosed(), "revoked outer Mux accepted another session")
			if ld.devices.ActiveCount() != 0 {
				t.Fatal("revoked Mux acquired a lease")
			}
		})
	}
}

func TestXrayRekeyUpdatesRealAuthenticator(t *testing.T) {
	for _, method := range []string{"UpdateUsers", "AddUsers", "invalid replacement"} {
		t.Run(method, func(t *testing.T) {
			probe := testTCPListener(t)
			port := probe.Addr().(*stdnet.TCPAddr).Port
			probe.Close()
			x := New(config.KernelConfig{Type: "xray", LogLevel: "error"})
			old := model.UserSpec{ID: 1, UUID: "11111111-1111-4111-8111-111111111111"}
			next := model.UserSpec{ID: 1, UUID: "22222222-2222-4222-8222-222222222222"}
			nc := &model.NodeSpec{Protocol: "vless", ListenIP: "127.0.0.1", ServerPort: port}
			if err := x.Start(nc, []model.UserSpec{old}, kernel.TLSCert{}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { x.devices.UpdateUsers(nil); x.Stop() })
			um, err := x.getUserManager()
			if err != nil {
				t.Fatal(err)
			}
			oldAccount := um.GetUser(context.Background(), userEmail(old.ID))
			if oldAccount == nil {
				t.Fatal("initial account missing")
			}
			if method == "invalid replacement" {
				next.UUID = strings.Repeat("z", 36) // short strings are valid custom Xray IDs
			}
			if method != "AddUsers" {
				_, _, err = x.UpdateUsers([]model.UserSpec{next})
			} else {
				_, err = x.AddUsers([]model.UserSpec{next})
			}
			if method == "invalid replacement" {
				if err == nil {
					t.Fatal("invalid replacement reported success")
				}
				if um.GetUser(context.Background(), userEmail(old.ID)) != oldAccount || x.users[0].UUID != old.UUID {
					t.Fatal("failed rekey lost the valid old account")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			current := um.GetUser(context.Background(), userEmail(next.ID))
			if current == nil || !accountMatchesUUID(current.Account, next.UUID) {
				t.Fatal("new credential was not installed")
			}
			ctx := userContext(1, "1.1.1.1")
			si := session.InboundFromContext(ctx)
			si.User = oldAccount
			if _, _, _, err := x.limitDispatcher.acquire(ctx); err == nil {
				t.Fatal("old authenticated account still admitted")
			}
			si.User = current
			lease, _, _, err := x.limitDispatcher.acquire(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer lease.Release()
		})
	}
}

func TestRemoveLastUserRevokesAllScopesBeforeReturning(t *testing.T) {
	x := New(config.KernelConfig{Type: "xray"})
	x.instance = newTestCore(t)
	x.users = []model.UserSpec{{ID: 1, UUID: "old"}}
	x.running.Store(true)
	for i := 0; i < 2; i++ {
		ld := newTestDispatcher()
		x.attachDispatcher(ld)
		x.configureDispatcher(ld, x.users)
		link, raw := testLink()
		ld.innerDisp = &testInnerDispatcher{link: link}
		if _, err := ld.Dispatch(userContext(1, "1.1.1.1"), target(false)); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ld.ResetConns(); waitWriter(t, raw) })
		if i == 1 {
			x.limitDispatcher = ld
		}
	}
	start := time.Now()
	if removed, err := x.RemoveUsers(x.users); err != nil || removed != 1 {
		t.Fatalf("RemoveUsers = %d, %v", removed, err)
	}
	if _, count := x.devices.Snapshot(); count != 0 {
		t.Fatalf("last user's sessions still active: %d (elapsed %v)", count, time.Since(start))
	}
	if time.Since(start) >= drainTimeout {
		t.Fatal("user revocation waited for graceful drain")
	}
}

// Exercise the real inbound dispatcher. Passing the rebinder directly to a
// Mux worker would hide a wrapper that drops the optional admission hook.
func TestXUDPRebindThroughProtocolInbound(t *testing.T) {
	for _, protocol := range []string{"vless", "vmess"} {
		t.Run(protocol, func(t *testing.T) {
			backend, err := stdnet.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer backend.Close()
			probe := testTCPListener(t)
			port := probe.Addr().(*stdnet.TCPAddr).Port
			probe.Close()

			user := model.UserSpec{ID: 1, UUID: "11111111-1111-4111-8111-111111111111"}
			node := New(config.KernelConfig{
				Type: "xray", LogLevel: "none",
				CustomRoute: []M{{"type": "field", "ip": []string{"127.0.0.1"}, "outboundTag": "echo"}},
				CustomOutbound: []M{{"tag": "echo", "protocol": "freedom", "settings": M{
					"firewall": []M{{"action": "allow", "ip": []string{"127.0.0.1"}}},
				}}},
			})
			var checks atomic.Int32
			node.SetDeviceLimitFunc(func(id string) (int, bool) {
				if id == user.UUID {
					checks.Add(1)
				}
				return 1, true
			})
			spec := &model.NodeSpec{Protocol: protocol, ListenIP: "127.0.0.1", ServerPort: port}
			if err := node.Start(spec, []model.UserSpec{user}, kernel.TLSCert{}); err != nil {
				t.Fatal(err)
			}
			defer func() { node.devices.UpdateUsers(nil); node.Stop() }()

			// Both clients represent the same UDP source, but each opens a new TCP carrier.
			ctx := session.ContextWithInbound(t.Context(), &session.Inbound{
				Name: "socks", Source: net.DestinationFromAddr(backend.LocalAddr()),
			})
			cfg, err := parseConfig(M{"log": M{"loglevel": "none"}, "outbounds": []M{{
				"protocol": protocol, "settings": M{
					"address": "127.0.0.1", "port": port, "id": user.UUID, "encryption": "none",
					"multiplex": M{"xudpMaxInnerConns": 4},
				},
			}}})
			if err != nil {
				t.Fatal(err)
			}
			send := func(payload string) string {
				t.Helper()
				xrayCreationMu.Lock()
				client, err := xrayCore.New(cfg)
				finishXrayLoggerConstruction(client)
				xrayCreationMu.Unlock()
				if err != nil {
					t.Fatal(err)
				}
				defer closeXrayInstance(client)
				if err := client.Start(); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
				defer cancel()
				conn, err := xrayCore.DialUDP(ctx, client)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if _, err := conn.WriteTo([]byte(payload), backend.LocalAddr()); err != nil {
					t.Fatal(err)
				}
				deadline, _ := ctx.Deadline()
				if err := backend.SetDeadline(deadline); err != nil {
					t.Fatal(err)
				}
				var b [16]byte
				n, peer, err := backend.ReadFrom(b[:])
				if err != nil || string(b[:n]) != payload {
					t.Fatalf("first packet = %q, %v, want %q", b[:n], err, payload)
				}
				if _, err := backend.WriteTo(b[:n], peer); err != nil {
					t.Fatal(err)
				}
				// DialUDP ignores read deadlines. Close wakes a blocked ReadFrom.
				stop := context.AfterFunc(ctx, func() { conn.Close() })
				defer stop()
				n, _, err = conn.ReadFrom(b[:])
				if err != nil || string(b[:n]) != payload {
					t.Fatalf("reply = %q, %v, want %q", b[:n], err, payload)
				}
				return peer.String()
			}
			first := send("one")
			if next := send("two"); next != first {
				t.Fatalf("XUDP backend socket changed from %s to %s", first, next)
			}
			if got := checks.Load(); got != 2 {
				t.Fatalf("got %d device checks, want admission and rebind", got)
			}
			traffic, _, count, err := node.GetUserTraffic(ctx)
			if err != nil || count != 1 || traffic[user.ID] != [2]int64{6, 6} {
				t.Fatalf("after rebind: traffic=%v, sessions=%d, err=%v", traffic, count, err)
			}
			node.devices.UpdateUsers(nil)
			if got := node.limitDispatcher.devices.ActiveCount(); got != 0 {
				t.Fatalf("%d leases remain after revocation", got)
			}
		})
	}
}

func TestXUDPCrossUserReusePreservesOwnerSessionAndLease(t *testing.T) {
	u1 := model.UserSpec{ID: 1, UUID: "11111111-1111-4111-8111-111111111111"}
	u2 := model.UserSpec{ID: 2, UUID: "22222222-2222-4222-8222-222222222222"}
	ld, baseCtx := liveTestDispatcher(t)
	ld.directTCP = true
	ld.devices.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) {
		t.Error("same-node Mux session unexpectedly requested a panel handoff")
		return "", nil
	})
	ld.UpdateLimits(
		map[string]int{userEmail(u1.ID): u1.ID, userEmail(u2.ID): u2.ID},
		map[string]int{userEmail(u1.ID): 1, userEmail(u2.ID): 1},
		nil,
	)
	ld.SetDeviceLimitFunc(nil, map[int]string{u1.ID: u1.UUID, u2.ID: u2.UUID})
	ld.devices.UpdateUsers([]model.UserSpec{u1, u2})
	t.Cleanup(func() { ld.devices.UpdateUsers(nil) })

	pc, err := stdnet.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	_ = pc.SetDeadline(time.Now().Add(5 * time.Second))
	dest := net.DestinationFromAddr(pc.LocalAddr())
	gid := [8]byte{0xca, 0xfe, 0xba, 0xbe, 1, 2, 3, 4}

	startWorker := func(u model.UserSpec, ip string) (*multiplex.ServerWorker, *pipe.Writer, *pipe.Reader) {
		memUser, err := toMemoryUser("vless", &model.NodeSpec{}, u)
		if err != nil {
			t.Fatal(err)
		}
		si := *session.InboundFromContext(baseCtx)
		si.User = memUser
		si.Source = net.TCPDestination(net.ParseAddress(ip), 12345)
		si.Local = net.TCPDestination(net.LocalHostIP, 443)
		wctx := session.ContextWithInbound(baseCtx, &si)
		inR, inW := pipe.New()
		outR, outW := pipe.New()
		worker := multiplex.NewServerWorker(wctx, ld.DispatchLink, &buf.Link{Reader: inR, Writer: outW}, ld)
		t.Cleanup(func() {
			worker.Close()
			_ = inW.Close()
			outR.Interrupt()
		})
		return worker, inW, outR
	}

	sendXUDP := func(inW *pipe.Writer, payload string) {
		meta := multiplex.FrameMetadata{
			SessionID:     1,
			Target:        dest,
			SessionStatus: multiplex.SessionStatusNew,
			GlobalID:      gid,
		}
		meta.Option.Set(multiplex.OptionData)
		frame := buf.New()
		frame.UDP = &dest
		if err := meta.WriteTo(frame); err != nil {
			frame.Release()
			t.Fatal(err)
		}
		binary.BigEndian.PutUint16(frame.Extend(2), uint16(len(payload)))
		_, _ = frame.WriteString(payload)
		if err := inW.WriteMultiBuffer(buf.MultiBuffer{frame}); err != nil {
			t.Fatal(err)
		}
	}

	w1, inW1, _ := startWorker(u1, "1.1.1.1")
	sendXUDP(inW1, "ping1")

	recvBuf := make([]byte, 64)
	n, firstNATAddr, err := pc.ReadFrom(recvBuf)
	if err != nil || string(recvBuf[:n]) != "ping1" {
		t.Fatalf("backend read 1 = %q, %v", recvBuf[:n], err)
	}

	source := func(ip string) limiter.TCPPeers {
		return limiter.TCPPeers{{Port: 443, Client: netip.AddrPortFrom(netip.MustParseAddr(ip), 12345)}: {}}
	}
	_, active, live, _ := ld.devices.ObserveUser(u1.ID, source("1.1.1.1"))
	if !slices.Equal(live, []string{"1.1.1.1"}) {
		t.Fatalf("session was not tied to its client's connection: %v", live)
	}
	if _, used := active["1.1.1.1"]; len(active) != 1 || !used {
		t.Fatalf("native XUDP uplink did not confirm source IP: %v", active)
	}

	// Detach u1's outer Mux carrier while keeping u1's XUDP flow cached, then buffer a reply.
	_ = inW1.Close()
	awaitSignal(t, w1.WaitClosed(), "u1 initial outer Mux did not close")
	if _, err := pc.WriteTo([]byte("secret-reply"), firstNATAddr); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)

	// u2 attempts to hijack u1's GlobalID: u2 must be rejected with zero downlink, and u1's session must survive.
	w2, inW2, outR2 := startWorker(u2, "2.2.2.2")
	sendXUDP(inW2, "forged")
	awaitSignal(t, w2.WaitClosed(), "foreign user Mux worker did not close on XUDP hijack")
	if mb, err := outR2.ReadMultiBuffer(); !mb.IsEmpty() {
		defer buf.ReleaseMulti(mb)
		t.Fatalf("foreign user received %d bytes of buffered downlink (err=%v)", mb.Len(), err)
	}

	ips, count := ld.GetConnectionState()
	if count != 1 || !ips[u1.ID]["1.1.1.1"] || len(ips[u2.ID]) != 0 {
		t.Fatalf("connection state corrupted by foreign XUDP attempt: count=%d, ips=%v", count, ips)
	}

	// u1 reconnects from a new IP and reuses the intact XUDP socket + receives the buffered downlink.
	_, inW1b, outR1b := startWorker(u1, "1.1.1.2")
	sendXUDP(inW1b, "ping2")

	n, secondNATAddr, err := pc.ReadFrom(recvBuf)
	if err != nil || string(recvBuf[:n]) != "ping2" {
		t.Fatalf("backend read 2 = %q, %v", recvBuf[:n], err)
	}
	if secondNATAddr.String() != firstNATAddr.String() {
		t.Fatalf("owner XUDP backend socket was replaced: %v -> %v", firstNATAddr, secondNATAddr)
	}

	downMB, err := outR1b.ReadMultiBuffer()
	if err != nil {
		t.Fatalf("owner did not receive buffered downlink after rebind: %v", err)
	}
	var rawDown strings.Builder
	for _, b := range downMB {
		rawDown.Write(b.Bytes())
	}
	buf.ReleaseMulti(downMB)
	if !strings.Contains(rawDown.String(), "secret-reply") {
		t.Fatalf("owner downlink frame missing buffered reply: %q", rawDown.String())
	}

	if _, _, live, _ := ld.devices.ObserveUser(u1.ID, source("1.1.1.1")); len(live) != 0 {
		t.Fatalf("rebound session still follows its earlier connection: %v", live)
	}
	if _, _, live, _ := ld.devices.ObserveUser(u1.ID, source("1.1.1.2")); !slices.Equal(live, []string{"1.1.1.2"}) {
		t.Fatalf("rebound session does not follow its new connection: %v", live)
	}
	ips, count = ld.GetConnectionState()
	if count != 1 || !ips[u1.ID]["1.1.1.2"] || ips[u1.ID]["1.1.1.1"] {
		t.Fatalf("owner lease did not rebind cleanly to 1.1.1.2: count=%d, ips=%v", count, ips)
	}
}

// After a limit decrease a new IP can be refused because the other address
// family exceeds the limit. That must not end what is open: the XUDP session
// the new IP tried to continue, and the other streams of its Mux connection.
func TestRefusalByTheOtherFamilyEndsNothingOpen(t *testing.T) {
	for _, kind := range []string{"XUDP", "Mux stream"} {
		for _, dropped := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, limit dropped %v", kind, dropped), func(t *testing.T) {
				ld, base := liveTestDispatcher(t)
				ld.directTCP = true
				ld.devices.ExpectDeviceBans()
				user := model.UserSpec{ID: 1, UUID: "11111111-1111-4111-8111-111111111111", DeviceLimit: 2}
				ld.SetDeviceLimitFunc(nil, map[int]string{1: user.UUID})
				ld.devices.UpdateUsers([]model.UserSpec{user})
				memUser, err := toMemoryUser("vless", &model.NodeSpec{}, user)
				if err != nil {
					t.Fatal(err)
				}
				pc, err := stdnet.ListenPacket("udp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer pc.Close()
				dest := net.DestinationFromAddr(pc.LocalAddr())
				start := func(ip string) *pipe.Writer {
					si := *session.InboundFromContext(base)
					si.User = memUser
					si.Source = net.TCPDestination(net.ParseAddress(ip), 12345)
					si.Local = net.TCPDestination(net.LocalHostIP, 443)
					reader, writer := pipe.New()
					downlink, output := pipe.New(pipe.WithoutSizeLimit())
					worker := multiplex.NewServerWorker(session.ContextWithInbound(base, &si), ld.DispatchLink, &buf.Link{Reader: reader, Writer: output}, ld)
					t.Cleanup(func() { worker.Close(); writer.Close(); downlink.Interrupt() })
					return writer
				}
				send := func(writer *pipe.Writer, id uint16, status multiplex.SessionStatus, global bool, payload string) {
					t.Helper()
					meta := multiplex.FrameMetadata{SessionID: id, Target: dest, SessionStatus: status}
					if global {
						meta.GlobalID = [8]byte{9, byte(len(t.Name())), 4}
					}
					meta.Option.Set(multiplex.OptionData)
					frame := buf.New()
					frame.UDP = &dest
					if err := meta.WriteTo(frame); err != nil {
						t.Fatal(err)
					}
					binary.BigEndian.PutUint16(frame.Extend(2), uint16(len(payload)))
					frame.WriteString(payload)
					if err := writer.WriteMultiBuffer(buf.MultiBuffer{frame}); err != nil {
						t.Fatal(err)
					}
				}
				packet := func(want string) bool {
					data := make([]byte, 64)
					pc.SetReadDeadline(time.Now().Add(time.Second))
					n, _, err := pc.ReadFrom(data)
					return err == nil && string(data[:n]) == want
				}
				hold := func(ip string) {
					if _, err := ld.devices.Acquire(1, user.UUID, ip, user.DeviceLimit); err != nil {
						t.Fatal(err)
					}
				}
				drop := func() {
					if dropped {
						user.DeviceLimit = 1
						ld.devices.UpdateUsers([]model.UserSpec{user})
					}
				}
				hold("192.0.2.1")
				hold("198.51.100.2")
				carrier, next := "192.0.2.1", "2001:db8::7"
				if kind == "Mux stream" {
					next = carrier
					carrier = "2001:db8::7"
				}
				open := start(carrier)
				send(open, 1, multiplex.SessionStatusNew, kind == "XUDP", "one")
				if !packet("one") {
					t.Fatal("the first session did not work")
				}
				if kind == "XUDP" {
					drop()
					send(start(next), 1, multiplex.SessionStatusNew, true, "two")
				} else {
					// The client is away, so its open stream holds no IP.
					ld.devices.UpdatePeers(limiter.TCPPeers{{Port: 443, Client: netip.MustParseAddrPort("[" + carrier + "]:12345")}: {Silent: time.Minute, Unanswered: 3}})
					drop()
					send(open, 2, multiplex.SessionStatusNew, false, "two")
				}
				if got := packet("two"); got == dropped {
					t.Fatalf("second session admitted: %v", got)
				}
				if p, _ := ld.devices.PendingDeviceBans(); len(p) != 0 {
					t.Fatal("the refusal was a ban")
				}
				if kind == "XUDP" && !dropped {
					return // it goes on over the next carrier
				}
				send(open, 1, multiplex.SessionStatusKeep, false, "three")
				if !packet("three") {
					t.Fatal("the refusal ended an open session")
				}
			})
		}
	}
}

// A refused stream of a Mux connection must not take the others with it.
func TestMuxStreamRefusedByThePanelLeavesTheOthersOpen(t *testing.T) {
	for _, kind := range []string{"TCP", "TCP without data", "UDP", "XUDP", "XUDP on the same IP"} {
		for _, refusal := range []string{"deny", "timeout"} {
			t.Run(kind+" "+refusal, func(t *testing.T) {
				ld, ctx := liveTestDispatcher(t)
				user := model.UserSpec{ID: 1, UUID: "11111111-1111-4111-8111-111111111111", DeviceLimit: 1}
				ld.SetDeviceLimitFunc(nil, map[int]string{1: user.UUID})
				ld.devices.UpdateUsers([]model.UserSpec{user})
				memUser, err := toMemoryUser("vless", &model.NodeSpec{}, user)
				if err != nil {
					t.Fatal(err)
				}
				si := *session.InboundFromContext(ctx)
				si.User = memUser
				ctx = session.ContextWithInbound(ctx, &si)
				var refuse atomic.Bool
				var asked atomic.Int32
				ld.devices.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) {
					asked.Add(1)
					if !refuse.Load() {
						return "", nil
					}
					if refusal == "timeout" {
						time.Sleep(100 * time.Millisecond)
						return "", context.DeadlineExceeded
					}
					return "", errors.New("panel denied device admission")
				})

				var sentMu sync.Mutex
				var sent []byte
				start := func() (*multiplex.ServerWorker, *pipe.Writer) {
					reader, writer := pipe.New()
					downlink, output := pipe.New(pipe.WithoutSizeLimit())
					worker := multiplex.NewServerWorker(ctx, ld.DispatchLink, &buf.Link{Reader: reader, Writer: output}, ld)
					go func() {
						for {
							data, err := downlink.ReadMultiBuffer()
							sentMu.Lock()
							sent = append(sent, data.String()...)
							sentMu.Unlock()
							buf.ReleaseMulti(data)
							if err != nil {
								return
							}
						}
					}()
					t.Cleanup(func() { worker.Close(); writer.Close(); downlink.Interrupt() })
					return worker, writer
				}
				listener := testTCPListener(t)
				listener.(*stdnet.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
				tcp := net.DestinationFromAddr(listener.Addr())
				pc, err := stdnet.ListenPacket("udp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer pc.Close()
				udp := net.DestinationFromAddr(pc.LocalAddr())
				send := func(writer *pipe.Writer, id uint16, status multiplex.SessionStatus, dest net.Destination, global byte, payload string) {
					t.Helper()
					meta := multiplex.FrameMetadata{SessionID: id, Target: dest, SessionStatus: status}
					if global != 0 {
						meta.GlobalID = [8]byte{global, byte(len(t.Name())), 7}
					}
					frame := buf.New()
					if payload != "" {
						meta.Option.Set(multiplex.OptionData)
					}
					if dest.Network == net.Network_UDP {
						frame.UDP = &dest
					}
					if err := meta.WriteTo(frame); err != nil {
						t.Fatal(err)
					}
					if payload != "" {
						binary.BigEndian.PutUint16(frame.Extend(2), uint16(len(payload)))
						frame.WriteString(payload)
					}
					if err := writer.WriteMultiBuffer(buf.MultiBuffer{frame}); err != nil {
						t.Fatal(err)
					}
				}
				accept := func() stdnet.Conn {
					t.Helper()
					conn, err := listener.Accept()
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { conn.Close() })
					conn.SetDeadline(time.Now().Add(5 * time.Second))
					return conn
				}
				expect := func(conn stdnet.Conn, want string) {
					t.Helper()
					data := make([]byte, len(want))
					if _, err := io.ReadFull(conn, data); err != nil || string(data) != want {
						t.Fatalf("backend read %q, %v; want %q", data, err, want)
					}
				}
				packet := func(want string, wait time.Duration) bool {
					t.Helper()
					data := make([]byte, 64)
					pc.SetReadDeadline(time.Now().Add(wait))
					n, _, err := pc.ReadFrom(data)
					return err == nil && string(data[:n]) == want
				}

				worker, writer := start()
				send(writer, 1, multiplex.SessionStatusNew, tcp, 0, "one")
				first := accept()
				expect(first, "one")
				other, otherWriter := start()
				if kind == "XUDP on the same IP" {
					send(otherWriter, 1, multiplex.SessionStatusNew, udp, 9, "before")
					if !packet("before", 3*time.Second) {
						t.Fatal("XUDP did not work before the conflict")
					}
					// The flow outlives its carrier and continues over the first one.
					otherWriter.Close()
					awaitSignal(t, other.WaitClosed(), "other carrier did not close")
				}
				_, streams := ld.GetConnectionState()

				ld.devices.UpdateGlobalDevices(map[int][]string{1: {"1.1.1.1", "2.2.2.2"}})
				refuse.Store(true)
				new := func(id uint16, payload string) {
					t.Helper()
					switch kind {
					case "TCP":
						send(writer, id, multiplex.SessionStatusNew, tcp, 0, payload)
					case "TCP without data":
						send(writer, id, multiplex.SessionStatusNew, tcp, 0, "")
					case "UDP":
						send(writer, id, multiplex.SessionStatusNew, udp, 0, payload)
					default:
						send(writer, id, multiplex.SessionStatusNew, udp, 9, payload)
					}
				}
				new(2, "two")
				if kind == "XUDP on the same IP" {
					// Nothing new connects, so nothing is asked.
					if !packet("two", 3*time.Second) || asked.Load() != 0 {
						t.Fatalf("the flow did not go on: %d requests", asked.Load())
					}
				} else {
					for deadline := time.Now().Add(3 * time.Second); asked.Load() == 0 && time.Now().Before(deadline); {
						time.Sleep(time.Millisecond)
					}
					time.Sleep(200 * time.Millisecond)
					if _, n := ld.GetConnectionState(); asked.Load() != 1 || n != streams {
						t.Fatalf("%d requests, %d streams open, want %d", asked.Load(), n, streams)
					}
					// The client learns that its stream ended.
					sentMu.Lock()
					ended := bytes.Contains(sent, []byte{0, 2, byte(multiplex.SessionStatusEnd)})
					sentMu.Unlock()
					if !ended {
						t.Fatal("the refused stream was not ended")
					}
				}
				// Uplink and downlink of the first stream go on.
				send(writer, 1, multiplex.SessionStatusKeep, net.Destination{}, 0, "more")
				expect(first, "more")
				if worker.Closed() {
					t.Fatalf("the carrier was closed: %v", worker.Err())
				}
				if _, err := first.Write([]byte("down")); err != nil {
					t.Fatal(err)
				}

				// Later streams are admitted as before, also one of the same XUDP flow.
				refuse.Store(false)
				ld.devices.UpdateGlobalDevices(map[int][]string{1: {"1.1.1.1"}})
				if kind == "XUDP on the same IP" {
					send(writer, 3, multiplex.SessionStatusNew, tcp, 0, "three")
					expect(accept(), "three")
					return
				}
				new(3, "three")
				switch kind {
				case "TCP":
					expect(accept(), "three")
				case "TCP without data":
					accept()
				default:
					if !packet("three", 3*time.Second) {
						t.Fatal("the next packet did not arrive")
					}
				}
			})
		}
	}
}
