package singbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	singM "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"
	"golang.org/x/net/http2"

	"github.com/cedar2025/xboard-node/internal/cert"
	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
)

// Match config.go listen: a loopback-only probe can succeed even when the
// wildcard address is already in use.
func httpTestPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "[::]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func TestHTTPUserHotUpdate(t *testing.T) {
	t.Run("port", func(t *testing.T) { testHTTPUserHotUpdate(t, false) })
	t.Run("renewal", func(t *testing.T) { testHTTPUserHotUpdate(t, true) })
}

func testHTTPUserHotUpdate(t *testing.T, renewal bool) {
	alice := model.UserSpec{ID: 1, UUID: "11111111-1111-4111-8111-111111111111"}
	bob := model.UserSpec{ID: 2, UUID: "22222222-2222-4222-8222-222222222222"}
	s := New(config.KernelConfig{Type: "singbox", ConfigDir: t.TempDir(), LogLevel: "fatal",
		CustomRoute: []map[string]any{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "direct"}},
	})
	t.Cleanup(s.Stop)
	spec := &model.NodeSpec{Protocol: "http", ListenIP: "127.0.0.1", ServerPort: httpTestPort(t)}
	var material kernel.TLSCert
	renew := func() {
		t.Helper()
		m := cert.NewManager(config.CertConfig{CertMode: "self"})
		t.Cleanup(m.Stop)
		if err := m.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		next := m.TLSCert()
		if bytes.Equal(material.CertPEM, next.CertPEM) {
			t.Fatal("certificate did not change")
		}
		material = next
	}
	if renewal {
		spec.TLS = 1
		renew()
	}
	if err := s.Start(spec, []model.UserSpec{alice}, material); err != nil {
		t.Fatal(err)
	}
	before := runningInbound(t, s, "http-in")

	// Count accepts as well as bytes: closing the client after CONNECT
	// can still leave a connection to the target.
	target, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	var accepted atomic.Int32
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				io.Copy(c, c)
			}()
		}
	}()
	dial := func() net.Conn {
		t.Helper()
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", spec.ServerPort), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		if renewal {
			// Check the exact self-signed leaf served after each reload.
			secure := tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
			if err := secure.Handshake(); err != nil {
				t.Fatal(err)
			}
			pair, err := tls.X509KeyPair(material.CertPEM, material.KeyPEM)
			if err != nil || !bytes.Equal(pair.Certificate[0], secure.ConnectionState().PeerCertificates[0].Raw) {
				t.Fatal("wrong certificate served")
			}
			return secure
		}
		return conn
	}
	request := func(conn net.Conn, user model.UserSpec, want int) {
		t.Helper()
		var auth string
		if user.UUID != "" {
			auth = "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(user.UUID+":"+user.UUID)) + "\r\n"
		}
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := fmt.Fprintf(conn, "CONNECT %[1]s HTTP/1.1\r\nHost: %[1]s\r\n%[2]s\r\n", target.Addr(), auth); err != nil {
			conn.Close()
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			conn.Close()
			t.Fatal(err)
		}
		if resp.StatusCode != want {
			t.Errorf("user %d: CONNECT status %d, want %d", user.ID, resp.StatusCode, want)
		}
		if resp.StatusCode != http.StatusOK {
			if _, err := io.Copy(io.Discard, resp.Body); err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
		} else if want == http.StatusOK {
			requireSnellEcho(t, conn, "connected")
		}
	}
	check := func(user model.UserSpec, want int) net.Conn {
		t.Helper()
		if runningInbound(t, s, "http-in") != before {
			t.Fatal("user update replaced the HTTP inbound")
		}
		conn := dial()
		request(conn, user, want)
		return conn
	}
	check(alice, http.StatusOK)
	check(bob, http.StatusProxyAuthRequired)
	if _, err := s.AddUsers([]model.UserSpec{bob}); err != nil {
		t.Fatal(err)
	}
	kept := check(bob, http.StatusOK)
	var idle net.Conn
	if renewal {
		idle = check(model.UserSpec{}, http.StatusProxyAuthRequired)
		renew()
		if err := s.Reload(spec, []model.UserSpec{alice, bob}, material); err != nil {
			t.Fatal(err)
		}
		before = runningInbound(t, s, "http-in")
	}
	if _, err := s.RemoveUsers([]model.UserSpec{alice}); err != nil {
		t.Fatal(err)
	}
	if idle != nil {
		// Neither a revoked user nor a retained one may open a new tunnel
		// on the old socket. Bob's already routed tunnel must keep working.
		request(idle, alice, http.StatusProxyAuthRequired)
		request(idle, bob, http.StatusProxyAuthRequired)
	}
	requireSnellEcho(t, kept, "still connected")
	check(alice, http.StatusProxyAuthRequired)
	check(bob, http.StatusOK)
	if n := accepted.Load(); n != 3 {
		t.Fatalf("target accepted %d connections, want only 3 authorized tunnels", n)
	}
	if _, _, err := s.UpdateUsers(nil); err != nil {
		t.Fatal(err)
	}
	check(bob, http.StatusProxyAuthRequired)
	// Recreate the listener with nobody authorized.
	next := *spec
	if renewal {
		renew()
	} else {
		next.ServerPort = httpTestPort(t)
	}
	if err := s.Reload(&next, nil, material); err != nil {
		t.Fatal(err)
	}
	spec = &next
	before = runningInbound(t, s, "http-in")
	check(model.UserSpec{}, http.StatusProxyAuthRequired)
	check(bob, http.StatusProxyAuthRequired)
	if err := s.Reload(spec, []model.UserSpec{alice}, material); err != nil {
		t.Fatal(err)
	}
	check(alice, http.StatusOK)
	check(bob, http.StatusProxyAuthRequired)
}

type httpTestRouter struct {
	adapter.Router
	route func(context.Context, net.Conn, adapter.InboundContext)
}

func (r httpTestRouter) RouteConnectionEx(ctx context.Context, conn net.Conn, meta adapter.InboundContext, _ N.CloseHandlerFunc) {
	r.route(ctx, conn, meta)
}

type httpEarlyRelay struct {
	testConn
	addr net.Addr
}

func (c *httpEarlyRelay) LocalAddr() net.Addr         { return c.addr }
func (c *httpEarlyRelay) NeedHandshakeForWrite() bool { return true }

type httpDuplexRelay struct{ *httpEarlyRelay }

func (c *httpDuplexRelay) CloseWrite() error { return nil }

func TestHTTPRetirementAndRevocation(t *testing.T) {
	for _, tt := range []struct {
		name            string
		written, duplex bool
	}{
		{"pending", false, false},
		{"written", true, false},
		{"written-duplex", true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := New(config.KernelConfig{ConfigDir: t.TempDir(), LogLevel: "fatal"})
			defer s.Stop()
			users := []model.UserSpec{{ID: 1, UUID: "alice"}}
			spec := &model.NodeSpec{Protocol: "http", ListenIP: "127.0.0.1", ServerPort: httpTestPort(t)}
			if err := s.Start(spec, users, kernel.TLSCert{}); err != nil {
				t.Fatal(err)
			}
			h := runningInbound(t, s, "http-in").(*httpInbound)
			client := &testConn{}
			// SS can have a socket before the first write. HTTP/2 relays can
			// still have an empty address after the first payload succeeds.
			remote := &httpEarlyRelay{addr: &net.TCPAddr{}}
			if tt.written {
				remote.addr = singM.Socksaddr{}
			}
			meta := testInboundContext("alice", "127.0.0.1")
			meta.InboundType = "http"
			h.routes.next = httpTestRouter{route: func(ctx context.Context, conn net.Conn, meta adapter.InboundContext) {
				tc := s.connTracker.RoutedConnection(ctx, conn, meta, nil, nil).(*trackedConn)
				var outbound net.Conn = remote
				if tt.duplex {
					outbound = &httpDuplexRelay{remote}
				}
				if err := N.ReportConnHandshakeSuccess(tc, outbound); err != nil {
					t.Fatal(err)
				}
				if tt.written {
					// Reproduce route/conn.go's callbacks before dispatch returns.
					_, counters := N.UnwrapCountReader(tc, nil)
					for _, count := range counters {
						count(9)
					}
					if got := tc.us.upload.Load(); got != 9 {
						t.Fatalf("counted %d upload bytes, want 9", got)
					}
				}
				// A released lease no longer has a synchronous close guarantee.
				tc.lease.Release()
				next := *spec
				next.ServerPort = httpTestPort(t)
				if err := s.Reload(&next, users, kernel.TLSCert{}); err != nil {
					t.Fatal(err)
				}
				if remote.closed == tt.written || client.closed == tt.written {
					t.Errorf("retirement closed relay=%v client=%v", remote.closed, client.closed)
				}
			}}
			h.routes.RouteConnectionEx(t.Context(), client, meta, nil)
			if runningInbound(t, s, "http-in") == h {
				t.Fatal("route did not replace the HTTP listener")
			}
			if _, err := s.RemoveUsers(users); err != nil {
				t.Fatal(err)
			}
			// An established non-duplex relay is closed by the copier alone.
			if !client.closed || remote.closed != (!tt.written || tt.duplex) {
				t.Fatalf("revocation closed relay=%v client=%v", remote.closed, client.closed)
			}
		})
	}
}

// Pause between HTTP authentication and routing, e.g. while sending CONNECT
// success. Reinstating a UUID authorizes new requests, never the old one.
func TestHTTPReauthorizeBeforeDispatch(t *testing.T) {
	s := New(config.KernelConfig{ConfigDir: t.TempDir(), LogLevel: "fatal"})
	defer s.Stop()
	users := []model.UserSpec{{ID: 1, UUID: "alice"}, {ID: 2, UUID: "bob"}}
	spec := &model.NodeSpec{Protocol: "http", ServerPort: httpTestPort(t)}
	if err := s.Start(spec, users, kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	r := runningInbound(t, s, "http-in").(*httpInbound).routes
	stale := r.HTTPUserContext(t.Context(), "alice")
	kept := r.HTTPUserContext(t.Context(), "bob")
	if _, err := s.RemoveUsers(users[:1]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddUsers(users[:1]); err != nil {
		t.Fatal(err)
	}
	if req := r.begin(stale, "alice", &testConn{}); req != nil {
		req.closeClient()
		t.Fatal("a revoked request inherited a new grant")
	}
	reissued := r.HTTPUserContext(t.Context(), "alice")
	fresh := r.begin(reissued, "alice", &testConn{})
	if fresh == nil {
		t.Fatal("reinstated user could not start a new request")
	}
	fresh.closeClient()
	reassigned := []model.UserSpec{{ID: 3, UUID: "alice"}, users[1]}
	if _, _, err := s.UpdateUsers(reassigned); err != nil {
		t.Fatal(err)
	}
	if req := r.begin(reissued, "alice", &testConn{}); req != nil {
		req.closeClient()
		t.Fatal("an old request was reassigned to a different user ID")
	}
	for user, ctx := range map[string]context.Context{"alice": r.HTTPUserContext(t.Context(), "alice"), "bob": kept} {
		req := r.begin(ctx, user, &testConn{})
		if req == nil {
			t.Fatal("valid grant rejected")
		}
		req.closeClient()
	}
}

func TestHTTPHalfClosedTunnelRevocation(t *testing.T) {
	s := New(config.KernelConfig{ConfigDir: t.TempDir(), LogLevel: "fatal",
		CustomRoute: []map[string]any{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "direct"}},
	})
	t.Cleanup(s.Stop)
	users := []model.UserSpec{{ID: 1, UUID: "alice"}, {ID: 2, UUID: "bob"}}
	spec := &model.NodeSpec{Protocol: "http", ServerPort: httpTestPort(t)}
	if err := s.Start(spec, users, kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	target, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	socket, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", spec.ServerPort), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	cc, err := (&http2.Transport{AllowHTTP: true}).NewClientConn(socket)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	target.SetDeadline(deadline)
	connect := func(user string) (*net.TCPConn, io.ReadCloser) {
		t.Helper()
		// A finite body sends END_STREAM. The target must receive the FIN
		// while its reply direction stays usable.
		req, err := http.NewRequestWithContext(ctx, "CONNECT", "http://"+target.Addr().String(), bytes.NewReader([]byte("up")))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":"+user)))
		resp, err := cc.RoundTrip(req)
		if err != nil {
			t.Fatalf("waiting for HTTP/2 CONNECT response: %v", err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT status %d", resp.StatusCode)
		}
		peer, err := target.AcceptTCP()
		if err != nil {
			t.Fatalf("waiting for HTTP/2 tunnel to reach target: %v", err)
		}
		t.Cleanup(func() { peer.Close() })
		peer.SetDeadline(deadline)
		if data, err := io.ReadAll(peer); err != nil || string(data) != "up" {
			t.Fatalf("waiting for upload and FIN: %v", err)
		}
		return peer, resp.Body
	}
	reply := func(peer *net.TCPConn, body io.Reader) {
		t.Helper()
		if _, err := peer.Write([]byte("ok")); err != nil {
			t.Fatal(err)
		}
		var b [2]byte
		if _, err := io.ReadFull(body, b[:]); err != nil || string(b[:]) != "ok" {
			t.Fatalf("waiting for reply after FIN: %v", err)
		}
	}
	alice, revoked := connect("alice")
	bob, kept := connect("bob")
	reply(alice, revoked)
	if _, err := s.RemoveUsers(users[:1]); err != nil {
		t.Fatal(err)
	}
	// Leave Alice's target idle. Only revocation can end the stream.
	if n, err := revoked.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("waiting for revoked HTTP/2 stream to end: n=%d err=%v", n, err)
	}
	reply(bob, kept)
	// A device kick can remove the lease before a user update reaches it.
	if err := s.CloseUserConnections(ctx, "bob"); err != nil {
		t.Fatal(err)
	}
	if n, err := kept.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("waiting for kicked HTTP/2 stream to end: n=%d err=%v", n, err)
	}
}

// The HTTP/1 server checks a saved route snapshot when reusing an
// upstream. It only calls RouteConnectionEx on a cache miss.
func TestHTTPUpstreamReuseAfterRetirement(t *testing.T) {
	s := New(config.KernelConfig{ConfigDir: t.TempDir(), LogLevel: "fatal"})
	t.Cleanup(s.Stop)
	users := []model.UserSpec{{ID: 1, UUID: "alice"}}
	spec := &model.NodeSpec{Protocol: "http", ServerPort: httpTestPort(t)}
	if err := s.Start(spec, users, kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	old := runningInbound(t, s, "http-in").(*httpInbound)
	valid := old.routes.SnapshotRouteRules()
	if valid == nil || !valid() {
		t.Fatal("active listener rejected reuse")
	}
	next := *spec
	next.ServerPort = httpTestPort(t)
	if err := s.Reload(&next, users, kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	if valid() {
		t.Fatal("retired HTTP listener still permits upstream reuse")
	}
	current := runningInbound(t, s, "http-in").(*httpInbound)
	check := current.routes.SnapshotRouteRules()
	if current == old || check == nil || !check() {
		t.Fatal("replacement listener did not permit reuse")
	}
	s.SetCustomConfig(map[string]any{"route": map[string]any{"rules": []any{
		map[string]any{"ip_cidr": []any{"127.0.0.1/32"}, "action": "reject"},
	}}})
	if err := s.Reload(&next, users, kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	if runningInbound(t, s, "http-in") != current || check() {
		t.Fatal("route-only update did not invalidate the saved snapshot in place")
	}
}

// A target may stop reading a request before or after ending its response.
// A partial net.Pipe read proves the write started and cannot complete.
func TestHTTPRevokeBlockedUpload(t *testing.T) {
	for _, responseEnded := range []bool{false, true} {
		t.Run(fmt.Sprintf("responseEnded=%t", responseEnded), func(t *testing.T) {
			s := New(config.KernelConfig{ConfigDir: t.TempDir(), LogLevel: "fatal"})
			t.Cleanup(s.Stop)
			users := []model.UserSpec{{ID: 1, UUID: "alice"}}
			spec := &model.NodeSpec{Protocol: "http", ServerPort: httpTestPort(t)}
			if err := s.Start(spec, users, kernel.TLSCert{}); err != nil {
				t.Fatal(err)
			}
			r := runningInbound(t, s, "http-in").(*httpInbound).routes
			remote, peer := net.Pipe()
			defer remote.Close()
			defer peer.Close()
			peer.SetReadDeadline(time.Now().Add(3 * time.Second))
			client := &testConn{}
			req := r.begin(t.Context(), "alice", client)
			if req == nil {
				t.Fatal("authorized stream rejected")
			}
			stream := &httpStream{client, req}
			if err := stream.ConnHandshakeSuccess(remote); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				_, err := remote.Write([]byte("ab"))
				done <- err
			}()
			var first [1]byte
			if _, err := io.ReadFull(peer, first[:]); err != nil || first[0] != 'a' {
				t.Fatalf("waiting for first byte: %v", err)
			}
			if responseEnded {
				// finishConnectionCopy closes a non-duplex client on download
				// EOF, but only runs onClose when both copy loops finish.
				stream.Close()
			}
			if _, err := s.RemoveUsers(users); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if err == nil || !client.closed {
					t.Fatalf("upload was not interrupted: client closed=%v err=%v", client.closed, err)
				}
			case <-time.After(time.Second):
				t.Fatal("revoked upload is still blocked in Write")
			}
		})
	}
}

// Exercise the fork's authentication and dispatch hooks before the UoT header.
func TestHTTPUoTRevokeBeforeHeader(t *testing.T) {
	s := New(config.KernelConfig{ConfigDir: t.TempDir(), LogLevel: "fatal",
		CustomRoute: []map[string]any{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "direct"}},
	})
	t.Cleanup(s.Stop)
	users := []model.UserSpec{{ID: 1, UUID: "alice"}}
	spec := &model.NodeSpec{Protocol: "http", ServerPort: httpTestPort(t)}
	if err := s.Start(spec, users, kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	target, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	connect := func() net.Conn {
		t.Helper()
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", spec.ServerPort), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(5 * time.Second))
		auth := base64.StdEncoding.EncodeToString([]byte(users[0].UUID + ":" + users[0].UUID))
		if _, err := fmt.Fprintf(c, "CONNECT %[1]s:443 HTTP/1.1\r\nHost: %[1]s:443\r\nProxy-Authorization: Basic %[2]s\r\n\r\n", uot.MagicAddress, auth); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatalf("waiting for UoT CONNECT response: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("UoT CONNECT status %d", resp.StatusCode)
		}
		return c
	}
	old := connect()
	// CONNECT success precedes dispatch. Wait for registration, without
	// sending even the first byte of the UoT header.
	deadline := time.Now().Add(2 * time.Second)
	for {
		s.http.mu.Lock()
		var pending *httpRequest
		for req := range s.http.live {
			pending = req
			break
		}
		s.http.mu.Unlock()
		if pending != nil {
			if pending.grant == nil || pending.ctx.Value(httpAuthKey{}) != pending.grant {
				t.Fatal("HTTP authentication did not attach the live grant")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("HTTP stream was not registered before the UoT header")
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := s.RemoveUsers(users); err != nil {
		t.Fatal(err)
	}
	// Revocation must wake the blocked header read without any more input.
	if n, err := old.Read(make([]byte, 1)); n != 0 || !testSnellPeerClosed(err) {
		t.Fatalf("waiting for revoked UoT stream to close before the header: %v", err)
	}
	if _, err := s.AddUsers(users); err != nil {
		t.Fatal(err)
	}
	send := func(c net.Conn, value byte) error {
		if err := uot.WriteRequest(c, uot.Request{IsConnect: true, Destination: singM.SocksaddrFromNet(target.LocalAddr())}); err != nil {
			return err
		}
		_, err := c.Write([]byte{0, 1, value})
		return err
	}
	// A local write can still succeed after EOF. Only the fresh tunnel
	// should reach the UDP target after reinstatement.
	_ = send(old, 1)
	if err := send(connect(), 2); err != nil {
		t.Fatal(err)
	}
	target.SetReadDeadline(time.Now().Add(3 * time.Second))
	var packet [2]byte
	if n, _, err := target.ReadFromUDP(packet[:]); err != nil || n != 1 || packet[0] != 2 {
		t.Fatalf("expected only the new UoT payload: n=%d value=%d err=%v", n, packet[0], err)
	}
}
