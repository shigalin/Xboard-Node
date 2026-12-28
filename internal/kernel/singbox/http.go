package singbox

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/uot"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	boxHTTP "github.com/sagernet/sing-box/protocol/http"
	"github.com/sagernet/sing-box/protocol/naive"
	"github.com/sagernet/sing-box/transport/v2raygrpclite"
	"github.com/sagernet/sing-box/transport/v2rayhttp"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	N "github.com/sagernet/sing/common/network"
)

// Each listener owns its authentication state. Closing the listener alone
// leaves HTTP/1 keep-alive requests and new HTTP/2 streams on old sockets.
type userInbound struct {
	adapter.UpdatableInbound[auth.User]
	routes *httpRouter
}

// Only HTTP supports TCP injection. Naive owns its HTTP/2 and HTTP/3 servers.
type httpInbound struct {
	*userInbound
	adapter.ConnectionHandler
}

func (sessions *httpSessions) newRouter(router adapter.Router) *httpRouter {
	sessions.mu.Lock()
	if sessions.grants == nil {
		sessions.grants = make(map[string]*httpGrant)
	}
	sessions.mu.Unlock()
	return &httpRouter{Router: router, httpSessions: sessions, next: router}
}

func (sessions *httpSessions) newHTTPInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, opts option.HTTPInboundOptions) (adapter.Inbound, error) {
	r := sessions.newRouter(router)
	users := opts.Users
	opts.Users = nil
	in, err := boxHTTP.NewInbound(ctx, r, logger, tag, opts)
	if err != nil {
		return nil, err
	}
	raw := in.(*boxHTTP.Inbound)
	h := &httpInbound{userInbound: &userInbound{UpdatableInbound: raw, routes: r}, ConnectionHandler: raw}
	// sing-box protocol/http/user.go: an empty update requires authentication
	// and rejects every credential, unlike constructing with no users.
	if err := h.UpdateUsers(users); err != nil {
		return nil, err
	}
	return h, nil
}

func (sessions *httpSessions) newNaiveInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, opts option.NaiveInboundOptions) (adapter.Inbound, error) {
	r := sessions.newRouter(router)
	opts.EnforceClientIP = true
	in, err := naive.NewInbound(ctx, r, logger, tag, opts)
	if err != nil {
		return nil, err
	}
	h := &userInbound{UpdatableInbound: in.(*naive.Inbound), routes: r}
	r.allowed = h.identities(opts.Users)
	return h, nil
}

func (h *userInbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	err := h.UpdatableInbound.Start(stage, scope)
	if stage == adapter.StartStateStart {
		scope.Add(h.retire)
	}
	return err
}

func (h *userInbound) identities(users []auth.User) map[string]string {
	allowed := make(map[string]string, len(users))
	for _, user := range users {
		// buildNaive uses the decimal ID as the username and UUID as the
		// password. Keep the routing username unchanged in both protocols.
		if h.Type() == C.TypeNaive {
			allowed[user.Username] = user.Password
		} else {
			allowed[user.Username] = user.Username
		}
	}
	return allowed
}

func (h *userInbound) UpdateUsers(users []auth.User) error {
	return h.publish(users, h.identities(users))
}

func (h *userInbound) retire() error {
	return h.publish(nil, nil)
}

// A nil map retires the listener permanently. An empty map still accepts
// later user updates. Never wait for network I/O while holding the gate.
func (h *userInbound) publish(users []auth.User, allowed map[string]string) error {
	r := h.routes
	r.mu.Lock()
	if r.retired {
		r.mu.Unlock()
		if allowed == nil {
			return nil
		}
		return net.ErrClosed
	}
	if err := h.UpdatableInbound.UpdateUsers(users); err != nil {
		r.mu.Unlock()
		return err
	}
	r.retired = allowed == nil
	r.allowed = allowed
	var pending []*httpRequest
	if r.retired {
		for req := range r.live {
			if req.router == r && !req.established {
				req.cancel()
				pending = append(pending, req)
			}
		}
	}
	r.mu.Unlock()
	for _, req := range pending {
		req.stop()
	}
	return nil
}

// All generations of one node share the committed identity snapshot.
// Each listener also has its own gate, including while staging a reload.
type httpSessions struct {
	mu      sync.Mutex
	grants  map[string]*httpGrant
	pending map[string]int
	ready   chan struct{}
	live    map[*httpRequest]struct{}
}

// Pointer identity distinguishes uninterrupted authorization from a later
// grant of the same UUID, even if the numeric user ID is reused too.
type httpGrant struct {
	id   int
	uuid string
}

// A listener may accept connections before Start or Reload commits. Only
// new identities wait for the tracker, device manager and routes to agree.
// SingBox.mu serializes updates. Both success and rollback wake the waiters.
func (s *httpSessions) prepare(users map[string]int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.grants == nil {
		return
	}
	for uuid, id := range users {
		if grant := s.grants[uuid]; grant == nil || grant.id != id {
			s.pending = users
			s.ready = make(chan struct{})
			return
		}
	}
}

func (s *httpSessions) commit(users map[string]int) {
	s.mu.Lock()
	if s.grants == nil { // No HTTP listener on this node.
		s.mu.Unlock()
		return
	}
	for user := range s.grants {
		if _, ok := users[user]; !ok {
			delete(s.grants, user)
		}
	}
	for user, id := range users {
		if grant := s.grants[user]; grant == nil || grant.id != id {
			s.grants[user] = &httpGrant{id: id, uuid: user}
		}
	}
	if s.ready != nil {
		close(s.ready)
		s.ready, s.pending = nil, nil
	}
	var revoked []*httpRequest
	for req := range s.live {
		if s.grants[req.user] != req.grant {
			req.cancel()
			revoked = append(revoked, req)
		}
	}
	s.mu.Unlock()
	for _, req := range revoked {
		req.stop()
	}
}

type httpRouter struct {
	adapter.Router
	*httpSessions
	next    adapter.ConnectionRouterEx
	retired bool
	allowed map[string]string
}

// HTTP and Naive call this hook so we register the
// request before common/uot reads its header.
func (r *httpRouter) HTTPConnectionRouter(logger log.ContextLogger) adapter.ConnectionRouterEx {
	r.next = uot.NewRouter(r.Router, logger)
	return r
}

type httpAuthKey struct{}

// sing-box transport/http authenticates before sending a CONNECT response.
// Remember the grant across that write and any later asynchronous dispatch.
func (r *httpRouter) HTTPUserContext(ctx context.Context, user string) context.Context {
	r.mu.Lock()
	defer r.mu.Unlock()
	for {
		uuid := r.allowed[user]
		grant := r.grants[uuid]
		id, pending := r.pending[uuid]
		if !pending || grant != nil && grant.id == id {
			return context.WithValue(ctx, httpAuthKey{}, grant)
		}
		ready := r.ready
		r.mu.Unlock()
		select {
		case <-ready:
		case <-ctx.Done():
		}
		r.mu.Lock()
		if ctx.Err() != nil {
			return ctx
		}
	}
}

type httpRequest struct {
	user      string
	grant     *httpGrant
	cancel    context.CancelFunc
	ctx       context.Context
	router    *httpRouter
	client    io.Closer
	closeOnce sync.Once
	stopOnce  sync.Once

	// Protected by router.mu until cancellation.
	remote      net.Conn
	established bool
	halfClose   bool
}

// A full client close can precede the upload finishing (download EOF
// on HTTP/2). Keep a handed-off TCP request registered until the copier's
// onClose callback, so a later revocation can still interrupt its write.
func (req *httpRequest) closeClient() (err error) {
	req.cancel()
	req.closeOnce.Do(func() {
		err = req.client.Close()
		req.router.mu.Lock()
		if req.remote == nil {
			delete(req.router.live, req)
		}
		req.router.mu.Unlock()
	})
	return
}

// A lease kick, retirement and revocation can all reach the same request.
// Cancel before taking the snapshot so no later handoff can succeed.
func (req *httpRequest) stop() {
	req.stopOnce.Do(func() {
		req.cancel()
		req.router.mu.Lock()
		remote, established, halfClose := req.remote, req.established, req.halfClose
		req.router.mu.Unlock()
		if remote != nil {
			if !established || halfClose {
				// Close before client EOF can trigger an empty handshake
				// write. After an upload FIN also wake the download reader.
				remote.Close()
			} else {
				interruptHTTPWrite(remote)
			}
		}
		// TLS close_notify may block on a stalled HTTP/1 peer. In
		// transport/http/server_h2.go the client is a stream or pipe,
		// never the shared TLS socket.
		if conn, ok := common.Cast[*tls.Conn](req.client); ok {
			conn.NetConn().Close()
		}
		req.closeClient()
		req.closed(nil)
	})
}

// Wake a blocked upload and leave protocol cleanup to the copier.
// A concurrent VMess Close can read the decoder during readResponse.
func interruptHTTPWrite(remote net.Conn) {
	if remote.SetWriteDeadline(time.Now()) == nil {
		return
	}
	// The locked fork's v2rayhttp.HTTP2Conn and the default gRPC
	// transport (v2raygrpclite.GunConn) lack write deadlines. VMess
	// exposes its own stream via Upstream (sing-vmess/client.go).
	// Never walk down to the shared session.
	if wrapper, ok := remote.(common.WithUpstream); ok {
		switch stream := wrapper.Upstream().(type) {
		case *v2rayhttp.HTTP2Conn:
			stream.Close()
		case *v2raygrpclite.GunConn:
			stream.Close()
		}
	}
}

func (req *httpRequest) closed(error) {
	req.cancel()
	req.router.mu.Lock()
	delete(req.router.live, req)
	req.router.mu.Unlock()
}

func (req *httpRequest) waitingForWrite() bool {
	req.router.mu.Lock()
	defer req.router.mu.Unlock()
	return req.remote != nil && !req.established
}

func (req *httpRequest) dispatched() {
	req.router.mu.Lock()
	if req.ctx.Err() == nil && !req.established {
		req.establishLocked()
	}
	req.router.mu.Unlock()
}

// Mirror sing-box route/conn.go finishConnectionCopy after the first
// write, when delayed protocols can expose a different underlying writer.
// Without CloseWrite the copier already closes the outbound on upload EOF.
func (req *httpRequest) establishLocked() {
	req.established = true
	if req.remote != nil {
		writer, _ := N.UnwrapCountWriter(req.remote, nil)
		_, req.halfClose = N.UnwrapWriter(writer).(N.WriteCloser)
	}
}

// HTTP/1 can reuse an upstream without routing again. In sing-box
// transport/http/forward.go openUpstream checks this snapshot immediately
// before reuse. Check retirement last, without holding the gate across
// the underlying rule, rule-set and Clash mode checks.
func (r *httpRouter) SnapshotRouteRules() func() bool {
	var valid func() bool
	if snapshot := adapter.RouteRulesSnapshot(r.Router); snapshot != nil {
		valid = snapshot()
	}
	return func() bool {
		if valid != nil && !valid() {
			return false
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		return !r.retired
	}
}

func (r *httpRouter) begin(ctx context.Context, user string, client io.Closer) *httpRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	uuid := r.allowed[user]
	grant := r.grants[uuid]
	if uuid == "" || grant == nil || user == "" || ctx.Err() != nil {
		return nil
	}
	if stamp, ok := ctx.Value(httpAuthKey{}).(*httpGrant); ok && stamp != grant {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	req := &httpRequest{user: uuid, grant: grant, cancel: cancel, ctx: ctx, router: r, client: client}
	if r.live == nil {
		r.live = make(map[*httpRequest]struct{})
	}
	r.live[req] = struct{}{}
	return req
}

func (r *httpRouter) RouteConnectionEx(ctx context.Context, conn net.Conn, meta adapter.InboundContext, onClose N.CloseHandlerFunc) {
	req := r.begin(ctx, meta.User, conn)
	if req == nil {
		N.CloseOnHandshakeFailure(conn, onClose, net.ErrClosed)
		return
	}
	defer req.dispatched()
	r.next.RouteConnectionEx(req.ctx, &httpStream{conn, req}, meta, N.AppendClose(onClose, req.closed))
}

func (r *httpRouter) RoutePacketConnectionEx(ctx context.Context, conn N.PacketConn, meta adapter.InboundContext, onClose N.CloseHandlerFunc) {
	req := r.begin(ctx, meta.User, conn)
	if req == nil {
		N.CloseOnHandshakeFailure(conn, onClose, net.ErrClosed)
		return
	}
	defer req.dispatched()
	r.next.RoutePacketConnectionEx(req.ctx, &httpPackets{conn, req}, meta, N.AppendClose(onClose, req.closed))
}

// sing-box route/conn.go reports the outbound before it starts copying.
// Check again here: a packet listener can ignore a canceled context, and
// common/dialer/tfo.go detaches a deferred TCP dial from its parent.
type httpStream struct {
	net.Conn
	req *httpRequest
}

func (c *httpStream) ConnHandshakeSuccess(remote net.Conn) error {
	req := c.req
	req.router.mu.Lock()
	err := req.ctx.Err()
	if err == nil {
		req.remote = remote
		if !N.NeedHandshakeForWrite(remote) {
			req.establishLocked()
		}
	}
	req.router.mu.Unlock()
	if err != nil {
		return err
	}
	return N.ReportConnHandshakeSuccess(c.Conn, remote)
}

// UoT wraps this stream as a packet connection after reading its header.
func (c *httpStream) PacketConnHandshakeSuccess(remote net.PacketConn) error {
	return c.req.packetReady(remote)
}

// A tracker can reject a request by closing the client before dialing.
// Cancel the dial too, even if the router continues with the closed client.
func (c *httpStream) Close() error {
	return c.req.closeClient()
}

func (c *httpStream) Upstream() any           { return c.Conn }
func (c *httpStream) ReaderReplaceable() bool { return true }
func (c *httpStream) WriterReplaceable() bool { return true }

type httpPackets struct {
	N.PacketConn
	req *httpRequest
}

func (c *httpPackets) PacketConnHandshakeSuccess(remote net.PacketConn) error {
	return c.req.packetReady(remote)
}

func (req *httpRequest) packetReady(remote net.PacketConn) error {
	req.dispatched()
	if err := req.ctx.Err(); err != nil {
		return err
	}
	return N.ReportPacketConnHandshakeSuccess(req.client, remote)
}

func (c *httpPackets) Close() error {
	return c.req.closeClient()
}

func (c *httpPackets) Upstream() any           { return c.PacketConn }
func (c *httpPackets) ReaderReplaceable() bool { return true }
func (c *httpPackets) WriterReplaceable() bool { return true }
