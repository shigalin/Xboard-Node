package singbox

import (
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	singM "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"
	"golang.org/x/time/rate"

	"github.com/cedar2025/xboard-node/internal/limiter"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
)

// userStats contains only traffic counters. Online IPs and connection lifetimes
// are owned by the same DeviceManager used by the Xray adapter.
type userStats struct {
	upload   atomic.Int64
	download atomic.Int64
}

type ConnTracker struct {
	usersMu         sync.RWMutex
	users           map[int]*userStats
	uuidMap         map[string]int
	devices         *limiter.DeviceManager
	speedLimitFunc  atomic.Pointer[func(string) *rate.Limiter]
	deviceLimitFunc atomic.Pointer[func(string) (int, bool)]
	listener        atomic.Pointer[tcpListener]
}

// NewConnTracker uses devices for admission; nil creates a private manager.
func NewConnTracker(devices *limiter.DeviceManager) *ConnTracker {
	if devices == nil {
		devices = limiter.NewDeviceManager(0)
	}
	return &ConnTracker{
		users: make(map[int]*userStats), uuidMap: make(map[string]int),
		devices: devices,
	}
}

func (t *ConnTracker) SetSpeedLimitFunc(fn func(string) *rate.Limiter) { t.speedLimitFunc.Store(&fn) }
func (t *ConnTracker) SetDeviceLimitFunc(fn func(string) (int, bool))  { t.deviceLimitFunc.Store(&fn) }

func (t *ConnTracker) SetUserMap(users map[string]int) {
	t.usersMu.Lock()
	t.uuidMap = users
	for _, uid := range users {
		if t.users[uid] == nil {
			t.users[uid] = &userStats{}
		}
	}
	t.usersMu.Unlock()
}

func (t *ConnTracker) UpdateGlobalDevices(users map[int][]string) {
	t.devices.UpdateGlobalDevices(users)
}
func (t *ConnTracker) ClearGlobalDevices() { t.devices.ClearGlobalDevices() }

func (t *ConnTracker) admit(ctx context.Context, inbound, inboundType, user, ip string) (*userStats, *limiter.DeviceLease, string, bool) {
	uuid := user
	var grant *httpGrant
	if inboundType == C.TypeNaive {
		// A numeric username identifies an account, not the credential that
		// authenticated this request. Never look it up in a later snapshot.
		grant, _ = ctx.Value(httpAuthKey{}).(*httpGrant)
		if grant == nil || user != strconv.Itoa(grant.id) || ctx.Err() != nil {
			return nil, nil, "", false
		}
		uuid = grant.uuid
	}
	t.usersMu.RLock()
	uid, known := t.uuidMap[uuid]
	if grant != nil && grant.id != uid {
		known = false
	}
	us := t.users[uid]
	t.usersMu.RUnlock()
	if !known {
		// Only unauthenticated inbounds are untracked. The Snell inbound behind
		// ShadowTLS is not one of them: a connection without a user reached it
		// around ShadowTLS, with the PSK every subscriber knows.
		return nil, nil, "", user == "" && inbound != snellDetourTag
	}
	limit := 0
	if fn := t.deviceLimitFunc.Load(); fn != nil && *fn != nil {
		limit, _ = (*fn)(uuid)
	}
	lease, err := t.devices.AcquireContext(ctx, uid, uuid, ip, limit)
	if err != nil {
		nlog.Core().Debug("singbox: device admission rejected", "userID", uid)
		return us, nil, uuid, false
	}
	return us, lease, uuid, true
}

// tcpListener describes the inbound that clients connect to.
type tcpListener struct {
	port   uint16
	direct bool // plain TCP transport
	mieru  bool // Mieru over TCP rather than UDP
}

func newTCPListener(nc *model.NodeSpec) tcpListener {
	return tcpListener{port: uint16(nc.ServerPort), direct: nc.DirectTCP(), mieru: strings.EqualFold(nc.Transport, "TCP")}
}

// SetListener records the inbound of the running config. The transport stays
// the same for an instance's lifetime.
func (t *ConnTracker) SetListener(nc *model.NodeSpec) {
	listener := newTCPListener(nc)
	t.listener.Store(&listener)
}

// source is the TCP connection that carries the session. A session that does
// not run over TCP has none: a connection from the same client port says
// nothing about it.
func (t *ConnTracker) source(metadata adapter.InboundContext, packet N.PacketConn) limiter.TCPSource {
	listener := t.listener.Load()
	if listener == nil || !listener.direct {
		return limiter.TCPSource{}
	}
	overTCP := packet == nil
	switch metadata.InboundType {
	case C.TypeHysteria, C.TypeHysteria2, C.TypeTUIC:
		overTCP = false
	case C.TypeNaive: // serves HTTP/2 and HTTP/3 and does not tell them apart
		overTCP = false
	case C.TypeMieru:
		overTCP = listener.mieru
	case C.TypeVMess, C.TypeVLESS, C.TypeTrojan, C.TypeAnyTLS, C.TypeSnell:
		overTCP = true
	default:
		if packet != nil {
			// The UoT router turns a TCP stream into a packet connection before
			// routing wraps it for deadlines or caches sniffed packets.
			_, overTCP = common.Cast[*uot.Conn](packet)
		}
	}
	if !overTCP {
		return limiter.TCPSource{}
	}
	return limiter.TCPSource{Port: listener.port, Client: metadata.Source.AddrPort()}
}

func (t *ConnTracker) RoutedConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) net.Conn {
	us, lease, uuid, ok := t.admit(ctx, metadata.Inbound, metadata.InboundType, metadata.User, metadata.Source.Addr.String())
	if !ok {
		conn.Close()
		return conn
	}
	var lim *rate.Limiter
	if fn := t.speedLimitFunc.Load(); fn != nil && *fn != nil {
		lim = (*fn)(uuid)
	}
	connCtx := ctx
	var cancel context.CancelFunc
	if lim != nil {
		if connCtx == nil {
			connCtx = context.Background()
		}
		connCtx, cancel = context.WithCancel(connCtx)
	}
	tc := &trackedConn{Conn: conn, us: us, lease: lease, limiter: lim, ctx: connCtx, cancel: cancel}
	if metadata.InboundType == C.TypeHTTP || metadata.InboundType == C.TypeNaive {
		if stream, ok := common.Cast[*httpStream](conn); ok {
			tc.http = stream.req
		}
	}
	if lease != nil {
		tc.connID = lease.ID()
		lease.SetSource(t.source(metadata, nil))
		if !lease.Bind(func() {
			// A kick may release the lease before a later user revocation.
			// Interrupt both halves even if the client already closed.
			if tc.http != nil {
				tc.http.stop()
			}
			tc.Close()
		}) {
			return conn
		}
	}
	return tc
}

func (t *ConnTracker) RoutedPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) N.PacketConn {
	us, lease, uuid, ok := t.admit(ctx, metadata.Inbound, metadata.InboundType, metadata.User, metadata.Source.Addr.String())
	if !ok {
		conn.Close()
		return conn
	}
	var lim *rate.Limiter
	if fn := t.speedLimitFunc.Load(); fn != nil && *fn != nil {
		lim = (*fn)(uuid)
	}
	connCtx := ctx
	var cancel context.CancelFunc
	if lim != nil {
		if connCtx == nil {
			connCtx = context.Background()
		}
		connCtx, cancel = context.WithCancel(connCtx)
	}
	tc := &trackedPacketConn{PacketConn: conn, us: us, lease: lease, limiter: lim, ctx: connCtx, cancel: cancel}
	if lease != nil {
		tc.connID = lease.ID()
		lease.SetSource(t.source(metadata, conn))
		if !lease.Bind(func() { tc.Close() }) {
			return conn
		}
	}
	return tc
}

// Panel proxy inbounds use the TCP and UDP callbacks, not tun offloaded flows.
func (t *ConnTracker) RoutedFlow(context.Context, adapter.InboundContext, adapter.Rule, adapter.Outbound) tun.FlowTracker {
	return nil
}

func (t *ConnTracker) GetUserTraffic() (traffic map[int][2]int64, aliveIPs map[int]map[string]bool, connCount int) {
	traffic = t.trafficSnapshot()
	aliveIPs, connCount = t.devices.Snapshot()
	return
}

func (t *ConnTracker) trafficSnapshot() map[int][2]int64 {
	t.usersMu.RLock()
	defer t.usersMu.RUnlock()
	traffic := make(map[int][2]int64, len(t.users))
	for uid, us := range t.users {
		up, down := us.upload.Load(), us.download.Load()
		if up > 0 || down > 0 {
			traffic[uid] = [2]int64{up, down}
		}
	}
	return traffic
}

func (t *ConnTracker) CloseByID(id string) bool { return t.devices.CloseByID(id) }
func (t *ConnTracker) CloseByUUID(uuid string) int {
	t.usersMu.RLock()
	uid, known := t.uuidMap[uuid]
	t.usersMu.RUnlock()
	if !known {
		return 0
	}
	return t.devices.CloseUser(uid)
}
func (t *ConnTracker) ActiveCount() int { return t.devices.ActiveCount() }

// closeAll releases this tracker's leases so a stopped instance cannot keep
// occupying IP slots in the admission state it shares with its successor.
func (t *ConnTracker) closeAll() { t.devices.CloseAll() }

// ─── trackedConn (TCP) ──────────────────────────────────────────────────────

// waitRateLimit waits until n tokens are consumed from lim or ctx is done.
// Requests larger than lim's burst are split into burst-sized chunks so
// ReserveN never returns an unfulfilled reservation with rate.InfDuration.
func waitRateLimit(ctx context.Context, lim *rate.Limiter, n int) error {
	if lim == nil || n <= 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	for n > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		burst := lim.Burst()
		chunk := n
		if burst > 0 && chunk > burst {
			chunk = burst
		}
		now := time.Now()
		resv := lim.ReserveN(now, chunk)
		if !resv.OK() {
			if lim.Burst() <= 0 {
				return lim.WaitN(ctx, chunk)
			}
			continue
		}
		if delay := resv.DelayFrom(now); delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				resv.CancelAt(time.Now())
				return ctx.Err()
			}
		}
		n -= chunk
	}
	return nil
}

// RateLimitedWriter wraps a Writer with context-aware rate limiting.
type RateLimitedWriter struct {
	writer  io.Writer
	limiter *rate.Limiter
	ctx     context.Context
}

// Write implements io.Writer with rate limiting.
func (w *RateLimitedWriter) Write(b []byte) (int, error) {
	if w.limiter == nil || len(b) == 0 {
		return w.writer.Write(b)
	}
	var total int
	for len(b) > 0 {
		chunk := len(b)
		if burst := w.limiter.Burst(); burst > 0 && chunk > burst {
			chunk = burst
		}
		if err := waitRateLimit(w.ctx, w.limiter, chunk); err != nil {
			return total, err
		}
		n, err := w.writer.Write(b[:chunk])
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
		b = b[n:]
	}
	return total, nil
}

// RateLimitedReadCloser wraps a Reader with non-blocking rate limiting.
type RateLimitedReadCloser struct {
	reader  io.Reader
	limiter *rate.Limiter
	ctx     context.Context
}

// Read implements io.Reader with rate limiting.
func (r *RateLimitedReadCloser) Read(b []byte) (int, error) {
	if r.limiter != nil {
		if burst := r.limiter.Burst(); burst > 0 && len(b) > burst {
			b = b[:burst]
		}
	}

	n, err := r.reader.Read(b)
	if n > 0 {
		if waitErr := waitRateLimit(r.ctx, r.limiter, n); waitErr != nil {
			return n, waitErr
		}
	}
	return n, err
}

type trackedConn struct {
	net.Conn
	http    *httpRequest
	lease   *limiter.DeviceLease
	us      *userStats // per-user traffic counters
	connID  string
	limiter *rate.Limiter
	ctx     context.Context
	cancel  context.CancelFunc
	closed  atomic.Bool
}

func (c *trackedConn) Read(b []byte) (int, error) {
	if c.limiter != nil {
		if burst := c.limiter.Burst(); burst > 0 && len(b) > burst {
			b = b[:burst]
		}
	}
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.lease.MarkActivity()
		if c.us != nil {
			c.us.upload.Add(int64(n)) // 从入站读取 = 用户上传
		}
		if waitErr := waitRateLimit(c.ctx, c.limiter, n); waitErr != nil {
			return n, waitErr
		}
	}
	return n, err
}

func (c *trackedConn) Write(b []byte) (int, error) {
	if c.limiter == nil || len(b) == 0 {
		n, err := c.Conn.Write(b)
		if n > 0 && c.us != nil {
			c.us.download.Add(int64(n)) // 向入站写入 = 用户下载
		}
		return n, err
	}
	// Pace large writes in burst-sized chunks so callers get the full
	// io.Writer contract without stalling for all tokens upfront.
	var total int
	for len(b) > 0 {
		chunk := len(b)
		if burst := c.limiter.Burst(); burst > 0 && chunk > burst {
			chunk = burst
		}
		if err := waitRateLimit(c.ctx, c.limiter, chunk); err != nil {
			return total, err
		}
		n, err := c.Conn.Write(b[:chunk])
		if n > 0 {
			total += n
			if c.us != nil {
				c.us.download.Add(int64(n)) // 向入站写入 = 用户下载
			}
		}
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
		b = b[n:]
	}
	return total, nil
}

func (c *trackedConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		if c.cancel != nil {
			c.cancel()
		}
		if c.lease != nil {
			c.lease.Release()
		}
		return c.Conn.Close()
	}
	return nil
}

// makeCountFunc builds a CountFunc for zero-copy byte counting via sing's
// ReadCounter/WriteCounter unwrap interfaces.
func (c *trackedConn) makeCountFunc(counter *atomic.Int64) N.CountFunc {
	count := func(n int64) {
		counter.Add(n)
		if n > 0 && c.us != nil && counter == &c.us.upload {
			c.lease.MarkActivity()
		}
	}
	if c.limiter == nil {
		return count
	}
	return func(n int64) {
		count(n)
		_ = waitRateLimit(c.ctx, c.limiter, int(n))
	}
}

func (c *trackedConn) UnwrapReader() (io.Reader, []N.CountFunc) {
	if c.us == nil {
		return c.Conn, nil
	}
	count := c.makeCountFunc(&c.us.upload)
	if c.http != nil && c.http.waitingForWrite() {
		// sing-box route/conn.go kickWriteHandshake calls the counters only
		// after successfully writing a non-empty payload. Mark the handoff
		// before count waits for the rate limiter. An empty write has no
		// counters and is handled on return from RouteConnectionEx.
		return c.Conn, []N.CountFunc{func(int64) { c.http.dispatched() }, count}
	}
	return c.Conn, []N.CountFunc{count}
}

func (c *trackedConn) UnwrapWriter() (io.Writer, []N.CountFunc) {
	if c.us == nil {
		return c.Conn, nil
	}
	return c.Conn, []N.CountFunc{c.makeCountFunc(&c.us.download)} // 向入站写入 = 用户下载
}

func (c *trackedConn) Upstream() any           { return c.Conn }
func (c *trackedConn) ReaderReplaceable() bool { return true }
func (c *trackedConn) WriterReplaceable() bool { return true }

// ─── trackedPacketConn (UDP / QUIC) ─────────────────────────────────────────

type trackedPacketConn struct {
	N.PacketConn
	lease   *limiter.DeviceLease
	us      *userStats
	connID  string
	limiter *rate.Limiter
	ctx     context.Context
	cancel  context.CancelFunc
	closed  atomic.Bool
}

func (c *trackedPacketConn) ReadPacket(buffer *buf.Buffer) (singM.Socksaddr, error) {
	dest, err := c.PacketConn.ReadPacket(buffer)
	if err == nil {
		n := int64(buffer.Len())
		if n > 0 {
			c.lease.MarkActivity()
		}
		if c.us != nil {
			c.us.upload.Add(n) // 从入站读取 = 用户上传
		}
		if waitErr := waitRateLimit(c.ctx, c.limiter, int(n)); waitErr != nil {
			return dest, waitErr
		}
	}
	return dest, err
}

func (c *trackedPacketConn) WritePacket(buffer *buf.Buffer, dest singM.Socksaddr) error {
	n := int64(buffer.Len())

	// Apply rate limiting before write
	if err := waitRateLimit(c.ctx, c.limiter, int(n)); err != nil {
		return err
	}

	err := c.PacketConn.WritePacket(buffer, dest)
	if err == nil && c.us != nil {
		c.us.download.Add(n) // 向入站写入 = 用户下载
	}
	return err
}

func (c *trackedPacketConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		if c.cancel != nil {
			c.cancel()
		}
		if c.lease != nil {
			c.lease.Release()
		}
		return c.PacketConn.Close()
	}
	return nil
}

func (c *trackedPacketConn) makeCountFunc(counter *atomic.Int64) N.CountFunc {
	count := func(n int64) {
		counter.Add(n)
		if n > 0 && c.us != nil && counter == &c.us.upload {
			c.lease.MarkActivity()
		}
	}
	if c.limiter == nil {
		return count
	}
	return func(n int64) {
		count(n)
		_ = waitRateLimit(c.ctx, c.limiter, int(n))
	}
}

func (c *trackedPacketConn) UnwrapPacketReader() (N.PacketReader, []N.CountFunc) {
	if c.us == nil {
		return c.PacketConn, nil
	}
	return c.PacketConn, []N.CountFunc{c.makeCountFunc(&c.us.upload)}
}

func (c *trackedPacketConn) UnwrapPacketWriter() (N.PacketWriter, []N.CountFunc) {
	if c.us == nil {
		return c.PacketConn, nil
	}
	return c.PacketConn, []N.CountFunc{c.makeCountFunc(&c.us.download)}
}

func (c *trackedPacketConn) Upstream() any           { return c.PacketConn }
func (c *trackedPacketConn) ReaderReplaceable() bool { return true }

// UnwrapCountPacketWriter strips replaceable writers before collecting their
// counters. Keep this wrapper until UnwrapPacketWriter supplies the counter.
func (c *trackedPacketConn) WriterReplaceable() bool { return false }
