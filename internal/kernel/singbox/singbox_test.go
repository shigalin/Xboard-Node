package singbox

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/sagernet/sing-box/adapter"
	singM "github.com/sagernet/sing/common/metadata"
	"golang.org/x/time/rate"
)

func TestSingBoxCapabilities(t *testing.T) {
	s := New(config.KernelConfig{Type: "sing-box"})
	caps := s.Capabilities()
	if !caps.PerUserSpeedLimit || !caps.DeviceLimit || !caps.AliveIPTracking || !caps.ForceCloseUser {
		t.Fatalf("unexpected sing-box capabilities: %+v", caps)
	}
	if caps.BuiltInTrafficStats || caps.ForceCloseConnection {
		t.Fatalf("unexpected sing-box capabilities: %+v", caps)
	}
	protocols := s.Protocols()
	found := false
	for _, protocol := range protocols {
		if protocol == "hysteria" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("Protocols() missing hysteria: %v", protocols)
	}
}

type testConn struct {
	closed bool
	reads  [][]byte
	writes [][]byte
}

func (c *testConn) Read(b []byte) (int, error) {
	if len(c.reads) == 0 {
		return 0, errors.New("eof")
	}
	chunk := c.reads[0]
	c.reads = c.reads[1:]
	n := copy(b, chunk)
	return n, nil
}

func (c *testConn) Write(b []byte) (int, error) {
	cp := append([]byte(nil), b...)
	c.writes = append(c.writes, cp)
	return len(b), nil
}

func (c *testConn) Close() error                     { c.closed = true; return nil }
func (c *testConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *testConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *testConn) SetDeadline(time.Time) error      { return nil }
func (c *testConn) SetReadDeadline(time.Time) error  { return nil }
func (c *testConn) SetWriteDeadline(time.Time) error { return nil }

func testInboundContext(uuid, ip string) adapter.InboundContext {
	return adapter.InboundContext{
		User:   uuid,
		Source: singM.Socksaddr{Addr: netip.MustParseAddr(ip)},
	}
}

func TestConnTrackerRoutedConnectionTracksTrafficAndAliveIPs(t *testing.T) {
	tracker := NewConnTracker(nil)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	base := &testConn{reads: [][]byte{[]byte("hello")}}

	wrapped := tracker.RoutedConnection(context.Background(), base, testInboundContext("uuid-1", "1.1.1.1"), nil, nil)

	buf := make([]byte, 16)
	n, err := wrapped.Read(buf)
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	if n != 5 {
		t.Fatalf("Read() bytes = %d, want 5", n)
	}
	if _, err := wrapped.Write([]byte("bye")); err != nil {
		t.Fatalf("Write() error = %v", err)
	}

	traffic, aliveIPs, connCount := tracker.GetUserTraffic()
	if got := traffic[1]; got != [2]int64{5, 3} {
		t.Fatalf("traffic[1] = %v, want [5 3]", got)
	}
	if !aliveIPs[1]["1.1.1.1"] {
		t.Fatal("expected alive IP to include source address")
	}
	if connCount != 1 {
		t.Fatalf("connCount = %d, want 1", connCount)
	}

	if err := wrapped.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	_, aliveIPs, connCount = tracker.GetUserTraffic()
	if aliveIPs[1] != nil {
		t.Fatalf("aliveIPs after close = %v, want nil", aliveIPs[1])
	}
	if connCount != 0 {
		t.Fatalf("connCount after close = %d, want 0", connCount)
	}
}

func TestConnTrackerRoutedConnectionRejectsWhenDeviceLimitExceeded(t *testing.T) {
	tracker := NewConnTracker(nil)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	tracker.SetDeviceLimitFunc(func(uuid string) (int, bool) {
		if uuid != "uuid-1" {
			return 0, false
		}
		return 1, true
	})
	spendReplacements(t, tracker.devices, 1, "uuid-1")

	first := &testConn{}
	wrapped1 := tracker.RoutedConnection(context.Background(), first, testInboundContext("uuid-1", "1.1.1.1"), nil, nil)
	if wrapped1 == first {
		t.Fatal("expected first connection to be wrapped")
	}

	second := &testConn{}
	wrapped2 := tracker.RoutedConnection(context.Background(), second, testInboundContext("uuid-1", "2.2.2.2"), nil, nil)
	if wrapped2 != second {
		t.Fatal("expected rejected connection to be returned unwrapped")
	}
	if !second.closed {
		t.Fatal("expected rejected connection to be closed")
	}
}

func TestConnTrackerAdmitDeviceMergesFreshGlobalDevices(t *testing.T) {
	tracker := NewConnTracker(nil)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	tracker.SetDeviceLimitFunc(func(string) (int, bool) { return 2, true })
	tracker.UpdateGlobalDevices(map[int][]string{1: {"1.1.1.1", "9.9.9.9"}})
	first := &testConn{}
	wrapped := tracker.RoutedConnection(context.Background(), first, testInboundContext("uuid-1", "1.1.1.1"), nil, nil)
	if wrapped == first {
		t.Fatal("existing global IP should be admitted")
	}
	second := &testConn{}
	tracker.RoutedConnection(context.Background(), second, testInboundContext("uuid-1", "2.2.2.2"), nil, nil)
	if !second.closed {
		t.Fatal("local and global IPs must share the same limit")
	}
}

func TestConnTrackerCloseByIDClosesTrackedConnection(t *testing.T) {
	tracker := NewConnTracker(nil)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	base := &testConn{}
	wrapped := tracker.RoutedConnection(context.Background(), base, testInboundContext("uuid-1", "1.1.1.1"), nil, nil)
	tracked, ok := wrapped.(*trackedConn)
	if !ok {
		t.Fatalf("wrapped type = %T, want *trackedConn", wrapped)
	}
	if !tracker.CloseByID(tracked.connID) {
		t.Fatal("CloseByID() = false, want true")
	}
	if !base.closed {
		t.Fatal("expected underlying connection to be closed")
	}
}

func TestConnTrackerRateLimitHonorsContextCancellation(t *testing.T) {
	tracker := NewConnTracker(nil)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	tracker.SetSpeedLimitFunc(func(uuid string) *rate.Limiter {
		if uuid != "uuid-1" {
			return nil
		}
		return rate.NewLimiter(rate.Limit(1), 1)
	})

	readCtx, cancelRead := context.WithCancel(context.Background())
	readBase := &testConn{reads: [][]byte{[]byte("a"), []byte("a")}}
	readTracked := tracker.RoutedConnection(readCtx, readBase, testInboundContext("uuid-1", "1.1.1.1"), nil, nil).(*trackedConn)
	buf := make([]byte, 8)
	if n, err := readTracked.Read(buf); err != nil || n != 1 {
		t.Fatalf("first Read() = (%d, %v), want (1, nil)", n, err)
	}
	cancelRead()
	if n, err := readTracked.Read(buf); !errors.Is(err, context.Canceled) || n != 1 {
		t.Fatalf("second Read() = (%d, %v), want (1, context canceled)", n, err)
	}

	writeCtx, cancelWrite := context.WithCancel(context.Background())
	writeBase := &testConn{}
	writeTracked := tracker.RoutedConnection(writeCtx, writeBase, testInboundContext("uuid-1", "1.1.1.2"), nil, nil).(*trackedConn)
	if n, err := writeTracked.Write([]byte("a")); err != nil || n != 1 {
		t.Fatalf("first Write() = (%d, %v), want (1, nil)", n, err)
	}
	cancelWrite()
	if n, err := writeTracked.Write([]byte("a")); !errors.Is(err, context.Canceled) || n != 0 {
		t.Fatalf("second Write() = (%d, %v), want (0, context canceled)", n, err)
	}
}

func TestConnTrackerRateLimitOversizedChunksDoNotTruncateOrHang(t *testing.T) {
	tracker := NewConnTracker(nil)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	// Burst is 4 bytes, rate is high so legitimate chunked waits finish in <5ms,
	// whereas an unsplit ReserveN(10) returns rate.InfDuration (~292 years).
	tracker.SetSpeedLimitFunc(func(uuid string) *rate.Limiter {
		if uuid != "uuid-1" {
			return nil
		}
		return rate.NewLimiter(rate.Limit(100_000), 4)
	})

	base := &testConn{}
	tracked := tracker.RoutedConnection(context.Background(), base, testInboundContext("uuid-1", "1.1.1.1"), nil, nil).(*trackedConn)
	defer tracked.Close()

	payload := []byte("0123456789") // 10 bytes > burst 4
	done := make(chan struct{})
	var (
		n   int
		err error
	)
	go func() {
		n, err = tracked.Write(payload)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("trackedConn.Write(len > burst) hung on rate limiter")
	}
	if err != nil || n != len(payload) {
		t.Fatalf("trackedConn.Write(10 bytes with burst 4) = (%d, %v), want (10, nil) without short write", n, err)
	}
	if got := bytes.Join(base.writes, nil); !bytes.Equal(got, payload) {
		t.Fatalf("underlying writes joined = %q, want %q", got, payload)
	}

	// UnwrapWriter CountFunc is called by sing's bufio.CopyWithIncreateBuffer / splice
	// with batch sizes that can exceed Burst(). It must not hang on rate.InfDuration.
	_, writeCounters := tracked.UnwrapWriter()
	if len(writeCounters) != 1 {
		t.Fatalf("len(writeCounters) = %d, want 1", len(writeCounters))
	}
	countDone := make(chan struct{})
	go func() {
		writeCounters[0](10)
		close(countDone)
	}()
	select {
	case <-countDone:
	case <-time.After(time.Second):
		t.Fatal("unwrapped CountFunc(n > burst) hung on rate.InfDuration")
	}

	// RateLimitedWriter must also preserve full write length when len(b) > burst.
	rlwBase := &testConn{}
	rlw := &RateLimitedWriter{
		writer:  rlwBase,
		limiter: rate.NewLimiter(rate.Limit(100_000), 4),
		ctx:     context.Background(),
	}
	if nw, werr := rlw.Write(payload); werr != nil || nw != len(payload) {
		t.Fatalf("RateLimitedWriter.Write(10 bytes with burst 4) = (%d, %v), want (10, nil)", nw, werr)
	}
	if got := bytes.Join(rlwBase.writes, nil); !bytes.Equal(got, payload) {
		t.Fatalf("RateLimitedWriter underlying writes joined = %q, want %q", got, payload)
	}
}

func TestConnTrackerCloseCancelsRateLimitWait(t *testing.T) {
	lim := rate.NewLimiter(rate.Limit(1), 4)
	tracker := NewConnTracker(nil)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	tracker.SetSpeedLimitFunc(func(uuid string) *rate.Limiter {
		if uuid != "uuid-1" {
			return nil
		}
		return lim
	})

	// Parent ctx is never canceled (matching sing-box service-scoped inbound ctx).
	base := &testConn{}
	tracked := tracker.RoutedConnection(context.Background(), base, testInboundContext("uuid-1", "1.1.1.1"), nil, nil).(*trackedConn)

	// Drain initial burst, then start a CountFunc wait that would otherwise sleep 10s.
	if !lim.AllowN(time.Now(), 4) {
		t.Fatal("failed to drain initial burst")
	}
	_, writeCounters := tracked.UnwrapWriter()
	countDone := make(chan struct{})
	go func() {
		writeCounters[0](10)
		close(countDone)
	}()

	// Give waitRateLimit a moment to enter the select, then kick via CloseByUUID.
	time.Sleep(20 * time.Millisecond)
	if closed := tracker.CloseByUUID("uuid-1"); closed != 1 {
		t.Fatalf("CloseByUUID = %d, want 1", closed)
	}
	select {
	case <-countDone:
	case <-time.After(time.Second):
		t.Fatal("CloseByUUID did not unblock in-flight rate-limit wait")
	}
}

func TestWaitRateLimitCanceledContextDoesNotConsumeTokens(t *testing.T) {
	lim := rate.NewLimiter(rate.Limit(1), 4)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := waitRateLimit(ctx, lim, 4); !errors.Is(err, context.Canceled) {
		t.Fatalf("waitRateLimit(canceled) = %v, want context.Canceled", err)
	}
	// All 4 initial burst tokens must remain untouched.
	if !lim.AllowN(time.Now(), 4) {
		t.Fatal("canceled waitRateLimit consumed tokens from the bucket")
	}
}
