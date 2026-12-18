package singbox

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/auth"
	singM "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"golang.org/x/time/rate"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/limiter"
	"github.com/cedar2025/xboard-node/internal/model"
)

func TestNaiveConnTrackerAdmitsByUserID(t *testing.T) {
	user := model.UserSpec{ID: 42, UUID: "aaaaaaaa-1111-2222-3333-444444444444", DeviceLimit: 1}
	devices := limiter.NewDeviceManager(0)
	devices.UpdateUsers([]model.UserSpec{user})

	ct := NewConnTracker(devices)
	ct.SetUserMap(buildUserMap([]model.UserSpec{user}))
	var speedUUID, deviceUUID string
	ct.SetSpeedLimitFunc(func(uuid string) *rate.Limiter {
		speedUUID = uuid
		return rate.NewLimiter(rate.Limit(1<<20), 1<<20)
	})
	ct.SetDeviceLimitFunc(func(uuid string) (int, bool) {
		deviceUUID = uuid
		return 1, true
	})

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	meta := adapter.InboundContext{
		Inbound:     "naive-in",
		InboundType: C.TypeNaive,
		User:        "42",
		Source:      singM.SocksaddrFrom(netip.MustParseAddr("198.51.100.10"), 12345),
	}
	var sessions httpSessions
	in, err := sessions.newNaiveInbound(t.Context(), httpTestRouter{}, log.NewNOPFactory().Logger(), meta.Inbound, option.NaiveInboundOptions{
		Network: "tcp", Users: []auth.User{{Username: meta.User, Password: user.UUID}},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := in.(*userInbound)
	sessions.commit(buildUserMap([]model.UserSpec{user}))
	ctx := h.routes.HTTPUserContext(t.Context(), meta.User)
	c1.SetDeadline(time.Now().Add(2 * time.Second))
	c2.SetDeadline(time.Now().Add(2 * time.Second))
	wrapped := ct.RoutedConnection(ctx, c1, meta, nil, nil)
	if wrapped == c1 {
		t.Fatal("NaiveProxy connection with numeric user ID was rejected by ConnTracker")
	}
	if deviceUUID != user.UUID {
		t.Fatalf("deviceLimitFunc got %q, want %q", deviceUUID, user.UUID)
	}
	if speedUUID != user.UUID {
		t.Fatalf("speedLimitFunc got %q, want %q", speedUUID, user.UUID)
	}

	// Verify data flows and traffic is billed to user ID 42.
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 5)
		_, _ = c2.Read(buf)
	}()
	if _, err := wrapped.Write([]byte("hello")); err != nil {
		t.Fatalf("write on admitted Naive connection failed: %v", err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("waiting for the admitted Naive connection to deliver data")
	}
	_ = wrapped.Close()

	traffic, _, _ := ct.GetUserTraffic()
	if traffic[42][1] != 5 {
		t.Fatalf("downlink for user 42 = %d, want 5", traffic[42][1])
	}

	// Negative control: unknown numeric ID on Naive must still be rejected.
	r1, r2 := net.Pipe()
	defer r1.Close()
	defer r2.Close()
	unknownMeta := meta
	unknownMeta.User = "999"
	if got := ct.RoutedConnection(ctx, r1, unknownMeta, nil, nil); got != r1 {
		_ = got.Close()
		t.Fatal("unknown Naive user ID was unexpectedly admitted")
	}

	// Pause between authentication and routing, then rotate the same ID.
	next := user
	next.UUID = "bbbbbbbb-1111-2222-3333-444444444444"
	current := []model.UserSpec{next}
	if err := h.UpdateUsers([]auth.User{{Username: meta.User, Password: next.UUID}}); err != nil {
		t.Fatal(err)
	}
	ct.SetUserMap(buildUserMap(current))
	devices.UpdateUsers(current)
	sessions.commit(buildUserMap(current))
	if req := h.routes.begin(ctx, meta.User, &testConn{}); req != nil {
		req.closeClient()
		t.Fatal("request authenticated before rotation received the new grant")
	}
	for _, stale := range []context.Context{ctx, t.Context()} {
		c := &testConn{}
		if got := ct.RoutedConnection(stale, c, meta, nil, nil); got != c || !c.closed {
			t.Fatal("stale or missing Naive grant admitted by tracker")
		}
	}
	fresh := h.routes.HTTPUserContext(t.Context(), meta.User)
	c := &testConn{}
	conn := ct.RoutedConnection(fresh, c, meta, nil, nil)
	defer conn.Close()
	if conn == c || deviceUUID != next.UUID || speedUUID != next.UUID {
		t.Fatal("new credential was not admitted with the new identity")
	}
}

// Pause the real Reload after it updates the inbound but before the router
// accepts or rejects the candidate.
type pausedHTTPRouter struct {
	adapter.Router
	during func()
	fail   error
}

func (r pausedHTTPRouter) UpdateRules(rules []option.Rule, sets []option.RuleSet) error {
	r.during()
	if r.fail != nil {
		return r.fail
	}
	return r.Router.UpdateRules(rules, sets)
}

type authWaitContext struct {
	context.Context
	waiting chan struct{}
	once    sync.Once
}

func (c *authWaitContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

func TestHTTPGrantsPreparedBeforeStartAndReload(t *testing.T) {
	s := New(config.KernelConfig{Type: "singbox", ConfigDir: t.TempDir(), LogLevel: "fatal"})
	defer s.Stop()
	a, b := model.UserSpec{ID: 1, UUID: "alice"}, model.UserSpec{ID: 2, UUID: "bob"}
	spec := &model.NodeSpec{Protocol: "http", ServerPort: httpTestPort(t)}
	if err := s.Start(spec, []model.UserSpec{a}, kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	r := runningInbound(t, s, "http-in").(*httpInbound).routes
	kept := r.HTTPUserContext(t.Context(), a.UUID)
	s.SetCustomConfig(map[string]any{"route": map[string]any{"rules": []any{
		map[string]any{"ip_cidr": []any{"192.0.2.1/32"}, "action": "reject"},
	}}})
	router := service.FromContext[adapter.Router](s.ctx)
	for _, failure := range []error{errors.New("reject candidate"), nil} {
		ctx := &authWaitContext{Context: t.Context(), waiting: make(chan struct{})}
		result := make(chan context.Context, 1)
		paused := pausedHTTPRouter{Router: router, fail: failure, during: func() {
			go func() { result <- r.HTTPUserContext(ctx, b.UUID) }()
			select {
			case <-ctx.waiting:
			case <-result:
				t.Fatal("new user passed authentication gate before tracker and device state were ready")
			case <-time.After(2 * time.Second):
				t.Fatal("waiting for candidate authentication")
			}
			req := r.begin(r.HTTPUserContext(t.Context(), a.UUID), a.UUID, &testConn{})
			if req == nil {
				t.Fatal("existing user blocked during reload")
			}
			req.closeClient()
		}}
		s.ctx = service.ContextWith[adapter.Router](service.ExtendContext(s.ctx), paused)
		if err := s.Reload(spec, []model.UserSpec{a, b}, kernel.TLSCert{}); !errors.Is(err, failure) {
			t.Fatalf("unexpected reload result: %v", err)
		}
		select {
		case auth := <-result:
			req := r.begin(auth, b.UUID, &testConn{})
			if (req == nil) != (failure != nil) {
				t.Fatalf("candidate admission disagrees with reload result %v", failure)
			}
			if req != nil {
				defer req.closeClient()
				c := &testConn{}
				meta := testInboundContext(b.UUID, "127.0.0.1")
				meta.InboundType = C.TypeHTTP
				conn := s.connTracker.RoutedConnection(req.ctx, c, meta, nil, nil)
				if conn == c {
					t.Fatal("tracker rejected committed HTTP user")
				}
				conn.Close()
			}
		case <-time.After(2 * time.Second):
			t.Fatal("authentication did not resume after reload")
		}
		req := r.begin(kept, a.UUID, &testConn{})
		if req == nil {
			t.Fatal("reload replaced an uninterrupted grant")
		}
		req.closeClient()
	}
}
