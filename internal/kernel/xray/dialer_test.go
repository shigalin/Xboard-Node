package xray

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/transport/internet"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
)

type stubSystemDialer struct {
	dial func(ctx context.Context, src xnet.Address, dest xnet.Destination, sockopt *internet.SocketConfig) (xnet.Conn, error)
}

func (s *stubSystemDialer) Dial(ctx context.Context, src xnet.Address, dest xnet.Destination, sockopt *internet.SocketConfig) (xnet.Conn, error) {
	return s.dial(ctx, src, dest, sockopt)
}

func (s *stubSystemDialer) DestIpAddress() xnet.IP { return nil }

// fixedEgress reports profile without probing.
func fixedEgress(profile kernel.EgressProfile) func(context.Context) (kernel.EgressProfile, error) {
	return func(context.Context) (kernel.EgressProfile, error) { return profile, nil }
}

func TestSystemDialer_FallsBackToOtherAddressFamilyOnFailure(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.10")
	v6 := netip.MustParseAddr("2001:db8::10")

	var mu sync.Mutex
	var attempted []string

	d := &systemDialer{
		inner: &stubSystemDialer{
			dial: func(_ context.Context, _ xnet.Address, dest xnet.Destination, _ *internet.SocketConfig) (xnet.Conn, error) {
				addr := dest.Address.IP().String()
				mu.Lock()
				attempted = append(attempted, addr)
				mu.Unlock()
				if dest.Address.Family().IsIPv4() {
					return nil, errors.New("connection refused")
				}
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			},
		},
		lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{v6, v4}, nil
		},
		detectEgress:  fixedEgress(kernel.EgressProfile{HasIPv4: true, HasIPv6: true}),
		fallbackDelay: 150 * time.Millisecond,
	}

	for i := 0; i < 3; i++ {
		start := time.Now()
		conn, err := d.Dial(context.Background(), nil, xnet.TCPDestination(xnet.DomainAddress("dual.example"), 443), nil)
		if err != nil {
			t.Fatalf("attempt %d: expected fallback to IPv6 to succeed, got %v", i+1, err)
		}
		_ = conn.Close()
		if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
			t.Fatalf("attempt %d: fallback after immediate IPv4 refusal took %v, expected immediate fallback", i+1, elapsed)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(attempted) != 6 || attempted[0] != "192.0.2.10" || attempted[1] != "2001:db8::10" {
		t.Fatalf("unexpected dial order: %v", attempted)
	}
}

func TestSystemDialer_BrokenIPv6DoesNotStallDualStack(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.20")
	v6 := netip.MustParseAddr("2001:db8::20")

	d := &systemDialer{
		inner: &stubSystemDialer{
			dial: func(ctx context.Context, _ xnet.Address, dest xnet.Destination, _ *internet.SocketConfig) (xnet.Conn, error) {
				if dest.Address.Family().IsIPv6() {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			},
		},
		lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{v6, v4}, nil
		},
		detectEgress:  fixedEgress(kernel.EgressProfile{HasIPv4: true, HasIPv6: true}),
		fallbackDelay: 150 * time.Millisecond,
	}

	start := time.Now()
	conn, err := d.Dial(context.Background(), nil, xnet.TCPDestination(xnet.DomainAddress("dual.example"), 443), nil)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	_ = conn.Close()
	if elapsed := time.Since(start); elapsed > 80*time.Millisecond {
		t.Fatalf("broken IPv6 stalled IPv4 connection for %v", elapsed)
	}
}

func TestSystemDialer_StalledIPv4FallsBackAfterDelay(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.30")
	v6 := netip.MustParseAddr("2001:db8::30")
	const fallbackDelay = 40 * time.Millisecond

	var start time.Time
	v6Started := make(chan time.Duration, 1)
	d := &systemDialer{
		inner: &stubSystemDialer{
			dial: func(ctx context.Context, _ xnet.Address, dest xnet.Destination, _ *internet.SocketConfig) (xnet.Conn, error) {
				if dest.Address.Family().IsIPv4() {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				v6Started <- time.Since(start)
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			},
		},
		lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{v4, v6}, nil
		},
		detectEgress:  fixedEgress(kernel.EgressProfile{HasIPv4: true, HasIPv6: true}),
		fallbackDelay: fallbackDelay,
	}

	start = time.Now()
	conn, err := d.Dial(context.Background(), nil, xnet.TCPDestination(xnet.DomainAddress("stalled.example"), 443), nil)
	if err != nil {
		t.Fatalf("expected IPv6 fallback after IPv4 stall, got %v", err)
	}
	_ = conn.Close()
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("fallback took too long: %v", elapsed)
	}
	// Timers never fire early, so the IPv6 lane cannot start sooner unless
	// the dialer starts it before the delay.
	if started := <-v6Started; started < fallbackDelay {
		t.Fatalf("IPv6 lane started after %v, before the %v fallback delay", started, fallbackDelay)
	}
}

func TestSystemDialer_PureIPv6PrefersIPv6(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.40")
	v6 := netip.MustParseAddr("2001:db8::40")

	var mu sync.Mutex
	var attempted []string
	d := &systemDialer{
		inner: &stubSystemDialer{
			dial: func(_ context.Context, _ xnet.Address, dest xnet.Destination, _ *internet.SocketConfig) (xnet.Conn, error) {
				mu.Lock()
				attempted = append(attempted, dest.Address.IP().String())
				mu.Unlock()
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			},
		},
		lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{v4, v6}, nil
		},
		detectEgress: fixedEgress(kernel.EgressProfile{HasIPv4: false, HasIPv6: true}),
		// The IPv4 lane starts only if the IPv6 lane fails, so a slow
		// scheduler cannot start it before the IPv6 lane dials.
		fallbackDelay: time.Hour,
	}

	conn, err := d.Dial(context.Background(), nil, xnet.TCPDestination(xnet.DomainAddress("v6only-host.example"), 443), nil)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	_ = conn.Close()
	mu.Lock()
	defer mu.Unlock()
	if len(attempted) != 1 || attempted[0] != "2001:db8::40" {
		t.Fatalf("pure IPv6 host dialed %v, want only 2001:db8::40", attempted)
	}
}

func TestBuildConfig_MultiInstanceDNSIsolation(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	port := listener.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("from-system-dns"))
			_ = conn.Close()
		}
	}()

	origLookup := defaultSystemDialer.lookup
	defaultSystemDialer.lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "iso.example" {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return nil, errors.New("unexpected host: " + host)
	}
	t.Cleanup(func() { defaultSystemDialer.lookup = origLookup })

	startInstance := func(kcfg config.KernelConfig) (*xrayCore.Instance, *LimitDispatcher) {
		cfgMap := buildConfig(kcfg, &model.NodeSpec{Protocol: "socks", ServerPort: 0}, nil, kernel.TLSCert{})
		delete(cfgMap, "inbounds")
		raw, err := json.Marshal(cfgMap)
		if err != nil {
			t.Fatal(err)
		}
		pb, err := serial.LoadJSONConfig(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("LoadJSONConfig: %v\n%s", err, raw)
		}
		xrayCreationMu.Lock()
		inst, err := xrayCore.New(pb)
		xrayCreationMu.Unlock()
		if err != nil {
			t.Fatalf("xrayCore.New: %v", err)
		}
		t.Cleanup(func() { _ = inst.Close() })
		ld, ok := inst.GetFeature(routing.DispatcherType()).(*LimitDispatcher)
		if !ok {
			t.Fatal("instance missing LimitDispatcher")
		}
		ld.UpdateLimits(map[string]int{userEmail(1): 1}, map[string]int{userEmail(1): 1}, nil)
		if err := inst.Start(); err != nil {
			t.Fatalf("inst.Start: %v", err)
		}
		return inst, ld
	}

	instA, ldA := startInstance(config.KernelConfig{
		LogLevel: "none",
		CustomConfigData: map[string]any{
			"dns": map[string]any{
				"hosts": map[string]any{"iso.example": "198.51.100.1"},
			},
		},
	})

	_, _ = startInstance(config.KernelConfig{
		LogLevel: "none",
		CustomConfigData: map[string]any{
			"dns": map[string]any{
				"hosts": map[string]any{"iso.example": "198.51.100.2"},
			},
		},
	})

	ctx, cancel := context.WithTimeout(context.WithValue(userContext(1, "1.1.1.1"), xrayCore.XrayKey(1), instA), 2*time.Second)
	defer cancel()

	link, err := ldA.Dispatch(ctx, xnet.TCPDestination(xnet.DomainAddress("iso.example"), xnet.Port(port)))
	if err != nil {
		t.Fatalf("Instance A dispatch failed: %v", err)
	}
	t.Cleanup(func() {
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
	})

	reader := &buf.BufferedReader{Reader: link.Reader}
	got, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("reading response from Instance A direct outbound: %v", err)
	}
	if string(got) != "from-system-dns" {
		t.Fatalf("got %q, want %q", string(got), "from-system-dns")
	}
}

func TestSystemDialer_EightIPv4ReachesEighthWithinBudget(t *testing.T) {
	// 8 IPv4 candidates where the first 7 blackhole and only the 8th is
	// reachable. Mirrors Go stdlib dialSerial partialDeadline: 7 * 50ms = 350ms
	// inside a 450ms total budget, leaving time for the 8th address to connect.
	addrs := []netip.Addr{
		netip.MustParseAddr("192.0.2.1"),
		netip.MustParseAddr("192.0.2.2"),
		netip.MustParseAddr("192.0.2.3"),
		netip.MustParseAddr("192.0.2.4"),
		netip.MustParseAddr("192.0.2.5"),
		netip.MustParseAddr("192.0.2.6"),
		netip.MustParseAddr("192.0.2.7"),
		netip.MustParseAddr("192.0.2.8"),
	}

	d := &systemDialer{
		inner: &stubSystemDialer{
			dial: func(ctx context.Context, _ xnet.Address, dest xnet.Destination, _ *internet.SocketConfig) (xnet.Conn, error) {
				if dest.Address.IP().String() == "192.0.2.8" {
					c1, c2 := net.Pipe()
					_ = c2.Close()
					return c1, nil
				}
				<-ctx.Done()
				return nil, ctx.Err()
			},
		},
		lookup: func(context.Context, string) ([]netip.Addr, error) {
			return addrs, nil
		},
		detectEgress:      fixedEgress(kernel.EgressProfile{HasIPv4: true}),
		fallbackDelay:     20 * time.Millisecond,
		dialTimeout:       450 * time.Millisecond,
		minAttemptTimeout: 50 * time.Millisecond,
	}

	start := time.Now()
	conn, err := d.Dial(context.Background(), nil, xnet.TCPDestination(xnet.DomainAddress("eight.example"), 443), nil)
	if err != nil {
		t.Fatalf("expected 8th IPv4 address to succeed within overall budget, got %v", err)
	}
	_ = conn.Close()
	if elapsed := time.Since(start); elapsed >= 440*time.Millisecond {
		t.Fatalf("8th address took %v, expected completion inside 450ms budget", elapsed)
	}
}

func TestSystemDialer_SoleSlowIPv4NotEvictedByBlackholedIPv6Candidates(t *testing.T) {
	// 1 slow reachable IPv4 (280ms) + 4 blackholed IPv6 inside a 400ms total
	// budget. Because IPv4 and IPv6 run on separate lanes, the 4 hung IPv6
	// addresses must never cancel the lone IPv4 dial.
	addrs := []netip.Addr{
		netip.MustParseAddr("192.0.2.71"),
		netip.MustParseAddr("2001:db8::71"),
		netip.MustParseAddr("2001:db8::72"),
		netip.MustParseAddr("2001:db8::73"),
		netip.MustParseAddr("2001:db8::74"),
	}

	d := &systemDialer{
		inner: &stubSystemDialer{
			dial: func(ctx context.Context, _ xnet.Address, dest xnet.Destination, _ *internet.SocketConfig) (xnet.Conn, error) {
				if dest.Address.IP().String() == "192.0.2.71" {
					select {
					case <-time.After(280 * time.Millisecond):
						c1, c2 := net.Pipe()
						_ = c2.Close()
						return c1, nil
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				<-ctx.Done()
				return nil, ctx.Err()
			},
		},
		lookup: func(context.Context, string) ([]netip.Addr, error) {
			return addrs, nil
		},
		detectEgress:      fixedEgress(kernel.EgressProfile{HasIPv4: true, HasIPv6: true}),
		fallbackDelay:     20 * time.Millisecond,
		dialTimeout:       400 * time.Millisecond,
		minAttemptTimeout: 50 * time.Millisecond,
	}

	conn, err := d.Dial(context.Background(), nil, xnet.TCPDestination(xnet.DomainAddress("dual-slow-v4.example"), 443), nil)
	if err != nil {
		t.Fatalf("expected sole slow IPv4 to succeed without eviction by hung IPv6, got %v", err)
	}
	_ = conn.Close()
}

func TestSystemDialer_AllAddressesBlackholedRespectsOverallBudget(t *testing.T) {
	addrs := []netip.Addr{
		netip.MustParseAddr("192.0.2.11"),
		netip.MustParseAddr("192.0.2.12"),
		netip.MustParseAddr("192.0.2.13"),
		netip.MustParseAddr("192.0.2.14"),
		netip.MustParseAddr("192.0.2.15"),
	}

	d := &systemDialer{
		inner: &stubSystemDialer{
			dial: func(ctx context.Context, _ xnet.Address, _ xnet.Destination, _ *internet.SocketConfig) (xnet.Conn, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			},
		},
		lookup: func(context.Context, string) ([]netip.Addr, error) {
			return addrs, nil
		},
		detectEgress:      fixedEgress(kernel.EgressProfile{HasIPv4: true}),
		fallbackDelay:     15 * time.Millisecond,
		dialTimeout:       250 * time.Millisecond,
		minAttemptTimeout: 50 * time.Millisecond,
	}

	start := time.Now()
	conn, err := d.Dial(context.Background(), nil, xnet.TCPDestination(xnet.DomainAddress("dead.example"), 443), nil)
	if conn != nil {
		_ = conn.Close()
	}
	if err == nil {
		t.Fatal("expected dial timeout error")
	}
	if elapsed := time.Since(start); elapsed > 400*time.Millisecond {
		t.Fatalf("blackholed 5-address dial took %v, exceeded 250ms overall budget", elapsed)
	}
}

func TestSystemDialer_OverallBudgetIncludesDNSLatency(t *testing.T) {
	d := &systemDialer{
		inner: &stubSystemDialer{
			dial: func(ctx context.Context, _ xnet.Address, _ xnet.Destination, _ *internet.SocketConfig) (xnet.Conn, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			},
		},
		lookup: func(ctx context.Context, _ string) ([]netip.Addr, error) {
			select {
			case <-time.After(150 * time.Millisecond):
				return []netip.Addr{
					netip.MustParseAddr("192.0.2.21"),
					netip.MustParseAddr("192.0.2.22"),
				}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
		detectEgress:      fixedEgress(kernel.EgressProfile{HasIPv4: true}),
		fallbackDelay:     20 * time.Millisecond,
		dialTimeout:       350 * time.Millisecond,
		minAttemptTimeout: 50 * time.Millisecond,
	}

	start := time.Now()
	conn, err := d.Dial(context.Background(), nil, xnet.TCPDestination(xnet.DomainAddress("slowdns.example"), 443), nil)
	if conn != nil {
		_ = conn.Close()
	}
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if elapsed := time.Since(start); elapsed > 430*time.Millisecond {
		t.Fatalf("cold DNS (150ms) + stalled TCP took %v, exceeded shared 350ms overall budget", elapsed)
	}
}

func TestSystemDialer_PreservesIPv6LinkLocalZone(t *testing.T) {
	ll := netip.MustParseAddr("fe80::10%lo")
	var gotNetAddr string
	d := &systemDialer{
		inner: &stubSystemDialer{
			dial: func(_ context.Context, _ xnet.Address, dest xnet.Destination, _ *internet.SocketConfig) (xnet.Conn, error) {
				gotNetAddr = dest.NetAddr()
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			},
		},
		lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{ll}, nil
		},
		detectEgress:  fixedEgress(kernel.EgressProfile{HasIPv6: true}),
		fallbackDelay: 50 * time.Millisecond,
	}

	conn, err := d.Dial(context.Background(), nil, xnet.TCPDestination(xnet.DomainAddress("linklocal.example"), 443), nil)
	if err != nil {
		t.Fatalf("Dial link-local failed: %v", err)
	}
	_ = conn.Close()
	if gotNetAddr != "[fe80::10%lo]:443" {
		t.Fatalf("link-local NetAddr = %q, want %q", gotNetAddr, "[fe80::10%lo]:443")
	}
}

func TestSystemDialer_CancelsLookupWhenCallerCancels(t *testing.T) {
	lookupStarted := make(chan struct{})
	lookupCanceled := make(chan struct{})

	d := &systemDialer{
		inner: &stubSystemDialer{
			dial: func(context.Context, xnet.Address, xnet.Destination, *internet.SocketConfig) (xnet.Conn, error) {
				t.Fatal("inner.Dial should not be called after lookup cancel")
				return nil, nil
			},
		},
		lookup: func(ctx context.Context, _ string) ([]netip.Addr, error) {
			close(lookupStarted)
			<-ctx.Done()
			close(lookupCanceled)
			return nil, ctx.Err()
		},
		detectEgress: fixedEgress(kernel.EgressProfile{HasIPv4: true}),
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := d.Dial(ctx, nil, xnet.TCPDestination(xnet.DomainAddress("cancel.example"), 443), nil)
		done <- err
	}()
	<-lookupStarted
	cancel()

	if err := <-done; err != context.Canceled {
		t.Fatalf("Dial err = %v, want context.Canceled", err)
	}
	select {
	case <-lookupCanceled:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("DNS lookup was not canceled promptly when caller canceled")
	}
}

func TestSystemDialer_BypassesNonDomainAndNonTCPDestinations(t *testing.T) {
	for _, tc := range []struct {
		name string
		dest xnet.Destination
	}{
		{"tcp ipv4 literal", xnet.TCPDestination(xnet.ParseAddress("192.0.2.99"), 443)},
		{"tcp ipv6 literal", xnet.TCPDestination(xnet.ParseAddress("2001:db8::99"), 443)},
		{"unix", xnet.UnixDestination(xnet.DomainAddress("/run/nginx.sock"))},
		{"udp localhost on ipv6-only host", xnet.UDPDestination(xnet.DomainAddress("localhost"), 53)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dialedDest xnet.Destination
			d := &systemDialer{
				inner: &stubSystemDialer{
					dial: func(_ context.Context, _ xnet.Address, dest xnet.Destination, _ *internet.SocketConfig) (xnet.Conn, error) {
						dialedDest = dest
						c1, c2 := net.Pipe()
						_ = c2.Close()
						return c1, nil
					},
				},
				lookup: func(context.Context, string) ([]netip.Addr, error) {
					t.Fatalf("DNS lookup must not intercept %s destination", tc.name)
					return nil, nil
				},
				detectEgress: fixedEgress(kernel.EgressProfile{HasIPv4: false, HasIPv6: true}),
			}

			conn, err := d.Dial(context.Background(), nil, tc.dest, nil)
			if err != nil {
				t.Fatalf("Dial(%s) failed: %v", tc.name, err)
			}
			_ = conn.Close()
			if dialedDest != tc.dest {
				t.Fatalf("got dest %+v, want passthrough %+v", dialedDest, tc.dest)
			}
		})
	}
}

func TestSystemDialer_AnyIPv6SendThroughKeepsIPv4AndConcreteFilters(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.60")
	v6 := netip.MustParseAddr("2001:db8::60")

	t.Run("wildcard :: keeps IPv4 candidate", func(t *testing.T) {
		var got string
		d := &systemDialer{
			inner: &stubSystemDialer{
				dial: func(_ context.Context, _ xnet.Address, dest xnet.Destination, _ *internet.SocketConfig) (xnet.Conn, error) {
					if dest.Address.Family().IsIPv6() {
						return nil, errors.New("connection refused")
					}
					got = dest.Address.IP().String()
					c1, c2 := net.Pipe()
					_ = c2.Close()
					return c1, nil
				},
			},
			lookup: func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{v6, v4}, nil
			},
			detectEgress: fixedEgress(kernel.EgressProfile{HasIPv4: true, HasIPv6: true}),
		}

		conn, err := d.Dial(context.Background(), xnet.AnyIPv6, xnet.TCPDestination(xnet.DomainAddress("dual.example"), 443), nil)
		if err != nil {
			t.Fatalf("Dial with wildcard :: to IPv4-only listener failed: %v", err)
		}
		_ = conn.Close()
		if got != "192.0.2.60" {
			t.Fatalf("wildcard :: dialed %q, want 192.0.2.60", got)
		}
	})

	t.Run("concrete IPv6 src filters to IPv6 only", func(t *testing.T) {
		var got string
		d := &systemDialer{
			inner: &stubSystemDialer{
				dial: func(_ context.Context, _ xnet.Address, dest xnet.Destination, _ *internet.SocketConfig) (xnet.Conn, error) {
					got = dest.Address.IP().String()
					c1, c2 := net.Pipe()
					_ = c2.Close()
					return c1, nil
				},
			},
			lookup: func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{v4, v6}, nil
			},
			detectEgress: fixedEgress(kernel.EgressProfile{HasIPv4: true, HasIPv6: true}),
		}

		concreteV6 := xnet.ParseAddress("2001:db8::1")
		conn, err := d.Dial(context.Background(), concreteV6, xnet.TCPDestination(xnet.DomainAddress("dual.example"), 443), nil)
		if err != nil {
			t.Fatalf("Dial with concrete IPv6 src failed: %v", err)
		}
		_ = conn.Close()
		if got != "2001:db8::60" {
			t.Fatalf("concrete IPv6 src dialed %q, want 2001:db8::60", got)
		}
	})
}

// Every attempt, in both lanes, must carry the caller's source address and
// socket options: they carry sendThrough, mark, interface binding, TFO and
// keepalive.
func TestSystemDialer_ForwardsSourceAndSockoptToEveryAttempt(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.70")
	v6 := netip.MustParseAddr("2001:db8::70")
	src := xnet.AnyIP
	sockopt := &internet.SocketConfig{Mark: 7}

	var mu sync.Mutex
	var attempts []string
	v4Tried := make(chan struct{})
	d := &systemDialer{
		inner: &stubSystemDialer{
			dial: func(ctx context.Context, gotSrc xnet.Address, dest xnet.Destination, gotSockopt *internet.SocketConfig) (xnet.Conn, error) {
				mu.Lock()
				attempts = append(attempts, dest.Address.IP().String())
				mu.Unlock()
				if gotSrc != src || gotSockopt != sockopt {
					t.Errorf("dial %v got src=%v sockopt=%p, want src=%v sockopt=%p", dest, gotSrc, gotSockopt, src, sockopt)
				}
				if dest.Address.Family().IsIPv4() {
					close(v4Tried)
					return nil, errors.New("connection refused")
				}
				// The IPv6 lane may start on its timer before the IPv4 lane
				// dials. Succeed only after the IPv4 attempt, so both are seen.
				select {
				case <-v4Tried:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			},
		},
		lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{v4, v6}, nil
		},
		detectEgress: fixedEgress(kernel.EgressProfile{HasIPv4: true, HasIPv6: true}),
		// Short, so the test does not depend on the immediate fallback that
		// other tests cover.
		fallbackDelay: 10 * time.Millisecond,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	type result struct {
		conn xnet.Conn
		err  error
	}
	done := make(chan result, 1)
	go func() {
		conn, err := d.Dial(ctx, src, xnet.TCPDestination(xnet.DomainAddress("dual.example"), 443), sockopt)
		done <- result{conn, err}
	}()
	// Bound the wait: a dialer that never starts the fallback lane returns
	// only when a lane does, not when ctx ends.
	var res result
	select {
	case res = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Dial did not return within 5s")
	}
	if res.err != nil {
		t.Fatalf("Dial failed: %v", res.err)
	}
	_ = res.conn.Close()
	mu.Lock()
	defer mu.Unlock()
	if len(attempts) != 2 || !slices.Contains(attempts, "192.0.2.70") || !slices.Contains(attempts, "2001:db8::70") {
		t.Fatalf("attempts = %v, want one IPv4 and one IPv6 attempt", attempts)
	}
}

// The egress check runs after the lookup and may have to probe the routes,
// which has no deadline. It must get the dial's context, and when it gives up
// because the context ended, the dial ends with it instead of dialing on.
func TestSystemDialer_EgressCheckEndsWithDialDeadline(t *testing.T) {
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	var dialed atomic.Bool
	gotDeadline := make(chan time.Time, 1)
	d := &systemDialer{
		inner: &stubSystemDialer{
			dial: func(context.Context, xnet.Address, xnet.Destination, *internet.SocketConfig) (xnet.Conn, error) {
				dialed.Store(true)
				return nil, errors.New("dialed after the egress check gave up")
			},
		},
		lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::10")}, nil
		},
		detectEgress: func(ctx context.Context) (kernel.EgressProfile, error) {
			deadline, _ := ctx.Deadline()
			gotDeadline <- deadline
			select {
			case <-ctx.Done():
				return kernel.EgressProfile{}, ctx.Err()
			case <-stop:
				return kernel.EgressProfile{HasIPv4: true}, nil
			}
		},
		fallbackDelay: 10 * time.Millisecond,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	callerDeadline, _ := ctx.Deadline()
	done := make(chan error, 1)
	go func() {
		_, err := d.Dial(ctx, nil, xnet.TCPDestination(xnet.DomainAddress("egress.example"), 443), nil)
		done <- err
	}()
	select {
	case err := <-done:
		if err != context.DeadlineExceeded {
			t.Errorf("Dial err = %v, want %v", err, context.DeadlineExceeded)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Dial waited for the egress check past its deadline")
	}
	select {
	case deadline := <-gotDeadline:
		if deadline.IsZero() || deadline.After(callerDeadline) {
			t.Errorf("egress check deadline = %v, want one no later than the caller's %v", deadline, callerDeadline)
		}
	default:
		t.Error("Dial returned without running the egress check")
	}
	if dialed.Load() {
		t.Error("Dial went on to dial after the egress check gave up")
	}
}
