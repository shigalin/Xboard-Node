package kernel

import (
	"context"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestEgressProfilePreferIPv6(t *testing.T) {
	cases := []struct {
		name    string
		profile EgressProfile
		want    bool
	}{
		{"pure IPv4", EgressProfile{HasIPv4: true, HasIPv6: false}, false},
		{"dual-stack", EgressProfile{HasIPv4: true, HasIPv6: true}, false},
		{"pure IPv6", EgressProfile{HasIPv4: false, HasIPv6: true}, true},
		{"no routes", EgressProfile{HasIPv4: false, HasIPv6: false}, false},
	}
	for _, tc := range cases {
		if got := tc.profile.PreferIPv6(); got != tc.want {
			t.Errorf("%s: PreferIPv6() = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestPartitionDialIPs(t *testing.T) {
	v4a := netip.MustParseAddr("1.1.1.1")
	v4b := netip.MustParseAddr("1.0.0.1")
	v6a := netip.MustParseAddr("2606:4700:4700::1111")
	v6b := netip.MustParseAddr("2606:4700:4700::1001")

	t.Run("prefer IPv4 puts IPv4 in primaries and IPv6 in fallbacks", func(t *testing.T) {
		primaries, fallbacks := PartitionDialIPs([]netip.Addr{v6a, v6b, v4a, v4b, v4a}, false)
		if !reflect.DeepEqual(primaries, []netip.Addr{v4a, v4b}) || !reflect.DeepEqual(fallbacks, []netip.Addr{v6a, v6b}) {
			t.Fatalf("PartitionDialIPs(preferIPv6=false) = (%v, %v)", primaries, fallbacks)
		}
	})

	t.Run("prefer IPv6 puts IPv6 in primaries and IPv4 in fallbacks", func(t *testing.T) {
		primaries, fallbacks := PartitionDialIPs([]netip.Addr{v4a, v4b, v6a, v6b}, true)
		if !reflect.DeepEqual(primaries, []netip.Addr{v6a, v6b}) || !reflect.DeepEqual(fallbacks, []netip.Addr{v4a, v4b}) {
			t.Fatalf("PartitionDialIPs(preferIPv6=true) = (%v, %v)", primaries, fallbacks)
		}
	})

	t.Run("promotes fallback family when preferred family is absent", func(t *testing.T) {
		primaries, fallbacks := PartitionDialIPs([]netip.Addr{v6a, v6b}, false)
		if !reflect.DeepEqual(primaries, []netip.Addr{v6a, v6b}) || len(fallbacks) != 0 {
			t.Fatalf("PartitionDialIPs(v6-only) = (%v, %v)", primaries, fallbacks)
		}
	})

	t.Run("unmaps 4-in-6 addresses", func(t *testing.T) {
		mapped := netip.MustParseAddr("::ffff:1.1.1.1")
		primaries, fallbacks := PartitionDialIPs([]netip.Addr{v6a, mapped}, false)
		if !reflect.DeepEqual(primaries, []netip.Addr{v4a}) || !reflect.DeepEqual(fallbacks, []netip.Addr{v6a}) {
			t.Fatalf("PartitionDialIPs(mapped) = (%v, %v)", primaries, fallbacks)
		}
	})

	t.Run("preserves IPv6 link-local zone", func(t *testing.T) {
		ll := netip.MustParseAddr("fe80::10%lo")
		primaries, fallbacks := PartitionDialIPs([]netip.Addr{ll, ll}, true)
		if len(primaries) != 1 || primaries[0] != ll || primaries[0].Zone() != "lo" || len(fallbacks) != 0 {
			t.Fatalf("PartitionDialIPs(link-local) = (%v, %v)", primaries, fallbacks)
		}
	})
}

func TestLookupSystemIPs_LiteralsAndZone(t *testing.T) {
	got, err := LookupSystemIPs(context.Background(), "fe80::10%lo")
	if err != nil {
		t.Fatalf("LookupSystemIPs(link-local) failed: %v", err)
	}
	want := netip.MustParseAddr("fe80::10%lo")
	if len(got) != 1 || got[0] != want || got[0].Zone() != "lo" {
		t.Fatalf("LookupSystemIPs(link-local) = %v, want [%v]", got, want)
	}
}

// A lookup that Xray's local DNS started with net.LookupIP can predate an
// /etc/hosts change. A dial must send its own query rather than wait for it.
func TestLookupSystemIPs_DoesNotJoinDefaultResolverLookup(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	var (
		mu       sync.Mutex
		hold     = true
		held     = make(chan struct{}, 1)
		released = make(chan struct{})
	)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, peer, err := server.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			header, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			question, err := p.Question()
			if err != nil {
				continue
			}
			answer := [4]byte{192, 0, 2, 2} // current answer
			mu.Lock()
			wait := hold && question.Type == dnsmessage.TypeA
			hold = hold && !wait
			mu.Unlock()
			go func() {
				if wait {
					held <- struct{}{}
					<-released
					answer = [4]byte{192, 0, 2, 1} // answer before the change
				}
				b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: header.ID, Response: true, RecursionAvailable: true})
				_ = b.StartQuestions()
				_ = b.Question(question)
				_ = b.StartAnswers()
				if question.Type == dnsmessage.TypeA {
					_ = b.AResource(dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: answer})
				}
				msg, err := b.Finish()
				if err == nil {
					_, _ = server.WriteTo(msg, peer)
				}
			}()
		}
	}()
	fake := func() *net.Resolver {
		return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "udp", server.LocalAddr().String())
		}}
	}
	origDefault, origSystem := net.DefaultResolver, systemResolver
	net.DefaultResolver, systemResolver = fake(), fake()
	t.Cleanup(func() { net.DefaultResolver, systemResolver = origDefault, origSystem })

	const host = "dial.example.test."
	earlier := make(chan []net.IP, 1)
	go func() {
		ips, _ := net.LookupIP(host)
		earlier <- ips
	}()
	select {
	case <-held:
	case <-time.After(5 * time.Second):
		t.Fatal("the earlier lookup did not reach the DNS server")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	got, err := LookupSystemIPs(ctx, host)
	cancel()
	close(released)
	if want := []netip.Addr{netip.MustParseAddr("192.0.2.2")}; err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("LookupSystemIPs = %v, %v; want %v from its own query", got, err, want)
	}
	// Control: the earlier lookup did get the answer that predates the change.
	if ips := <-earlier; len(ips) != 1 || !ips[0].Equal(net.IPv4(192, 0, 2, 1)) {
		t.Errorf("earlier LookupIP = %v, want [192.0.2.1]", ips)
	}
}

// egressHarness replaces the route probe for one test. Every probe call
// blocks until release and returns result.
type egressHarness struct {
	result       EgressProfile
	calls        atomic.Int32
	entered      chan struct{}
	release      chan struct{}
	releaseProbe func()
	callers      sync.WaitGroup
}

// newEgressHarness sets the cache to cached (expired; stored if stored) and
// installs a blocking probe. Cleanup releases the probe, waits for every
// caller the test started and for the probe, and only then restores the
// globals: a caller that ran after the restore would store into the next
// test's cache.
func newEgressHarness(t *testing.T, cached EgressProfile, stored bool, result EgressProfile) *egressHarness {
	t.Helper()
	h := &egressHarness{result: result, entered: make(chan struct{}, 64), release: make(chan struct{})}
	h.releaseProbe = sync.OnceFunc(func() { close(h.release) })

	origProbe := probeEgress
	egressCacheMu.Lock()
	running := egressProbe != nil
	origVal, origExpiry, origStored := egressCacheVal, egressCacheExpiry, egressCacheStored
	egressCacheVal, egressCacheExpiry, egressCacheStored = cached, time.Time{}, stored
	egressCacheMu.Unlock()
	if running {
		t.Fatal("a probe from an earlier test is still running")
	}
	probeEgress = func() EgressProfile {
		h.calls.Add(1)
		select {
		case h.entered <- struct{}{}:
		default:
		}
		<-h.release
		return h.result
	}

	t.Cleanup(func() {
		h.releaseProbe()
		callersDone := make(chan struct{})
		go func() {
			h.callers.Wait()
			close(callersDone)
		}()
		select {
		case <-callersDone:
		case <-time.After(5 * time.Second):
			t.Error("a caller did not return after the probe was released")
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			egressCacheMu.Lock()
			running := egressProbe != nil
			egressCacheMu.Unlock()
			if !running {
				break
			}
			if time.Now().After(deadline) {
				t.Error("the probe did not end after its release")
				break
			}
			time.Sleep(time.Millisecond)
		}
		probeEgress = origProbe
		egressCacheMu.Lock()
		egressCacheVal, egressCacheExpiry, egressCacheStored = origVal, origExpiry, origStored
		egressCacheMu.Unlock()
	})
	return h
}

// callEgress runs fn in a caller the cleanup waits for and returns its result.
func callEgress[T any](h *egressHarness, fn func() T) <-chan T {
	out := make(chan T, 1)
	h.callers.Add(1)
	go func() {
		defer h.callers.Done()
		out <- fn()
	}()
	return out
}

// receive fails the test instead of hanging when ch stays empty.
func receive[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		panic("unreachable")
	}
}

// pending reports a value that arrived on ch within 50 ms.
func pending[T any](t *testing.T, ch <-chan T, what string) {
	t.Helper()
	select {
	case v := <-ch:
		t.Errorf("%s returned %+v before the probe finished", what, v)
	case <-time.After(50 * time.Millisecond):
	}
}

func (h *egressHarness) cache() (EgressProfile, bool) {
	egressCacheMu.Lock()
	defer egressCacheMu.Unlock()
	return egressCacheVal, egressCacheStored
}

type egressResult struct {
	profile EgressProfile
	err     error
}

func detectWithin(h *egressHarness, ctx context.Context) <-chan egressResult {
	return callEgress(h, func() egressResult {
		p, err := DetectEgressContext(ctx)
		return egressResult{p, err}
	})
}

// Before any probe has stored a value, a dial waits for the probe only until
// its own deadline, and later dials join the same probe: a caller whose dials
// keep timing out must not leave a probe behind for each of them. A sing-box
// config build waits for the result instead of building on a zero profile.
func TestDetectEgressColdStartRunsOneProbe(t *testing.T) {
	slow := EgressProfile{HasIPv6: true}
	h := newEgressHarness(t, EgressProfile{}, false, slow)

	for i := range 12 {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		got := receive(t, detectWithin(h, ctx), "a dial waiting for the probe")
		cancel()
		if got.err != context.DeadlineExceeded {
			t.Fatalf("dial %d: DetectEgressContext = %+v, %v; want %v", i, got.profile, got.err, context.DeadlineExceeded)
		}
		if i == 0 {
			receive(t, h.entered, "the probe to start")
		}
	}
	if p, stored := h.cache(); stored || p != (EgressProfile{}) {
		t.Errorf("cache = %+v (stored %v) before the probe finished", p, stored)
	}
	build := callEgress(h, detectEgressCached)
	pending(t, build, "DetectEgress")

	h.releaseProbe()
	if got := receive(t, build, "DetectEgress"); got != slow {
		t.Errorf("DetectEgress = %+v, want %+v from the probe", got, slow)
	}
	if p, stored := h.cache(); !stored || p != slow {
		t.Errorf("cache = %+v (stored %v), want %+v", p, stored, slow)
	}
	// Control: a fresh value answers even a context that has ended.
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if got := receive(t, detectWithin(h, ended), "a dial on a fresh cache"); got.err != nil || got.profile != slow {
		t.Errorf("DetectEgressContext on a fresh cache = %+v, %v; want %+v", got.profile, got.err, slow)
	}
	if calls := h.calls.Load(); calls != 1 {
		t.Errorf("probes = %d, want 1", calls)
	}
}

// When the value expires, dials take it at once while one probe refreshes it.
// A sing-box config build waits for the refresh rather than baking in a value
// that may be long out of date. Only that probe stores.
func TestDetectEgressRefreshRunsOneProbe(t *testing.T) {
	old := EgressProfile{HasIPv4: true}
	fresh := EgressProfile{HasIPv6: true}
	h := newEgressHarness(t, old, true, fresh)

	for i := range 5 {
		got := receive(t, detectWithin(h, context.Background()), "a dial during the refresh")
		if got.err != nil || got.profile != old {
			t.Errorf("dial %d: DetectEgressContext = %+v, %v; want the stored %+v", i, got.profile, got.err, old)
		}
		if i == 0 {
			receive(t, h.entered, "the refresh to start")
		}
	}
	build := callEgress(h, detectEgressCached)
	pending(t, build, "DetectEgress")

	h.releaseProbe()
	if got := receive(t, build, "DetectEgress"); got != fresh {
		t.Errorf("DetectEgress = %+v, want %+v from the refresh", got, fresh)
	}
	if got := receive(t, detectWithin(h, context.Background()), "a dial after the refresh"); got.err != nil || got.profile != fresh {
		t.Errorf("DetectEgressContext after the refresh = %+v, %v; want %+v", got.profile, got.err, fresh)
	}
	if calls := h.calls.Load(); calls != 1 {
		t.Errorf("probes = %d, want 1", calls)
	}
}
