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

// newTestEgressCache returns a cache of its own whose probe blocks until
// release and returns result. Nothing outside it changes, so a caller or
// probe that outlives a failed test cannot write into another test's state.
// The background refresh is off and the first wait is long; tests that need
// them set the fields before the first lookup.
func newTestEgressCache(t *testing.T, cached EgressProfile, stored bool, result EgressProfile) (c *egressCache, calls *atomic.Int32, entered <-chan struct{}, release func()) {
	t.Helper()
	calls = new(atomic.Int32)
	enteredCh := make(chan struct{}, 64)
	releaseCh := make(chan struct{})
	stop := make(chan struct{})
	release = sync.OnceFunc(func() { close(releaseCh) })
	t.Cleanup(release)
	t.Cleanup(func() { close(stop) })
	c = &egressCache{
		ttl:       egressCacheTTL,
		firstWait: time.Minute,
		stop:      stop,
		val:       cached,
		stored:    stored,
		probe: func() EgressProfile {
			calls.Add(1)
			select {
			case enteredCh <- struct{}{}:
			default:
			}
			<-releaseCh
			return result
		},
	}
	return c, calls, enteredCh, release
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

func async[T any](fn func() T) <-chan T {
	out := make(chan T, 1)
	go func() { out <- fn() }()
	return out
}

func (c *egressCache) snapshot() (EgressProfile, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.val, c.stored
}

// settled waits until no probe runs and returns the stored value.
func (c *egressCache) settled(t *testing.T) EgressProfile {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c.mu.Lock()
		run, val := c.running, c.val
		c.mu.Unlock()
		if run == nil {
			return val
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for the probe to store")
		}
		time.Sleep(time.Millisecond)
	}
}

// Before any probe has stored a value, dials take the zero profile at once
// and share one probe, however many of them miss. A config build waits for
// that probe, within the first-wait bound.
func TestEgressColdStartDialsDoNotWait(t *testing.T) {
	slow := EgressProfile{HasIPv6: true}
	c, calls, entered, release := newTestEgressCache(t, EgressProfile{}, false, slow)

	for i := range 76 {
		if got := receive(t, async(c.now), "a dial"); got != (EgressProfile{}) {
			t.Fatalf("dial %d: profile = %+v before any probe stored one, want the zero profile", i, got)
		}
		if i == 0 {
			receive(t, entered, "the probe to start")
		}
	}
	if p, stored := c.snapshot(); stored || p != (EgressProfile{}) {
		t.Errorf("cache = %+v (stored %v) before the probe finished", p, stored)
	}
	build := async(c.wait)
	pending(t, build, "a config build")

	release()
	if got := receive(t, build, "a config build"); got != slow {
		t.Errorf("config build = %+v, want %+v from the probe", got, slow)
	}
	if got := receive(t, async(c.now), "a dial after the probe"); got != slow {
		t.Errorf("dial after the probe = %+v, want %+v", got, slow)
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("probes = %d, want 1", n)
	}
}

// A first probe that does not return holds config builds only until
// firstWait after the cache was first used. Every build after that takes
// the zero profile at once, so a stuck probe cannot add its delay to each
// build, and a later build does not start another probe.
func TestEgressFirstWaitIsBounded(t *testing.T) {
	c, calls, entered, _ := newTestEgressCache(t, EgressProfile{}, false, EgressProfile{HasIPv6: true})
	c.firstWait = 300 * time.Millisecond

	begin := time.Now()
	first := async(c.wait)
	receive(t, entered, "the probe to start")
	pending(t, first, "the first config build")
	if got := receive(t, first, "the first config build"); got != (EgressProfile{}) {
		t.Errorf("first config build = %+v, want the zero profile", got)
	}
	if waited := time.Since(begin); waited < c.firstWait {
		t.Errorf("first config build returned after %v, before the %v bound", waited, c.firstWait)
	}

	begin = time.Now()
	if got := receive(t, async(c.wait), "a later config build"); got != (EgressProfile{}) {
		t.Errorf("later config build = %+v, want the zero profile", got)
	}
	if waited := time.Since(begin); waited >= c.firstWait/2 {
		t.Errorf("later config build waited %v for a probe past the first-wait bound", waited)
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("probes = %d, want 1", n)
	}
}

// When the value expires, dials and config builds take it at once while one
// probe refreshes it. Only that probe stores.
func TestEgressRefreshRunsOneProbe(t *testing.T) {
	old := EgressProfile{HasIPv4: true}
	fresh := EgressProfile{HasIPv6: true}
	c, calls, entered, release := newTestEgressCache(t, old, true, fresh)

	for i := range 5 {
		if got := receive(t, async(c.now), "a dial during the refresh"); got != old {
			t.Errorf("dial %d = %+v, want the stored %+v", i, got, old)
		}
		if i == 0 {
			receive(t, entered, "the refresh to start")
		}
	}
	if got := receive(t, async(c.wait), "a config build during the refresh"); got != old {
		t.Errorf("config build during the refresh = %+v, want the stored %+v", got, old)
	}

	release()
	if got := c.settled(t); got != fresh {
		t.Errorf("stored after the refresh = %+v, want %+v", got, fresh)
	}
	if got := receive(t, async(c.now), "a dial after the refresh"); got != fresh {
		t.Errorf("dial after the refresh = %+v, want %+v", got, fresh)
	}
	if got := receive(t, async(c.wait), "a config build after the refresh"); got != fresh {
		t.Errorf("config build after the refresh = %+v, want %+v", got, fresh)
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("probes = %d, want 1", n)
	}
}

// The background refresh replaces the stored value while it is still fresh
// and nobody asks for it, so a build after a quiet spell gets a recent value.
func TestEgressBackgroundRefresh(t *testing.T) {
	old := EgressProfile{HasIPv4: true}
	fresh := EgressProfile{HasIPv6: true}
	c, calls, _, release := newTestEgressCache(t, old, true, fresh)
	c.expiry = time.Now().Add(time.Hour)
	c.refreshEvery = 10 * time.Millisecond
	release()

	if got := c.now(); got != old {
		t.Fatalf("first lookup = %+v, want the fresh stored %+v", got, old)
	}
	deadline := time.Now().Add(5 * time.Second)
	for calls.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("background refresh ran %d probes in 5s, want at least 2", calls.Load())
		}
		time.Sleep(time.Millisecond)
	}
	if got, _ := c.snapshot(); got != fresh {
		t.Errorf("stored after the background refresh = %+v, want %+v", got, fresh)
	}
}
