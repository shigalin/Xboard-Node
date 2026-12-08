package kernel

import (
	"context"
	"net"
	"net/netip"
	"reflect"
	"sync"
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

// Callers that miss the cache together must not probe concurrently: a probe
// that started earlier can sample the routes later, so no start order tells
// which result is newer. They must not wait for the running probe either:
// DetectEgress has no deadline, and a dialer must not wait past its own. A
// caller that misses while a probe runs gets the cached value at once.
func TestDetectEgressCachedRunsOneProbeAtATime(t *testing.T) {
	origProbe := probeEgress
	egressCacheMu.Lock()
	origVal, origExpiry, origStored := egressCacheVal, egressCacheExpiry, egressCacheStored
	cached := EgressProfile{HasIPv4: true}
	egressCacheVal, egressCacheExpiry, egressCacheStored = cached, time.Time{}, true
	egressCacheMu.Unlock()
	t.Cleanup(func() {
		probeEgress = origProbe
		egressCacheMu.Lock()
		egressCacheVal, egressCacheExpiry, egressCacheStored = origVal, origExpiry, origStored
		egressCacheMu.Unlock()
	})

	running := EgressProfile{HasIPv6: true}
	other := EgressProfile{HasIPv4: true, HasIPv6: true}
	entered := make(chan struct{})
	release := make(chan struct{})
	releaseProbe := endProbeOnCleanup(t, release)
	var mu sync.Mutex
	var calls int
	probeEgress = func() EgressProfile {
		mu.Lock()
		calls++
		first := calls == 1
		mu.Unlock()
		if first {
			close(entered)
			<-release
			return running
		}
		return other
	}

	firstDone := make(chan EgressProfile, 1)
	go func() { firstDone <- detectEgressCached() }()
	<-entered
	secondDone := make(chan EgressProfile, 1)
	go func() { secondDone <- detectEgressCached() }()
	select {
	case got := <-secondDone:
		if got != cached {
			t.Errorf("second caller = %+v while the probe ran, want the cached %+v", got, cached)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second caller waited for the running probe")
	}
	releaseProbe()
	if got := <-firstDone; got != running {
		t.Errorf("first caller = %+v, want %+v", got, running)
	}
	if got := detectEgressCached(); got != running {
		t.Errorf("cache = %+v, want %+v", got, running)
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Errorf("probes = %d, want 1", calls)
	}
}

// Before any probe has finished there is no cached value to return. A caller
// that misses while the first probe runs probes for itself, without storing,
// so it neither waits nor builds on a zero profile (a sing-box node of the
// same process would bake that into its config).
func TestDetectEgressCachedProbesWhileFirstProbeRuns(t *testing.T) {
	origProbe := probeEgress
	egressCacheMu.Lock()
	origVal, origExpiry, origStored := egressCacheVal, egressCacheExpiry, egressCacheStored
	egressCacheVal, egressCacheExpiry, egressCacheStored = EgressProfile{}, time.Time{}, false
	egressCacheMu.Unlock()
	t.Cleanup(func() {
		probeEgress = origProbe
		egressCacheMu.Lock()
		egressCacheVal, egressCacheExpiry, egressCacheStored = origVal, origExpiry, origStored
		egressCacheMu.Unlock()
	})

	first := EgressProfile{HasIPv6: true}
	second := EgressProfile{HasIPv4: true, HasIPv6: true}
	entered := make(chan struct{})
	release := make(chan struct{})
	releaseProbe := endProbeOnCleanup(t, release)
	var mu sync.Mutex
	var calls int
	probeEgress = func() EgressProfile {
		mu.Lock()
		calls++
		isFirst := calls == 1
		mu.Unlock()
		if isFirst {
			close(entered)
			<-release
			return first
		}
		return second
	}

	firstDone := make(chan EgressProfile, 1)
	go func() { firstDone <- detectEgressCached() }()
	<-entered
	secondDone := make(chan EgressProfile, 1)
	go func() { secondDone <- detectEgressCached() }()
	select {
	case got := <-secondDone:
		if got != second {
			t.Errorf("second caller = %+v, want its own probe %+v", got, second)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second caller waited for the first probe")
	}
	// Check before the first probe can overwrite an early cache write.
	egressCacheMu.Lock()
	value, expiry, stored := egressCacheVal, egressCacheExpiry, egressCacheStored
	egressCacheMu.Unlock()
	if value != (EgressProfile{}) || !expiry.IsZero() || stored {
		t.Errorf("cache populated before the first probe completed: value=%+v expiry=%v stored=%v", value, expiry, stored)
	}

	releaseProbe()
	if got := <-firstDone; got != first {
		t.Errorf("first caller = %+v, want %+v", got, first)
	}
	if got := detectEgressCached(); got != first {
		t.Errorf("cache = %+v, want %+v from the first probe", got, first)
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 2 {
		t.Errorf("probes = %d, want 2 (the third call must hit the cache)", calls)
	}
}

// endProbeOnCleanup returns a function that lets a probe blocked on release
// return. Cleanup calls it too, and waits for the probe to give up its slot,
// before the restore registered earlier runs: a test that fails while the
// probe is blocked would otherwise leave the slot taken for later tests.
func endProbeOnCleanup(t *testing.T, release chan struct{}) func() {
	t.Helper()
	releaseProbe := sync.OnceFunc(func() { close(release) })
	t.Cleanup(func() {
		releaseProbe()
		deadline := time.Now().Add(5 * time.Second)
		for {
			egressCacheMu.Lock()
			probing := egressProbing
			egressCacheMu.Unlock()
			if !probing {
				return
			}
			if time.Now().After(deadline) {
				t.Error("the egress probe did not end after its release")
				return
			}
			time.Sleep(time.Millisecond)
		}
	})
	return releaseProbe
}

// A dial must not wait past its deadline for a probe, which has none. With no
// cached value the caller runs the probe itself; it must still return when its
// context ends, and the probe must still store its result for later dials.
func TestDetectEgressContextEndsWithContext(t *testing.T) {
	origProbe := probeEgress
	egressCacheMu.Lock()
	origVal, origExpiry, origStored := egressCacheVal, egressCacheExpiry, egressCacheStored
	egressCacheVal, egressCacheExpiry, egressCacheStored = EgressProfile{}, time.Time{}, false
	egressCacheMu.Unlock()
	t.Cleanup(func() {
		probeEgress = origProbe
		egressCacheMu.Lock()
		egressCacheVal, egressCacheExpiry, egressCacheStored = origVal, origExpiry, origStored
		egressCacheMu.Unlock()
	})

	slow := EgressProfile{HasIPv6: true}
	entered := make(chan struct{})
	release := make(chan struct{})
	releaseProbe := endProbeOnCleanup(t, release)
	var once sync.Once
	probeEgress = func() EgressProfile {
		once.Do(func() { close(entered) })
		<-release
		return slow
	}

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := DetectEgressContext(ctx)
		done <- err
	}()
	<-entered
	select {
	case err := <-done:
		if err != context.DeadlineExceeded {
			t.Errorf("DetectEgressContext error = %v, want %v", err, context.DeadlineExceeded)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("DetectEgressContext waited for the probe past its context")
	}

	releaseProbe()
	deadline := time.Now().Add(5 * time.Second)
	for {
		egressCacheMu.Lock()
		value, stored := egressCacheVal, egressCacheStored
		egressCacheMu.Unlock()
		if stored {
			if value != slow {
				t.Errorf("cache = %+v, want %+v from the probe", value, slow)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the probe did not store its result after the caller gave up")
		}
		time.Sleep(time.Millisecond)
	}
	// Control: a fresh cache answers even a context that has already ended.
	if got, err := DetectEgressContext(ctx); err != nil || got != slow {
		t.Errorf("DetectEgressContext on a fresh cache = %+v, %v; want %+v, nil", got, err, slow)
	}
}
