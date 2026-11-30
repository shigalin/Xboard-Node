package limiter

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/model"
)

func awaySource(ip string, port uint16) TCPSource {
	return TCPSource{Port: 443, Client: netip.AddrPortFrom(netip.MustParseAddr(ip), port)}
}

func TestAReturningClientIsJudgedByTheCurrentLimit(t *testing.T) {
	for _, test := range []struct {
		before, after int
		kept          bool
	}{{1, 2, true}, {2, 1, false}, {1, 1, false}, {2, 2, true}, {1, 0, true}, {0, 1, false}, {0, 0, true}, {3, 2, true}} {
		manager := NewDeviceManager(0)
		limits := New()
		manager.SetDeviceLimiter(limits)
		set := func(limit int) {
			limits.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "u", DeviceLimit: limit}})
		}
		set(test.before)
		lease, err := manager.Acquire(1, "u", "192.0.2.1", test.before)
		if err != nil {
			t.Fatal(err)
		}
		source := awaySource("192.0.2.1", 1000)
		lease.SetSource(source)
		manager.UpdatePeers(TCPPeers{source: {Silent: time.Minute, Unanswered: 3}})
		set(test.after)
		if _, err := manager.Acquire(1, "u", "198.51.100.2", test.after); err != nil {
			t.Fatal(err)
		}
		manager.UpdatePeers(TCPPeers{source: {}})
		if kept := !lease.closed; kept != test.kept || pendingBans(manager) != 0 {
			t.Errorf("limit %d, then %d: kept = %v, want %v", test.before, test.after, kept, test.kept)
		}
	}
}

// What one sample shows gives the same result in whatever order the
// connections are looked at: first those that leave, then the newest first.
func TestOneSampleGivesOneResult(t *testing.T) {
	here, away, gone := TCPPeer{}, TCPPeer{Silent: time.Minute, Unanswered: 3}, TCPPeer{Silent: time.Hour, Unanswered: 9}
	ips := []string{"192.0.2.1", "198.51.100.2", "203.0.113.3", "2001:db8::1"}
	// The leases that are open and hold their IP after each step.
	run := func(limit int, steps [][]TCPPeer, global, localOnly []string) string {
		manager := NewDeviceManager(0)
		if global != nil {
			manager.UpdateDeviceSnapshot(map[int][]string{1: global}, map[int][]string{1: localOnly})
		}
		var leases []*DeviceLease
		for i, ip := range ips[:len(steps[0])] {
			lease, err := manager.Acquire(1, "", ip, 0)
			if err != nil {
				t.Fatal(err)
			}
			lease.limit = limit
			lease.SetSource(awaySource(ip, uint16(1000+i)))
			leases = append(leases, lease)
		}
		for _, step := range steps {
			peers := TCPPeers{}
			for i, peer := range step {
				peers[awaySource(ips[i], uint16(1000+i))] = peer
			}
			manager.UpdatePeers(peers)
		}
		result := ""
		for _, l := range leases {
			result += map[[2]bool]string{{false, false}: "O", {false, true}: "a", {true, false}: "x", {true, true}: "x"}[[2]bool{l.closed, l.away}]
		}
		return result
	}
	for name, test := range map[string]struct {
		limit             int
		steps             [][]TCPPeer
		global, localOnly []string
		want              string
	}{
		"one returns, the other leaves":             {1, [][]TCPPeer{{away, here}, {here, away}}, nil, nil, "Oa"},
		"one returns, the other is gone":            {1, [][]TCPPeer{{away, here}, {here, gone}}, nil, nil, "Ox"},
		"the other leaves, the snapshot lists both": {1, [][]TCPPeer{{away, here}, {here, away}}, ips[:2], ips[:2], "Oa"},
		"the other is gone, still in the snapshot":  {1, [][]TCPPeer{{away, here}, {here, gone}}, ips[:2], ips[:2], "Ox"},
		"the other is still on another node":        {1, [][]TCPPeer{{away, here}, {here, away}}, ips[:2], ips[:1], "xa"},
		"the other has no reporting source":         {1, [][]TCPPeer{{away, here}, {here, away}}, ips[:2], nil, "xa"},
		"another one elsewhere":                     {1, [][]TCPPeer{{away, here}, {here, away}}, ips[:3], ips[:2], "xa"},
		"both return":                               {1, [][]TCPPeer{{away, away}, {here, here}}, nil, nil, "xO"},
		"three return to two places":                {2, [][]TCPPeer{{away, away, away}, {here, here, here}}, nil, nil, "xOO"},
		"one returns and one leaves of two places":  {2, [][]TCPPeer{{away, here, here}, {here, here, away}}, nil, nil, "OOa"},
		"the place is taken":                        {1, [][]TCPPeer{{away, here}, {here, here}}, nil, nil, "xO"},
	} {
		for range 60 {
			if got := run(test.limit, test.steps, test.global, test.localOnly); got != test.want {
				t.Errorf("%s: %s, want %s", name, got, test.want)
				break
			}
		}
	}
	// Every combination of two samples of three or four connections.
	states := []TCPPeer{here, away, gone}
	for _, n := range []int{3, 4} {
		total := 1
		for range 2 * n {
			total *= len(states)
		}
		for code := range total {
			steps, c := [][]TCPPeer{make([]TCPPeer, n), make([]TCPPeer, n)}, code
			for i := range 2 * n {
				steps[i/n][i%n], c = states[c%len(states)], c/len(states)
			}
			results := map[string]bool{}
			for range 6 {
				results[run(1+code%2, steps, nil, nil)] = true
			}
			if len(results) > 1 {
				t.Fatalf("%v: %v", steps, slices.SortedFunc(maps.Keys(results), cmp.Compare))
			}
		}
	}
}

// Admission waits for the lock meanwhile. Looking at every connection again for
// each one that is refused took seconds.
func TestManyConnectionsOfOneClientReturnQuickly(t *testing.T) {
	const connections = 16000
	for _, taken := range []bool{false, true} {
		manager := NewDeviceManager(0)
		away, here := TCPPeers{}, TCPPeers{}
		var leases []*DeviceLease
		for i := range connections {
			lease := mustAcquire(t, manager, 1, "192.0.2.1", 1)
			source := awaySource("192.0.2.1", uint16(i+1))
			lease.SetSource(source)
			away[source], here[source] = TCPPeer{Silent: time.Minute, Unanswered: 3}, TCPPeer{}
			leases = append(leases, lease)
		}
		manager.UpdatePeers(away)
		if taken {
			mustAcquire(t, manager, 1, "198.51.100.2", 1)
		}
		start := time.Now()
		manager.UpdatePeers(here)
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Errorf("place taken = %v: took %v", taken, elapsed)
		}
		for _, lease := range leases {
			if lease.closed != taken {
				t.Fatalf("place taken = %v: closed = %v", taken, lease.closed)
			}
		}
	}
}

// One client that is refused says nothing about another IP or another user.
func TestARefusedClientDoesNotAffectOthers(t *testing.T) {
	manager := NewDeviceManager(0)
	away, here := TCPPeers{}, TCPPeers{}
	open := func(user int, ip string, port uint16) *DeviceLease {
		lease := mustAcquire(t, manager, user, ip, 0)
		lease.limit = 1
		source := awaySource(ip, port)
		lease.SetSource(source)
		away[source], here[source] = TCPPeer{Silent: time.Minute, Unanswered: 3}, TCPPeer{}
		return lease
	}
	// The newest come first. User 1 has no place for its IPv4 address, but for
	// the IPv6 one, and user 2 has one for the same IPv4 address.
	otherUser := open(2, "192.0.2.1", 1)
	otherFamily := open(1, "2001:db8::1", 2)
	refused := open(1, "192.0.2.1", 3)
	manager.UpdatePeers(away)
	mustAcquire(t, manager, 1, "198.51.100.2", 1)
	local := map[int][]string{1: {"192.0.2.1", "2001:db8::1"}}
	manager.UpdateDeviceSnapshot(local, local)
	manager.UpdatePeers(here)
	if !refused.closed || otherFamily.closed || otherFamily.away || otherUser.closed || otherUser.away {
		t.Fatalf("closed: refused %v, other family %v, other user %v", refused.closed, otherFamily.closed, otherUser.closed)
	}
}
