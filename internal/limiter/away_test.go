package limiter

import (
	"net/netip"
	"testing"
	"time"
)

func awaySource(ip string, port uint16) TCPSource {
	return TCPSource{Port: 443, Client: netip.AddrPortFrom(netip.MustParseAddr(ip), port)}
}

func TestAReturningClientIsJudgedByTheCurrentLimit(t *testing.T) {
	limits := map[string]int{}
	for _, test := range []struct {
		before, after int
		kept          bool
	}{{1, 2, true}, {2, 1, false}, {1, 1, false}, {2, 2, true}, {1, 0, true}, {0, 1, false}, {0, 0, true}, {3, 2, true}} {
		manager := NewDeviceManager(0)
		manager.SetDeviceLimit(func(uuid string) (int, bool) { limit, ok := limits[uuid]; return limit, ok })
		set := func(limit int) {
			if delete(limits, "u"); limit > 0 {
				limits["u"] = limit
			}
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
