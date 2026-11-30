package limiter

import (
	"context"
	"errors"
	"maps"
	"slices"
	"testing"
	"time"
)

func online(m *DeviceManager, uid int) []string {
	alive, _ := m.Snapshot()
	return slices.Sorted(maps.Keys(alive[uid]))
}

// A phone that changed networks cannot close what it left behind, so its new
// IP takes the place on the node instead of being refused and banned.
func TestANewIPTakesThePlaceOfTheEarlierOne(t *testing.T) {
	m, _ := testDeviceManager()
	m.ApplyDeviceBans(map[int]int64{})
	closed := make(chan struct{}, 2)
	for range 2 {
		mustAcquire(t, m, 1, "192.0.2.1", 1).Bind(func() { closed <- struct{}{} })
	}
	// The other address family of the earlier device is not in the way.
	v6 := mustAcquire(t, m, 1, "2001:db8::1", 1)
	other := mustAcquire(t, m, 2, "192.0.2.1", 1)

	mustAcquire(t, m, 1, "198.51.100.2", 1)
	for range 2 {
		select {
		case <-closed:
		case <-time.After(time.Second):
			t.Fatal("a connection of the earlier IP stayed open")
		}
	}
	if got := online(m, 1); !slices.Equal(got, []string{"198.51.100.2", "2001:db8::1"}) {
		t.Fatalf("online %v", got)
	}
	if v6.closed || other.closed {
		t.Fatal("the replacement closed a connection that was not in the way")
	}
	if pendingBans(m) != 0 || !m.users[1].banUntil.IsZero() {
		t.Fatal("a replacement was punished")
	}
	// More connections of the new IP are no further replacements.
	mustAcquire(t, m, 1, "198.51.100.2", 1)
	if got := m.users[1].replacements(m.now()); got != 1 {
		t.Fatalf("replacements = %d", got)
	}
}

// Two devices in use take each other's place with every connection, so the
// third replacement within a minute is a ban. Just outside the minute it is not.
func TestTheThirdReplacementWithinTheWindowIsABan(t *testing.T) {
	for _, test := range []struct {
		third  time.Duration // after the first replacement
		banned bool
	}{{replacementWindow - time.Millisecond, true}, {replacementWindow, false}} {
		m, now := testDeviceManager()
		m.ApplyDeviceBans(map[int]int64{})
		start := *now
		mustAcquire(t, m, 1, "192.0.2.1", 1)
		mustAcquire(t, m, 1, "198.51.100.2", 1) // first
		*now = start.Add(20 * time.Second)
		last := mustAcquire(t, m, 1, "192.0.2.1", 1) // second
		*now = start.Add(test.third)
		_, err := m.Acquire(1, "", "198.51.100.2", 1)
		if banned := errors.Is(err, ErrDeviceLimit); banned != test.banned {
			t.Fatalf("third after %v: %v", test.third, err)
		}
		if !test.banned {
			if got := online(m, 1); !slices.Equal(got, []string{"198.51.100.2"}) || pendingBans(m) != 0 {
				t.Fatalf("third after %v: online %v, %d bans", test.third, got, pendingBans(m))
			}
			continue
		}
		if !last.closed || len(online(m, 1)) != 0 {
			t.Fatal("the ban left a connection open")
		}
		if reports, _ := m.PendingDeviceBans(); reports[1] != now.Add(DefaultDeviceLimitCooldown).UnixMilli() {
			t.Fatalf("reported %v", reports)
		}
		if _, err := m.Acquire(1, "", "192.0.2.1", 1); !errors.Is(err, ErrDeviceLimit) {
			t.Fatal("the earlier IP got in during the ban")
		}
	}
}

// With several devices the node cannot tell which one the newcomer replaces. It
// takes the place of the one that sent data, or connected, the longest ago.
func TestWithSeveralDevicesTheLeastRecentOneIsReplaced(t *testing.T) {
	// Nothing sent: the one that connected first, whatever the order of the map.
	for range 50 {
		m, _ := testDeviceManager()
		for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
			mustAcquire(t, m, 1, ip, 3)
		}
		mustAcquire(t, m, 1, "198.51.100.9", 3)
		if got := online(m, 1); !slices.Equal(got, []string{"192.0.2.2", "192.0.2.3", "198.51.100.9"}) {
			t.Fatalf("online %v", got)
		}
	}

	for _, handoff := range []bool{true, false} {
		m, _ := testDeviceManager()
		if handoff {
			m.SetDeviceHandoff(func(context.Context, int, string, []string) error { return nil })
		}
		first := mustAcquire(t, m, 1, "192.0.2.1", 2)
		mustAcquire(t, m, 1, "192.0.2.2", 2)
		first.MarkActivity()
		mustAcquire(t, m, 1, "198.51.100.9", 2)
		if got := online(m, 1); !slices.Equal(got, []string{"192.0.2.1", "198.51.100.9"}) {
			t.Errorf("handoff %v: the device that sent data last was replaced: online %v", handoff, got)
		}
		// A third replacement is a ban for them as well.
		mustAcquire(t, m, 1, "192.0.2.2", 2)
		if _, err := m.Acquire(1, "", "192.0.2.3", 2); !errors.Is(err, ErrDeviceLimit) {
			t.Errorf("handoff %v: third replacement: %v", handoff, err)
		}
	}
}

// The earlier device loses its connections only when the newcomer is admitted.
// What the node tells the panel is open leaves the replaced IP out, or the
// panel would refuse the newcomer for exceeding the limit on this node.
func TestAReplacementWaitsForThePanelsAnswer(t *testing.T) {
	for _, allowed := range []bool{false, true} {
		m, _ := testDeviceManager()
		var asked []string
		m.SetDeviceHandoff(func(_ context.Context, _ int, ip string, local []string) error {
			asked = append([]string{ip}, local...)
			if allowed {
				return nil
			}
			return errors.New("denied")
		})
		earlier := mustAcquire(t, m, 1, "192.0.2.1", 1)
		// Another node reports an IP too, so the panel decides.
		m.UpdateDeviceSnapshot(map[int][]string{1: {"192.0.2.1", "203.0.113.7"}}, map[int][]string{1: {"192.0.2.1"}})
		_, err := m.Acquire(1, "", "198.51.100.2", 1)
		if !slices.Equal(asked, []string{"198.51.100.2"}) {
			t.Fatalf("asked the panel about %v", asked)
		}
		if allowed {
			if err != nil || !earlier.closed || m.users[1].replacements(m.now()) != 1 {
				t.Fatalf("allowed: %v, earlier closed %v", err, earlier.closed)
			}
			continue
		}
		if !errors.Is(err, ErrDeviceHandoff) || earlier.closed || m.users[1].replacements(m.now()) != 0 {
			t.Fatalf("denied: %v, earlier closed %v", err, earlier.closed)
		}
		if got := online(m, 1); !slices.Equal(got, []string{"192.0.2.1"}) {
			t.Fatalf("online %v", got)
		}
	}
}

// Replacements count while they are inside the window, also if every
// connection closed meanwhile, and are forgotten with the user afterwards.
func TestReplacementsOutliveTheConnectionsForTheWindow(t *testing.T) {
	m, now := testDeviceManager()
	mustAcquire(t, m, 1, "192.0.2.1", 1)
	mustAcquire(t, m, 1, "198.51.100.2", 1).Release()
	m.Snapshot()
	if m.users[1] == nil || m.users[1].replacements(*now) != 1 {
		t.Fatal("a replacement was forgotten when the connections closed")
	}
	*now = now.Add(replacementWindow)
	if m.Snapshot(); m.users[1] != nil {
		t.Fatal("the user was kept after the window")
	}
}
