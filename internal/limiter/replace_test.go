package limiter

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cedar2025/xboard-node/internal/model"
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
	if got := m.users[1].replacements(m.now(), false); got != 1 {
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
			m.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) { return "", nil })
		}
		first := mustAcquire(t, m, 1, "192.0.2.1", 2)
		mustAcquire(t, m, 1, "192.0.2.2", 2)
		first.MarkActivity()
		mustAcquire(t, m, 1, "198.51.100.9", 2)
		if got := online(m, 1); !slices.Equal(got, []string{"192.0.2.1", "198.51.100.9"}) {
			t.Errorf("handoff %v: the device that sent data last was replaced: online %v", handoff, got)
		}
		// Two replacements for each device allowed, one more is a ban.
		for _, ip := range []string{"192.0.2.2", "192.0.2.3", "192.0.2.4"} {
			mustAcquire(t, m, 1, ip, 2)
		}
		if _, err := m.Acquire(1, "", "192.0.2.5", 2); !errors.Is(err, ErrDeviceLimit) {
			t.Errorf("handoff %v: fifth replacement: %v", handoff, err)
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
		m.SetDeviceHandoff(func(_ context.Context, _ int, ip string, local []string) (string, error) {
			asked = append([]string{ip}, local...)
			if allowed {
				return "", nil
			}
			return "", errors.New("denied")
		})
		earlier := mustAcquire(t, m, 1, "192.0.2.1", 1)
		// Another node reports an IP too, so the panel decides.
		m.UpdateDeviceSnapshot(map[int][]string{1: {"192.0.2.1", "203.0.113.7"}}, map[int][]string{1: {"192.0.2.1"}})
		_, err := m.Acquire(1, "", "198.51.100.2", 1)
		if !slices.Equal(asked, []string{"198.51.100.2"}) {
			t.Fatalf("asked the panel about %v", asked)
		}
		if allowed {
			if err != nil || !earlier.closed || m.users[1].replacements(m.now(), false) != 1 {
				t.Fatalf("allowed: %v, earlier closed %v", err, earlier.closed)
			}
			continue
		}
		if !errors.Is(err, ErrDeviceHandoff) || earlier.closed || m.users[1].replacements(m.now(), false) != 0 {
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
	for _, v6 := range []bool{false, true} {
		m, now := testDeviceManager()
		earlier, newcomer := "192.0.2.1", "198.51.100.2"
		if v6 {
			earlier, newcomer = "2001:db8:a::1", "2001:db8:b::2"
		}
		mustAcquire(t, m, 1, earlier, 1)
		mustAcquire(t, m, 1, newcomer, 1).Release()
		m.Snapshot()
		if m.users[1] == nil || m.users[1].replacements(*now, v6) != 1 || m.users[1].replacements(*now, !v6) != 0 {
			t.Fatal("a replacement was forgotten when the connections closed")
		}
		*now = now.Add(replacementWindow)
		if m.Snapshot(); m.users[1] != nil {
			t.Fatal("the user was kept after the window")
		}
	}
}

func TestThirdReplacementBansOnlyAfterCrossNodeAdmission(t *testing.T) {
	denied := errors.New("extra slot occupied")
	for _, rebind := range []bool{false, true} {
		for _, allowed := range []bool{false, true} {
			m, _ := testDeviceManager()
			m.ExpectDeviceBans()
			mustAcquire(t, m, 1, "192.0.2.1", 1)
			mustAcquire(t, m, 1, "192.0.2.2", 1)
			last := mustAcquire(t, m, 1, "192.0.2.1", 1)
			var carrier *DeviceLease
			if rebind {
				carrier = mustAcquire(t, m, 1, "2001:db8::1", 1)
			}
			m.UpdateGlobalDevices(map[int][]string{1: {"203.0.113.3"}})
			calls := 0
			m.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) {
				calls++
				if allowed {
					return "", nil
				}
				return "", denied
			})
			var err error
			if rebind {
				err = carrier.Rebind("", "192.0.2.4", 1)
			} else {
				_, err = m.Acquire(1, "", "192.0.2.4", 1)
			}
			wantErr := denied
			if allowed {
				wantErr = ErrDeviceLimit
			}
			if calls != 1 || !errors.Is(err, wantErr) || last.closed != allowed || (pendingBans(m) == 1) != allowed {
				t.Errorf("rebind=%v allowed=%v: calls=%d err=%v closed=%v bans=%d", rebind, allowed, calls, err, last.closed, pendingBans(m))
			}
			if rebind && carrier.closed != allowed {
				t.Errorf("allowed=%v: previous carrier closed=%v", allowed, carrier.closed)
			}
		}
	}
}

func TestPanelApprovalCannotAuthorizeADifferentReplacement(t *testing.T) {
	denied := errors.New("different projection exceeds the extra slot")
	for _, rebind := range []bool{false, true} {
		for _, activityChanged := range []bool{false, true} {
			m, _ := testDeviceManager()
			var calls [][]string
			var oldest *DeviceLease
			m.SetDeviceHandoff(func(_ context.Context, _ int, _ string, local []string) (string, error) {
				calls = append(calls, local)
				if len(calls) == 1 {
					if activityChanged {
						oldest.MarkActivity()
					}
					return "", nil
				}
				return "", denied
			})
			oldest = mustAcquire(t, m, 1, "192.0.2.1", 2)
			other := mustAcquire(t, m, 1, "192.0.2.2", 2)
			var carrier *DeviceLease
			if rebind {
				carrier = mustAcquire(t, m, 1, "2001:db8::1", 2)
			}
			m.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.2", "203.0.113.3"}})
			var err error
			if rebind {
				err = carrier.Rebind("", "198.51.100.4", 2)
			} else {
				_, err = m.Acquire(1, "", "198.51.100.4", 2)
			}
			if len(calls) == 0 || !slices.Equal(calls[0], []string{"192.0.2.2"}) {
				t.Fatalf("rebind=%v: initial projection %v", rebind, calls)
			}
			if !activityChanged {
				if len(calls) != 1 || err != nil || !oldest.closed || other.closed {
					t.Errorf("rebind=%v: unchanged projection %v, result %v", rebind, calls, err)
				}
				continue
			}
			if len(calls) != 2 || !slices.Equal(calls[1], []string{"192.0.2.1"}) || !errors.Is(err, denied) || oldest.closed || other.closed || pendingBans(m) != 0 {
				t.Errorf("rebind=%v: changed projection %v, result %v, closed=%v/%v", rebind, calls, err, oldest.closed, other.closed)
			}
		}
	}
}

func TestNewDeviceLimitStartsASeparateReplacementWindow(t *testing.T) {
	for _, changedLimits := range [][]int{{2}, {0, 1}, {1}} {
		m, _ := testDeviceManager()
		m.UpdateUsers([]model.UserSpec{{ID: 1, DeviceLimit: 1}})
		mustAcquire(t, m, 1, "192.0.2.1", 1)
		mustAcquire(t, m, 1, "192.0.2.2", 1)
		mustAcquire(t, m, 1, "192.0.2.1", 1)
		for _, limit := range changedLimits {
			m.UpdateUsers([]model.UserSpec{{ID: 1, DeviceLimit: limit}})
		}
		limit := changedLimits[len(changedLimits)-1]
		if limit == 2 {
			mustAcquire(t, m, 1, "192.0.2.2", limit)
		}
		_, err := m.Acquire(1, "", "192.0.2.3", limit)
		if len(changedLimits) == 1 && limit == 1 {
			if !errors.Is(err, ErrDeviceLimit) {
				t.Errorf("same limit: third replacement returned %v", err)
			}
		} else if err != nil {
			t.Errorf("limits %v: first replacement under the current limit returned %v", changedLimits, err)
		}
	}
}

func TestUnappliedLimitDoesNotDiscardReplacementHistory(t *testing.T) {
	m, _ := testDeviceManager()
	limits := New()
	m.SetDeviceLimiter(limits)
	users := []model.UserSpec{{ID: 1, DeviceLimit: 1}}
	m.UpdateUsers(users)
	limits.UpdateUsers(users)
	mustAcquire(t, m, 1, "192.0.2.1", 1)
	mustAcquire(t, m, 1, "192.0.2.2", 1)
	mustAcquire(t, m, 1, "192.0.2.1", 1)
	// The service stages the new limits before asking the kernel to apply them.
	limits.UpdateUsers([]model.UserSpec{{ID: 1, DeviceLimit: 2}})
	mustAcquire(t, m, 1, "192.0.2.1", 2)
	limits.UpdateUsers(users) // kernel rejected the update
	if _, err := m.Acquire(1, "", "192.0.2.3", 1); !errors.Is(err, ErrDeviceLimit) {
		t.Fatalf("third replacement after a failed update returned %v", err)
	}
}

func TestLimitDowngradeCannotTurnAnOtherFamilyConflictIntoABan(t *testing.T) {
	m, _ := testDeviceManager()
	m.ExpectDeviceBans()
	first := mustAcquire(t, m, 1, "192.0.2.1", 2)
	second := mustAcquire(t, m, 1, "192.0.2.2", 2)
	if _, err := m.Acquire(1, "", "2001:db8::1", 1); !errors.Is(err, ErrDeviceFamily) || !errors.Is(err, ErrDeviceLimit) {
		t.Fatalf("the connection should be refused until there is room: %v", err)
	}
	if first.closed || second.closed || pendingBans(m) != 0 {
		t.Fatalf("a conflict with the other address family closed %v/%v or started a ban", first.closed, second.closed)
	}
	first.Release()
	mustAcquire(t, m, 1, "2001:db8::1", 1)
}

func TestExistingIPDoesNotSpendAReplacementAfterLimitDrops(t *testing.T) {
	m, _ := testDeviceManager()
	first := mustAcquire(t, m, 1, "192.0.2.1", 2)
	second := mustAcquire(t, m, 1, "192.0.2.2", 2)
	m.UpdateUsers([]model.UserSpec{{ID: 1, DeviceLimit: 1}})
	m.UpdateGlobalDevices(map[int][]string{1: {"203.0.113.3"}})
	m.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) {
		return "", errors.New("existing IP should not need another place")
	})
	if err := first.Rebind("", "192.0.2.1", 1); err != nil {
		t.Fatalf("rebind on an existing IP failed: %v", err)
	}
	if first.closed || second.closed {
		t.Fatal("the same-IP rebind caused a replacement")
	}
	if _, err := m.Acquire(1, "", "192.0.2.1", 1); !errors.Is(err, ErrDeviceHandoff) || second.closed {
		t.Fatalf("a refused cross-node request pruned a local IP: error %v, closed %v", err, second.closed)
	}
	m.ClearGlobalDevices()
	mustAcquire(t, m, 1, "192.0.2.1", 1).Release()
	if first.closed || !second.closed || m.users[1].replacements(m.now(), false) != 0 {
		t.Fatal("reducing the limit should keep the connecting IP without spending a replacement")
	}
}

func TestThirdReplacementRechecksStaleApprovalBeforeBanning(t *testing.T) {
	denied := errors.New("handoff no longer fits")
	for _, change := range []string{"limit reverted", "new remote IP", "local-only IP became remote", "known remote IP left and returned"} {
		t.Run(change, func(t *testing.T) {
			m, _ := testDeviceManager()
			m.ExpectDeviceBans()
			m.UpdateUsers([]model.UserSpec{{ID: 1, DeviceLimit: 1}})
			calls := 0
			m.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) {
				calls++
				if calls != 1 {
					return "", denied
				}
				switch change {
				case "limit reverted":
					m.UpdateUsers([]model.UserSpec{{ID: 1, DeviceLimit: 0}})
					m.UpdateUsers([]model.UserSpec{{ID: 1, DeviceLimit: 1}})
				case "new remote IP":
					m.UpdateGlobalDevices(map[int][]string{1: {"203.0.113.3", "203.0.113.4"}})
				case "known remote IP left and returned":
					m.UpdateGlobalDevices(map[int][]string{1: {}})
					m.UpdateGlobalDevices(map[int][]string{1: {"203.0.113.3"}})
				case "local-only IP became remote":
					m.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.1", "203.0.113.3"}})
				}
				return "", nil
			})
			// The first two swaps are local, before the fresh remote snapshot.
			mustAcquire(t, m, 1, "192.0.2.1", 1)
			mustAcquire(t, m, 1, "192.0.2.2", 1)
			last := mustAcquire(t, m, 1, "192.0.2.1", 1)
			m.UpdateDeviceSnapshot(map[int][]string{1: {"192.0.2.1", "203.0.113.3"}}, map[int][]string{1: {"192.0.2.1"}})
			_, err := m.Acquire(1, "", "198.51.100.4", 1)
			if calls != 2 || !errors.Is(err, denied) || last.closed || pendingBans(m) != 0 {
				t.Fatalf("calls=%d err=%v closed=%v bans=%d", calls, err, last.closed, pendingBans(m))
			}
		})
	}
}

func TestDevicesKeepTheirPlacesWhenAnEightHourOutageEnds(t *testing.T) {
	m, now := testDeviceManager()
	m.ExpectDeviceBans()
	calls := 0
	m.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) {
		calls++
		return "", errors.New("panel denied the additional IP")
	})
	one := mustAcquire(t, m, 1, "192.0.2.1", 1)
	two := mustAcquire(t, m, 2, "192.0.2.2", 2)
	m.UpdateGlobalDevices(map[int][]string{1: {"198.51.100.1"}, 2: {"198.51.100.2"}})
	*now = now.Add(8 * time.Hour)
	mustAcquire(t, m, 1, "192.0.2.1", 1).Release()
	three := mustAcquire(t, m, 2, "192.0.2.3", 2)
	if calls != 0 {
		t.Fatal("an expired snapshot still required the panel")
	}
	m.ApplyDeviceBans(map[int]int64{1: now.Add(-7 * time.Hour).UnixMilli()})
	current := map[int][]string{1: {"192.0.2.1"}, 2: {"192.0.2.2", "192.0.2.3"}}
	m.UpdateDeviceSnapshot(current, current)
	mustAcquire(t, m, 1, "192.0.2.1", 1).Release()
	mustAcquire(t, m, 2, "192.0.2.2", 2).Release()
	mustAcquire(t, m, 2, "192.0.2.3", 2).Release()
	if calls != 0 || one.closed || two.closed || three.closed || pendingBans(m) != 0 {
		t.Fatalf("restoring the panel disturbed existing devices: calls=%d, bans=%d", calls, pendingBans(m))
	}
}

func TestHandoffDeadlineDoesNotMoveWhenAnotherWaiterJoins(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := NewDeviceManager(0)
		m.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.1"}})
		started := make(chan struct{}, 1)
		m.SetDeviceHandoff(func(ctx context.Context, _ int, _ string, _ []string) (string, error) {
			started <- struct{}{}
			<-ctx.Done()
			return "", ctx.Err()
		})
		connect := func() <-chan error {
			done := make(chan error, 1)
			go func() {
				_, err := m.Acquire(1, "", "192.0.2.2", 1)
				done <- err
			}()
			return done
		}
		first := connect()
		<-started
		time.Sleep(2 * time.Second)
		second := connect()
		synctest.Wait()
		time.Sleep(time.Second)
		synctest.Wait()
		for _, result := range []<-chan error{first, second} {
			select {
			case err := <-result:
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("admission error: %v", err)
				}
			default:
				t.Error("original request outlived its deadline")
			}
		}
		if len(started) != 0 {
			t.Error("joining an existing handoff started a separate request")
		}
	})
}

func TestReplacementRecheckUsesTheOriginalAdmissionDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := NewDeviceManager(0)
		oldest := mustAcquire(t, m, 1, "192.0.2.1", 2)
		other := mustAcquire(t, m, 1, "192.0.2.2", 2)
		m.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.2", "203.0.113.3"}})
		calls := 0
		m.SetDeviceHandoff(func(ctx context.Context, _ int, _ string, _ []string) (string, error) {
			calls++
			if calls == 1 {
				time.Sleep(2 * time.Second)
				// This test measures the retry timer with a simulated clock.
				oldest.activity.Store(1) // newer than the virtual clock's opening times
				return "", nil
			}
			<-ctx.Done()
			return "", ctx.Err()
		})
		start := time.Now()
		_, err := m.Acquire(1, "", "198.51.100.4", 2)
		synctest.Wait()
		if calls != 2 || time.Since(start) != 3*time.Second || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("recheck after %v: %d calls, error %v", time.Since(start), calls, err)
		}
		if oldest.closed || other.closed {
			t.Error("an expired recheck replaced a connected device")
		}
	})
}

// Both addresses of a device move with every network change. Only the third
// change within the window is a ban, as for a device with one address.
func TestBothAddressesOfADeviceAreOneNetworkChange(t *testing.T) {
	a4, a6, b4, b6 := "192.0.2.1", "2001:db8:a::1", "198.51.100.2", "2001:db8:b::2"
	for _, test := range []struct {
		name string
		a, b []string
	}{
		{"IPv4", []string{a4}, []string{b4}},
		{"IPv6", []string{a6}, []string{b6}},
		{"IPv4 first", []string{a4, a6}, []string{b4, b6}},
		{"IPv6 first", []string{a6, a4}, []string{b6, b4}},
		{"one network without IPv6", []string{a4, a6}, []string{b4}},
	} {
		t.Run(test.name, func(t *testing.T) {
			m, now := testDeviceManager()
			m.ExpectDeviceBans()
			for _, network := range [][]string{test.a, test.b, test.a} {
				for _, ip := range network {
					mustAcquire(t, m, 1, ip, 1)
				}
				*now = now.Add(15 * time.Second)
			}
			if pendingBans(m) != 0 {
				t.Fatal("two network changes were a ban")
			}
			if _, err := m.Acquire(1, "", test.b[0], 1); !errors.Is(err, ErrDeviceLimit) || pendingBans(m) != 1 {
				t.Fatalf("third network change: %v, %d bans", err, pendingBans(m))
			}
		})
	}
}

// The IP replaced can belong to a device that only receives. It then replaces
// the next one, so a single network change can take as many replacements as
// devices are allowed. Nothing left behind is noticed as gone here.
func TestDevicesWithinTheLimitSurviveTwoNetworkChanges(t *testing.T) {
	for limit := 1; limit <= 5; limit++ {
		for _, dual := range []bool{false, true} {
			m, now := testDeviceManager()
			m.ExpectDeviceBans()
			clock := int64(0)
			use := func(network, device int) {
				ips := []string{fmt.Sprintf("192.0.%d.%d", network, device+1)}
				if dual {
					ips = append(ips, fmt.Sprintf("2001:db8:%d::%d", network, device+1))
				}
				for _, ip := range ips {
					l := mustAcquire(t, m, 1, ip, limit)
					clock++
					l.opened = clock
					l.activity.Store(clock)
				}
				*now = now.Add(time.Second)
			}
			// Device 0 moves, and was used last before it does.
			round := func(network int) {
				if network > 0 {
					use(network, 0)
				}
				for device := limit - 1; device > 0; device-- {
					use(0, device)
				}
				if network == 0 {
					use(network, 0)
				}
			}
			round(0)
			replaced := 0
			for _, network := range []int{1, 2} {
				round(network)
				use(network, 0)
				replaced = m.users[1].replacements(*now, false)
			}
			if pendingBans(m) != 0 {
				t.Fatalf("limit %d, dual %v: two network changes were a ban", limit, dual)
			}
			// The scenario must need more than the two that were allowed before.
			if limit > 2 && replaced <= 2 {
				t.Fatalf("limit %d, dual %v: only %d replacements", limit, dual, replaced)
			}
		}
	}
}

// Devices beyond the limit replace each other with every connection.
func TestOneDeviceTooManyIsABan(t *testing.T) {
	for limit := 1; limit <= 5; limit++ {
		for _, family := range []string{"192.0.2.%d", "2001:db8::%d"} {
			m, _ := testDeviceManager()
			m.ExpectDeviceBans()
			for n := range limit + replacementsPerDevice*limit {
				mustAcquire(t, m, 1, fmt.Sprintf(family, n%(limit+1)+1), limit)
				if pendingBans(m) != 0 {
					t.Fatalf("limit %d: banned by connection %d", limit, n+1)
				}
			}
			next := (limit+replacementsPerDevice*limit)%(limit+1) + 1
			if _, err := m.Acquire(1, "", fmt.Sprintf(family, next), limit); !errors.Is(err, ErrDeviceLimit) || pendingBans(m) != 1 {
				t.Fatalf("limit %d: %v, %d bans", limit, err, pendingBans(m))
			}
		}
	}
}

// Closing IPs that exceed a reduced limit takes an answer about the current
// remote IPs as well, although it does not count as a replacement.
func TestPruningAfterALimitDropRechecksTheRemoteIPs(t *testing.T) {
	for _, rebind := range []bool{false, true} {
		for _, change := range []string{"none", "new remote IP", "remote IP left and returned"} {
			t.Run(fmt.Sprintf("rebind %v, %s", rebind, change), func(t *testing.T) {
				m, _ := testDeviceManager()
				m.ExpectDeviceBans()
				m.UpdateUsers([]model.UserSpec{{ID: 1, DeviceLimit: 2}})
				first := mustAcquire(t, m, 1, "192.0.2.1", 2)
				second := mustAcquire(t, m, 1, "192.0.2.2", 2)
				carrier := mustAcquire(t, m, 1, "2001:db8::1", 2)
				m.UpdateUsers([]model.UserSpec{{ID: 1, DeviceLimit: 1}})
				m.UpdateGlobalDevices(map[int][]string{1: {"203.0.113.3"}})
				denied := errors.New("handoff no longer fits")
				calls := 0
				m.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) {
					calls++
					if calls != 1 {
						return "", denied
					}
					switch change {
					case "new remote IP":
						m.UpdateGlobalDevices(map[int][]string{1: {"203.0.113.3", "203.0.113.4"}})
					case "remote IP left and returned":
						m.UpdateGlobalDevices(map[int][]string{1: {}})
						m.UpdateGlobalDevices(map[int][]string{1: {"203.0.113.3"}})
					}
					return "", nil
				})
				var err error
				if rebind {
					err = carrier.Rebind("", "192.0.2.1", 1)
				} else {
					_, err = m.Acquire(1, "", "192.0.2.1", 1)
				}
				if change == "none" {
					if calls != 1 || err != nil || first.closed || !second.closed {
						t.Fatalf("calls=%d err=%v closed=%v/%v", calls, err, first.closed, second.closed)
					}
					return
				}
				if calls != 2 || !errors.Is(err, denied) || first.closed || second.closed || carrier.closed || pendingBans(m) != 0 {
					t.Fatalf("calls=%d err=%v closed=%v/%v/%v bans=%d", calls, err, first.closed, second.closed, carrier.closed, pendingBans(m))
				}
			})
		}
	}
}

// An IP is the same one as before if every snapshot listed it, also across the
// loss of the WebSocket, and a newer one if a snapshot or a ban left it out.
func TestApprovalFollowsRemoteIPsFromSnapshotToSnapshot(t *testing.T) {
	remote := map[int][]string{1: {"203.0.113.3"}}
	for _, test := range []struct {
		name   string
		change func(*DeviceManager)
		asks   bool
	}{
		{"same", func(m *DeviceManager) { m.UpdateGlobalDevices(remote) }, false},
		{"WebSocket lost", func(m *DeviceManager) { m.ClearGlobalDevices(); m.UpdateGlobalDevices(remote) }, false},
		{"other user banned", func(m *DeviceManager) {
			m.ApplyDeviceBans(map[int]int64{2: m.now().Add(time.Minute).UnixMilli()})
			m.UpdateGlobalDevices(remote)
		}, false},
		{"left", func(m *DeviceManager) { m.UpdateGlobalDevices(nil); m.UpdateGlobalDevices(remote) }, true},
		{"left while the WebSocket was lost", func(m *DeviceManager) {
			m.ClearGlobalDevices()
			m.UpdateGlobalDevices(nil)
			m.UpdateGlobalDevices(remote)
		}, true},
		{"another one", func(m *DeviceManager) { m.UpdateGlobalDevices(map[int][]string{1: {"203.0.113.4"}}) }, true},
	} {
		m, _ := testDeviceManager()
		m.UpdateGlobalDevices(map[int][]string{1: {"203.0.113.3"}, 2: {"203.0.113.9"}})
		calls := 0
		m.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) { calls++; return "", nil })
		mustAcquire(t, m, 1, "192.0.2.1", 1)
		mustAcquire(t, m, 1, "192.0.2.1", 1)
		if calls != 1 {
			t.Fatalf("%s: %d requests before the change", test.name, calls)
		}
		test.change(m)
		mustAcquire(t, m, 1, "192.0.2.1", 1)
		if asked := calls == 2; asked != test.asks {
			t.Errorf("%s: asked again %v", test.name, asked)
		}
	}
}

// Both addresses of a device arrive together while another node still reports
// the earlier ones. The answer about one must not cost the other a second
// request, which a slow panel could not answer in time.
func TestSlowPanelAdmitsBothAddressesOfADevice(t *testing.T) {
	for _, roundTrip := range []time.Duration{50 * time.Millisecond, 400 * time.Millisecond, 600 * time.Millisecond} {
		synctest.Test(t, func(t *testing.T) {
			m := NewDeviceManager(0)
			m.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.1", "2001:db8:a::1"}})
			m.SetDeviceHandoff(func(ctx context.Context, _ int, _ string, _ []string) (string, error) {
				// The panel waits two seconds before it allows the newcomer.
				select {
				case <-time.After(2*time.Second + roundTrip):
					return "", nil
				case <-ctx.Done():
					return "", ctx.Err()
				}
			})
			results := make(chan error, 2)
			for _, ip := range []string{"198.51.100.2", "2001:db8:b::2"} {
				go func() {
					_, err := m.Acquire(1, "", ip, 1)
					results <- err
				}()
			}
			for range 2 {
				if err := <-results; err != nil {
					t.Errorf("round trip %v: %v", roundTrip, err)
				}
			}
			synctest.Wait()
		})
	}
}

func TestInFlightApprovalStillFitsAfterLocalArrival(t *testing.T) {
	for _, test := range []struct {
		name, arrival string
		admitted      bool
		disconnected  bool
	}{
		{"unchanged", "", true, false},
		{"companion", "2001:db8::1", true, false},
		{"additional device", "192.0.2.1", false, false},
		{"additional device while disconnected", "192.0.2.1", false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			m, _ := testDeviceManager()
			remote := map[int][]string{1: {"203.0.113.1", "203.0.113.2"}}
			m.UpdateGlobalDevices(remote)
			denied := errors.New("the fourth device does not fit")
			calls := 0
			m.SetDeviceHandoff(func(_ context.Context, uid int, _ string, local []string) (string, error) {
				calls++
				if calls == 1 && test.arrival != "" {
					// During a WS disconnect local admissions continue.
					// Restore the remote snapshot before the REST reply arrives.
					m.ClearGlobalDevices()
					if _, err := m.Acquire(uid, "", test.arrival, 2); err != nil {
						return "", err
					}
					if !test.disconnected {
						m.UpdateGlobalDevices(remote)
					}
				}
				if slices.Contains(local, "192.0.2.1") {
					return "", denied
				}
				return "", nil
			})
			_, err := m.Acquire(1, "", "198.51.100.2", 2)
			wantCalls := 1
			if !test.admitted {
				wantCalls = 2
			}
			alive := online(m, 1)
			if test.admitted && err != nil || !test.admitted && !errors.Is(err, denied) ||
				calls != wantCalls || slices.Contains(alive, "198.51.100.2") != test.admitted || pendingBans(m) != 0 {
				t.Fatalf("requests=%d, connected=%v, pending bans=%d, error=%v", calls, alive, pendingBans(m), err)
			}
		})
	}
}

func TestRestApprovalSurvivesWebSocketDisconnection(t *testing.T) {
	m, _ := testDeviceManager()
	remote := map[int][]string{1: {"203.0.113.1"}}
	m.UpdateGlobalDevices(remote)
	calls := 0
	m.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) {
		calls++
		if calls == 1 {
			m.ClearGlobalDevices()
			return "", nil
		}
		return "", errors.New("panel unavailable")
	})
	mustAcquire(t, m, 1, "198.51.100.2", 1)
	m.UpdateGlobalDevices(remote)
	if _, err := m.Acquire(1, "", "198.51.100.2", 1); err != nil || calls != 1 {
		t.Fatalf("an already open IP was asked again: calls=%d, error=%v", calls, err)
	}
}

func TestCachedApprovalStillFitsAfterLocalArrival(t *testing.T) {
	m, _ := testDeviceManager()
	remote := map[int][]string{1: {"203.0.113.1", "203.0.113.2"}}
	m.UpdateGlobalDevices(remote)
	denied := errors.New("the fourth device does not fit")
	calls := 0
	m.SetDeviceHandoff(func(_ context.Context, _ int, _ string, local []string) (string, error) {
		calls++
		if slices.Contains(local, "192.0.2.1") {
			return "", denied
		}
		return "", nil
	})
	mustAcquire(t, m, 1, "198.51.100.2", 2)
	mustAcquire(t, m, 1, "198.51.100.2", 2)
	if calls != 1 {
		t.Fatalf("unchanged: requests=%d", calls)
	}
	m.ClearGlobalDevices()
	mustAcquire(t, m, 1, "192.0.2.1", 2)
	m.UpdateGlobalDevices(remote)
	if _, err := m.Acquire(1, "", "198.51.100.2", 2); !errors.Is(err, denied) || calls != 2 || len(online(m, 1)) != 2 || pendingBans(m) != 0 {
		t.Fatalf("changed: requests=%d, online=%v, bans=%d, error=%v", calls, online(m, 1), pendingBans(m), err)
	}
}

func TestInFlightApprovalCoversOnlyTheConfirmedRemoteCompanion(t *testing.T) {
	for _, mode := range []string{"unconfirmed", "confirmed", "late report", "returned before reply", "left before reply"} {
		m, now := testDeviceManager()
		const other = "2001:db8:b::2"
		original := map[int][]string{1: {"192.0.2.1", "2001:db8:a::1"}}
		withCompanion := map[int][]string{1: {"192.0.2.1", "2001:db8:a::1", other}}
		m.UpdateGlobalDevices(original)
		denied := errors.New("a different slot now takes precedence")
		calls := 0
		m.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) {
			calls++
			if calls != 1 {
				return "", denied
			}
			if mode != "late report" {
				m.UpdateGlobalDevices(withCompanion)
			}
			if mode == "left before reply" || mode == "returned before reply" {
				m.UpdateGlobalDevices(original)
			}
			if mode == "returned before reply" {
				m.UpdateGlobalDevices(withCompanion)
			}
			if mode != "unconfirmed" {
				return other, nil
			}
			return "", nil
		})
		_, err := m.Acquire(1, "", "198.51.100.2", 1)
		if mode == "unconfirmed" || mode == "returned before reply" {
			if !errors.Is(err, denied) || calls != 2 {
				t.Fatalf("%s: requests=%d, error=%v", mode, calls, err)
			}
			continue
		}
		if err != nil || calls != 1 {
			t.Fatalf("%s: requests=%d, error=%v", mode, calls, err)
		}
		if mode == "late report" {
			m.UpdateGlobalDevices(withCompanion)
		}
		if mode == "left before reply" {
			*now = now.Add(handoffAdmissionTimeout + time.Second)
			m.Snapshot() // drop temporary in-flight departure history
			m.UpdateGlobalDevices(withCompanion)
			if _, err := m.Acquire(1, "", "198.51.100.2", 1); !errors.Is(err, denied) || calls != 2 {
				t.Fatalf("companion that left before the reply: requests=%d, error=%v", calls, err)
			}
			continue
		}
		mustAcquire(t, m, 1, "198.51.100.2", 1)
		m.UpdateGlobalDevices(original)
		m.UpdateGlobalDevices(withCompanion)
		if _, err := m.Acquire(1, "", "198.51.100.2", 1); !errors.Is(err, denied) || calls != 2 {
			t.Fatalf("returning companion: requests=%d, error=%v", calls, err)
		}
	}
}

// The newcomer can use several nodes at once. Another node reporting it during
// the wait is not another device, so the answer still counts.
func TestReplacementApprovalCoversTheNewcomerOnOtherNodes(t *testing.T) {
	m, _ := testDeviceManager()
	earlier := mustAcquire(t, m, 1, "192.0.2.1", 1)
	m.UpdateGlobalDevices(map[int][]string{1: {"203.0.113.3"}})
	calls := 0
	m.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) {
		if calls++; calls > 1 {
			return "", errors.New("asked again")
		}
		m.UpdateGlobalDevices(map[int][]string{1: {"203.0.113.3", "198.51.100.2"}})
		return "", nil
	})
	mustAcquire(t, m, 1, "198.51.100.2", 1)
	if calls != 1 || !earlier.closed {
		t.Fatalf("%d requests, earlier IP closed %v", calls, earlier.closed)
	}
}

// A ban removes the account from the published snapshot while the next one is
// being prepared from it. The race detector watches both.
func TestDeviceBansLeavePublishedSnapshotsAlone(t *testing.T) {
	m := NewDeviceManager(0)
	users := make(map[int][]string)
	for uid := 1; uid <= 200; uid++ {
		users[uid] = []string{fmt.Sprintf("192.0.2.%d", uid)}
	}
	m.UpdateGlobalDevices(users)
	published := m.remote
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 20 {
			m.UpdateGlobalDevices(users)
		}
	}()
	until := time.Now().Add(time.Hour).UnixMilli()
	for uid := 1; uid <= 200; uid += 2 {
		m.ApplyDeviceBans(map[int]int64{uid: until, uid + 1: until})
	}
	<-done
	if len(published) != 200 {
		t.Fatalf("a published snapshot lost %d accounts", 200-len(published))
	}
	m.UpdateGlobalDevices(users)
	if len(m.remote) != 0 {
		t.Fatalf("%d banned accounts are listed", len(m.remote))
	}
}

// A remote IP that left the snapshot during a handoff wait and reconnected
// locally was no longer visible to the panel when it answered, so the approval
// must not be consumed without rechecking with the new local IP.
func TestHandoffRechecksWhenDepartedRemoteIPAppearsLocally(t *testing.T) {
	m, _ := testDeviceManager()
	m.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.1", "192.0.2.2"}})
	var askedLocal [][]string
	denied := errors.New("conflict with moved local IP")
	m.SetDeviceHandoff(func(_ context.Context, _ int, _ string, local []string) (string, error) {
		askedLocal = append(askedLocal, slices.Clone(local))
		if len(askedLocal) == 1 {
			// 192.0.2.1 leaves the remote node and connects locally (fits limit 2 with 192.0.2.2).
			m.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.2"}})
			mustAcquire(t, m, 1, "192.0.2.1", 2)
			return "", nil
		}
		return "", denied
	})
	if _, err := m.Acquire(1, "", "198.51.100.3", 2); !errors.Is(err, denied) {
		t.Fatalf("stale approval consumed after remote IP moved locally: err=%v, calls=%v", err, askedLocal)
	}
	if len(askedLocal) != 2 || len(askedLocal[0]) != 0 || !slices.Equal(askedLocal[1], []string{"192.0.2.1"}) {
		t.Fatalf("asked local sets = %v, want [[] [192.0.2.1]]", askedLocal)
	}
}

// A local address of the other family can accompany the incoming IP. An
// address previously observed remotely needs a current panel decision.
func TestHandoffChecksWhereTheOtherFamilyWasFirstSeen(t *testing.T) {
	for _, families := range [][4]string{
		{"198.51.100.10", "2001:db8::8", "192.0.2.1", "192.0.2.2"},
		{"2001:db8::10", "198.51.100.8", "2001:db8:3::1", "2001:db8:3::2"},
	} {
		ip, held := families[0], families[1]
		base := []string{families[2], families[3]}
		withHeld := append(slices.Clone(base), held)
		for _, localFirst := range []bool{false, true} {
			m, _ := testDeviceManager()
			m.UpdateGlobalDevices(map[int][]string{1: base})
			calls := 0
			denied := errors.New("changed local scope")
			m.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) {
				calls++
				if calls > 1 {
					return "", denied
				}
				if localFirst {
					mustAcquire(t, m, 1, held, 2)
				}
				m.UpdateGlobalDevices(map[int][]string{1: withHeld})
				m.UpdateGlobalDevices(map[int][]string{1: base})
				if !localFirst {
					mustAcquire(t, m, 1, held, 2)
				}
				return "", nil
			})
			_, err := m.Acquire(1, "", ip, 2)
			if localFirst && (err != nil || calls != 1) || !localFirst && (!errors.Is(err, denied) || calls != 2) {
				t.Fatalf("incoming %s, local first %v: calls=%d, error=%v", ip, localFirst, calls, err)
			}
		}
	}
}

// An approval lasts as long as its IP stays connected. It must still detect
// a returning remote address after the short in-flight history was cleaned.
func TestCachedHandoffRechecksRemoteReturnAfterHistoryExpires(t *testing.T) {
	m, now := testDeviceManager()
	const newcomer, held = "198.51.100.10", "2001:db8::8"
	base := []string{"192.0.2.1", "192.0.2.2"}
	withHeld := append(slices.Clone(base), held)
	m.UpdateGlobalDevices(map[int][]string{1: base})
	requests := 0
	denied := errors.New("scope changed")
	m.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) {
		requests++
		if requests == 1 {
			return "", nil
		}
		return "", denied
	})
	mustAcquire(t, m, 1, newcomer, 2)
	m.UpdateGlobalDevices(map[int][]string{1: withHeld})
	m.UpdateGlobalDevices(map[int][]string{1: base})
	*now = now.Add(handoffAdmissionTimeout + time.Second)
	m.Snapshot()
	m.ClearGlobalDevices()
	mustAcquire(t, m, 1, held, 2)
	m.UpdateGlobalDevices(map[int][]string{1: withHeld})
	if _, err := m.Acquire(1, "", newcomer, 2); !errors.Is(err, denied) || requests != 2 {
		t.Fatalf("requests=%d, error=%v", requests, err)
	}
}
