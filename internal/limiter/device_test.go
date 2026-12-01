package limiter

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/model"
)

func testDeviceManager() (*DeviceManager, *time.Time) {
	now := time.Date(2026, 10, 27, 0, 0, 0, 0, time.UTC)
	m := NewDeviceManager(0)
	m.now = func() time.Time { return now }
	return m, &now
}

func mustAcquire(t *testing.T, m *DeviceManager, uid int, ip string, limit int) *DeviceLease {
	t.Helper()
	l, err := m.Acquire(uid, "", ip, limit)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func waitClosed(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("connection was not closed")
	}
}

// spendReplacements has two IPs take each other's place as often as an account
// may, and closes their connections. The next IP that does not fit is then
// banned at once, which the tests of what a ban does rely on.
func spendReplacements(t *testing.T, m *DeviceManager, uid int) {
	t.Helper()
	var leases []*DeviceLease
	for i := 0; i <= replacementsPerDevice; i++ {
		leases = append(leases, mustAcquire(t, m, uid, []string{"203.0.113.251", "203.0.113.252"}[i%2], 1))
	}
	for _, l := range leases {
		l.Release()
	}
}

func TestDevicesStrictLimitKicksAndPunishesAllIPs(t *testing.T) {
	m, now := testDeviceManager()
	spendReplacements(t, m, 1)
	first := mustAcquire(t, m, 1, "9.9.9.9", 1)
	closed := make(chan struct{})
	first.Bind(func() { close(closed); first.Release() })
	second := mustAcquire(t, m, 1, "9.9.9.9", 1)
	if _, err := m.Acquire(1, "", "1.1.1.1", 1); !errors.Is(err, ErrDeviceLimit) {
		t.Fatalf("new IP admitted: %v", err)
	}
	waitClosed(t, closed)
	if _, count := m.Snapshot(); count != 0 {
		t.Fatalf("kicked connections still counted: %d", count)
	}
	if _, err := m.Acquire(1, "", "9.9.9.9", 1); !errors.Is(err, ErrDeviceLimit) {
		t.Fatal("old IP bypassed cooldown")
	}
	// Releasing an old lease after a reconnect must not decrement the new slot.
	*now = now.Add(DefaultDeviceLimitCooldown)
	third := mustAcquire(t, m, 1, "9.9.9.9", 1)
	first.Release()
	second.Release()
	if _, count := m.Snapshot(); count != 1 {
		t.Fatalf("stale release changed count: %d", count)
	}
	third.Release()
	third.Release()
	if _, count := m.Snapshot(); count != 0 {
		t.Fatal("duplicate release corrupted count")
	}
}

func TestDeviceBanClosesSessionsAcrossNodesUntilSharedDeadline(t *testing.T) {
	a, nowA := testDeviceManager()
	b, nowB := testDeviceManager()
	a.SetCooldown(10 * time.Minute)
	a.ApplyDeviceBans(map[int]int64{})
	b.ApplyDeviceBans(map[int]int64{})
	spendReplacements(t, a, 1)
	first := mustAcquire(t, a, 1, "192.0.2.1", 1)
	second := mustAcquire(t, b, 1, "198.51.100.2", 1)
	unrelated := mustAcquire(t, b, 2, "198.51.100.2", 1)
	defer unrelated.Release()
	closedA, closedB := make(chan struct{}), make(chan struct{})
	first.Bind(func() { close(closedA) })
	second.Bind(func() { close(closedB) })

	if _, err := a.Acquire(1, "", "198.51.100.2", 1); !errors.Is(err, ErrDeviceLimit) {
		t.Fatalf("over-limit connection on A: %v", err)
	}
	select {
	case <-a.DeviceBanNotifications():
	default:
		t.Fatal("local ban did not wake the reporter")
	}
	waitClosed(t, closedA)
	report, _ := a.PendingDeviceBans()
	deadline := nowA.Add(300 * time.Second)
	if len(report) != 1 || report[1] != deadline.UnixMilli() {
		t.Fatalf("local report = %v, want a fixed 300-second deadline", report)
	}

	// Simulate A acknowledging the panel response and B receiving the same
	// deadline later. Replayed and empty snapshots must not reset the timer.
	a.UpdateGlobalDevices(map[int][]string{1: {"203.0.113.9"}})
	a.ApplyDeviceBans(report)
	*nowB = nowB.Add(40 * time.Second)
	b.ApplyDeviceBans(report)
	b.UpdateGlobalDevices(map[int][]string{1: {"203.0.113.9"}})
	waitClosed(t, closedB)
	if b.ActiveCount() != 1 {
		t.Fatal("the ban affected an unrelated user")
	}
	if pendingBans(a) != 0 || pendingBans(b) != 0 {
		t.Fatal("a shared ban was queued for publication again")
	}
	for _, m := range []*DeviceManager{a, b} {
		m.ApplyDeviceBans(report)
		m.ApplyDeviceBans(map[int]int64{})
		if _, err := m.Acquire(1, "", "203.0.113.3", 0); !errors.Is(err, ErrDeviceLimit) {
			t.Fatalf("shared ban was bypassed: %v", err)
		}
	}
	*nowA, *nowB = deadline.Add(-time.Millisecond), deadline.Add(-time.Millisecond)
	for _, m := range []*DeviceManager{a, b} {
		if _, err := m.Acquire(1, "", "192.0.2.1", 1); !errors.Is(err, ErrDeviceLimit) {
			t.Fatalf("ban expired early: %v", err)
		}
	}
	*nowA, *nowB = deadline, deadline
	for _, m := range []*DeviceManager{a, b} {
		m.ApplyDeviceBans(report)
		mustAcquire(t, m, 1, "192.0.2.1", 1).Release()
	}
}

// The panel judges reported deadlines by its own clock. A node whose clock is
// off sees its report refused (node behind) or answered with a deadline that
// has already passed locally (node ahead); neither may void the cooldown.
func TestDeviceBanUnconfirmedByPanelKeepsLocalCooldown(t *testing.T) {
	for name, response := range map[string]func(now time.Time) map[int]int64{
		"refused":         func(time.Time) map[int]int64 { return map[int]int64{} },
		"already expired": func(now time.Time) map[int]int64 { return map[int]int64{1: now.Add(-20 * time.Second).UnixMilli()} },
	} {
		t.Run(name, func(t *testing.T) {
			m, now := testDeviceManager()
			m.ApplyDeviceBans(map[int]int64{})
			spendReplacements(t, m, 1)
			mustAcquire(t, m, 1, "192.0.2.1", 1)
			if _, err := m.Acquire(1, "", "198.51.100.2", 1); !errors.Is(err, ErrDeviceLimit) {
				t.Fatalf("over-limit connection: %v", err)
			}
			report, _ := m.PendingDeviceBans()
			deadline := time.UnixMilli(report[1])
			m.ApplyDeviceBans(response(*now))
			m.AcknowledgeDeviceBans(report, DefaultDeviceLimitCooldown, 0)
			if pendingBans(m) != 0 {
				t.Fatal("a delivered report was queued again")
			}
			*now = deadline.Add(-time.Millisecond)
			if _, err := m.Acquire(1, "", "192.0.2.1", 1); !errors.Is(err, ErrDeviceLimit) {
				t.Fatalf("cooldown ended early: %v", err)
			}
			*now = deadline
			mustAcquire(t, m, 1, "192.0.2.1", 1).Release()
		})
	}
}

func TestDevicesGlobalUnionAndFreshness(t *testing.T) {
	for _, mode := range []string{"fresh", "expired", "cleared"} {
		t.Run(mode, func(t *testing.T) {
			m, now := testDeviceManager()
			m.UpdateGlobalDevices(map[int][]string{1: {"1.1.1.1", "9.9.9.9", "9.9.9.9"}})
			mustAcquire(t, m, 1, "1.1.1.1", 2)
			mustAcquire(t, m, 1, "9.9.9.9", 2).Release()
			if mode == "expired" {
				*now = now.Add(globalDeviceTTL + time.Nanosecond)
			}
			if mode == "cleared" {
				m.ClearGlobalDevices()
			}
			_, err := m.Acquire(1, "", "2.2.2.2", 2)
			if mode == "fresh" && !errors.Is(err, ErrDeviceLimit) {
				t.Fatal("global IP was not included")
			}
			if mode != "fresh" && err != nil {
				t.Fatalf("stale/cleared snapshot blocked local admission: %v", err)
			}
		})
	}
}

func TestCountDevicesDualStack(t *testing.T) {
	for _, tc := range []struct {
		ips  []string
		want int
	}{
		{[]string{"1.1.1.1", "2001:db8:1:1::a", "2001:db8:1:1::b"}, 2},
		{[]string{"1.1.1.1", "::ffff:1.1.1.1", "fe80::1%eth0", "fe80::1"}, 1},
		{[]string{"1.1.1.1", "2.2.2.2", "2001:db8:1:1::a"}, 2},
		{[]string{"1.1.1.1", "1.1.1.1%eth0"}, 2},
	} {
		ips := make(map[string]bool, len(tc.ips))
		for _, ip := range tc.ips {
			ips[ip] = true
		}
		if got := CountDevices(ips); got != tc.want {
			t.Errorf("CountDevices(%v) = %d, want %d", tc.ips, got, tc.want)
		}
	}
}

func TestDevicesDualStackAdmission(t *testing.T) {
	m, now := testDeviceManager()
	mustAcquire(t, m, 1, "1.1.1.1", 2)
	mustAcquire(t, m, 1, "2001:db8:1:1::a", 2)
	*now = now.Add(time.Second)
	mustAcquire(t, m, 1, "2001:db8:1:1::b", 2)
	alive, _ := m.Snapshot()
	if !alive[1]["2001:db8:1:1::a"] || !alive[1]["2001:db8:1:1::b"] {
		t.Fatalf("online IPv6 address not reported: %v", alive[1])
	}
	*now = now.Add(time.Second)
	// The third address of its family takes the place of the earliest, and the
	// IPv4 address, which is not in its way, stays.
	mustAcquire(t, m, 1, "2001:db8:1:1::c", 2)
	if alive, _ = m.Snapshot(); !maps.Equal(alive[1], map[string]bool{"1.1.1.1": true, "2001:db8:1:1::b": true, "2001:db8:1:1::c": true}) {
		t.Fatalf("after a third IPv6 address: %v", alive[1])
	}

	m, _ = testDeviceManager()
	m.UpdateGlobalDevices(map[int][]string{1: {"2001:db8:1:1::a"}})
	if _, err := m.Acquire(1, "", "2001:db8:1:1::b", 1); !errors.Is(err, ErrDeviceLimit) {
		t.Fatal("IPv6 address online on another node was ignored")
	}

	m, _ = testDeviceManager()
	mustAcquire(t, m, 1, "1.1.1.1", 1)
	mustAcquire(t, m, 1, "2.2.2.2", 1)
	if alive, _ = m.Snapshot(); !maps.Equal(alive[1], map[string]bool{"2.2.2.2": true}) {
		t.Fatalf("a second IPv4 address did not take the place of the first: %v", alive[1])
	}
}

func TestDevicesConcurrentLastSlotAndLateBind(t *testing.T) {
	m := NewDeviceManager(time.Hour)
	var admitted atomic.Int64
	var wg sync.WaitGroup
	for i := 1; i <= 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := m.Acquire(1, "", fmt.Sprintf("10.0.0.%d", i), 1); err == nil {
				admitted.Add(1)
			}
		}(i)
	}
	wg.Wait()
	// One holds the place, each of the next takes it from the one before, and
	// the IP after those gets the account banned, whatever their order.
	if admitted.Load() != 1+replacementsPerDevice {
		t.Fatalf("last slot won by %d IPs", admitted.Load())
	}
	if alive, count := m.Snapshot(); len(alive) != 0 || count != 0 {
		t.Fatalf("the ban left %v, %d connections", alive, count)
	}

	m = NewDeviceManager(0)
	lease := mustAcquire(t, m, 1, "1.1.1.1", 1)
	m.CloseUser(1) // Kicked after admission, before the transport was registered.
	closed := false
	if lease.Bind(func() { closed = true }) || !closed {
		t.Fatal("late transport escaped the sweep")
	}
	fresh := mustAcquire(t, m, 1, "2.2.2.2", 1)
	lease.Release()
	if m.ActiveCount() != 1 {
		t.Fatal("old sweep affected new admission")
	}
	fresh.Release()
}

func TestDevicesRebindAndInstanceIsolation(t *testing.T) {
	m := NewDeviceManager(0)
	l := mustAcquire(t, m, 1, "1.1.1.1", 1)
	if err := l.Rebind("", "::ffff:2.2.2.2", 1); err != nil {
		t.Fatal(err)
	}
	alive, count := m.Snapshot()
	if count != 1 || !alive[1]["2.2.2.2"] || alive[1]["1.1.1.1"] {
		t.Fatalf("incorrect rebind: %v", alive)
	}
	// A session that goes on from another IP is that IP's newcomer: it takes the
	// place, and the other connection of the IP it left ends.
	other := mustAcquire(t, m, 1, "2.2.2.2", 1)
	closed := make(chan struct{})
	other.Bind(func() { close(closed) })
	if err := l.Rebind("", "3.3.3.3", 1); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, closed)
	if alive, count = m.Snapshot(); count != 1 || !maps.Equal(alive[1], map[string]bool{"3.3.3.3": true}) {
		t.Fatalf("after a rebind to a new IP: %v, %d", alive, count)
	}
	m.CloseUser(1)
	if err := l.Rebind("", "2.2.2.2", 1); !errors.Is(err, ErrConnectionClosed) {
		t.Fatal("revoked session was reusable")
	}
	isolated := NewDeviceManager(0)
	mustAcquire(t, isolated, 1, "3.3.3.3", 1)
}

func TestDevicesCloseByIDAndLimitReduction(t *testing.T) {
	m := NewDeviceManager(0)
	l := mustAcquire(t, m, 1, "1.1.1.1", 2)
	closed := false
	l.Bind(func() { closed = true })
	if !m.CloseByID(l.ID()) || !closed || m.CloseByID(l.ID()) {
		t.Fatal("CloseByID did not close exactly one live lease")
	}
	mustAcquire(t, m, 1, "1.1.1.1", 2)
	mustAcquire(t, m, 1, "2.2.2.2", 2)
	// Under a reduced limit the IP that opens a connection keeps its place.
	mustAcquire(t, m, 1, "1.1.1.1", 1)
	if alive, count := m.Snapshot(); count != 2 || !maps.Equal(alive[1], map[string]bool{"1.1.1.1": true}) {
		t.Fatalf("reduced limit left %v, %d", alive, count)
	}
}

func TestDevicesGlobalSnapshotExpiresAfterTTL(t *testing.T) {
	for _, tc := range []struct {
		name  string
		age   time.Duration
		fresh bool
	}{{"within TTL", globalDeviceTTL - time.Second, true}, {"expired", globalDeviceTTL + time.Nanosecond, false}} {
		t.Run(tc.name, func(t *testing.T) {
			m, now := testDeviceManager()
			m.UpdateGlobalDevices(map[int][]string{1: {"9.9.9.9"}})
			*now = now.Add(tc.age)
			_, err := m.Acquire(1, "", "1.1.1.1", 1)
			if tc.fresh != errors.Is(err, ErrDeviceLimit) {
				t.Fatalf("snapshot aged %v: err=%v", tc.age, err)
			}
		})
	}
}

func TestDeviceScopesShareAdmissionButNotLifetimes(t *testing.T) {
	m := NewDeviceManager(0)
	old, next := m.NewScope(), m.NewScope()
	mustAcquire(t, old, 1, "1.1.1.1", 2)
	mustAcquire(t, next, 2, "2.2.2.2", 0)
	// The IP held through the other scope counts, so the new one takes its place.
	mustAcquire(t, next, 1, "3.3.3.3", 1)
	if old.ActiveCount() != 0 || next.ActiveCount() != 2 {
		t.Fatalf("active counts = %d/%d, want 0/2", old.ActiveCount(), next.ActiveCount())
	}
	mustAcquire(t, old, 3, "4.4.4.4", 0)
	old.CloseAll()
	if old.ActiveCount() != 0 || next.ActiveCount() != 2 {
		t.Fatal("CloseAll reached leases of another scope")
	}
	if _, count := m.Snapshot(); count != 2 {
		t.Fatalf("shared snapshot count = %d, want 2", count)
	}
}

func TestSnapshotPrunesIdleUsersOnlyAfterCooldown(t *testing.T) {
	m, now := testDeviceManager()
	mustAcquire(t, m, 2, "2.2.2.2", 0).Release()
	spendReplacements(t, m, 1)
	mustAcquire(t, m, 1, "1.1.1.1", 1)
	if _, err := m.Acquire(1, "", "9.9.9.9", 1); !errors.Is(err, ErrDeviceLimit) {
		t.Fatalf("breach admitted: %v", err)
	}
	m.Snapshot()
	if _, ok := m.users[2]; ok {
		t.Fatal("idle user without cooldown was kept")
	}
	if _, err := m.Acquire(1, "", "1.1.1.1", 1); !errors.Is(err, ErrDeviceLimit) {
		t.Fatal("pruning forgot an active cooldown")
	}
	*now = now.Add(DefaultDeviceLimitCooldown)
	m.Snapshot()
	if _, ok := m.users[1]; ok {
		t.Fatal("idle user kept after cooldown expired")
	}
	mustAcquire(t, m, 1, "1.1.1.1", 1)
}

func TestUpdateUsersClosesAbsentAndRekeyedUsers(t *testing.T) {
	m := NewDeviceManager(0)
	old := []model.UserSpec{{ID: 1, UUID: "a"}, {ID: 2, UUID: "b"}, {ID: 3, UUID: "c"}}
	current := []model.UserSpec{{ID: 1, UUID: "a"}, {ID: 2, UUID: "b2"}}
	var closed [4]atomic.Int32
	for _, u := range old {
		uid := u.ID
		lease, err := m.NewScope().Acquire(uid, u.UUID, "1.1.1.1", 0)
		if err != nil {
			t.Fatal(err)
		}
		lease.Bind(func() { closed[uid].Add(1) })
	}
	if n := m.UpdateUsers(current); n != 2 {
		t.Fatalf("closed %d sessions, want 2", n)
	}
	deadline := time.Now().Add(time.Second)
	for closed[2].Load() != 1 || closed[3].Load() != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("closers ran for users 2=%d 3=%d, want 1 each", closed[2].Load(), closed[3].Load())
		}
		time.Sleep(time.Millisecond)
	}
	if _, count := m.Snapshot(); count != 1 || closed[1].Load() != 0 {
		t.Fatalf("kept user affected: count=%d closed=%d", count, closed[1].Load())
	}
}

func TestDeviceHandoffDoesNotKickWhilePanelReviews(t *testing.T) {
	manager := NewDeviceManager(0)
	manager.ApplyDeviceBans(map[int]int64{})
	lease := mustAcquire(t, manager, 1, "192.0.2.1", 1)
	defer lease.Release()
	manager.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.1", "203.0.113.3"}})

	var permitted bool
	var calls int
	manager.SetDeviceHandoff(func(_ context.Context, uid int, ip string, local []string) (string, error) {
		calls++
		if uid != 1 || ip != "198.51.100.2" || len(local) != 0 {
			t.Fatalf("incorrect handoff: %d %s %v", uid, ip, local)
		}
		// A review must be able to snapshot current leases during admission.
		ips, active, _, _ := manager.ObserveUser(uid, nil)
		if len(ips) != 1 || ips[0] != "192.0.2.1" || len(active) != 1 {
			t.Fatalf("old lease was disturbed during review: %v, %v", ips, active)
		}
		if !permitted {
			return "", errors.New("temporary slot is occupied")
		}
		return "", nil
	})
	lease.MarkActivity()
	if err := lease.Rebind("", "198.51.100.2", 1); !errors.Is(err, ErrDeviceHandoff) {
		t.Fatalf("expected a temporary rejection, got %v", err)
	}
	if pendingBans(manager) != 0 {
		t.Fatal("temporary rejection started a ban")
	}
	permitted = true
	waitHandoffForgotten(t, manager)
	if err := lease.Rebind("", "198.51.100.2", 1); err != nil {
		t.Fatal(err)
	}
	ips, active, _, _ := manager.ObserveUser(1, nil)
	if len(ips) != 1 || ips[0] != "198.51.100.2" || len(active) != 0 {
		t.Fatalf("rebind inherited previous IP activity: %v, %v", ips, active)
	}
	second := mustAcquire(t, manager, 1, "198.51.100.2", 1)
	defer second.Release()
	if calls != 2 {
		t.Fatalf("same-IP reuse unexpectedly repeated the review: %d requests", calls)
	}
}

func TestDeviceHandoffRechecksLimitAfterApproval(t *testing.T) {
	for _, rebind := range []bool{false, true} {
		m := NewDeviceManager(0)
		limits := New()
		m.SetDeviceLimiter(limits)
		m.ExpectDeviceBans()
		setLimit := func(limit int) {
			limits.UpdateUsers([]model.UserSpec{{ID: 1, DeviceLimit: limit}})
		}
		setLimit(1)
		var lease *DeviceLease
		if rebind {
			lease = mustAcquire(t, m, 1, "192.0.2.3", 1)
		}
		m.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.4"}})
		waiting, allow := make(chan struct{}), make(chan struct{})
		calls := 0
		m.SetDeviceHandoff(func(ctx context.Context, _ int, _ string, local []string) (string, error) {
			calls++
			if calls > 1 {
				if !slices.Equal(local, []string{"192.0.2.1"}) {
					return "", fmt.Errorf("updated proposal: %v", local)
				}
				return "", nil
			}
			close(waiting)
			select {
			case <-allow:
				return "", nil
			case <-ctx.Done():
				return "", ctx.Err()
			}
		})
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		done := make(chan error, 1)
		go func() {
			if rebind {
				done <- lease.RebindContext(ctx, "", "192.0.2.2", 1, TCPSource{})
				return
			}
			_, err := m.AcquireContext(ctx, 1, "", "192.0.2.2", 1)
			done <- err
		}()
		select {
		case <-waiting:
		case <-ctx.Done():
			cancel()
			t.Fatal("handoff did not reach panel")
		}
		setLimit(2)
		m.ClearGlobalDevices()
		mustAcquire(t, m, 1, "192.0.2.1", 2)
		close(allow)
		err := <-done
		cancel()
		ips, _ := m.Snapshot()
		if err != nil || len(ips[1]) != 2 || pendingBans(m) != 0 || calls != 2 {
			t.Errorf("rebind=%v: after raising limit: err=%v, ips=%v, bans=%d, requests=%d", rebind, err, ips[1], pendingBans(m), calls)
		}
	}
}

func TestDeviceAdmissionDoesNotUseItsOwnStaleSnapshotIP(t *testing.T) {
	for _, local := range []bool{true, false} {
		m := NewDeviceManager(0)
		users := map[int][]string{1: {"192.0.2.1"}}
		var own map[int][]string
		if local {
			own = users
		}
		m.UpdateDeviceSnapshot(users, own)
		m.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) {
			return "", errors.New("panel unavailable")
		})
		_, err := m.Acquire(1, "", "192.0.2.2", 1)
		if local && err != nil || !local && !errors.Is(err, ErrDeviceHandoff) {
			t.Errorf("local-only=%v: unexpected result %v", local, err)
		}
	}
}

func TestDeviceHandoffAsksAgainAfterLimitDrops(t *testing.T) {
	for _, disconnected := range []bool{false, true} {
		m := NewDeviceManager(0)
		m.ExpectDeviceBans()
		m.UpdateUsers([]model.UserSpec{{ID: 1, DeviceLimit: 2}})
		m.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.1", "192.0.2.2"}})
		var calls atomic.Int32
		denied := errors.New("panel refused under the lower limit")
		m.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) {
			if calls.Add(1) == 1 {
				m.UpdateUsers([]model.UserSpec{{ID: 1, DeviceLimit: 1}})
				if disconnected {
					m.ClearGlobalDevices()
				}
				return "", nil
			}
			return "", denied
		})
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		_, err := m.AcquireContext(ctx, 1, "", "192.0.2.3", 2)
		cancel()
		if !errors.Is(err, denied) || calls.Load() != 2 || pendingBans(m) != 0 {
			t.Fatalf("after lowering limit (disconnected=%v): requests=%d, err=%v, bans=%d", disconnected, calls.Load(), err, pendingBans(m))
		}
	}
}

func TestDeviceHandoffDoesNotReuseAnApprovalUnderAStricterLimit(t *testing.T) {
	m := NewDeviceManager(0)
	m.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.1", "192.0.2.2"}})
	var calls atomic.Int32
	refused := errors.New("refused under current limit")
	m.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) {
		if calls.Add(1) == 1 {
			return "", nil
		}
		return "", refused
	})
	mustAcquire(t, m, 1, "192.0.2.3", 2)
	mustAcquire(t, m, 1, "192.0.2.3", 2)
	if calls.Load() != 1 {
		t.Fatalf("unchanged limit should reuse the approval, got %d calls", calls.Load())
	}
	if _, err := m.Acquire(1, "", "192.0.2.3", 1); !errors.Is(err, refused) || calls.Load() != 2 {
		t.Fatalf("old approval under lower limit: %d requests, err=%v", calls.Load(), err)
	}
}

func TestDeviceHandoffDoesNotJoinARequestMadeUnderAnotherLimit(t *testing.T) {
	m := NewDeviceManager(0)
	m.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.1", "192.0.2.2", "192.0.2.3"}})
	entered, allow := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	refused := errors.New("refused under current limit")
	m.SetDeviceHandoff(func(ctx context.Context, _ int, _ string, _ []string) (string, error) {
		if calls.Add(1) > 1 {
			return "", refused
		}
		close(entered)
		select {
		case <-allow:
			return "", nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := m.AcquireContext(ctx, 1, "", "192.0.2.4", 3)
		done <- err
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("first request did not reach the panel")
	}
	_, err := m.AcquireContext(ctx, 1, "", "192.0.2.4", 2)
	close(allow)
	if !errors.Is(err, refused) || calls.Load() != 2 {
		t.Errorf("new waiter was not checked separately: %d requests, err=%v", calls.Load(), err)
	}
	<-done
}

func TestDeviceHandoffConnectionsShareOnePanelRequest(t *testing.T) {
	for _, denied := range []bool{false, true} {
		manager := NewDeviceManager(0)
		manager.ApplyDeviceBans(map[int]int64{})
		manager.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.1"}, 2: {"192.0.2.1"}})
		answer := make(chan error)
		calls := make(chan int, 100)
		manager.SetDeviceHandoff(func(ctx context.Context, uid int, _ string, _ []string) (string, error) {
			calls <- uid
			select {
			case err := <-answer:
				return "", err
			case <-ctx.Done():
				return "", ctx.Err()
			}
		})
		results := make(chan error, 50)
		first, closeFirst := context.WithCancel(context.Background())
		firstResult := make(chan error, 1)
		go func() {
			_, err := manager.AcquireContext(first, 1, "", "198.51.100.2", 1)
			firstResult <- err
		}()
		if uid := <-calls; uid != 1 {
			t.Fatalf("request for user %d, want 1", uid)
		}
		for range 50 {
			go func() {
				_, err := manager.AcquireContext(context.Background(), 1, "", "198.51.100.2", 1)
				results <- err
			}()
		}
		waitHandoffWaiters(t, manager, 51)

		// The connection that started the request closes; the others keep it.
		closeFirst()
		if err := <-firstResult; !errors.Is(err, context.Canceled) {
			t.Fatalf("closed connection: %v", err)
		}
		// Another user is not held up by, or merged into, this request.
		go manager.AcquireContext(context.Background(), 2, "", "198.51.100.2", 1)
		if uid := <-calls; uid != 2 {
			t.Fatalf("request for user %d, want 2", uid)
		}
		manager.mu.Lock()
		for key, call := range manager.handoffCalls {
			if key.userID == 2 {
				call.cancel()
			}
		}
		manager.mu.Unlock()
		waitHandoffWaiters(t, manager, 50)

		var reply error
		if denied {
			reply = errors.New("denied")
		}
		answer <- reply
		for range 50 {
			if err := <-results; denied != errors.Is(err, ErrDeviceHandoff) || !denied && err != nil {
				t.Fatalf("denied=%v: connection result %v", denied, err)
			}
		}
		select {
		case uid := <-calls:
			t.Fatalf("denied=%v: extra panel request for user %d", denied, uid)
		default:
		}
	}
}

func TestDeviceHandoffAbandonedRequestIsCancelledAndNotReused(t *testing.T) {
	manager := NewDeviceManager(0)
	manager.ApplyDeviceBans(map[int]int64{})
	manager.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.1"}})
	started := make(chan context.Context, 1)
	finish := make(chan struct{})
	manager.SetDeviceHandoff(func(ctx context.Context, _ int, _ string, _ []string) (string, error) {
		started <- ctx
		<-finish
		return "", ctx.Err()
	})
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, err := manager.AcquireContext(ctx, 1, "", "198.51.100.2", 1)
		result <- err
	}()
	request := <-started
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("abandoned connection: %v", err)
	}
	select {
	case <-request.Done():
	case <-time.After(time.Second):
		t.Fatal("the request outlived every connection waiting for it")
	}
	// The cancelled request has not returned yet. A new connection must not join it.
	go func() {
		_, err := manager.AcquireContext(context.Background(), 1, "", "198.51.100.2", 1)
		result <- err
	}()
	<-started
	close(finish)
	if err := <-result; err != nil {
		t.Fatalf("new connection inherited the cancelled request: %v", err)
	}
}

func TestDeviceHandoffApprovalDoesNotCoverNewerIPs(t *testing.T) {
	manager := NewDeviceManager(0)
	manager.ApplyDeviceBans(map[int]int64{})
	var calls int
	var denied error
	manager.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) { calls++; return "", denied })
	connect := func(snapshot []string, wantCalls int, allowed bool) {
		t.Helper()
		manager.UpdateGlobalDevices(map[int][]string{1: snapshot})
		calls = 0
		_, err := manager.Acquire(1, "", "198.51.100.2", 1)
		if calls != wantCalls || allowed != (err == nil) || !allowed && !errors.Is(err, ErrDeviceHandoff) {
			t.Fatalf("snapshot %v: %d panel requests and error %v", snapshot, calls, err)
		}
	}
	connect([]string{"192.0.2.1"}, 1, true)
	// The IP it was approved against, and its own, do not need another request.
	connect([]string{"192.0.2.1", "198.51.100.2"}, 0, true)
	denied = errors.New("a newer device took precedence")
	connect([]string{"198.51.100.2", "203.0.113.3"}, 1, false)
	// The refusal is remembered for a moment.
	connect([]string{"198.51.100.2", "203.0.113.3"}, 0, false)
	// The earlier IP left in between. Its return makes it the newer device.
	connect([]string{"198.51.100.2"}, 0, true)
	connect([]string{"192.0.2.1", "198.51.100.2"}, 1, false)
	// A new approval covers the IPs known at that time.
	denied = nil
	waitHandoffForgotten(t, manager)
	connect([]string{"192.0.2.1", "198.51.100.2"}, 1, true)
	connect([]string{"192.0.2.1", "198.51.100.2"}, 0, true)
	if pendingBans(manager) != 0 {
		t.Fatal("a cross-node refusal started a ban")
	}
}

func TestDeviceHandoffChecksRemoteIPsThatArriveDuringTheRequest(t *testing.T) {
	manager := NewDeviceManager(0)
	manager.ApplyDeviceBans(map[int]int64{})
	manager.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.1"}})
	var calls int
	denied := errors.New("the extra slot is already occupied")
	manager.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) {
		calls++
		if calls == 1 {
			manager.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.1", "203.0.113.3"}})
			return "", nil
		}
		return "", denied
	})
	if _, err := manager.Acquire(1, "", "198.51.100.2", 1); !errors.Is(err, denied) || calls != 2 || pendingBans(manager) != 0 {
		t.Fatalf("requests=%d, pending bans=%d, error=%v", calls, pendingBans(manager), err)
	}
}

func TestDeviceHandoffRequestsAreSharedOnlyForTheSameQuestion(t *testing.T) {
	manager := NewDeviceManager(0)
	manager.ApplyDeviceBans(map[int]int64{})
	lease := mustAcquire(t, manager, 1, "192.0.2.9", 2)
	manager.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.1", "192.0.2.9"}})
	type question struct{ ip, local string }
	asked := make(chan question, 10)
	release := make(chan struct{})
	manager.SetDeviceHandoff(func(_ context.Context, _ int, ip string, local []string) (string, error) {
		asked <- question{ip, fmt.Sprint(local)}
		<-release
		return "", nil
	})
	var done sync.WaitGroup
	for _, ask := range []func() error{
		func() error { _, err := manager.Acquire(1, "", "198.51.100.2", 2); return err },
		// A rebind replaces the lease's IP, so the panel counts other local IPs.
		func() error { return lease.Rebind("", "198.51.100.2", 1) },
		func() error { _, err := manager.Acquire(1, "", "203.0.113.3", 2); return err },
	} {
		done.Add(1)
		go func() { defer done.Done(); _ = ask() }()
	}
	got := map[question]bool{}
	for range 3 {
		select {
		case q := <-asked:
			got[q] = true
		case <-time.After(2 * time.Second):
			t.Fatalf("different questions shared an answer: %v", got)
		}
	}
	close(release)
	done.Wait()
	if len(got) != 3 {
		t.Fatalf("requests = %v", got)
	}
}

func TestDeviceHandoffApprovalEndsWithItsConnectionsAndCoversLocalIPs(t *testing.T) {
	manager := NewDeviceManager(0)
	manager.ApplyDeviceBans(map[int]int64{})
	var calls int
	manager.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) { calls++; return "", nil })
	manager.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.1", "192.0.2.5"}})
	first := mustAcquire(t, manager, 1, "198.51.100.2", 2)
	other := mustAcquire(t, manager, 1, "192.0.2.9", 2)
	if calls != 2 {
		t.Fatalf("%d panel requests, want 2", calls)
	}
	// The snapshot now lists this node's own IPs. They are already admitted.
	manager.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.1", "192.0.2.5", "192.0.2.9", "198.51.100.2"}})
	again := mustAcquire(t, manager, 1, "192.0.2.9", 2)
	if calls != 2 {
		t.Fatal("the node's own IPs repeated the review")
	}
	other.Release()
	again.Release()
	manager.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.1", "192.0.2.5"}})
	mustAcquire(t, manager, 1, "192.0.2.9", 2).Release()
	if calls != 3 {
		t.Fatal("an approval outlived its connections")
	}
	first.Release()
}

func TestDeviceHandoffApprovesBothAddressesOfADevice(t *testing.T) {
	manager := NewDeviceManager(0)
	manager.ApplyDeviceBans(map[int]int64{})
	var asked []string
	manager.SetDeviceHandoff(func(_ context.Context, _ int, ip string, _ []string) (string, error) {
		asked = append(asked, ip)
		return "", nil
	})
	snapshot := []string{"192.0.2.1", "198.51.100.2", "2001:db8::2"}
	manager.UpdateGlobalDevices(map[int][]string{1: snapshot})
	v4 := mustAcquire(t, manager, 1, "198.51.100.2", 1)
	v6 := mustAcquire(t, manager, 1, "2001:db8::2", 1)
	// Alternating between them does not ask again.
	for range 3 {
		defer mustAcquire(t, manager, 1, "198.51.100.2", 1).Release()
		mustAcquire(t, manager, 1, "2001:db8::2", 1).Release()
	}
	if len(asked) != 2 {
		t.Fatalf("panel requests = %v, want one per address", asked)
	}
	// A rebind to the same IP keeps the approval; closing the IP or rebinding
	// away from it ends it.
	if err := v6.Rebind("", "2001:db8::2", 1); err != nil {
		t.Fatal(err)
	}
	second := mustAcquire(t, manager, 1, "2001:db8::2", 1)
	if len(asked) != 2 {
		t.Fatalf("rebinding an address to itself lost its approval: %v", asked)
	}
	second.Release()
	if err := v6.Rebind("", "198.51.100.2", 1); err != nil {
		t.Fatal(err)
	}
	v6 = mustAcquire(t, manager, 1, "2001:db8::2", 1)
	if len(asked) != 3 {
		t.Fatalf("an approval survived rebinding away: %v", asked)
	}
	v6.Release()
	manager.mu.Lock()
	approved := len(manager.users[1].approved)
	manager.mu.Unlock()
	if approved != 1 {
		t.Fatalf("%d approvals remain, want only the open address", approved)
	}
	v4.Release()
}

func TestDeviceHandoffAnsweredRequestIsNotJoined(t *testing.T) {
	manager := NewDeviceManager(0)
	manager.ApplyDeviceBans(map[int]int64{})
	manager.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.1"}})
	var calls int
	manager.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) { calls++; return "", nil })
	// A connection that has not yet picked up its answer.
	manager.mu.Lock()
	user := &deviceUser{ips: make(map[string]localDeviceIP), conns: make(map[string]*DeviceLease)}
	user.setReplacementLimit(1)
	manager.users[1] = user
	call := manager.joinHandoffLocked(context.Background(), user, 1, "198.51.100.2", deviceAdmission{deviceCount: 2}, 1)
	manager.mu.Unlock()
	<-call.done
	mustAcquire(t, manager, 1, "198.51.100.2", 1).Release()
	if calls != 2 {
		t.Fatalf("%d panel requests, want a new one after the answer", calls)
	}
}

func TestObserveUserKeepsUplinkWhileTheIPIsOpen(t *testing.T) {
	manager := NewDeviceManager(0)
	manager.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) { return "", nil })
	idle := func() map[string]time.Duration {
		_, idle, _, _ := manager.ObserveUser(1, nil)
		return idle
	}
	first := mustAcquire(t, manager, 1, "192.0.2.1", 2)
	second := mustAcquire(t, manager, 1, "192.0.2.1", 2)
	if got := idle(); len(got) != 0 {
		t.Fatalf("an IP without uplink was reported: %v", got)
	}
	second.MarkActivity()
	time.Sleep(20 * time.Millisecond)
	first.MarkActivity()
	if got := idle()["192.0.2.1"]; got >= 20*time.Millisecond {
		t.Fatalf("idle = %v, want the latest uplink of the IP", got)
	}
	// The connection that sent last closes. Others still hold the IP open.
	before := idle()["192.0.2.1"]
	third := mustAcquire(t, manager, 1, "192.0.2.1", 2)
	first.Release()
	if got := idle()["192.0.2.1"]; got < before || got >= 20*time.Millisecond {
		t.Fatalf("idle = %v after the connection closed, was %v", got, before)
	}
	// One that sent earlier does not replace it.
	second.Release()
	if got := idle()["192.0.2.1"]; got >= 20*time.Millisecond {
		t.Fatalf("idle = %v, an older uplink replaced the latest", got)
	}

	// A rebind leaves the uplink with the IP that sent it.
	fourth := mustAcquire(t, manager, 1, "192.0.2.1", 2)
	fourth.MarkActivity()
	if err := fourth.Rebind("", "198.51.100.2", 2); err != nil {
		t.Fatal(err)
	}
	if got := idle(); len(got) != 1 || got["192.0.2.1"] >= 20*time.Millisecond {
		t.Fatalf("idle after a rebind = %v", got)
	}
	// Rebinding to the same IP changes nothing.
	fourth.MarkActivity()
	if err := fourth.Rebind("", "198.51.100.2", 2); err != nil {
		t.Fatal(err)
	}
	if got := idle(); len(got) != 2 {
		t.Fatalf("idle after a rebind to the same IP = %v", got)
	}

	// Closing an IP forgets it, also when it opens again.
	third.Release()
	mustAcquire(t, manager, 1, "192.0.2.1", 2)
	if _, known := idle()["192.0.2.1"]; known {
		t.Fatal("uplink from before the IP closed was kept")
	}
}

func TestRebindSwitchesTCPSourceWithTheLease(t *testing.T) {
	oldIP, newIP := "192.0.2.1", "192.0.2.2"
	oldSource := TCPSource{Port: 443, Client: netip.MustParseAddrPort(oldIP + ":1000")}
	for name, test := range map[string]struct {
		ip     string
		source TCPSource
		refuse bool
	}{
		"same IP":        {oldIP, TCPSource{Port: 443, Client: netip.MustParseAddrPort(oldIP + ":2000")}, false},
		"new IP":         {newIP, TCPSource{Port: 8443, Client: netip.MustParseAddrPort(newIP + ":2000")}, false},
		"unknown source": {newIP, TCPSource{}, false},
		"panel refuses":  {newIP, TCPSource{Port: 443, Client: netip.MustParseAddrPort(newIP + ":2000")}, true},
	} {
		t.Run(name, func(t *testing.T) {
			manager := NewDeviceManager(0)
			lease := mustAcquire(t, manager, 1, oldIP, 1)
			lease.SetSource(oldSource)
			if test.refuse {
				manager.UpdateGlobalDevices(map[int][]string{1: {oldIP}})
				manager.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) {
					return "", errors.New("panel refused")
				})
			}
			err := lease.RebindContext(context.Background(), "", test.ip, 1, test.source)
			if test.refuse && !errors.Is(err, ErrDeviceHandoff) || !test.refuse && err != nil {
				t.Fatalf("rebind returned %v", err)
			}
			newPeers := TCPPeers{oldSource: {Silent: time.Hour, Unanswered: 5}}
			if test.source.Client.IsValid() {
				newPeers[test.source] = TCPPeer{}
			}
			manager.UpdatePeers(newPeers)
			ips, _, live, _ := manager.ObserveUser(1, newPeers)
			switch {
			case test.refuse:
				if len(ips) != 0 {
					t.Fatalf("refused flow no longer followed its old carrier: %v", ips)
				}
			case !slices.Equal(ips, []string{test.ip}):
				t.Fatalf("closing the old carrier closed the rebound flow: %v", ips)
			case test.source.Client.IsValid() != slices.Equal(live, ips):
				t.Fatalf("rebound flow used the wrong carrier: ips %v, live %v", ips, live)
			}
		})
	}
}

func TestObserveUserTellsConnectedClientsFromClientsThatAreGone(t *testing.T) {
	manager := NewDeviceManager(0)
	at := func(client string) TCPSource { return TCPSource{Port: 443, Client: netip.MustParseAddrPort(client)} }
	open := func(ip, source string) (*DeviceLease, chan struct{}) {
		lease := mustAcquire(t, manager, 1, ip, 5)
		if source != "" {
			lease.SetSource(at(source))
		}
		closed := make(chan struct{})
		lease.Bind(func() { close(closed) })
		return lease, closed
	}
	isClosed := func(closed chan struct{}) bool {
		select {
		case <-closed:
			return true
		case <-time.After(50 * time.Millisecond):
			return false
		}
	}
	silent := func(d time.Duration, unanswered int) TCPPeer { return TCPPeer{Silent: d, Unanswered: unanswered} }
	_, unknown := open("192.0.2.1", "")
	_, elsewhere := open("192.0.2.2", "192.0.2.2:1000")
	_, quiet := open("192.0.2.3", "[::ffff:192.0.2.3]:1000")
	open("192.0.2.5", "192.0.2.5:1000")
	aware, closed := open("192.0.2.5", "192.0.2.5:1001")
	aware.SetSource(TCPSource{Port: 443, Client: netip.MustParseAddrPort("192.0.2.5:1001"), ProxyHeaders: true})
	_, unprobed := open("192.0.2.4", "192.0.2.4:1000")
	_, oneMissed := open("192.0.2.4", "192.0.2.4:1001")
	peers := TCPPeers{
		at("192.0.2.2:2000"): silent(0, 0),
		// The same client end on another port of the node is another connection.
		{Port: 8443, Client: netip.MustParseAddrPort("192.0.2.2:1000")}: silent(time.Hour, 5),
		at("192.0.2.3:1000"): silent(PeerStale, 5),
		at("192.0.2.5:1000"): silent(0, 0),
		at("192.0.2.5:1001"): silent(0, 0),
		at("192.0.2.4:1000"): silent(PeerStale+time.Millisecond, 0),
		at("192.0.2.4:1001"): silent(time.Hour, 1),
	}
	manager.UpdatePeers(nil)
	manager.UpdatePeers(peers)
	ips, _, live, proxyLive := manager.ObserveUser(1, peers)
	slices.Sort(live)
	answered := []string{"192.0.2.3", "192.0.2.5"}
	if len(ips) != 5 || !slices.Equal(live, answered) {
		t.Fatalf("open %v, live %v; want only the clients that answered", ips, live)
	}
	if !slices.Equal(proxyLive, []string{"192.0.2.5"}) {
		t.Fatalf("which clients used a PROXY listener: %v", proxyLive)
	}
	peers[at("192.0.2.5:1001")] = silent(time.Hour, 5)
	manager.UpdatePeers(peers)
	_, _, live, proxyLive = manager.ObserveUser(1, peers)
	if !isClosed(closed) || !slices.Contains(live, "192.0.2.5") || len(proxyLive) != 0 {
		t.Fatalf("after PROXY carrier died: live %v, proxy live %v", live, proxyLive)
	}
	for _, closed := range []chan struct{}{unknown, elsewhere, quiet, unprobed, oneMissed} {
		if isClosed(closed) {
			t.Fatal("closed a connection whose client may be connected")
		}
	}

	// Two connections to different addresses of the node: the session can belong
	// to the one that is alive as well as to the dead one.
	for _, state := range []TCPPeer{silent(0, 0), silent(time.Hour, 5)} {
		state.Ambiguous = true
		peers[at("192.0.2.4:1001")] = state
		manager.UpdatePeers(peers)
		if _, _, live, _ := manager.ObserveUser(1, peers); slices.Contains(live, "192.0.2.4") || isClosed(oneMissed) {
			t.Fatalf("%+v was judged: live %v", state, live)
		}
	}

	// A client that stopped answering is gone, and its IP with it unless
	// another of its connections still holds it open.
	peers[at("192.0.2.4:1001")] = silent(PeerGone+time.Millisecond, 2)
	manager.UpdatePeers(peers)
	ips, _, _, _ = manager.ObserveUser(1, peers)
	if !isClosed(oneMissed) || isClosed(unprobed) || !slices.Contains(ips, "192.0.2.4") {
		t.Fatalf("open %v after one of two connections died", ips)
	}
	peers[at("192.0.2.4:1000")] = silent(time.Hour, 2)
	manager.UpdatePeers(peers)
	ips, _, live, _ = manager.ObserveUser(1, peers)
	slices.Sort(live)
	if !isClosed(unprobed) || slices.Contains(ips, "192.0.2.4") || !slices.Equal(live, answered) {
		t.Fatalf("open %v, live %v after the client died", ips, live)
	}
	if _, _, live, _ := manager.ObserveUser(1, nil); len(live) != 0 {
		t.Fatalf("live %v without any knowledge of the clients", live)
	}
	if ips, _, live, _ := manager.ObserveUser(2, peers); len(ips) != 0 || len(live) != 0 {
		t.Fatalf("unknown user: %v %v", ips, live)
	}
}

func TestExpectDeviceBansKeepsQueuedViolations(t *testing.T) {
	manager := NewDeviceManager(0)
	manager.ExpectDeviceBans()
	spendReplacements(t, manager, 1)
	mustAcquire(t, manager, 1, "192.0.2.1", 1)
	if _, err := manager.Acquire(1, "", "192.0.2.2", 1); !errors.Is(err, ErrDeviceLimit) {
		t.Fatal(err)
	}
	manager.ExpectDeviceBans()
	manager.ApplyDeviceBans(map[int]int64{})
	if pendingBans(manager) != 1 {
		t.Fatalf("pending = %d", pendingBans(manager))
	}
}

func TestDeviceBansUnsupportedIsIgnoredOnceThePanelSentBans(t *testing.T) {
	manager := NewDeviceManager(time.Second)
	manager.ApplyDeviceBans(map[int]int64{})
	spendReplacements(t, manager, 1)
	mustAcquire(t, manager, 1, "192.0.2.1", 1)
	manager.Acquire(1, "", "192.0.2.2", 1)
	manager.DeviceBansUnsupported()
	if pendingBans(manager) != 1 || time.Until(manager.users[1].banUntil) < time.Minute {
		t.Fatalf("pending %d, until %v", pendingBans(manager), manager.users[1].banUntil)
	}
	// A longer cooldown of its own does not lengthen a ban that has begun.
	manager = NewDeviceManager(time.Hour)
	manager.ExpectDeviceBans()
	spendReplacements(t, manager, 1)
	mustAcquire(t, manager, 1, "192.0.2.1", 1)
	manager.Acquire(1, "", "192.0.2.2", 1)
	until := manager.users[1].banUntil
	manager.DeviceBansUnsupported()
	if !manager.users[1].banUntil.Equal(until) {
		t.Fatalf("until %v, was %v", manager.users[1].banUntil, until)
	}
}

func TestSourcePortsAreThoseOfOpenLeases(t *testing.T) {
	manager := NewDeviceManager(0)
	source := func(port uint16, client string) TCPSource {
		return TCPSource{Port: port, Client: netip.MustParseAddrPort(client)}
	}
	old := mustAcquire(t, manager, 1, "192.0.2.1", 5)
	old.SetSource(source(8443, "192.0.2.1:1000"))
	for user, ip := range map[int]string{1: "192.0.2.1", 2: "192.0.2.2"} {
		mustAcquire(t, manager, user, ip, 5).SetSource(source(443, ip+":1000"))
	}
	mustAcquire(t, manager, 1, "192.0.2.1", 5)
	mustAcquire(t, manager, 1, "192.0.2.1", 5).SetSource(source(0, "192.0.2.1:1000"))
	mustAcquire(t, manager, 1, "192.0.2.1", 5).SetSource(TCPSource{Port: 9443})
	if got := manager.SourcePorts(); !slices.Equal(got, []uint16{443, 8443}) {
		t.Fatalf("source ports = %v", got)
	}
	old.Release()
	if got := manager.SourcePorts(); !slices.Equal(got, []uint16{443}) {
		t.Fatalf("source ports after the old port drained = %v", got)
	}
}

func TestDeviceHandoffRequestsOfOneUserAreLimited(t *testing.T) {
	for _, limit := range []int{1, 5} {
		for _, outcome := range []string{"refused", "cancelled", "approved"} {
			manager := NewDeviceManager(0)
			manager.ApplyDeviceBans(map[int]int64{})
			conflict := []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"}
			manager.UpdateGlobalDevices(map[int][]string{1: conflict, 2: conflict})
			calls := make(chan int, 1000)
			answer := make(chan error)
			manager.SetDeviceHandoff(func(ctx context.Context, uid int, _ string, _ []string) (string, error) {
				calls <- uid
				select {
				case err := <-answer:
					return "", err
				case <-ctx.Done():
					return "", ctx.Err()
				}
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			results := make(chan error, 1000)
			connect := func(uid int, ip string) {
				_, err := manager.AcquireContext(ctx, uid, "", ip, limit)
				results <- err
			}
			most := maxHandoffCalls + limit
			for i := range most {
				go connect(1, fmt.Sprintf("10.0.%d.%d", i/250, i%250))
			}
			for range most {
				<-calls
			}
			// The rest is refused at once, without a request or a ban.
			for i := range 4 * most {
				connect(1, fmt.Sprintf("10.1.%d.%d", i/250, i%250))
				if err := <-results; !errors.Is(err, ErrDeviceHandoff) {
					t.Fatalf("limit %d: connection beyond the cap: %v", limit, err)
				}
			}
			if len(calls) != 0 || pendingBans(manager) != 0 {
				t.Fatalf("limit %d: %d requests beyond the cap, %d bans", limit, len(calls), pendingBans(manager))
			}
			// Connections like one under way wait with it, and others' are not affected.
			go connect(1, "10.0.0.0")
			waitHandoffWaiters(t, manager, most+1)
			go connect(2, "10.0.0.0")
			if uid := <-calls; uid != 2 {
				t.Fatalf("request for user %d, want 2", uid)
			}
			if outcome == "approved" {
				// An empty snapshot confirms the remote conflict ended.
				// A WebSocket disconnect alone would still require checking
				// changed scopes against a REST reply.
				manager.UpdateGlobalDevices(nil)
			}
			for range most + 2 {
				switch outcome {
				case "refused":
					select {
					case answer <- errors.New("denied"):
					case <-time.After(100 * time.Millisecond): // shared
					}
				case "approved":
					select {
					case answer <- nil:
					case <-time.After(100 * time.Millisecond):
					}
				}
			}
			if outcome == "cancelled" {
				cancel()
			}
			for range most + 2 {
				<-results
			}
			ctx = context.Background()
			go connect(1, "10.2.0.1")
			if outcome == "approved" {
				// Nothing is left of requests that were approved. The IPs beyond
				// the limit, as many as the cap allows in addition to it, replaced
				// others, which is a ban if those are too many for the limit.
				banned := maxHandoffCalls > replacementsPerDevice*limit
				if err := <-results; errors.Is(err, ErrDeviceLimit) != banned || (!banned && err != nil) {
					t.Fatalf("limit %d after approval: %v", limit, err)
				}
				manager.mu.Lock()
				places, shared := len(manager.handoffPlaces), len(manager.handoffCalls)
				manager.mu.Unlock()
				if places != 0 || shared != 0 {
					t.Fatalf("limit %d: %d places and %d requests left", limit, places, shared)
				}
				continue
			}
			if err := <-results; !errors.Is(err, ErrDeviceHandoff) || len(calls) != 0 {
				t.Fatalf("limit %d: a %s request gave up its place at once: %v", limit, outcome, err)
			}
			waitHandoffForgotten(t, manager)
			go connect(1, "10.2.0.1")
			<-calls
			answer <- errors.New("denied")
			<-results
			waitHandoffForgotten(t, manager)
		}
	}
}

func TestDeviceHandoffRefusalIsNotReusedOnceThePanelListsOtherIPs(t *testing.T) {
	manager := NewDeviceManager(0)
	manager.ApplyDeviceBans(map[int]int64{})
	calls := 0
	manager.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) { calls++; return "", errors.New("denied") })
	for want, snapshot := range [][]string{{"192.0.2.1"}, {"192.0.2.1", "192.0.2.2"}, {"192.0.2.2"}} {
		manager.UpdateGlobalDevices(map[int][]string{1: snapshot})
		for range 3 {
			if _, err := manager.Acquire(1, "", "198.51.100.2", 1); !errors.Is(err, ErrDeviceHandoff) {
				t.Fatal(err)
			}
		}
		if calls != want+1 {
			t.Fatalf("snapshot %v: %d requests, want %d", snapshot, calls, want+1)
		}
	}
	waitHandoffForgotten(t, manager)
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if len(manager.handoffPlaces) != 0 {
		t.Fatalf("places left: %v", manager.handoffPlaces)
	}
}

func TestDeviceHandoffRebindBeyondTheRequestLimitIsRefused(t *testing.T) {
	manager := NewDeviceManager(0)
	manager.ApplyDeviceBans(map[int]int64{})
	manager.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) { return "", errors.New("denied") })
	lease := mustAcquire(t, manager, 1, "192.0.2.1", 1)
	manager.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.1", "198.51.100.2"}})
	for i := range 2 * (maxHandoffCalls + 1) {
		if err := lease.Rebind("", fmt.Sprintf("10.0.0.%d", i), 1); !errors.Is(err, ErrDeviceHandoff) {
			t.Fatalf("rebind %d: %v", i, err)
		}
	}
	if ips, _, _, _ := manager.ObserveUser(1, nil); !slices.Equal(ips, []string{"192.0.2.1"}) {
		t.Fatalf("the lease moved to %v", ips)
	}
}

func TestDeviceHandoffRequestUnderWayIsSharedAfterThePanelListsOtherIPs(t *testing.T) {
	manager := NewDeviceManager(0)
	manager.ApplyDeviceBans(map[int]int64{})
	manager.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.1"}})
	calls, answer := make(chan int, 10), make(chan error)
	manager.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) {
		calls <- 1
		return "", <-answer
	})
	results := make(chan error, 2)
	connect := func() {
		_, err := manager.Acquire(1, "", "198.51.100.2", 1)
		results <- err
	}
	go connect()
	<-calls
	manager.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.1", "192.0.2.2"}})
	go connect()
	waitHandoffWaiters(t, manager, 2)
	answer <- errors.New("denied")
	<-results
	<-results
	if len(calls) != 0 {
		t.Fatal("the request under way was not shared")
	}
}

func TestDeviceHandoffForgettingARefusalKeepsALaterRequest(t *testing.T) {
	manager := NewDeviceManager(0)
	manager.ApplyDeviceBans(map[int]int64{})
	manager.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.1"}})
	calls, answer := make(chan int, 10), make(chan error)
	manager.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) {
		calls <- 1
		return "", <-answer
	})
	results := make(chan error, 3)
	connect := func() {
		_, err := manager.Acquire(1, "", "198.51.100.2", 1)
		results <- err
	}
	go connect()
	<-calls
	answer <- errors.New("denied")
	<-results
	manager.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.2"}})
	go connect()
	<-calls
	deadline := time.Now().Add(handoffRefusalTime + 2*time.Second)
	for places := 2; places != 1 && time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		manager.mu.Lock()
		places = manager.handoffPlaces[1]
		manager.mu.Unlock()
	}
	go connect()
	waitHandoffWaiters(t, manager, 2)
	answer <- nil
	if err := errors.Join(<-results, <-results); err != nil || len(calls) != 0 {
		t.Fatalf("the later request was not shared: %v, %d more", err, len(calls))
	}
}

func TestDeviceHandoffRebindOnTheSameIPGoesOnWithoutARequest(t *testing.T) {
	for _, handoff := range []bool{true, false} {
		manager := NewDeviceManager(0)
		manager.ApplyDeviceBans(map[int]int64{})
		calls := 0
		if handoff {
			manager.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) { calls++; return "", errors.New("denied") })
		}
		lease := mustAcquire(t, manager, 1, "192.0.2.1", 1)
		manager.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.1", "198.51.100.2"}})
		err := lease.Rebind("", "192.0.2.1", 1)
		if !handoff {
			// Without a panel to ask, the node decides by its own rule.
			if !errors.Is(err, ErrDeviceLimit) || pendingBans(manager) != 1 {
				t.Fatalf("without handoff: %v, %d bans", err, pendingBans(manager))
			}
			continue
		}
		if err != nil || calls != 0 {
			t.Fatalf("same IP: %v after %d requests", err, calls)
		}
		if err := lease.Rebind("", "203.0.113.3", 1); !errors.Is(err, ErrDeviceHandoff) || calls != 1 {
			t.Fatalf("other IP: %v after %d requests", err, calls)
		}
		manager.ApplyDeviceBans(map[int]int64{1: time.Now().Add(time.Minute).UnixMilli()})
		if err := lease.Rebind("", "192.0.2.1", 1); err == nil {
			t.Fatal("a banned user's session was rebound")
		}
	}
}

// waitHandoffForgotten waits until no request and no refusal is left.
func waitHandoffForgotten(t *testing.T, manager *DeviceManager) {
	t.Helper()
	deadline := time.Now().Add(handoffRefusalTime + 2*time.Second)
	for {
		manager.mu.Lock()
		left := len(manager.handoffPlaces)
		manager.mu.Unlock()
		if left == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("requests of %d users are left", left)
		}
		time.Sleep(time.Millisecond)
	}
}

func waitHandoffWaiters(t *testing.T, manager *DeviceManager, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		manager.mu.Lock()
		waiters := 0
		for _, call := range manager.handoffCalls {
			waiters += call.waiters
		}
		manager.mu.Unlock()
		if waiters == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d connections are waiting, want %d", waiters, want)
		}
		time.Sleep(time.Millisecond)
	}
}

func pendingBans(m *DeviceManager) int {
	pending, _ := m.PendingDeviceBans()
	return len(pending)
}

func TestDeviceBanLastsAsLongAsThePanelSets(t *testing.T) {
	breach := func(m *DeviceManager, uid int) {
		t.Helper()
		spendReplacements(t, m, uid)
		mustAcquire(t, m, uid, "192.0.2.1", 1)
		if _, err := m.Acquire(uid, "", "198.51.100.2", 1); !errors.Is(err, ErrDeviceLimit) {
			t.Fatalf("over-limit connection: %v", err)
		}
	}
	for _, test := range []struct{ set, want time.Duration }{
		{0, 5 * time.Minute}, {-time.Minute, 5 * time.Minute}, {time.Minute, time.Minute}, {24 * time.Hour, 24 * time.Hour},
	} {
		m, now := testDeviceManager()
		m.SetCooldown(10 * time.Second) // only for nodes without a panel
		m.SetBanDuration(2 * time.Hour)
		m.SetBanDuration(test.set)
		m.ApplyDeviceBans(map[int]int64{})
		breach(m, 1)
		pending, duration := m.PendingDeviceBans()
		if duration != test.want || pending[1] != now.Add(test.want).UnixMilli() {
			t.Fatalf("set %v: reported %v for %v", test.set, pending, duration)
		}
		start := *now
		*now = start.Add(test.want - time.Millisecond)
		if _, err := m.Acquire(1, "", "192.0.2.1", 1); !errors.Is(err, ErrDeviceLimit) {
			t.Fatalf("set %v: ban ended early: %v", test.set, err)
		}
		*now = start.Add(test.want)
		mustAcquire(t, m, 1, "192.0.2.1", 1)
	}

	m, _ := testDeviceManager()
	m.SetBanDuration(time.Hour)
	m.SetCooldown(time.Minute)
	if breach(m, 1); m.users[1].banUntil.Sub(m.now()) != time.Minute {
		t.Fatal("the panel's duration replaced the cooldown of a node without panel bans")
	}
}

func TestDeviceBanDurationChangeMovesOnlyBansThePanelHasNotAnswered(t *testing.T) {
	m, now := testDeviceManager()
	start := *now
	answered := start.Add(3 * time.Minute)
	m.ApplyDeviceBans(map[int]int64{1: answered.UnixMilli()})
	spendReplacements(t, m, 2)
	mustAcquire(t, m, 2, "192.0.2.1", 1)
	if _, err := m.Acquire(2, "", "198.51.100.2", 1); !errors.Is(err, ErrDeviceLimit) {
		t.Fatal(err)
	}
	for _, d := range []time.Duration{30 * time.Minute, time.Minute, 0} {
		m.SetBanDuration(d)
		want := d
		if d == 0 {
			want = 5 * time.Minute
		}
		pending, duration := m.PendingDeviceBans()
		if len(pending) != 1 || pending[2] != start.Add(want).UnixMilli() || duration != want {
			t.Fatalf("%v: pending %v for %v", d, pending, duration)
		}
		if !m.users[2].banUntil.Equal(start.Add(want)) || !m.users[1].banUntil.Equal(answered) {
			t.Fatalf("%v: banned until %v and %v", d, m.users[1].banUntil, m.users[2].banUntil)
		}
	}
}

func TestDeviceBanThePanelRefusedEndsByItsSetting(t *testing.T) {
	const minute = time.Minute
	for _, test := range []struct{ old, set, late, want time.Duration }{
		{24 * time.Hour, minute, 2 * minute, 2 * minute}, // over as soon as the panel answers
		{24 * time.Hour, 3 * minute, 2 * minute, 3 * minute},
		{24 * time.Hour, 24 * time.Hour, 0, 5 * minute},
		{24 * time.Hour, 0, 0, 5 * minute},
		{5 * minute, 24 * time.Hour, 0, 5 * minute}, // never longer than it was
		{minute, 24 * time.Hour, 0, minute},
		{minute, minute, 0, minute},
	} {
		m, now := testDeviceManager()
		start := *now
		m.ApplyDeviceBans(map[int]int64{2: start.Add(time.Hour).UnixMilli()})
		m.SetBanDuration(test.old)
		spendReplacements(t, m, 1)
		mustAcquire(t, m, 1, "192.0.2.1", 1)
		m.Acquire(1, "", "198.51.100.2", 1)
		*now = start.Add(test.late)
		reports, sent := m.PendingDeviceBans()
		m.ApplyDeviceBans(map[int]int64{}) // not among the active bans
		m.AcknowledgeDeviceBans(reports, sent, test.set)
		m.SetBanDuration(test.set)
		if pendingBans(m) != 0 {
			t.Fatalf("%+v: the report is still pending", test)
		}
		*now = start.Add(test.want - time.Millisecond)
		if _, err := m.Acquire(1, "", "192.0.2.1", 1); test.want > test.late && !errors.Is(err, ErrDeviceLimit) {
			t.Fatalf("%+v: refused ban ended early: %v", test, err)
		}
		*now = start.Add(test.want)
		mustAcquire(t, m, 1, "192.0.2.1", 1)
		if !m.users[2].banUntil.Equal(start.Add(time.Hour)) {
			t.Fatalf("%+v: changed the panel's ban of another user", test)
		}
	}
}

func TestDeviceBanThatThePanelAnsweredIsNotShortened(t *testing.T) {
	m, now := testDeviceManager()
	m.ApplyDeviceBans(map[int]int64{})
	m.SetBanDuration(24 * time.Hour)
	spendReplacements(t, m, 1)
	mustAcquire(t, m, 1, "192.0.2.1", 1)
	m.Acquire(1, "", "198.51.100.2", 1)
	reports, sent := m.PendingDeviceBans()
	until := now.Add(24 * time.Hour)
	m.ApplyDeviceBans(map[int]int64{1: until.UnixMilli()})
	m.AcknowledgeDeviceBans(reports, sent, time.Minute)
	if !m.users[1].banUntil.Equal(until) {
		t.Fatalf("banned until %v, want %v", m.users[1].banUntil, until)
	}

	// A violation after the report was sent is a new one, still to be reported.
	m, now = testDeviceManager()
	m.ApplyDeviceBans(map[int]int64{})
	spendReplacements(t, m, 1)
	mustAcquire(t, m, 1, "192.0.2.1", 1)
	m.Acquire(1, "", "198.51.100.2", 1)
	reports, sent = m.PendingDeviceBans()
	*now = now.Add(6 * time.Minute)
	spendReplacements(t, m, 1)
	mustAcquire(t, m, 1, "192.0.2.1", 1)
	m.Acquire(1, "", "198.51.100.2", 1)
	m.AcknowledgeDeviceBans(reports, sent, time.Minute)
	if pendingBans(m) != 1 || !m.users[1].banUntil.Equal(now.Add(5*time.Minute)) {
		t.Fatalf("acknowledged a newer violation: pending %d, until %v", pendingBans(m), m.users[1].banUntil)
	}
}

func TestDeviceBanIsReportedAfterItEndedLocally(t *testing.T) {
	for _, duration := range []time.Duration{time.Minute, 5 * time.Minute, 24 * time.Hour} {
		m, now := testDeviceManager()
		start := *now
		m.ApplyDeviceBans(map[int]int64{})
		m.SetBanDuration(duration)
		spendReplacements(t, m, 1)
		mustAcquire(t, m, 1, "192.0.2.1", 1)
		m.Acquire(1, "", "198.51.100.2", 1)
		*now = start.Add(24*time.Hour - time.Millisecond)
		pending, sent := m.PendingDeviceBans()
		if len(pending) != 1 || pending[1] != start.Add(duration).UnixMilli() || sent != duration {
			t.Fatalf("%v: pending %v for %v", duration, pending, sent)
		}
		*now = start.Add(24 * time.Hour)
		if pendingBans(m) != 0 {
			t.Fatalf("%v: a violation too old for any ban is still reported", duration)
		}
	}
}

func TestAnAwayClientKeepsItsConnectionButNotItsPlace(t *testing.T) {
	const a, b, other = "192.0.2.1", "198.51.100.2", "203.0.113.3"
	source := func(ip string) TCPSource {
		return TCPSource{Port: 443, Client: netip.AddrPortFrom(netip.MustParseAddr(ip), 1000)}
	}
	here, away, gone := TCPPeer{}, TCPPeer{Silent: PeerStale + time.Millisecond, Unanswered: 2}, TCPPeer{Silent: PeerGone + time.Millisecond, Unanswered: 9}
	for name, test := range map[string]struct {
		limit   int
		leave   TCPPeer                          // how the client's connection looks first
		between func(*testing.T, *DeviceManager) // what happens then
		back    map[TCPSource]TCPPeer            // how it looks afterwards
		ips     []string
		closed  bool
	}{
		"returns":                 {1, away, nil, TCPPeers{source(a): here}, []string{a}, false},
		"still away":              {1, away, nil, TCPPeers{source(a): away}, nil, false},
		"silent but not long":     {1, TCPPeer{Silent: PeerStale, Unanswered: 9}, nil, TCPPeers{source(a): {Silent: PeerStale, Unanswered: 9}}, []string{a}, false},
		"one probe missed":        {1, TCPPeer{Silent: time.Hour, Unanswered: 1}, nil, TCPPeers{source(a): {Silent: time.Hour, Unanswered: 1}}, []string{a}, false},
		"stays away to the limit": {1, away, nil, TCPPeers{source(a): {Silent: PeerGone, Unanswered: 9}}, nil, false},
		"stays away longer":       {1, away, nil, TCPPeers{source(a): gone}, nil, true},
		"gone at once":            {1, gone, nil, TCPPeers{source(a): gone}, nil, true},
		"not listed":              {1, away, nil, TCPPeers{source(other): here}, []string{a}, false},
		"nothing listed":          {1, away, nil, TCPPeers{}, []string{a}, false},
		"no knowledge":            {1, away, nil, nil, nil, false},
		"place taken, ending":     {1, away, func(t *testing.T, m *DeviceManager) { mustAcquire(t, m, 1, b, 1) }, TCPPeers{}, []string{b}, true},
		"unlimited":               {0, away, func(t *testing.T, m *DeviceManager) { mustAcquire(t, m, 1, b, 0) }, TCPPeers{source(a): here}, []string{a, b}, false},
		"ambiguous":               {1, away, nil, TCPPeers{source(a): {Silent: time.Hour, Unanswered: 9, Ambiguous: true}}, []string{a}, false},
		"returned and silent":     {1, away, nil, TCPPeers{source(a): {Silent: time.Minute, Unanswered: 1}}, []string{a}, false},
		"place taken, ambiguous":  {1, away, func(t *testing.T, m *DeviceManager) { mustAcquire(t, m, 1, b, 1) }, TCPPeers{source(a): {Ambiguous: true}}, []string{b}, true},
		"place taken here":        {1, away, func(t *testing.T, m *DeviceManager) { mustAcquire(t, m, 1, b, 1) }, TCPPeers{source(a): here}, []string{b}, true},
		"place taken elsewhere":   {1, away, func(t *testing.T, m *DeviceManager) { m.UpdateGlobalDevices(map[int][]string{1: {b}}) }, TCPPeers{source(a): here}, nil, true},
		"place taken and left":    {1, away, func(t *testing.T, m *DeviceManager) { mustAcquire(t, m, 1, b, 1).Release() }, TCPPeers{source(a): here}, []string{a}, false},
		"another place left":      {2, away, func(t *testing.T, m *DeviceManager) { mustAcquire(t, m, 1, b, 2) }, TCPPeers{source(a): here}, []string{a, b}, false},
		"other family":            {1, away, func(t *testing.T, m *DeviceManager) { mustAcquire(t, m, 1, "2001:db8::1", 1) }, TCPPeers{source(a): here}, []string{a, "2001:db8::1"}, false},
		"same IP open again":      {1, away, func(t *testing.T, m *DeviceManager) { mustAcquire(t, m, 1, a, 1) }, TCPPeers{source(a): here}, []string{a}, false},
		"same IP open, another elsewhere": {1, away, func(t *testing.T, m *DeviceManager) {
			mustAcquire(t, m, 1, a, 1)
			m.UpdateGlobalDevices(map[int][]string{1: {b}})
		}, TCPPeers{source(a): here}, []string{a}, false},
		"stale snapshot": {1, away, func(t *testing.T, m *DeviceManager) {
			m.UpdateGlobalDevices(map[int][]string{1: {b}})
			now := m.now().Add(globalDeviceTTL + time.Second)
			m.now = func() time.Time { return now }
		}, TCPPeers{source(a): here}, []string{a}, false},
	} {
		t.Run(name, func(t *testing.T) {
			manager := NewDeviceManager(0)
			lease := mustAcquire(t, manager, 1, a, test.limit)
			lease.SetSource(source(a))
			closed := make(chan struct{})
			lease.Bind(func() { close(closed) })
			manager.UpdatePeers(TCPPeers{source(a): test.leave})
			manager.UpdatePeers(TCPPeers{source(a): test.leave}) // a second look changes nothing
			manager.Snapshot()
			if test.between != nil {
				test.between(t, manager)
			}
			manager.UpdatePeers(test.back)
			manager.Snapshot()
			ips, _, live, _ := manager.ObserveUser(1, test.back)
			slices.Sort(ips)
			slices.Sort(test.ips)
			if !slices.Equal(ips, test.ips) && len(ips)+len(test.ips) > 0 {
				t.Fatalf("IPs = %v, want %v", ips, test.ips)
			}
			for _, ip := range live {
				if !slices.Contains(ips, ip) {
					t.Fatalf("live %v beyond the IPs %v", live, ips)
				}
			}
			select {
			case <-closed:
				if !test.closed {
					t.Fatal("closed the connection")
				}
			case <-time.After(50 * time.Millisecond):
				if test.closed {
					t.Fatal("kept the connection")
				}
			}
			if pendingBans(manager) != 0 {
				t.Fatal("started a ban")
			}
			lease.Release()
			lease.Release()
			if alive, _ := manager.Snapshot(); alive[1][a] && !strings.HasPrefix(name, "same IP open") {
				t.Fatalf("released lease still holds its IP: %v", alive)
			}
			if u := manager.users[1]; u != nil {
				for ip, held := range u.ips {
					if held.count <= 0 {
						t.Fatalf("count of %s is %d", ip, held.count)
					}
				}
			}
		})
	}
}

func TestAnAwayLeaseIsBannedRevokedAndRebound(t *testing.T) {
	source := TCPSource{Port: 443, Client: netip.MustParseAddrPort("192.0.2.1:1000")}
	away := TCPPeers{source: {Silent: time.Minute, Unanswered: 3}}
	for name, end := range map[string]func(*DeviceManager, *DeviceLease) bool{ // whether it closes the lease
		"ban": func(m *DeviceManager, _ *DeviceLease) bool {
			m.ApplyDeviceBans(map[int]int64{1: time.Now().Add(time.Hour).UnixMilli()})
			return true
		},
		"revoke":                func(m *DeviceManager, _ *DeviceLease) bool { m.UpdateUsers(nil); return true },
		"close":                 func(m *DeviceManager, _ *DeviceLease) bool { m.CloseUser(1); return true },
		"rebind to the same IP": func(m *DeviceManager, l *DeviceLease) bool { return l.Rebind("", "192.0.2.1", 1) != nil },
		"rebind to another IP":  func(m *DeviceManager, l *DeviceLease) bool { return l.Rebind("", "192.0.2.9", 1) != nil },
	} {
		t.Run(name, func(t *testing.T) {
			manager := NewDeviceManager(0)
			lease := mustAcquire(t, manager, 1, "192.0.2.1", 1)
			lease.SetSource(source)
			closed := make(chan struct{})
			lease.Bind(func() { close(closed) })
			manager.UpdatePeers(away)
			if alive, n := manager.Snapshot(); len(alive) != 0 || n != 1 {
				t.Fatalf("alive %v, %d connections", alive, n)
			}
			closes := end(manager, lease)
			want := map[string]int{"rebind to the same IP": 1, "rebind to another IP": 1}[name]
			total := 0
			if u := manager.users[1]; u != nil {
				for _, held := range u.ips {
					total += held.count
				}
			}
			if total != want {
				t.Fatalf("IP count = %d, want %d", total, want)
			}
			if closes {
				select {
				case <-closed:
				case <-time.After(time.Second):
					t.Fatal("kept the connection")
				}
			} else if manager.UpdatePeers(away); total != 1 || lease.away {
				t.Fatal("the old carrier still decides about a rebound lease")
			}
			lease.Release()
			if alive, n := manager.Snapshot(); len(alive) != 0 || n != 0 {
				t.Fatalf("left behind %v, %d", alive, n)
			}
		})
	}
}

func TestAnAwayLeaseDoesNotMoveThePlaceOfAnotherOne(t *testing.T) {
	source := TCPSource{Port: 443, Client: netip.MustParseAddrPort("192.0.2.1:1000")}
	manager := NewDeviceManager(0)
	lease := mustAcquire(t, manager, 1, "192.0.2.1", 1)
	lease.SetSource(source)
	manager.UpdatePeers(TCPPeers{source: {Silent: time.Minute, Unanswered: 3}})
	other := mustAcquire(t, manager, 1, "192.0.2.1", 1)
	closed := make(chan struct{})
	other.Bind(func() { close(closed) })
	// The place of the other connection stays taken, so from another IP the
	// lease is a newcomer: it takes that place, which is a replacement.
	if err := lease.Rebind("", "198.51.100.2", 1); err != nil {
		t.Fatalf("rebind = %v", err)
	}
	waitClosed(t, closed)
	if alive, n := manager.Snapshot(); n != 1 || !maps.Equal(alive[1], map[string]bool{"198.51.100.2": true}) {
		t.Fatalf("after the rebind: %v, %d", alive, n)
	}
	if got := manager.users[1].replacements(manager.now(), false); got != 1 {
		t.Fatalf("replacements = %d", got)
	}
}

// Whatever happens to leases in whatever order, an IP is held exactly by the
// open leases whose client is not away.
func TestAnIPIsHeldByTheLeasesThatAreNotAway(t *testing.T) {
	ips := []string{"192.0.2.1", "198.51.100.2", "2001:db8::1", "2001:db8::2"}
	for seed := range uint64(300) {
		random := rand.New(rand.NewPCG(seed, 1))
		manager := NewDeviceManager(time.Nanosecond)
		var leases []*DeviceLease
		limit := random.IntN(4)
		for step := range 60 {
			ip := ips[random.IntN(len(ips))]
			var lease *DeviceLease
			if len(leases) > 0 {
				lease = leases[random.IntN(len(leases))]
			}
			switch random.IntN(7) {
			case 0, 1:
				if acquired, err := manager.Acquire(1, "", ip, limit); err == nil {
					acquired.SetSource(TCPSource{Port: 443, Client: netip.AddrPortFrom(netip.MustParseAddr(ip), uint16(step+1))})
					leases = append(leases, acquired)
				}
			case 2:
				if lease != nil {
					lease.Release()
				}
			case 3:
				if lease != nil {
					lease.RebindContext(context.Background(), "", ip, limit, lease.source)
				}
			case 4:
				manager.Snapshot()
			case 5:
				manager.UpdateGlobalDevices(map[int][]string{1: {ip}})
			default:
				peers := TCPPeers{}
				for _, l := range leases {
					if random.IntN(5) > 0 {
						peers[TCPSource{Port: l.source.Port, Client: l.source.Client}] = TCPPeer{
							Silent: []time.Duration{0, time.Minute, time.Hour}[random.IntN(3)], Unanswered: random.IntN(4), Ambiguous: random.IntN(6) == 0,
						}
					}
				}
				manager.UpdatePeers(peers)
			}
			want := map[string]int{}
			for _, l := range leases {
				if !l.closed && !l.away {
					want[l.ip]++
				}
			}
			got := map[string]int{}
			if u := manager.users[1]; u != nil {
				for ip, held := range u.ips {
					got[ip] = held.count
				}
			}
			if !maps.Equal(got, want) {
				t.Fatalf("seed %d, step %d: IPs %v, want %v", seed, step, got, want)
			}
			for _, l := range leases {
				if !l.closed && manager.users[1].conns[l.id] != l {
					t.Fatalf("seed %d, step %d: an open lease is no longer known", seed, step)
				}
			}
		}
	}
}

func TestAnAwayLeaseIsNotObservedAndKeepsTheLimitOfItsRebind(t *testing.T) {
	source := TCPSource{Port: 443, Client: netip.MustParseAddrPort("192.0.2.1:1000")}
	here, away := TCPPeers{source: {}}, TCPPeers{source: {Silent: time.Minute, Unanswered: 3}}
	manager := NewDeviceManager(0)
	manager.SetDeviceHandoff(func(context.Context, int, string, []string) (string, error) { return "", nil })
	lease := mustAcquire(t, manager, 1, "192.0.2.1", 1)
	lease.SetSource(source)
	lease.MarkActivity()
	if ips, idle, live, _ := manager.ObserveUser(1, here); len(ips) != 1 || len(idle) != 1 || len(live) != 1 {
		t.Fatalf("before: IPs %v, idle %v, live %v", ips, idle, live)
	}
	manager.UpdatePeers(away)
	// The client answered again after the update.
	if ips, idle, live, _ := manager.ObserveUser(1, here); len(ips) != 0 || len(idle) != 0 || len(live) != 0 {
		t.Fatalf("away: IPs %v, idle %v, live %v", ips, idle, live)
	}
	manager.UpdatePeers(here)
	if err := lease.RebindContext(context.Background(), "", "192.0.2.1", 2, source); err != nil {
		t.Fatal(err)
	}
	manager.UpdatePeers(away)
	mustAcquire(t, manager, 1, "198.51.100.2", 2)
	manager.UpdatePeers(here)
	if ips, _, _, _ := manager.ObserveUser(1, here); len(ips) != 2 {
		t.Fatalf("IPs %v after a rebind with a limit of 2", ips)
	}
}
