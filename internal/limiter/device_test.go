package limiter

import (
	"context"
	"errors"
	"fmt"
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

func TestDevicesStrictLimitKicksAndPunishesAllIPs(t *testing.T) {
	m, now := testDeviceManager()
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
	report := a.PendingDeviceBans()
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
	if len(a.PendingDeviceBans()) != 0 || len(b.PendingDeviceBans()) != 0 {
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
			mustAcquire(t, m, 1, "192.0.2.1", 1)
			if _, err := m.Acquire(1, "", "198.51.100.2", 1); !errors.Is(err, ErrDeviceLimit) {
				t.Fatalf("over-limit connection: %v", err)
			}
			report := m.PendingDeviceBans()
			deadline := time.UnixMilli(report[1])
			m.ApplyDeviceBans(response(*now))
			m.AcknowledgeDeviceBans(report)
			if len(m.PendingDeviceBans()) != 0 {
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
	if _, err := m.Acquire(1, "", "2001:db8:1:1::c", 2); !errors.Is(err, ErrDeviceLimit) {
		t.Fatal("third IPv6 address on the same /64 admitted")
	}

	m, _ = testDeviceManager()
	m.UpdateGlobalDevices(map[int][]string{1: {"2001:db8:1:1::a"}})
	if _, err := m.Acquire(1, "", "2001:db8:1:1::b", 1); !errors.Is(err, ErrDeviceLimit) {
		t.Fatal("IPv6 address online on another node was ignored")
	}

	m, _ = testDeviceManager()
	mustAcquire(t, m, 1, "1.1.1.1", 1)
	if _, err := m.Acquire(1, "", "2.2.2.2", 1); !errors.Is(err, ErrDeviceLimit) {
		t.Fatal("second IPv4 address admitted")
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
	if admitted.Load() != 1 {
		t.Fatalf("last slot won by %d IPs", admitted.Load())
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
	mustAcquire(t, m, 1, "2.2.2.2", 1)
	if err := l.Rebind("", "3.3.3.3", 1); !errors.Is(err, ErrDeviceLimit) {
		t.Fatal("rebind bypassed another live IP")
	}
	if err := l.Rebind("", "2.2.2.2", 1); !errors.Is(err, ErrConnectionClosed) {
		t.Fatal("revoked session was reusable")
	}
	other := NewDeviceManager(0)
	mustAcquire(t, other, 1, "3.3.3.3", 1)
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
	if _, err := m.Acquire(1, "", "1.1.1.1", 1); !errors.Is(err, ErrDeviceLimit) {
		t.Fatal("existing IP bypassed reduced limit")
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
	if _, err := next.Acquire(1, "", "3.3.3.3", 1); !errors.Is(err, ErrDeviceLimit) {
		t.Fatal("IP held through another scope was not counted")
	}
	if old.ActiveCount() != 0 || next.ActiveCount() != 1 {
		t.Fatalf("active counts = %d/%d, want 0/1", old.ActiveCount(), next.ActiveCount())
	}
	mustAcquire(t, old, 3, "4.4.4.4", 0)
	old.CloseAll()
	if old.ActiveCount() != 0 || next.ActiveCount() != 1 {
		t.Fatal("CloseAll reached leases of another scope")
	}
	if _, count := m.Snapshot(); count != 1 {
		t.Fatalf("shared snapshot count = %d, want 1", count)
	}
}

func TestSnapshotPrunesIdleUsersOnlyAfterCooldown(t *testing.T) {
	m, now := testDeviceManager()
	mustAcquire(t, m, 2, "2.2.2.2", 0).Release()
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
	manager.SetDeviceHandoff(func(_ context.Context, uid int, ip string, local []string) error {
		calls++
		if uid != 1 || ip != "198.51.100.2" || len(local) != 0 {
			t.Fatalf("incorrect handoff: %d %s %v", uid, ip, local)
		}
		// A review must be able to snapshot current leases during admission.
		ips, active := manager.ObserveUser(uid, time.Second)
		if len(ips) != 1 || ips[0] != "192.0.2.1" || len(active) != 1 {
			t.Fatalf("old lease was disturbed during review: %v, %v", ips, active)
		}
		if !permitted {
			return errors.New("temporary slot is occupied")
		}
		return nil
	})
	lease.MarkActivity()
	if err := lease.Rebind("", "198.51.100.2", 1); !errors.Is(err, ErrDeviceHandoff) {
		t.Fatalf("expected a temporary rejection, got %v", err)
	}
	if len(manager.PendingDeviceBans()) != 0 {
		t.Fatal("temporary rejection started a ban")
	}
	permitted = true
	if err := lease.Rebind("", "198.51.100.2", 1); err != nil {
		t.Fatal(err)
	}
	ips, active := manager.ObserveUser(1, time.Second)
	if len(ips) != 1 || ips[0] != "198.51.100.2" || len(active) != 0 {
		t.Fatalf("rebind inherited previous IP activity: %v, %v", ips, active)
	}
	second := mustAcquire(t, manager, 1, "198.51.100.2", 1)
	defer second.Release()
	if calls != 2 {
		t.Fatalf("same-IP reuse unexpectedly repeated the review: %d requests", calls)
	}
}

func TestDeviceHandoffConnectionsShareOnePanelRequest(t *testing.T) {
	for _, denied := range []bool{false, true} {
		manager := NewDeviceManager(0)
		manager.ApplyDeviceBans(map[int]int64{})
		manager.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.1"}, 2: {"192.0.2.1"}})
		answer := make(chan error)
		calls := make(chan int, 100)
		manager.SetDeviceHandoff(func(ctx context.Context, uid int, _ string, _ []string) error {
			calls <- uid
			select {
			case err := <-answer:
				return err
			case <-ctx.Done():
				return ctx.Err()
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
	manager.SetDeviceHandoff(func(ctx context.Context, _ int, _ string, _ []string) error {
		started <- ctx
		<-finish
		return ctx.Err()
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
	manager.SetDeviceHandoff(func(context.Context, int, string, []string) error { calls++; return denied })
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
	connect([]string{"198.51.100.2", "203.0.113.3"}, 1, false)
	// The earlier IP left in between. Its return makes it the newer device.
	connect([]string{"198.51.100.2"}, 0, true)
	connect([]string{"192.0.2.1", "198.51.100.2"}, 1, false)
	// A new approval covers the IPs known at that time.
	denied = nil
	connect([]string{"192.0.2.1", "198.51.100.2"}, 1, true)
	connect([]string{"192.0.2.1", "198.51.100.2"}, 0, true)
	if len(manager.PendingDeviceBans()) != 0 {
		t.Fatal("a cross-node refusal started a ban")
	}
}

func TestDeviceHandoffApprovalExcludesIPsThatArriveDuringTheRequest(t *testing.T) {
	manager := NewDeviceManager(0)
	manager.ApplyDeviceBans(map[int]int64{})
	manager.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.1"}})
	var calls int
	manager.SetDeviceHandoff(func(context.Context, int, string, []string) error {
		calls++
		manager.UpdateGlobalDevices(map[int][]string{1: {"192.0.2.1", "203.0.113.3"}})
		return nil
	})
	for want := 1; want <= 3; want++ {
		lease, err := manager.Acquire(1, "", "198.51.100.2", 1)
		if err != nil {
			t.Fatal(err)
		}
		defer lease.Release()
		// The second request starts with both IPs known, so the third is not needed.
		if calls != min(want, 2) {
			t.Fatalf("connection %d: %d panel requests", want, calls)
		}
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
	manager.SetDeviceHandoff(func(_ context.Context, _ int, ip string, local []string) error {
		asked <- question{ip, fmt.Sprint(local)}
		<-release
		return nil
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
	manager.SetDeviceHandoff(func(context.Context, int, string, []string) error { calls++; return nil })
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
	manager.SetDeviceHandoff(func(_ context.Context, _ int, ip string, _ []string) error {
		asked = append(asked, ip)
		return nil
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
	manager.SetDeviceHandoff(func(context.Context, int, string, []string) error { calls++; return nil })
	// A connection that has not yet picked up its answer.
	manager.mu.Lock()
	call := manager.joinHandoffLocked(context.Background(), 1, "198.51.100.2", nil)
	manager.mu.Unlock()
	<-call.done
	mustAcquire(t, manager, 1, "198.51.100.2", 1).Release()
	if calls != 2 {
		t.Fatalf("%d panel requests, want a new one after the answer", calls)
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
