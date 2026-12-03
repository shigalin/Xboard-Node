package limiter

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
)

const DefaultDeviceLimitCooldown = config.DefaultDeviceBanDuration
const globalDeviceTTL = 300 * time.Second

var ErrDeviceHandoff = errors.New("cross-node device handoff not authorized")

var deviceActivityStart = time.Now()

var ErrDeviceLimit = errors.New("device limit exceeded")

// ErrDeviceFamily refuses a new connection without a ban, because the other
// address family exceeds the limit. Nothing is closed for it.
var ErrDeviceFamily = fmt.Errorf("%w by the other address family", ErrDeviceLimit)
var ErrConnectionClosed = errors.New("connection already closed")
var ErrUserRevoked = errors.New("user identity revoked")

type localDeviceIP struct {
	count int
	// Whether a remote node already reported this IP when its continuous local occupancy began.
	remoteFirst bool
	// Latest possible remote departure before this local occupancy began.
	priorDeparture uint64
}

type deviceUser struct {
	ips      map[string]localDeviceIP
	conns    map[string]*DeviceLease
	banUntil time.Time
	panelBan bool
	// Open IPs the panel approved, with the snapshot it was asked under. An IP
	// that appeared later can be a newer device, which takes precedence, so the
	// IP must ask again. A device can hold an IPv4 and an IPv6 address.
	approved map[string]deviceApproval
	// Last client uplink of closed connections, for IPs that are still open.
	uplink map[string]int64
	// When a new IP took the place of an earlier one under this limit.
	replacementLimit  int
	replacedAt        []deviceReplacement
	admissionRevision uint64 // invalidate evidence and in-flight decisions when the limit changes
	remoteDepartures  map[string]remoteDeparture
	// Older cached approvals can outlive the per-IP history. Once a record
	// is discarded we cannot prove a subsequently opened local IP was new.
	forgottenDeparture uint64
}

type remoteDeparture struct {
	snapshot uint64
	at       time.Time
}

// A new IP that does not fit the limit on this node takes the place of an
// earlier one instead of being refused: a phone that changed networks cannot
// close the connections it left behind, and until their client is found to be
// gone they look like a second device. Devices in use at the same time take
// each other's place with every connection they open, devices that fit the
// limit only when one of them changes networks, so too many replacements
// within the window are a ban.
//
// What counts is an IP, not a device, so one network change can be several
// replacements. Both addresses of a device move, so each family is counted on
// its own. And the IP replaced can belong to a device still in use, which then
// replaces the next one, until the IP left behind is replaced: up to as many
// replacements as devices are allowed. Two network changes within the window
// are thus no ban, with any limit. Both numbers are the user's decision.
const (
	replacementWindow     = 60 * time.Second
	replacementsPerDevice = 2 // of the limit, within the window; one more is a ban
)

type deviceReplacement struct {
	at time.Time
	v6 bool
}

type deviceKey struct {
	userID int
	ip     string
}

type deviceIdentity struct {
	uuid  string
	limit int
}

type deviceApproval struct {
	limit          int
	devices        int    // combined count when the panel was asked
	asked          uint64 // snapshot under which the panel was asked
	companion      string
	companionSince uint64 // observed lifetime of a confirmed remote companion
}

type handoffKey struct {
	userID    int
	ip, local string
	limit     int
	owner     *deviceUser
	revision  uint64
}

// handoffCall is one panel request shared by every connection that needs the
// same answer. Its context ends when the last of them stops waiting.
type handoffCall struct {
	done      chan struct{}
	err       error // set before done is closed
	finished  bool
	key       handoffKey
	asked     uint64
	known     map[string]uint64 // the remote IPs of that snapshot
	local     []string          // the sorted local IPs sent to the panel
	devices   int               // devices in the proposed local and remote union
	companion string            // other address confirmed by the panel in this reply
	waiters   int
	cancel    context.CancelFunc
}

// A user can have this many panel requests under way, and one more for each
// device allowed, however many IPs its connections come from. A request that
// was not approved keeps its place for the time given, and answers connections
// like it until the panel lists other IPs. Both bound what a single account can
// cost the panel.
const (
	maxHandoffCalls    = 8
	handoffRefusalTime = time.Second
	// The panel waits two seconds. Allow one more for round trips, including
	// another request if the proposed replacement changes during the wait.
	handoffAdmissionTimeout = 3 * time.Second
)

// deviceState is the admission state shared by every scope of a manager.
type deviceState struct {
	mu    sync.Mutex
	users map[int]*deviceUser
	conns map[string]*DeviceLease
	// Panel snapshot, excluding IPs reported by this node alone, with the number
	// of the snapshot since which each IP has been listed without a break. The
	// maps are immutable once published.
	remote         map[int]map[string]uint64
	hiddenRemote   map[int]bool // bans remove these accounts from the current snapshot
	snapshot       uint64
	snapshotMu     sync.Mutex // one update at a time, held before mu
	globalUpdate   time.Time
	cooldown       time.Duration
	identities     map[int]deviceIdentity // nil until the first successful user update
	nextID         uint64
	now            func() time.Time
	pendingBans    map[int]int64 // nil when using local-only cooldown
	panelBans      bool          // the panel has sent its bans
	banDuration    time.Duration // of bans reported to the panel, which sets it
	banNotify      chan struct{}
	handoff        func(context.Context, int, string, []string) (string, error)
	handoffPending bool
	handoffCalls   map[handoffKey]*handoffCall
	handoffPlaces  map[int]int // user ID => places taken
	limiter        *Limiter    // nil outside the service
}

// DeviceManager owns online IP admission and connection lifetimes for one node.
// Both kernels use it; transport and traffic accounting stay outside. Each
// kernel instance acquires through its own scope (NewScope), so connections
// still draining on a replaced instance keep counting against the new one.
type DeviceManager struct {
	*deviceState
	scoped map[string]*DeviceLease // leases acquired through this scope
}

func NewDeviceManager(cooldown time.Duration) *DeviceManager {
	if cooldown <= 0 {
		cooldown = DefaultDeviceLimitCooldown
	}
	return &DeviceManager{
		deviceState: &deviceState{
			users: make(map[int]*deviceUser), conns: make(map[string]*DeviceLease),
			cooldown: cooldown, now: time.Now,
			banDuration: DefaultDeviceLimitCooldown,
			banNotify:   make(chan struct{}, 1), handoffCalls: make(map[handoffKey]*handoffCall),
			handoffPlaces: make(map[int]int),
		},
		scoped: make(map[string]*DeviceLease),
	}
}

// NewScope returns a view sharing this manager's admission state. ActiveCount
// and CloseAll only cover leases acquired through the returned scope.
func (m *DeviceManager) NewScope() *DeviceManager {
	return &DeviceManager{deviceState: m.deviceState, scoped: make(map[string]*DeviceLease)}
}

func (m *DeviceManager) SetCooldown(d time.Duration) {
	if d > 0 {
		m.mu.Lock()
		m.cooldown = d
		m.mu.Unlock()
	}
}

// SetBanDuration sets how long this node's own bans last. Zero, from a panel
// that does not send one, means the default. Bans the panel has not answered
// yet follow, because it takes their start from the duration sent with them.
func (m *DeviceManager) SetBanDuration(d time.Duration) {
	if d <= 0 {
		d = DefaultDeviceLimitCooldown
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	change := d - m.banDuration
	m.banDuration = d
	for uid, until := range m.pendingBans {
		m.pendingBans[uid] = until + change.Milliseconds()
		if u := m.users[uid]; u != nil {
			u.banUntil = u.banUntil.Add(change)
		}
	}
}

func deviceIP(ip string) string {
	if addr, err := netip.ParseAddr(ip); err == nil {
		return addr.Unmap().String()
	}
	return ip
}

// deviceSet counts devices the way the panel does: devices behind one
// broadband line share its NAT IPv4 address but each has its own IPv6
// address, so the count is the larger of distinct IPv4 and distinct IPv6
// addresses. Unparsable strings count as IPv4 addresses.
type deviceSet struct {
	v4 map[string]struct{}
	v6 map[netip.Addr]struct{}
}

func (s *deviceSet) add(ip string) {
	s.tryAdd(ip, 0)
}

// tryAdd leaves the set intact if including this address would exceed limit.
// A nonpositive limit permits any number of devices.
func (s *deviceSet) tryAdd(ip string, limit int) bool {
	if limit > 0 && s.count() > limit {
		return false
	}
	addr, err := netip.ParseAddr(ip)
	if err == nil {
		addr = addr.Unmap()
		ip = addr.String()
	}
	if err == nil && addr.Is6() {
		addr = addr.WithZone("")
		if limit > 0 && len(s.v6) == limit {
			_, exists := s.v6[addr]
			return exists
		}
		if s.v6 == nil {
			s.v6 = make(map[netip.Addr]struct{})
		}
		s.v6[addr] = struct{}{}
		return true
	}
	if limit > 0 && len(s.v4) == limit {
		_, exists := s.v4[ip]
		return exists
	}
	if s.v4 == nil {
		s.v4 = make(map[string]struct{})
	}
	s.v4[ip] = struct{}{}
	return true
}

func (s *deviceSet) count() int {
	return max(len(s.v4), len(s.v6))
}

func (s *deviceSet) addresses() []string {
	ips := make([]string, 0, len(s.v4)+len(s.v6))
	ips = slices.AppendSeq(ips, maps.Keys(s.v4))
	for addr := range s.v6 {
		ips = append(ips, addr.String())
	}
	return ips
}

// CountDevices returns the device count of one user's online IPs.
func CountDevices(ips map[string]bool) int {
	var s deviceSet
	for ip := range ips {
		s.add(ip)
	}
	return s.count()
}

// SetDeviceHandoff installs a panel-backed resolver for cross-node conflicts.
func (m *DeviceManager) SetDeviceHandoff(resolve func(context.Context, int, string, []string) (string, error)) {
	m.mu.Lock()
	m.handoff = resolve
	m.handoffPending = false
	m.mu.Unlock()
}

// SetDeviceHandoffPending limits enforcement to local connections until the
// panel's handshake has established how to handle cross-node conflicts.
func (m *DeviceManager) SetDeviceHandoffPending(pending bool) {
	m.mu.Lock()
	m.handoffPending = pending
	m.mu.Unlock()
}

// SetDeviceLimiter installs the source of the current limits. Without it, a
// connection whose client returns is judged by the limit it was opened with.
func (m *DeviceManager) SetDeviceLimiter(limiter *Limiter) {
	m.mu.Lock()
	m.limiter = limiter
	m.mu.Unlock()
}

func (m *DeviceManager) HandoffEnabled() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.handoff != nil
}

// Acquire checks and reserves a slot atomically, including for UDP. Bind must
// attach the transport closer afterwards.
func (m *DeviceManager) Acquire(userID int, uuid, ip string, limit int) (*DeviceLease, error) {
	return m.AcquireContext(context.Background(), userID, uuid, ip, limit)
}

func (m *DeviceManager) AcquireContext(ctx context.Context, userID int, uuid, ip string, limit int) (*DeviceLease, error) {
	ip = deviceIP(ip)
	var approved *handoffCall
	var stopWaiting context.CancelFunc
	for {
		m.mu.Lock()
		if approved != nil && ctx.Err() != nil {
			m.mu.Unlock()
			return nil, errors.Join(ErrDeviceHandoff, ctx.Err())
		}
		if !m.identityAllowedLocked(userID, uuid) {
			m.mu.Unlock()
			return nil, ErrUserRevoked
		}
		limit = m.admissionLimitLocked(userID, uuid, limit, approved != nil)
		u := m.users[userID]
		if u == nil {
			u = &deviceUser{ips: make(map[string]localDeviceIP), conns: make(map[string]*DeviceLease)}
			m.users[userID] = u
		}
		admission, closers, banIPs, err := m.checkLocked(u, userID, ip, limit, "", approved)
		if err != nil {
			if err == ErrDeviceHandoff {
				if stopWaiting == nil {
					ctx, stopWaiting = context.WithTimeout(ctx, handoffAdmissionTimeout)
					defer stopWaiting()
				}
				call := m.joinHandoffLocked(ctx, u, userID, ip, admission, limit)
				m.mu.Unlock()
				if call == nil {
					return nil, ErrDeviceHandoff
				}
				if err := m.waitHandoff(ctx, call); err != nil {
					return nil, errors.Join(ErrDeviceHandoff, err)
				}
				approved = call
				continue
			}
			m.mu.Unlock()
			if len(banIPs) > 0 {
				logDeviceKick(userID, ip, limit, banIPs)
			}
			closeDevices(closers)
			return nil, err
		}
		if admission.approved != nil {
			u.approve(ip, admission.approved, m.remoteLocked(userID))
		}
		// Only now that the connection is admitted: a refusal by the panel
		// must not cost the earlier device its connections.
		closers = m.replaceLocked(u, ip, admission, nil)
		m.nextID++
		l := &DeviceLease{manager: m, userID: userID, uuid: uuid, ip: ip, limit: limit, number: m.nextID, id: strconv.FormatUint(m.nextID, 36)}
		l.opened = time.Since(deviceActivityStart).Nanoseconds()
		u.enterLocked(ip, m.remoteLocked(userID)[ip] != 0)
		u.conns[l.id] = l
		m.conns[l.id] = l
		m.scoped[l.id] = l
		m.mu.Unlock()
		if len(admission.replaced) > 0 {
			logDeviceReplaced(userID, ip, admission.replaced)
		}
		closeDevices(closers)
		return l, nil
	}
}

// joinHandoffLocked joins the panel request in progress for this IP, or one
// just refused, or starts one. Connections opened together by one device wait
// for a single answer. It returns nil if the user has too many requests.
func (m *DeviceManager) joinHandoffLocked(ctx context.Context, user *deviceUser, userID int, ip string, admission deviceAdmission, limit int) *handoffCall {
	if ctx.Err() != nil {
		return nil
	}
	local := admission.local
	key := handoffKey{userID: userID, ip: ip, local: handoffLocalKey(local), limit: limit, owner: user, revision: user.admissionRevision}
	call := m.handoffCalls[key]
	remote := m.remoteLocked(userID)
	if call != nil && call.finished && !maps.Equal(call.known, remote) {
		call = nil // the refusal was about other IPs
	}
	if call == nil {
		if m.handoffPlaces[userID] >= maxHandoffCalls+limit {
			return nil
		}
		m.handoffPlaces[userID]++
		// One connection closing must not fail the others waiting with it.
		shared, cancel := context.WithTimeout(context.WithoutCancel(ctx), handoffAdmissionTimeout)
		call = &handoffCall{
			done: make(chan struct{}), key: key, asked: m.snapshot, known: remote,
			local: slices.Clone(local), devices: admission.deviceCount, cancel: cancel,
		}
		m.handoffCalls[key] = call
		resolve := m.handoff
		go func() {
			companion, err := resolve(shared, userID, ip, local)
			m.mu.Lock()
			call.companion = deviceIP(companion)
			call.err, call.finished = err, true
			close(call.done)
			if err == nil {
				m.endHandoffLocked(key, call)
			} else {
				time.AfterFunc(handoffRefusalTime, func() {
					m.mu.Lock()
					m.endHandoffLocked(key, call)
					m.mu.Unlock()
				})
			}
			m.mu.Unlock()
			cancel()
		}()
	}
	call.waiters++
	return call
}

func handoffLocalKey(local []string) string {
	slices.Sort(local)
	return strings.Join(local, ",")
}

// coversLocal checks which local addresses a reply can cover. Only an admission
// that leaves the existing addresses connected can add a companion address.
func (c *handoffCall) coversLocal(local []string, ip string, remote map[string]uint64, closesIPs bool) bool {
	if slices.Equal(c.local, local) {
		return true
	}
	if closesIPs {
		return false
	}
	v6 := countedIPv6(ip).IsValid()
	companion := false
	for _, held := range local {
		if held == ip {
			continue
		}
		if _, known := slices.BinarySearch(c.local, held); known {
			continue
		}
		if since := c.known[held]; since != 0 {
			if remote[held] != since {
				return false
			}
			continue
		}
		// Only a new local address can be paired without confirmation.
		// A remote address, including one that came and went during the
		// request, must belong to the lifetime the panel approved.
		presence := c.key.owner.ips[held]
		if presence.priorDeparture > c.asked || presence.remoteFirst &&
			(held != c.companion || c.key.owner.remoteDepartures[held].snapshot > c.asked) {
			return false
		}
		if companion || countedIPv6(held).IsValid() == v6 || c.companion != "" && held != c.companion {
			return false
		}
		companion = true
	}
	return true
}

func (m *DeviceManager) endHandoffLocked(key handoffKey, call *handoffCall) {
	if m.handoffCalls[key] == call {
		delete(m.handoffCalls, key)
	}
	if m.handoffPlaces[key.userID]--; m.handoffPlaces[key.userID] == 0 {
		delete(m.handoffPlaces, key.userID)
	}
}

func (m *DeviceManager) waitHandoff(ctx context.Context, call *handoffCall) error {
	select {
	case <-call.done:
	case <-ctx.Done():
	}
	m.mu.Lock()
	call.waiters--
	if call.waiters == 0 && !call.finished {
		// Do not let a later connection join a request that is being cancelled.
		if m.handoffCalls[call.key] == call {
			delete(m.handoffCalls, call.key)
		}
		call.cancel()
	}
	m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	return call.err
}

func (u *deviceUser) approve(ip string, call *handoffCall, remote map[string]uint64) {
	if u.approved == nil {
		u.approved = make(map[string]deviceApproval)
	}
	companion := call.companion
	if u.remoteDepartures[companion].snapshot > call.asked {
		// Do not pass a departed companion to the cache as an address
		// that has yet to be observed.
		companion = ""
	}
	u.approved[ip] = deviceApproval{
		limit: call.key.limit, devices: call.devices, asked: call.asked,
		companion: companion, companionSince: remote[companion],
	}
}

// handoffCurrentLocked reports whether the panel's approval of ip still covers
// every IP the panel lists for the user. One that left and returned counts as
// a newer device.
func (m *DeviceManager) handoffCurrentLocked(u *deviceUser, userID int, ip string, limit, devices int) bool {
	approval, ok := u.approved[ip]
	if !ok || limit < approval.limit || devices > approval.devices {
		return false
	}
	for existing, since := range m.remoteLocked(userID) {
		if existing == ip || since <= approval.asked {
			continue
		}
		if held := u.ips[existing]; held.count > 0 && !held.remoteFirst && held.priorDeparture <= approval.asked {
			continue
		}
		if existing != approval.companion {
			return false
		}
		if approval.companionSince == 0 && u.remoteDepartures[existing].snapshot <= approval.asked {
			approval.companionSince = since
		}
		if since != approval.companionSince {
			return false
		}
	}
	u.approved[ip] = approval
	return true
}

func localIPs(u *deviceUser, removed string) []string {
	ips := make([]string, 0, len(u.ips))
	for ip, held := range u.ips {
		if ip != removed || held.count > 1 {
			ips = append(ips, ip)
		}
	}
	return ips
}

// The admission call may wait for the panel while user limits are updated.
// Keep the original call to remember that REST is answering, even if its
// approval is no longer valid under the current limit.
func (m *DeviceManager) admissionLimitLocked(uid int, uuid string, limit int, answered bool) int {
	if identity, ok := m.identities[uid]; ok {
		limit = identity.limit
	} else if answered && m.limiter != nil {
		limit, _ = m.limiter.GetDeviceLimitByUUID(uuid)
	}
	return limit
}

type deviceAdmission struct {
	local       []string        // held IPs in the proposal, before adding the incoming IP
	replaced    map[string]bool // IPs to close on admission
	approved    *handoffCall
	replacement bool // a new IP is taking a place, as opposed to enforcing a reduced limit
	deviceCount int  // the combined count the node saw when asking for authorization
}

// checkLocked applies local limits first. A panel conflict can be resolved
// without keeping the manager locked through network I/O.
func (m *DeviceManager) checkLocked(u *deviceUser, uid int, ip string, limit int, removed string, approved *handoffCall) (deviceAdmission, []func(), []string, error) {
	var admission deviceAdmission
	now := m.now()
	u.setReplacementLimit(limit)
	if now.Before(u.banUntil) && (limit > 0 || m.pendingBans != nil) {
		return admission, nil, nil, ErrDeviceLimit
	}
	// Rebinding an open lease to the same IP only changes its carrier.
	if limit <= 0 || m.handoff != nil && removed != "" && ip == removed {
		return admission, nil, nil, nil
	}
	admission.local = localIPs(u, removed)
	var local deviceSet
	for _, existing := range admission.local {
		local.add(existing)
	}
	local.add(ip)
	if local.count() > limit {
		admission.replacement = u.ips[ip].count == 0
		replaced := u.replacedBy(admission.local, ip, limit, local)
		if len(replaced) == 0 {
			// After a limit decrease, the other family can be over the new
			// limit. Its addresses cannot be replaced by this connection.
			if !admission.replacement {
				return admission, nil, nil, nil
			}
			return admission, nil, nil, ErrDeviceFamily
		}
		admission.replaced = make(map[string]bool, len(replaced))
		for _, victim := range replaced {
			admission.replaced[victim] = true
		}
		admission.local = slices.DeleteFunc(admission.local, func(ip string) bool { return admission.replaced[ip] })
		local = deviceSet{}
		for _, existing := range admission.local {
			local.add(existing)
		}
		local.add(ip)
	}
	fresh := !m.handoffPending && !m.globalUpdate.IsZero() && now.Sub(m.globalUpdate) <= globalDeviceTTL
	// A successful REST reply can arrive while WebSocket is disconnected.
	// Check its scope against the last snapshot before saving the approval.
	if fresh || approved != nil {
		remote := m.remoteLocked(uid)
		if approved != nil && approved.key.limit == limit && approved.key.owner == u && approved.key.revision == u.admissionRevision {
			slices.Sort(admission.local)
			if approved.coversLocal(admission.local, ip, remote, len(admission.replaced) > 0) {
				admission.approved = approved
			}
		}
		for existing, since := range remote {
			local.add(existing)
			if admission.approved != nil && existing != ip && since > approved.asked {
				if _, held := slices.BinarySearch(admission.local, existing); !held {
					// A paired address confirmed in this reply is not another
					// device. A returning address still needs a fresh check.
					if len(admission.replaced) > 0 || existing != approved.companion ||
						countedIPv6(existing).IsValid() == countedIPv6(ip).IsValid() ||
						approved.known[existing] != 0 || u.remoteDepartures[existing].snapshot > approved.asked {
						admission.approved = nil
					}
				}
			}
		}
		admission.deviceCount = local.count()
		if admission.approved != nil && admission.deviceCount > approved.devices {
			admission.approved = nil
		}
		if admission.deviceCount > limit && admission.approved == nil {
			if m.handoff == nil {
				if fresh {
					closers, ips := m.banLocked(uid, u, now, ip, local)
					return admission, closers, ips, ErrDeviceLimit
				}
			} else if len(admission.replaced) > 0 || !m.handoffCurrentLocked(u, uid, ip, limit, admission.deviceCount) {
				// REST has already answered this handoff. Don't fall back
				// to local-only admission just because WebSocket went down.
				return admission, nil, nil, ErrDeviceHandoff
			}
		}
	}
	// A panel refusal leaves the earlier IP connected and does not count as a
	// replacement, including when admitting it would have started a ban.
	if admission.replacement && u.replacements(now, countedIPv6(ip).IsValid()) >= replacementsPerDevice*limit {
		closers, ips := m.banLocked(uid, u, now, ip, deviceSet{})
		return admission, closers, ips, ErrDeviceLimit
	}
	return admission, nil, nil, nil
}

// countedIPv6 returns the same unzoned IPv6 address used by deviceSet.
func countedIPv6(ip string) netip.Addr {
	addr, err := netip.ParseAddr(ip)
	if err == nil && addr.Unmap().Is6() {
		return addr.WithZone("")
	}
	return netip.Addr{}
}

// replacedBy returns the IPs held on this node that make room for ip: of the
// addresses of its family, the ones whose client sent data, or connected, the
// longest ago, as many as the limit requires. That is a stand-in for the
// device that is gone: one that only receives, a download, can be the one
// replaced while the connections a phone left behind are newer. Its next
// connection then replaces those. It returns nil if no IP can make room.
func (u *deviceUser) replacedBy(held []string, ip string, limit int, local deviceSet) []string {
	incomingV6 := countedIPv6(ip)
	v6 := incomingV6.IsValid()
	same, other := len(local.v4), len(local.v6)
	if v6 {
		same, other = other, same
	}
	if other > limit {
		return nil
	}

	seen := make(map[string]int64, len(held))
	newest := make(map[string]uint64, len(held))
	for _, l := range u.conns {
		if l.away {
			continue
		}
		seen[l.ip] = max(seen[l.ip], l.activity.Load(), l.opened)
		newest[l.ip] = max(newest[l.ip], l.number)
	}
	for existing, at := range u.uplink {
		seen[existing] = max(seen[existing], at)
	}
	var candidates []string
	var ipv6Aliases map[netip.Addr]int
	if v6 {
		ipv6Aliases = map[netip.Addr]int{incomingV6: 1}
	}
	for _, existing := range held {
		addr := countedIPv6(existing)
		if existing == ip || addr.IsValid() != v6 {
			continue
		}
		candidates = append(candidates, existing)
		if v6 {
			ipv6Aliases[addr]++
		}
	}
	// Every order of the map gives the same result.
	slices.SortFunc(candidates, func(a, b string) int {
		return cmp.Or(cmp.Compare(seen[a], seen[b]), cmp.Compare(newest[a], newest[b]), cmp.Compare(a, b))
	})
	if !v6 {
		return candidates[:same-limit]
	}
	// A scoped IPv6 address can have several leases under different zones.
	// Only the last such address to leave frees a counted place.
	for i, candidate := range candidates {
		addr := countedIPv6(candidate)
		ipv6Aliases[addr]--
		if ipv6Aliases[addr] == 0 {
			same--
			if same <= limit {
				return candidates[:i+1]
			}
		}
	}
	return nil
}

func (u *deviceUser) setReplacementLimit(limit int) {
	if u.replacementLimit != limit {
		u.replacementLimit = limit
		u.resetAdmissionEvidence()
	}
}

func (u *deviceUser) resetAdmissionEvidence() {
	u.admissionRevision++
	u.replacedAt = nil
	u.approved = nil
}

// replacements counts the replacements of an address family that are still
// inside the window.
func (u *deviceUser) replacements(now time.Time, v6 bool) int {
	n := 0
	for _, r := range u.replacedAt {
		if r.v6 == v6 && now.Sub(r.at) < replacementWindow {
			n++
		}
	}
	return n
}

// replaceLocked closes the connections of the replaced IPs, except the one
// that is moving to the new IP itself, and records the replacement.
func (m *DeviceManager) replaceLocked(u *deviceUser, ip string, admission deviceAdmission, keep *DeviceLease) []func() {
	if len(admission.replaced) == 0 {
		return nil
	}
	var closers []func()
	for _, l := range u.conns {
		if l != keep && admission.replaced[l.ip] {
			if closer := m.releaseLocked(l); closer != nil {
				closers = append(closers, closer)
			}
		}
	}
	if admission.replacement {
		now := m.now()
		u.replacedAt = append(
			slices.DeleteFunc(u.replacedAt, func(r deviceReplacement) bool { return now.Sub(r.at) >= replacementWindow }),
			deviceReplacement{at: now, v6: countedIPv6(ip).IsValid()},
		)
	}
	return closers
}

func (m *DeviceManager) banLocked(uid int, u *deviceUser, now time.Time, incoming string, ips deviceSet) ([]func(), []string) {
	// Capture the held addresses before releasing the leases, including ones
	// the admission check proposed replacing or moving.
	for ip := range u.ips {
		ips.add(ip)
	}
	ips.add(incoming)
	u.panelBan = false
	u.banUntil = now.Add(m.cooldown)
	if m.pendingBans != nil {
		u.banUntil = now.Add(m.banDuration).Truncate(time.Millisecond)
		m.pendingBans[uid] = u.banUntil.UnixMilli()
		select {
		case m.banNotify <- struct{}{}:
		default:
		}
	}
	return m.closeUserLocked(u), ips.addresses()
}

// ApplyDeviceBans installs authoritative deadlines without extending a ban on
// receipt or clearing one when a snapshot omits the account.
func (m *DeviceManager) ApplyDeviceBans(bans map[int]int64) {
	if bans == nil {
		return
	}
	m.mu.Lock()
	if m.pendingBans == nil {
		m.pendingBans = make(map[int]int64)
	}
	m.panelBans = true
	now := m.now()
	var closers []func()
	for uid, timestamp := range bans {
		until := time.UnixMilli(timestamp)
		if !now.Before(until) {
			continue
		}
		u := m.users[uid]
		if u == nil {
			u = &deviceUser{ips: make(map[string]localDeviceIP), conns: make(map[string]*DeviceLease)}
			m.users[uid] = u
		}
		if u.panelBan && !until.After(u.banUntil) {
			continue
		}
		delete(m.pendingBans, uid)
		if _, listed := m.remote[uid]; listed {
			if m.hiddenRemote == nil {
				m.hiddenRemote = make(map[int]bool)
			}
			m.hiddenRemote[uid] = true
		}
		u.admissionRevision++
		u.panelBan = true
		u.banUntil = until
		closers = append(closers, m.closeUserLocked(u)...)
	}
	m.mu.Unlock()
	closeDevices(closers)
}

// ExpectDeviceBans queues violations for the panel from now on. Without it,
// they are queued once the panel has sent its bans for the first time.
func (m *DeviceManager) ExpectDeviceBans() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pendingBans == nil {
		m.pendingBans = make(map[int]int64)
	}
}

// DeviceBansUnsupported undoes ExpectDeviceBans if the panel turns out to have
// no device bans. It changes nothing once the panel has sent some.
func (m *DeviceManager) DeviceBansUnsupported() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.panelBans {
		return
	}
	for uid := range m.pendingBans {
		if u := m.users[uid]; u != nil && m.cooldown < m.banDuration {
			u.banUntil = u.banUntil.Add(m.cooldown - m.banDuration)
		}
	}
	m.pendingBans = nil
}

func (m *DeviceManager) DeviceBanNotifications() <-chan struct{} { return m.banNotify }

// maxPendingBan is the longest ban a panel can set. An older violation cannot
// result in a ban any more.
const maxPendingBan = 24 * time.Hour

// PendingDeviceBans returns the bans to report and how long they last. One that
// has ended here is still reported: the panel decides how long it lasts, and
// its setting may have become longer since.
func (m *DeviceManager) PendingDeviceBans() (map[int]int64, time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	oldest := m.now().Add(m.banDuration - maxPendingBan).UnixMilli()
	pending := make(map[int]int64, len(m.pendingBans))
	for uid, until := range m.pendingBans {
		if until <= oldest {
			delete(m.pendingBans, uid)
		} else {
			pending[uid] = until
		}
	}
	return pending, m.banDuration
}

// AcknowledgeDeviceBans runs after applying the panel response and stops
// re-sending the delivered reports, which were sent with the given duration.
// The panel compares deadlines against its own clock, so a node whose clock
// differs cannot tell a refusal from skew: a report the panel did not turn into
// an active ban keeps its local cooldown. It ends by the panel's current
// setting, and by the default if that is longer, because the panel may well
// have refused it.
func (m *DeviceManager) AcknowledgeDeviceBans(reports map[int]int64, sent, setting time.Duration) {
	if setting <= 0 || setting > DefaultDeviceLimitCooldown {
		setting = DefaultDeviceLimitCooldown
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for uid, until := range reports {
		if m.pendingBans[uid] != until {
			continue
		}
		delete(m.pendingBans, uid)
		if u := m.users[uid]; u != nil {
			if end := time.UnixMilli(until).Add(setting - sent); u.banUntil.After(end) {
				u.banUntil = end
			}
		}
	}
}

// logDeviceKick reports a breach that arms the cooldown. Refusals during the
// cooldown are routine and left to the kernels' debug logs.
func logDeviceKick(uid int, ip string, limit int, ips []string) {
	slices.Sort(ips)
	nlog.Core().Info("device limit exceeded, kicking user and rejecting connection",
		"userID", uid, "ip", ip, "limit", limit, "ips", strings.Join(ips, ","))
}

func logDeviceReplaced(uid int, ip string, replaced map[string]bool) {
	nlog.Core().Info("device limit reached, new IP takes the place of an earlier one",
		"userID", uid, "ip", ip, "replaced", strings.Join(slices.Sorted(maps.Keys(replaced)), ","))
}

// UpdateGlobalDevices installs a panel snapshot. It lives in the state shared by
// every scope, so a kernel restart keeps it with its original freshness.
func (m *DeviceManager) UpdateGlobalDevices(users map[int][]string) {
	m.UpdateDeviceSnapshot(users, nil)
}

func (m *DeviceManager) remoteLocked(uid int) map[string]uint64 {
	if m.hiddenRemote[uid] {
		return nil
	}
	return m.remote[uid]
}

// UpdateDeviceSnapshot installs the remote addresses for admission. Without
// source information every reported IP may still be remote.
func (m *DeviceManager) UpdateDeviceSnapshot(users, localOnly map[int][]string) {
	m.snapshotMu.Lock()
	defer m.snapshotMu.Unlock()
	m.mu.Lock()
	previous, number := m.remote, m.snapshot+1
	tracked := maps.Clone(m.users)
	m.mu.Unlock()
	remote := make(map[int]map[string]uint64, len(users))
	for uid, ips := range users {
		set := make(map[string]uint64, len(ips))
		for _, ip := range ips {
			ip = deviceIP(ip)
			set[ip] = number
			if since, listed := previous[uid][ip]; listed {
				set[ip] = since
			}
		}
		remote[uid] = set
	}
	for uid, ips := range localOnly {
		for _, ip := range ips {
			delete(remote[uid], deviceIP(ip))
		}
	}
	departures := make(map[int]map[string]uint64)
	// Only accounts with local state can hold a pending or saved approval.
	for uid := range tracked {
		if left := remoteIPsThatLeft(previous[uid], remote[uid]); len(left) != 0 {
			departures[uid] = left
		}
	}
	m.mu.Lock()
	now := m.now()
	for uid := range m.users {
		if _, existed := tracked[uid]; !existed {
			// A new connection may have begun a handoff during preparation.
			if left := remoteIPsThatLeft(previous[uid], remote[uid]); len(left) != 0 {
				departures[uid] = left
			}
		}
	}
	for uid, left := range departures {
		if u := m.users[uid]; u != nil {
			u.recordRemoteDepartures(left, number, now)
		}
	}
	for uid, ips := range remote {
		if u := m.users[uid]; u != nil && u.panelBan && now.Before(u.banUntil) {
			delete(remote, uid)
		} else if m.hiddenRemote[uid] {
			// A ban broke continuity, also if it arrived while this snapshot
			// was being prepared and expired before we could publish it.
			for ip := range ips {
				ips[ip] = number
			}
		}
	}
	m.remote, m.snapshot, m.globalUpdate = remote, number, now
	m.hiddenRemote = nil
	m.mu.Unlock()
}

func remoteIPsThatLeft(previous, current map[string]uint64) map[string]uint64 {
	var left map[string]uint64
	for ip, since := range previous {
		if current[ip] == 0 {
			if left == nil {
				left = make(map[string]uint64)
			}
			left[ip] = since
		}
	}
	return left
}

func (u *deviceUser) recordRemoteDepartures(left map[string]uint64, snapshot uint64, now time.Time) {
	u.expireRemoteDepartures(now)
	if u.remoteDepartures == nil {
		u.remoteDepartures = make(map[string]remoteDeparture, len(left))
	}
	for ip := range left {
		u.remoteDepartures[ip] = remoteDeparture{snapshot: snapshot, at: now}
	}
	// Record the first observed lifetime even if the companion was never
	// needed for another admission while it was in the snapshot.
	for ip, approval := range u.approved {
		if prior := left[approval.companion]; prior != 0 && approval.companionSince == 0 {
			approval.companionSince = prior
			u.approved[ip] = approval
		}
	}
}

func (u *deviceUser) expireRemoteDepartures(now time.Time) {
	maps.DeleteFunc(u.remoteDepartures, func(_ string, left remoteDeparture) bool {
		if now.Sub(left.at) < handoffAdmissionTimeout {
			return false
		}
		u.forgottenDeparture = max(u.forgottenDeparture, left.snapshot)
		return true
	})
	if len(u.remoteDepartures) == 0 {
		u.remoteDepartures = nil
	}
}

// ClearGlobalDevices stops enforcing the snapshot. An IP that the next one
// lists as well has not left meanwhile.
func (m *DeviceManager) ClearGlobalDevices() {
	m.mu.Lock()
	m.globalUpdate = time.Time{}
	m.mu.Unlock()
}

// Snapshot reports online IPs. It runs on every traffic report, so it also
// drops idle users whose cooldown has expired; the shared state outlives
// kernel restarts and would otherwise keep every user that ever connected.
func (m *DeviceManager) Snapshot() (map[int]map[string]bool, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	alive := make(map[int]map[string]bool)
	for uid, u := range m.users {
		u.expireRemoteDepartures(now)
		if len(u.ips) == 0 {
			// Replacements still inside their window count towards a ban.
			if len(u.conns) == 0 && !now.Before(u.banUntil) && u.replacements(now, false) == 0 && u.replacements(now, true) == 0 && m.handoffPlaces[uid] == 0 {
				delete(m.users, uid)
			}
			continue
		}
		ips := make(map[string]bool, len(u.ips))
		for ip := range u.ips {
			ips[ip] = true
		}
		alive[uid] = ips
	}
	return alive, len(m.conns)
}

// ActiveCount returns the number of live leases acquired through this scope.
func (m *DeviceManager) ActiveCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.scoped)
}

func (m *DeviceManager) CloseByID(id string) bool {
	m.mu.Lock()
	l := m.conns[id]
	if l == nil {
		m.mu.Unlock()
		return false
	}
	closer := m.releaseLocked(l)
	m.mu.Unlock()
	if closer != nil {
		closer()
	}
	return true
}

// CloseUser closes current sessions without punishing subsequent reconnects.
func (m *DeviceManager) CloseUser(uid int) int {
	m.mu.Lock()
	u := m.users[uid]
	var closers []func()
	n := 0
	if u != nil {
		n = len(u.conns)
		closers = m.closeUserLocked(u)
	}
	m.mu.Unlock()
	closeDevices(closers)
	return n
}

// UpdateUsers publishes the identities accepted by every scope and revokes
// obsolete leases atomically with admission. A newly authenticated UUID must
// not be closed merely because it shares a user ID with the old credential.
func (m *DeviceManager) UpdateUsers(current []model.UserSpec) int {
	identities := make(map[int]deviceIdentity, len(current))
	for _, u := range current {
		identities[u.ID] = deviceIdentity{uuid: u.UUID, limit: u.DeviceLimit}
	}
	closed := 0
	m.mu.Lock()
	for uid, u := range m.users {
		identity := identities[uid]
		if previous, existed := m.identities[uid]; existed && previous.uuid != identity.uuid {
			u.resetAdmissionEvidence()
		}
		u.setReplacementLimit(identity.limit)
	}
	m.identities = identities
	var closers []func()
	for _, l := range m.conns {
		if !m.identityAllowedLocked(l.userID, l.uuid) {
			closed++
			if closer := m.releaseLocked(l); closer != nil {
				closers = append(closers, closer)
			}
		}
	}
	m.mu.Unlock()
	closeDevices(closers)
	return closed
}

func (m *DeviceManager) identityAllowedLocked(uid int, uuid string) bool {
	if m.identities == nil {
		return true
	}
	current, ok := m.identities[uid]
	return ok && current.uuid == uuid
}

// CloseAll closes the leases acquired through this scope only and waits for
// their transport callbacks, so shutdown can collect final traffic afterwards.
// Unlike admission kicks, this is called only during kernel teardown.
func (m *DeviceManager) CloseAll() {
	m.mu.Lock()
	closers := make([]func(), 0, len(m.scoped))
	for _, l := range m.scoped {
		if closer := m.releaseLocked(l); closer != nil {
			closers = append(closers, closer)
		}
	}
	m.mu.Unlock()
	for _, close := range closers {
		close()
	}
}

func (m *DeviceManager) closeUserLocked(u *deviceUser) []func() {
	closers := make([]func(), 0, len(u.conns))
	for _, l := range u.conns {
		if closer := m.releaseLocked(l); closer != nil {
			closers = append(closers, closer)
		}
	}
	return closers
}

func (m *DeviceManager) releaseLocked(l *DeviceLease) func() {
	if l.closed {
		return nil
	}
	l.closed = true
	u := m.users[l.userID]
	delete(u.conns, l.id)
	delete(m.conns, l.id)
	delete(l.manager.scoped, l.id)
	u.leaveLocked(l)
	return l.closer
}

// leaveLocked gives up the lease's IP, unless its client's absence already did.
// The IP keeps the lease's last uplink while other connections hold it open, and
// nothing once none do.
func (u *deviceUser) enterLocked(ip string, remote bool) {
	held := u.ips[ip]
	if held.count == 0 {
		held.remoteFirst = remote
		held.priorDeparture = max(u.remoteDepartures[ip].snapshot, u.forgottenDeparture)
	}
	held.count++
	u.ips[ip] = held
}

func (u *deviceUser) leaveLocked(l *DeviceLease) {
	if l.away {
		return
	}
	held := u.ips[l.ip]
	held.count--
	if held.count == 0 {
		delete(u.ips, l.ip)
		delete(u.approved, l.ip)
		delete(u.uplink, l.ip)
		return
	}
	u.ips[l.ip] = held
	if at := l.activity.Load(); at > u.uplink[l.ip] {
		if u.uplink == nil {
			u.uplink = make(map[string]int64)
		}
		u.uplink[l.ip] = at
	}
}

// Transport closes may call back into Release or hold kernel-specific locks.
// Never execute them under the manager lock or on an admission call stack.
func closeDevices(closers []func()) {
	if len(closers) > 0 {
		go func() {
			for _, close := range closers {
				close()
			}
		}()
	}
}

type DeviceLease struct {
	manager  *DeviceManager
	userID   int
	uuid     string
	ip       string
	id       string
	number   uint64
	limit    int   // when the lease was acquired or last rebound
	opened   int64 // when it took its current IP, on the clock of activity
	away     bool  // the client stopped answering, so the lease does not hold its IP
	closed   bool
	closer   func()
	source   TCPSource
	activity atomic.Int64
}

func (l *DeviceLease) ID() string { return l.id }

func (l *DeviceLease) Bind(close func()) bool {
	m := l.manager
	m.mu.Lock()
	if l.closed {
		m.mu.Unlock()
		close()
		return false
	}
	l.closer = close
	m.mu.Unlock()
	return true
}

func normalizedTCPSource(source TCPSource) TCPSource {
	source.Client = netip.AddrPortFrom(source.Client.Addr().Unmap().WithZone(""), source.Client.Port())
	if !source.Client.IsValid() || source.Port == 0 {
		return TCPSource{}
	}
	return source
}

// SetSource records the TCP connection that first carries the lease. Rebind
// changes it together with the lease's IP.
func (l *DeviceLease) SetSource(source TCPSource) {
	l.manager.mu.Lock()
	l.source = normalizedTCPSource(source)
	l.manager.mu.Unlock()
}

func (l *DeviceLease) Release() {
	m := l.manager
	m.mu.Lock()
	m.releaseLocked(l)
	m.mu.Unlock()
}

// MarkActivity records client uplink for local replacement and panel checks.
func (l *DeviceLease) MarkActivity() {
	if l != nil {
		l.activity.Store(time.Since(deviceActivityStart).Nanoseconds())
	}
}

// SourcePorts returns the node's ports that current leases arrived on: the
// configured one and, after a change, earlier ones that still drain.
func (m *DeviceManager) SourcePorts() []uint16 {
	m.mu.Lock()
	defer m.mu.Unlock()
	ports := make(map[uint16]bool)
	for _, l := range m.conns {
		if l.source.Port != 0 {
			ports[l.source.Port] = true
		}
	}
	return slices.Sorted(maps.Keys(ports))
}

// UpdatePeers has the connections whose client stopped answering give up their
// IP, and closes them if it does not return. One that returns takes its IP
// again if it still fits the limit. Otherwise another device took the place
// meanwhile, and the connection is closed without a ban. A connection that is
// not listed, because it is ending, holds its IP like one that returns.
func (m *DeviceManager) UpdatePeers(peers TCPPeers) {
	if peers == nil {
		return
	}
	m.mu.Lock()
	var limits map[string]int
	if m.identities == nil && m.limiter != nil {
		limits = m.limiter.deviceLimits()
	}
	globalFresh := !m.globalUpdate.IsZero() && m.now().Sub(m.globalUpdate) <= globalDeviceTTL
	var closers []func()
	var returned []*DeviceLease
	for _, l := range m.conns {
		peer, _ := peers.peer(l.source)
		switch {
		case peer.gone():
			if closer := m.releaseLocked(l); closer != nil {
				closers = append(closers, closer)
			}
		case peer.away():
			m.users[l.userID].leaveLocked(l)
			l.away = true
		case l.away:
			returned = append(returned, l)
		}
	}
	// Only after every client that left did so, and the newest first, so that the
	// result does not depend on the order of the connections.
	slices.SortFunc(returned, func(a, b *DeviceLease) int { return cmp.Compare(b.number, a.number) })
	selected := make(map[int]*deviceSet)
	refused := make(map[deviceKey]bool) // a place taken here is not given up again below
	for _, l := range returned {
		u, key := m.users[l.userID], deviceKey{l.userID, l.ip}
		limit := l.limit
		if identity, ok := m.identities[l.userID]; ok {
			limit = identity.limit
		} else if limits != nil {
			limit = limits[l.uuid]
		}
		if refused[key] || !m.restoreIPLocked(selected, l, u, limit, globalFresh) {
			refused[key] = true
			if closer := m.releaseLocked(l); closer != nil {
				closers = append(closers, closer)
			}
			continue
		}
		l.away = false
		u.enterLocked(l.ip, m.remoteLocked(l.userID)[l.ip] != 0)
	}
	m.mu.Unlock()
	closeDevices(closers)
}

// restoreIPLocked uses the live local set and the snapshot's remote addresses.
// It builds the union once per returning user, then adds each accepted IP.
func (m *DeviceManager) restoreIPLocked(selected map[int]*deviceSet, l *DeviceLease, u *deviceUser, limit int, globalFresh bool) bool {
	if u.ips[l.ip].count > 0 {
		return true
	}
	devices := selected[l.userID]
	if devices == nil {
		if limit <= 0 {
			return true
		}
		devices = new(deviceSet)
		for ip := range u.ips {
			devices.add(ip)
		}
		if globalFresh {
			for ip := range m.remoteLocked(l.userID) {
				devices.add(ip)
			}
		}
		selected[l.userID] = devices
	}
	return devices.tryAdd(l.ip, limit)
}

// ObserveUser reads the open IPs directly rather than using the reporting
// tracker, with the time since each last sent client data. An IP that has sent
// none is absent from idle. live lists the IPs whose clients are known to be
// connected, whether or not they send anything. proxyLive is the subset with a
// connection through a listener that handles PROXY headers. Without peers
// nothing is known about the clients.
func (m *DeviceManager) ObserveUser(userID int, peers TCPPeers) (ips []string, idle map[string]time.Duration, live, proxyLive []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ips, idle, live = []string{}, make(map[string]time.Duration), []string{}
	u := m.users[userID]
	if u == nil {
		return
	}
	seen := make(map[string]bool)
	proxySeen := make(map[string]bool)
	for _, l := range u.conns {
		if peer, known := peers.peer(l.source); known && peer.connected() && !l.away {
			if !seen[l.ip] {
				seen[l.ip] = true
				live = append(live, l.ip)
			}
			if l.source.ProxyHeaders && !proxySeen[l.ip] {
				proxySeen[l.ip] = true
				proxyLive = append(proxyLive, l.ip)
			}
		}
	}
	ips = localIPs(u, "")
	last := maps.Clone(u.uplink)
	if last == nil {
		last = make(map[string]int64)
	}
	for _, l := range u.conns {
		if !l.away {
			last[l.ip] = max(last[l.ip], l.activity.Load())
		}
	}
	now := time.Since(deviceActivityStart)
	for ip, at := range last {
		if at > 0 {
			idle[ip] = max(0, now-time.Duration(at))
		}
	}
	return
}

func (l *DeviceLease) Rebind(uuid, ip string, limit int) error {
	return l.RebindContext(context.Background(), uuid, ip, limit, TCPSource{})
}

// RebindContext checks the replacement IP after accounting for the lease it
// replaces, and switches the carrier under the same lock. An unsuccessful
// cross-node check leaves the old lease and carrier in place.
func (l *DeviceLease) RebindContext(ctx context.Context, uuid, ip string, limit int, source TCPSource) error {
	m := l.manager
	ip = deviceIP(ip)
	source = normalizedTCPSource(source)
	var approved *handoffCall
	var stopWaiting context.CancelFunc
	for {
		m.mu.Lock()
		if approved != nil && ctx.Err() != nil {
			m.mu.Unlock()
			return errors.Join(ErrDeviceHandoff, ctx.Err())
		}
		if l.closed {
			m.mu.Unlock()
			return ErrConnectionClosed
		}
		if uuid != l.uuid || !m.identityAllowedLocked(l.userID, uuid) {
			m.mu.Unlock()
			return ErrUserRevoked
		}
		limit = m.admissionLimitLocked(l.userID, uuid, limit, approved != nil)
		u := m.users[l.userID]
		oldIP := l.ip
		if l.away {
			oldIP = "" // already given up
		}
		admission, closers, banIPs, err := m.checkLocked(u, l.userID, ip, limit, oldIP, approved)
		if err != nil {
			if err == ErrDeviceHandoff {
				if stopWaiting == nil {
					ctx, stopWaiting = context.WithTimeout(ctx, handoffAdmissionTimeout)
					defer stopWaiting()
				}
				call := m.joinHandoffLocked(ctx, u, l.userID, ip, admission, limit)
				m.mu.Unlock()
				if call == nil {
					return ErrDeviceHandoff
				}
				if err := m.waitHandoff(ctx, call); err != nil {
					return errors.Join(ErrDeviceHandoff, err)
				}
				approved = call
				continue
			}
			m.mu.Unlock()
			if len(banIPs) > 0 {
				logDeviceKick(l.userID, ip, limit, banIPs)
			}
			closeDevices(closers)
			return err
		}
		if admission.approved != nil {
			u.approve(ip, admission.approved, m.remoteLocked(l.userID))
		}
		// The lease itself moves to the new IP; the others of a replaced IP end.
		closers = m.replaceLocked(u, ip, admission, l)
		// Add first: rebinding the only lease to its own IP keeps the approval.
		u.enterLocked(ip, m.remoteLocked(l.userID)[ip] != 0)
		u.leaveLocked(l)
		if l.ip != ip {
			l.activity.Store(0)
			l.opened = time.Since(deviceActivityStart).Nanoseconds()
		}
		l.ip, l.away, l.limit, l.source = ip, false, limit, source
		m.mu.Unlock()
		if len(admission.replaced) > 0 {
			logDeviceReplaced(l.userID, ip, admission.replaced)
		}
		closeDevices(closers)
		return nil
	}
}
