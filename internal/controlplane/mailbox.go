package controlplane

import (
	"maps"
	"slices"
	"sync"

	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
)

// MailboxState is the coalesced snapshot drained from a NodeMailbox.
type MailboxState struct {
	Config *model.NodeSpec
	// ConfigErr is set when the latest config event could not be applied to
	// this node; any earlier buffered config was withdrawn with it.
	ConfigErr error
	Users     []model.UserSpec
	// DeltaUserIDs lists the IDs that pushed deltas named. It is nil when a
	// full snapshot set Users.
	DeltaUserIDs []int
	// Regranted marks identities that were removed or replaced within the
	// batch and authorized again. Their previous sessions must end.
	Regranted map[int]struct{}
	// StatusChanged reports push connectivity since the last drain.
	// Disconnected is set if any disconnect happened, Connected is the latest.
	StatusChanged  bool
	Connected      bool
	Disconnected   bool
	Devices        panel.DevicesResponse
	FetchDevices   bool
	DeviceBans     map[int]int64
	DeviceReview   bool
	HasConfig      bool
	HasUsers       bool
	HasDevices     bool
	NeedsReconcile bool
}

// NodeMailbox buffers WS events for a machine-mode node service that is not
// yet ready to process them. Events are coalesced (latest-wins) and drained
// as a single snapshot once the service marks the mailbox as ready.
type NodeMailbox struct {
	mu             sync.Mutex
	ready          bool
	config         *model.NodeSpec
	configErr      error
	users          []model.UserSpec // pending full snapshot, including an empty list
	userDeltas     map[int]mailboxUserDelta
	fullIndex      map[int]string // lazy, only for overlapping updates
	regranted      map[int]struct{}
	statusKnown    bool // false until the first report or SeedStatus
	statusChanged  bool
	connected      bool
	disconnected   bool
	devices        panel.DevicesResponse
	fetchDevices   bool
	deviceBans     map[int]int64
	deviceReview   bool
	dirtyConfig    bool
	dirtyDevices   bool
	needsReconcile bool
	notifyCh       chan struct{}
}

type mailboxUserDelta struct {
	user    model.UserSpec
	removed bool
}

func NewNodeMailbox() *NodeMailbox {
	return &NodeMailbox{notifyCh: make(chan struct{}, 1)}
}

func (m *NodeMailbox) MarkReady() {
	m.mu.Lock()
	m.ready = true
	m.mu.Unlock()
	m.notify()
}

// recordGrant keeps an interruption that last-writer-wins would erase: a
// grant after a pending removal or key change. Limits do not change identity.
func (m *NodeMailbox) recordGrant(u model.UserSpec) {
	if prev, ok := m.userDeltas[u.ID]; ok {
		if !prev.removed && prev.user.UUID == u.UUID {
			return
		}
	} else {
		if m.users == nil {
			return
		}
		if m.fullIndex == nil {
			m.fullIndex = make(map[int]string, len(m.users))
			for _, v := range m.users {
				m.fullIndex[v.ID] = v.UUID
			}
		}
		if uuid, ok := m.fullIndex[u.ID]; ok && uuid == u.UUID {
			return
		}
	}
	if m.regranted == nil {
		m.regranted = make(map[int]struct{})
	}
	m.regranted[u.ID] = struct{}{}
}

// SeedStatus tells a new mailbox what the shared push connection already
// is, so that a later report of the same state is not taken for a change.
func (m *NodeMailbox) SeedStatus(connected bool) {
	m.mu.Lock()
	m.statusKnown, m.connected = true, connected
	m.mu.Unlock()
}

// ForgetStatus makes the next report count as a change. The service calls
// it when it adopts a new push client, whose first report says where that
// client stands, whatever the previous one last reported.
func (m *NodeMailbox) ForgetStatus() {
	m.mu.Lock()
	m.statusKnown = false
	m.mu.Unlock()
}

// ApplyStatus records a change in push connectivity. The transport repeats
// "disconnected" after every failed dial (panel/ws.go Run); only the first
// one is a disconnect, and consumers act on it once. A disconnect discards
// the buffered device snapshot: the panel drops this node's devices when
// the socket closes. Bans and fetch requests are kept.
func (m *NodeMailbox) ApplyStatus(status StatusChange) {
	m.mu.Lock()
	changed := !m.statusKnown || m.connected != status.Connected
	if !changed && !status.NeedsResync {
		m.mu.Unlock()
		return
	}
	if changed {
		m.statusKnown = true
		m.statusChanged = true
		m.connected = status.Connected
		if !status.Connected {
			m.disconnected = true
			m.devices = panel.DevicesResponse{}
			m.dirtyDevices = false
		}
	}
	m.needsReconcile = m.needsReconcile || status.NeedsResync
	m.mu.Unlock()
	m.notify()
}

func (m *NodeMailbox) Apply(event Event) {
	m.mu.Lock()
	changed := false

	switch event.Type {
	case EventSyncConfig:
		if event.ConfigErr != nil {
			// Latest wins: the panel replaced any buffered candidate with a
			// config this node cannot run.
			m.config = nil
			m.dirtyConfig = false
			m.configErr = event.ConfigErr
			changed = true
		} else if event.Config != nil {
			m.config = cloneNodeSpec(event.Config)
			m.dirtyConfig = true
			m.configErr = nil
			changed = true
		}
	case EventSyncUsers:
		if event.Users != nil {
			if m.users != nil || len(m.userDeltas) > 0 {
				for _, user := range event.Users {
					m.recordGrant(user)
				}
			}
			m.fullIndex = nil
			m.users = cloneUsers(event.Users)
			m.userDeltas = nil // This snapshot supersedes all earlier deltas.
			changed = true
		}
	case EventSyncDevices:
		if event.DeviceReview {
			m.deviceReview = true
			changed = true
		}
		if event.Devices.Users != nil {
			m.devices = panel.DevicesResponse{
				Users: cloneDeviceUsers(event.Devices.Users), LocalOnly: cloneDeviceUsers(event.Devices.LocalOnly),
			}
			m.dirtyDevices = true
			m.fetchDevices = false
			changed = true
		}
		if event.FetchDevices {
			m.fetchDevices = true
			changed = true
		}
		if len(event.DeviceBans) > 0 {
			if m.deviceBans == nil {
				m.deviceBans = make(map[int]int64, len(event.DeviceBans))
			}
			for uid, deadline := range event.DeviceBans {
				m.deviceBans[uid] = max(m.deviceBans[uid], deadline)
			}
			changed = true
		}
	case EventSyncUserDelta:
		if len(event.DeltaUsers) > 0 {
			if event.DeltaAction != "add" && event.DeltaAction != "remove" {
				m.needsReconcile = true
			} else {
				if m.userDeltas == nil {
					m.userDeltas = make(map[int]mailboxUserDelta)
				}
				for _, user := range event.DeltaUsers {
					if event.DeltaAction == "add" {
						m.recordGrant(user)
					}
					m.userDeltas[user.ID] = mailboxUserDelta{user: user, removed: event.DeltaAction == "remove"}
				}
			}
			changed = true
		}
	}
	m.mu.Unlock()

	if changed {
		m.notify()
	}
}

func (m *NodeMailbox) notify() {
	select {
	case m.notifyCh <- struct{}{}:
	default:
	}
}

func (m *NodeMailbox) NotifyCh() <-chan struct{} { return m.notifyCh }

// PendingUsers previews, without consuming anything, the list a drain would
// produce from baseline and the identities interrupted on the way. ok is
// false when no user change is pending or its result is unknown.
func (m *NodeMailbox) PendingUsers(baseline []model.UserSpec) (users []model.UserSpec, regranted map[int]struct{}, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	users = baseline
	if m.users != nil {
		users = m.users
	} else if len(m.userDeltas) == 0 || baseline == nil {
		return nil, nil, false
	}
	if len(m.userDeltas) > 0 {
		users = applyUserDeltas(users, maps.Clone(m.userDeltas))
	}
	return slices.Clone(users), maps.Clone(m.regranted), true
}

// DrainIfReady applies pending deltas to the latest users known by the service
// unless the mailbox has a newer full WebSocket snapshot. A nil baseline means
// the service has not received a full user list yet.
func (m *NodeMailbox) DrainIfReady(users []model.UserSpec) MailboxState {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.ready {
		return MailboxState{}
	}
	state := MailboxState{NeedsReconcile: m.needsReconcile}
	state.ConfigErr, m.configErr = m.configErr, nil
	if m.dirtyConfig && m.config != nil {
		state.Config = cloneNodeSpec(m.config)
		state.HasConfig = true
		m.dirtyConfig = false
	}
	if m.users != nil {
		users = m.users
		state.HasUsers = true
	}
	if len(m.userDeltas) > 0 && users == nil {
		state.NeedsReconcile = true
	} else if len(m.userDeltas) > 0 {
		if m.users == nil {
			state.DeltaUserIDs = slices.Collect(maps.Keys(m.userDeltas))
		}
		state.Users = applyUserDeltas(users, m.userDeltas)
		state.HasUsers = true
	} else if state.HasUsers {
		state.Users = users
	}
	state.Regranted, m.regranted = m.regranted, nil
	m.users, m.userDeltas, m.fullIndex = nil, nil, nil
	state.StatusChanged, state.Connected, state.Disconnected = m.statusChanged, m.connected, m.disconnected
	m.statusChanged, m.disconnected = false, false
	if m.dirtyDevices && m.devices.Users != nil {
		state.Devices = m.devices
		state.HasDevices = true
		m.dirtyDevices = false
		m.devices = panel.DevicesResponse{}
	}
	state.DeviceBans, m.deviceBans = m.deviceBans, nil
	state.DeviceReview, m.deviceReview = m.deviceReview, false
	state.FetchDevices, m.fetchDevices = m.fetchDevices, false
	m.needsReconcile = false
	return state
}

func cloneNodeSpec(spec *model.NodeSpec) *model.NodeSpec {
	if spec == nil {
		return nil
	}
	clone := *spec
	if spec.NetworkSettings != nil {
		clone.NetworkSettings = make(map[string]interface{}, len(spec.NetworkSettings))
		for k, v := range spec.NetworkSettings {
			clone.NetworkSettings[k] = v
		}
	}
	if spec.TLSSettings != nil {
		clone.TLSSettings = make(map[string]interface{}, len(spec.TLSSettings))
		for k, v := range spec.TLSSettings {
			clone.TLSSettings[k] = v
		}
	}
	// An empty list stays one: the service compares configs by their JSON.
	clone.Routes = slices.Clone(spec.Routes)
	clone.CustomOutbounds = slices.Clone(spec.CustomOutbounds)
	if spec.CustomRoutes != nil {
		clone.CustomRoutes = make([]map[string]any, len(spec.CustomRoutes))
		for i, route := range spec.CustomRoutes {
			if route == nil {
				continue
			}
			copied := make(map[string]any, len(route))
			for k, v := range route {
				copied[k] = v
			}
			clone.CustomRoutes[i] = copied
		}
	}
	clone.CustomRouteRules = slices.Clone(spec.CustomRouteRules)
	if spec.CertConfig != nil {
		certCopy := *spec.CertConfig
		if spec.CertConfig.DNSEnv != nil {
			certCopy.DNSEnv = make(map[string]string, len(spec.CertConfig.DNSEnv))
			for k, v := range spec.CertConfig.DNSEnv {
				certCopy.DNSEnv[k] = v
			}
		}
		clone.CertConfig = &certCopy
	}
	if spec.Multiplex != nil {
		muxCopy := *spec.Multiplex
		if spec.Multiplex.Brutal != nil {
			brutalCopy := *spec.Multiplex.Brutal
			muxCopy.Brutal = &brutalCopy
		}
		clone.Multiplex = &muxCopy
	}
	return &clone
}

func cloneUsers(users []model.UserSpec) []model.UserSpec {
	if users == nil {
		return nil
	}
	cloned := make([]model.UserSpec, len(users))
	copy(cloned, users)
	return cloned
}

func cloneDeviceUsers(devices map[int][]string) map[int][]string {
	if devices == nil {
		return nil
	}
	cloned := make(map[int][]string, len(devices))
	for uid, ips := range devices {
		dup := make([]string, len(ips))
		copy(dup, ips)
		cloned[uid] = dup
	}
	return cloned
}

func applyUserDeltas(users []model.UserSpec, deltas map[int]mailboxUserDelta) []model.UserSpec {
	updated := make([]model.UserSpec, 0, len(users))
	for _, user := range users {
		if delta, ok := deltas[user.ID]; ok {
			delete(deltas, user.ID)
			if delta.removed {
				continue
			}
			user = delta.user
		}
		updated = append(updated, user)
	}
	for _, id := range slices.Sorted(maps.Keys(deltas)) {
		if delta := deltas[id]; !delta.removed {
			updated = append(updated, delta.user)
		}
	}
	return updated
}
