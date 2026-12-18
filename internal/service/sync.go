package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
)

// Every input runs one pass on the service loop: a mailbox drain (push
// events and connectivity, both transports), a poll result, a poll tick, or
// a config to apply now (certificate ready). A pass
//
//  1. applies connectivity and device state,
//  2. decides the user list and config this input allows,
//  3. applies revocations, key changes and tighter limits to the running
//     listener; grants wait while a config change may replace it,
//  4. converges listeners: converge is the only caller that starts,
//     reloads, switches or rebuilds them from a pass,
//  5. gives the running listener the full accepted list.
//
// Every list handed to a kernel drops identities that a still-queued push
// revokes (see withoutQueuedRevocations): a start that overlaps a
// revocation does not reopen it. The next pass applies the rest.
type syncInput struct {
	batch  *controlplane.MailboxState
	result *pullResult
	config *model.NodeSpec // apply this config now
	tick   bool
}

func (s *Service) syncPass(ctx context.Context, in syncInput) {
	var users []model.UserSpec // nil: no change
	var regranted map[int]struct{}
	spec := in.config
	poll := false
	if b := in.batch; b != nil {
		poll = s.applyPushStatus(ctx, *b)
		s.applyPushDevices(ctx, *b)
		if b.NeedsReconcile || b.Disconnected {
			s.wsResyncPending.Store(true)
			poll = true
		}
		if b.NeedsReconcile {
			nlog.Core().Warn("ws state may be stale, scheduling REST reconciliation")
		}
		if b.ConfigErr != nil || b.HasConfig {
			spec = s.pushedConfig(*b)
		}
		if b.HasUsers {
			users, regranted = b.Users, b.Regranted
			if s.pullActive.Load() {
				s.pollTouched.record(b.DeltaUserIDs)
			}
		}
	}
	if r := in.result; r != nil {
		spec = s.polledConfig(*r)
		users = s.polledUsers(*r)
		poll = s.pollFollow && !r.partialPoll
		s.pollFollow = false
		s.pollTouched = pollUserChanges{}
		s.pullActive.Store(false)
	}
	recover := in.tick || in.result != nil
	if users != nil || spec != nil || recover {
		s.applySync(ctx, users, regranted, spec, recover)
	}
	if recover {
		s.refreshActiveCertificate(ctx)
	}
	if poll {
		s.requestPoll(ctx)
	}
}

func (s *Service) applySync(ctx context.Context, users []model.UserSpec, regranted map[int]struct{}, spec *model.NodeSpec, recover bool) {
	if s.kernelUsers == nil && s.kernel.IsRunning() {
		// Started before any list was recorded: it serves the accepted list.
		s.kernelUsers = s.lastUsers
	}
	// Only meaningful within one pass: set by the hot update below, settled
	// by converge or by the final syncKernelUsers.
	s.kernelStale = false
	changed := false
	if users != nil && (len(regranted) > 0 || computeUserHash(users) != s.lastUserHash) {
		if s.nodeLog != nil {
			s.nodeLog.Info(fmt.Sprintf("users updated, %d users", len(users)))
		}
		s.updateUserState(users)
		changed = true
	}
	if s.kernel.IsRunning() {
		target := s.lastUsers
		if spec != nil && computeConfigHash(spec) != s.lastConfigHash {
			// The listener may be replaced: new grants go to its successor.
			// An empty intersection revokes everyone on the old listener.
			target, _ = restrictedUsers(target, s.kernelUsers)
		}
		// End the sessions of an identity that was interrupted within the
		// batch, even though the final list authorizes it again.
		if len(regranted) > 0 {
			target = slices.DeleteFunc(slices.Clone(target), func(u model.UserSpec) bool {
				_, interrupted := regranted[u.ID]
				return interrupted
			})
		}
		// Hot update only: a kernel that needs a rebuild for this gets one
		// below, after converge has settled which listener to build.
		s.syncKernelUsers(ctx, target, false)
		// If a hot update could not remove interrupted identities (e.g. a
		// non-hot inbound before a route reload or rebuild), end their
		// pre-interruption leases immediately so they cannot survive.
		if len(regranted) > 0 && s.kernelStale && s.devices != nil {
			for uid := range regranted {
				s.devices.CloseUser(uid)
			}
		}
	}
	s.converge(ctx, spec, recover || changed, changed)
	if !s.kernel.IsRunning() {
		// Nothing to update, and converge has made this pass's one attempt
		// to start it.
		return
	}
	if len(s.lastUsers) == 0 && s.lastUserHash != "" {
		// The accepted list is empty (not merely unknown): nobody is left to
		// serve, as when a config is applied without users. converge starts
		// the listener again with the next grant.
		s.stopAndCollect(ctx, s.kernel)
		return
	}
	s.syncKernelUsers(ctx, s.lastUsers, true)
	// A rebuild that failed closed is retried once with the accepted list.
	s.converge(ctx, nil, true, changed)
}

// converge settles the listener on the config to apply, or on the active
// config if there is none or it cannot be applied.
func (s *Service) converge(ctx context.Context, spec *model.NodeSpec, recover, usersChanged bool) {
	if spec != nil {
		if err := s.applyNodeConfig(ctx, spec); err != nil {
			s.pendingConfig = spec
			if err != errCertificateUnavailable && err != errKernelSwitchDeferred {
				nlog.Core().Warn("config update failed; retaining previous configuration", "error", err)
			}
			recover = true
		} else {
			s.pendingConfig = nil
		}
	}
	if recover && !s.kernel.IsRunning() && len(s.withoutQueuedRevocations(s.lastUsers)) > 0 && s.lastConfig != nil {
		if !s.startKernel(s.lastConfig, s.lastUsers) && usersChanged {
			s.userRefetch = true
		}
	}
}

// syncKernelUsers makes the running kernel serve target. A list the kernel
// cannot hot-swap is rebuilt when rebuild is set; otherwise the kernel is
// marked stale and the next start, reload or rebuild settles it. If the
// rebuild fails too, credentials it revokes must not stay reachable.
func (s *Service) syncKernelUsers(ctx context.Context, target []model.UserSpec, rebuild bool) {
	if !s.kernel.IsRunning() {
		return
	}
	target = s.withoutQueuedRevocations(target)
	// Most passes reuse the same list. Preserve order-independent equality
	// when a filtered snapshot presents the same users in another order.
	if !s.kernelStale && (slices.Equal(target, s.kernelUsers) ||
		(len(target) == len(s.kernelUsers) && computeUserHash(target) == computeUserHash(s.kernelUsers))) {
		return
	}
	revokes := len(restrictedOut(s.kernelUsers, target)) > 0
	// A refused update is not retried: the kernel accepts a list with the
	// identities it already has, which would hide the refused change.
	err := errors.New("an earlier update was refused")
	if s.kernelStale {
		revokes = revokes || s.staleRevokes
	} else {
		var added, removed int
		if added, removed, err = s.kernel.UpdateUsers(target); err == nil {
			s.kernelUsers = target
			if s.nodeLog != nil && (added > 0 || removed > 0) {
				s.nodeLog.Info(fmt.Sprintf("users updated: +%d -%d", added, removed))
			}
			return
		}
	}
	if !rebuild {
		s.kernelStale, s.staleRevokes = true, revokes
		return
	}
	nlog.Core().Warn(fmt.Sprintf("UpdateUsers failed, rebuilding kernel: %v", err))
	if len(target) == 0 {
		// Every user was revoked: nothing is left to serve.
		s.stopAndCollect(ctx, s.kernel)
		return
	}
	restore := s.kernelUsers
	if revokes {
		// Roll back configuration only, never to revoked credentials.
		restore = nil
	}
	if err := s.rebuildKernel(ctx, s.lastConfig, target, restore, s.appliedState.TLS, s.appliedState.CustomConfig, &s.userRebuildRetry); err != nil {
		nlog.Core().Error("kernel rebuild for user update failed", "error", err)
		s.userRefetch = true
		if revokes {
			// A failed or deferred rebuild may still serve the old credentials.
			// Fail closed; converge restarts with the accepted list.
			s.stopAndCollect(ctx, s.kernel)
		} else if s.kernel.IsRunning() {
			// Keep the state the kernel runs with until the panel is re-read.
			s.restoreUserState(s.kernelUsers, computeUserHash(s.kernelUsers))
			s.kernelStale = false
		}
		return
	}
	if s.kernel.IsRunning() {
		s.recordKernelStarted(s.lastConfig, target, s.appliedState.TLS)
	} else {
		s.appliedState.Users = nil
	}
}

// errNoActiveUsers reports that every candidate user already has a queued
// revocation in the mailbox, so no listener should be started for them.
var errNoActiveUsers = errors.New("all users revoked by queued update")

// startOn and reloadOn are the only calls that hand a user list to a new
// listener. Credentials a queued push revokes are left out.
func (s *Service) startOn(k kernel.Kernel, spec *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	users = s.withoutQueuedRevocations(users)
	if len(users) == 0 {
		return errNoActiveUsers
	}
	if err := k.Start(spec, users, tls); err != nil {
		return err
	}
	s.kernelUsers, s.kernelStale = users, false
	return nil
}

func (s *Service) reloadOn(spec *model.NodeSpec, tls kernel.TLSCert) error {
	users := s.withoutQueuedRevocations(s.lastUsers)
	if len(users) == 0 {
		return errNoActiveUsers
	}
	if err := s.kernel.Reload(spec, users, tls); err != nil {
		return err
	}
	s.kernelUsers, s.kernelStale = users, false
	return nil
}

func (s *Service) withoutQueuedRevocations(users []model.UserSpec) []model.UserSpec {
	if s.mailbox == nil {
		return users
	}
	pending, regranted, ok := s.mailbox.PendingUsers(s.mailboxBaseline())
	if !ok {
		return users
	}
	// Only identities are dropped. A queued limit change takes effect when
	// its push is applied together with the limiter the kernel reads; a list
	// that carried it early would hide that update from syncKernelUsers.
	keys := make(map[int]string, len(pending))
	for _, u := range pending {
		if _, interrupted := regranted[u.ID]; !interrupted {
			keys[u.ID] = u.UUID
		}
	}
	kept := make([]model.UserSpec, 0, len(users))
	for _, u := range users {
		if uuid, ok := keys[u.ID]; ok && uuid == u.UUID {
			kept = append(kept, u)
		}
	}
	return kept
}

// restrictedOut lists the users in from that to does not authorize with
// the same key.
func restrictedOut(from, to []model.UserSpec) []model.UserSpec {
	kept := make(map[int]string, len(to))
	for _, u := range to {
		kept[u.ID] = u.UUID
	}
	var out []model.UserSpec
	for _, u := range from {
		if uuid, ok := kept[u.ID]; !ok || uuid != u.UUID {
			out = append(out, u)
		}
	}
	return out
}

// restrictedUsers keeps the users of list that baseline authorizes with the
// same key, each with the stricter of both limits. changed reports any
// difference from list.
func restrictedUsers(list, baseline []model.UserSpec) (_ []model.UserSpec, changed bool) {
	known := make(map[int]model.UserSpec, len(baseline))
	for _, user := range baseline {
		known[user.ID] = user
	}
	stricterLimit := func(a, b int) int {
		if a <= 0 {
			return b
		}
		if b <= 0 {
			return a
		}
		return min(a, b)
	}
	confirmed := make([]model.UserSpec, 0, len(list))
	for _, user := range list {
		current, ok := known[user.ID]
		if !ok || user.UUID != current.UUID {
			changed = true
			continue
		}
		if user.SpeedLimit != current.SpeedLimit || user.DeviceLimit != current.DeviceLimit {
			changed = true
		}
		user.SpeedLimit = stricterLimit(user.SpeedLimit, current.SpeedLimit)
		user.DeviceLimit = stricterLimit(user.DeviceLimit, current.DeviceLimit)
		confirmed = append(confirmed, user)
	}
	return confirmed, changed
}

// ─── Push input ─────────────────────────────────────────────────────────────

func (s *Service) mailboxBaseline() []model.UserSpec {
	if s.lastUsers == nil && s.lastUserHash != "" {
		return []model.UserSpec{}
	}
	return s.lastUsers
}

func (s *Service) drainMailbox(ctx context.Context) {
	state := s.mailbox.DrainIfReady(s.mailboxBaseline())
	s.syncPass(ctx, syncInput{batch: &state})
}

// Each bootstrap drain may only narrow the previous one. In particular a
// grant received during Start cannot undo a removal seen before Start.
func (s *Service) drainBootstrap() controlplane.MailboxState {
	baseline := s.mailboxBaseline()
	state := s.mailbox.DrainIfReady(baseline)
	if !state.HasUsers {
		return state
	}
	users, changed := restrictedUsers(state.Users, baseline)
	state.Users = slices.DeleteFunc(users, func(u model.UserSpec) bool {
		_, interrupted := state.Regranted[u.ID]
		return interrupted
	})
	state.Regranted = nil
	state.DeltaUserIDs = []int{}
	state.NeedsReconcile = state.NeedsReconcile || changed || len(state.Users) != len(users)
	return state
}

func (s *Service) pushedConfig(b controlplane.MailboxState) *model.NodeSpec {
	s.wsConfigRevision++
	if b.ConfigErr != nil {
		s.discardPendingConfig(b.ConfigErr)
		return nil
	}
	if computeConfigHash(b.Config) == s.lastConfigHash && s.clearWithdrawnCandidate() {
		// The panel reaffirmed the active config and withdrew any candidate.
		// A queued re-apply of the active config (renewal) still runs.
		return nil
	}
	return b.Config
}

// applyPushStatus reports whether connectivity changed. On disconnect the
// panel clears this node's devices; on reconnect both sides start over.
func (s *Service) applyPushStatus(ctx context.Context, b controlplane.MailboxState) bool {
	if !b.StatusChanged {
		return false
	}
	if b.Disconnected {
		// The mailbox reports each disconnect once, also one that follows a
		// reconnect within the same batch.
		s.metricsMu.Lock()
		if s.wsDisconnectAt.IsZero() {
			s.wsDisconnectAt = time.Now()
		}
		s.metricsMu.Unlock()
		s.logNode("ws disconnected")
		s.kernel.ClearGlobalDevices()
		// Fence REST device polls that predate the cleared transport state.
		s.wsDeviceRevision++
	}
	if b.Connected {
		// Fence every REST global-device read launched while disconnected. The
		// refresh below is pending-aware, so reconnect cannot keep an older one.
		s.wsDeviceRevision++
		s.refreshGlobalDevicesAsync(ctx, s.wsDeviceRevision, false, true)
		s.metricsMu.Lock()
		s.wsDisconnectAt = time.Time{}
		s.metricsMu.Unlock()
		s.logNode("ws connected")
	}
	// Re-push devices so global limits do not wait for the next report tick.
	s.reportDevices(ctx)
	return true
}

// applyPushDevices applies device state. The mailbox already dropped any
// snapshot that predates the last disconnect.
func (s *Service) applyPushDevices(ctx context.Context, b controlplane.MailboxState) {
	if b.DeviceReview {
		s.wakeDeviceHandoff()
	}
	s.devices.ApplyDeviceBans(b.DeviceBans)
	if b.HasDevices {
		s.wsDeviceRevision++
		s.applyGlobalDevices(b.Devices)
	}
	if b.FetchDevices {
		s.refreshGlobalDevicesAsync(ctx, s.wsDeviceRevision, false, true)
	}
}

func (s *Service) logNode(msg string) {
	if s.nodeLog != nil {
		s.nodeLog.Info(msg)
	} else {
		nlog.Core().Info(msg)
	}
}

// ─── Poll input ─────────────────────────────────────────────────────────────

// pollUserChanges records the pushed user changes applied while a poll was
// in flight. A delta reaffirms only the IDs it names; a full push replaces
// the whole snapshot.
type pollUserChanges struct {
	full bool
	ids  map[int]struct{}
}

func (p *pollUserChanges) record(deltaIDs []int) {
	if deltaIDs == nil {
		p.full = true
		return
	}
	if p.ids == nil {
		p.ids = make(map[int]struct{})
	}
	for _, id := range deltaIDs {
		p.ids[id] = struct{}{}
	}
}

// polledUsers never lets a poll that crossed a push expand access. For IDs
// the push did not name, the poll's removals and tighter limits still apply.
func (s *Service) polledUsers(r pullResult) []model.UserSpec {
	if r.users == nil {
		return nil
	}
	touched := s.pollTouched
	if touched.full || len(touched.ids) > 0 {
		// The client caches this list's ETag although the node did not take
		// it. Re-read on the next poll instead of trusting a 304.
		s.userRefetch = true
		if touched.full {
			return nil
		}
		safe, _ := restrictedUsers(r.users, s.lastUsers)
		out := slices.DeleteFunc(safe, func(u model.UserSpec) bool {
			_, pushed := touched.ids[u.ID]
			return pushed
		})
		for _, u := range s.lastUsers {
			if _, pushed := touched.ids[u.ID]; pushed {
				out = append(out, u)
			}
		}
		return out
	}
	if s.pollFollow && s.wsResyncPending.Load() {
		// This read predates a gap. Apply restrictions, but only a read
		// started after the gap can confirm grants or finish reconciliation.
		safe, _ := restrictedUsers(r.users, s.lastUsers)
		return safe
	}
	s.restUserHash = r.userHash
	s.userRefetch = false
	if !r.partialPoll {
		s.wsResyncPending.Store(false)
	}
	if r.userHash == s.lastUserHash {
		return nil
	}
	return r.users
}

func (s *Service) polledConfig(r pullResult) *model.NodeSpec {
	if r.devices.Users != nil {
		if r.wsDeviceRevision == s.wsDeviceRevision &&
			r.deviceFetchRevision >= s.deviceFetchFloor.Load() &&
			r.deviceFetchRevision > s.appliedDeviceFetchRevision {
			s.applyGlobalDevices(r.devices)
			s.appliedDeviceFetchRevision = r.deviceFetchRevision
		} else {
			nlog.Core().Debug("discarding stale polled devices")
		}
	}
	if r.wsConfigRevision != s.wsConfigRevision {
		// A WS config arrived while this poll was in flight; it is newer.
	} else if r.currentConfigErr != nil {
		// The panel returned a config this node cannot run. Withdraw the
		// earlier candidate even if the current body could not be decoded.
		s.discardPendingConfig(r.currentConfigErr)
	} else if r.config != nil {
		s.setPolledCandidate(r.config)
	} else if r.currentConfig != nil {
		// A 304 or partial poll still identifies the config the panel serves.
		current := computeConfigHash(r.currentConfig)
		switch {
		case s.pendingConfig != nil && current == computeConfigHash(s.pendingConfig):
		case current == s.lastConfigHash:
			s.clearWithdrawnCandidate()
		default:
			s.setPolledCandidate(r.currentConfig)
		}
	}
	if r.partialPoll {
		return nil // Wait for a complete poll before applying a candidate.
	}
	spec := s.pendingConfig
	retryCert := s.certTarget != nil && !s.certInFlight && !time.Now().Before(s.certRetryAt)
	if spec == nil && (retryCert || s.lastConfigHash == "") {
		spec = s.lastConfig
	}
	return spec
}

// requestPoll starts a poll, or one more after the poll in flight: data
// pushed during that poll may predate its snapshot.
func (s *Service) requestPoll(ctx context.Context) {
	if s.pullActive.Load() {
		s.pollFollow = true
		return
	}
	s.pullViaAPIAsync(ctx)
}
