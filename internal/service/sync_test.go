package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/cert"
	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
)

// Acceptance tests for the sync flow (sync.go). The numbers refer to the
// acceptance list agreed for the sync rework.

var (
	userA = model.UserSpec{ID: 1, UUID: "11111111-1111-4111-8111-111111111111"}
	userB = model.UserSpec{ID: 2, UUID: "22222222-2222-4222-8222-222222222222"}
	userC = model.UserSpec{ID: 3, UUID: "33333333-3333-4333-8333-333333333333"}
)

// kernelCall records what a listener was given, in order.
type kernelCall struct {
	op    string // start, reload, update
	port  int
	users []model.UserSpec
}

// stagedKernel is a fake kernel that rebuilds through preflight, release
// and start, with a hook at each stage.
type stagedKernel struct {
	*fakeKernel
	calls     []kernelCall
	onCheck   func()
	onRelease func()
	inPlace   bool
}

func newStagedKernel() *stagedKernel {
	k := &stagedKernel{fakeKernel: &fakeKernel{}}
	k.startHook = func(spec *model.NodeSpec, users []model.UserSpec) error {
		k.calls = append(k.calls, kernelCall{op: "start", port: spec.ServerPort, users: slices.Clone(users)})
		return nil
	}
	k.onUpdateUsers = func(users []model.UserSpec) {
		k.calls = append(k.calls, kernelCall{op: "update", users: slices.Clone(users)})
	}
	return k
}

func (k *stagedKernel) Reload(spec *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	k.calls = append(k.calls, kernelCall{op: "reload", port: spec.ServerPort, users: slices.Clone(users)})
	return k.fakeKernel.Reload(spec, users, tls)
}

func (k *stagedKernel) CheckConfig(*model.NodeSpec, []model.UserSpec, kernel.TLSCert) error {
	if k.onCheck != nil {
		k.onCheck()
	}
	return nil
}
func (k *stagedKernel) CanReplaceInPlace(*model.NodeSpec) bool { return k.inPlace }
func (k *stagedKernel) ReleaseListeners() bool {
	if k.onRelease != nil {
		k.onRelease()
	}
	return true
}

// scriptedSource answers polls from a function.
type scriptedSource struct {
	kernelTestControlPlane
	poll  func() (controlplane.Snapshot, error)
	polls int
}

func (p *scriptedSource) Poll(context.Context) (controlplane.Snapshot, error) {
	p.polls++
	return p.poll()
}
func (p *scriptedSource) SupportsPolling() bool { return true }

func vmessAt(port int) *model.NodeSpec {
	return &model.NodeSpec{Protocol: "vmess", Network: "tcp", ServerPort: port}
}

// servingNode returns a node whose fake kernel serves users on port 20001.
func servingNode(t *testing.T, k kernel.Kernel, cp controlplane.ControlPlane, users ...model.UserSpec) *Service {
	t.Helper()
	if cp == nil {
		cp = &kernelTestControlPlane{}
	}
	s := NewWithControlPlane(&config.Config{Kernel: config.KernelConfig{Type: "singbox"}}, cp)
	s.kernel = k
	s.mailbox.MarkReady()
	s.updateUserState(users)
	s.applyConfigUpdate(context.Background(), vmessAt(20001))
	if !k.IsRunning() || s.pendingConfig != nil {
		t.Fatal("node did not start")
	}
	return s
}

func ids(users []model.UserSpec) []int {
	out := make([]int, 0, len(users))
	for _, u := range users {
		out = append(out, u.ID)
	}
	slices.Sort(out)
	return out
}

func waitPoll(t *testing.T, s *Service) pullResult {
	t.Helper()
	select {
	case r := <-s.pullResults:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("no poll result within 5s")
		return pullResult{}
	}
}

// 1. Ordinary pushes apply in place: no REST poll, no listener restart.
func TestSyncPushedUserChangesApplyInPlace(t *testing.T) {
	ctx := context.Background()
	k := newStagedKernel()
	src := &scriptedSource{poll: func() (controlplane.Snapshot, error) { return controlplane.Snapshot{}, nil }}
	s := servingNode(t, k, src, userA, userB)
	starts := k.startCalls

	s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "add", DeltaUsers: []model.UserSpec{userC}})
	s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{userB}})
	limited := userA
	limited.SpeedLimit = 5
	s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "add", DeltaUsers: []model.UserSpec{limited}})

	if k.startCalls != starts || k.updateCalls != 3 || src.polls != 0 || s.pullActive.Load() {
		t.Fatalf("starts=%d->%d updates=%d polls=%d: ordinary pushes must be hot updates without REST",
			starts, k.startCalls, k.updateCalls, src.polls)
	}
	last := k.calls[len(k.calls)-1].users
	if !slices.Equal(ids(last), []int{1, 3}) || last[slices.IndexFunc(last, func(u model.UserSpec) bool { return u.ID == 1 })].SpeedLimit != 5 {
		t.Fatalf("kernel serves %+v", last)
	}
}

// 2. A removal and re-grant coalesced in one batch, or a key change and
// back, still end the identity's earlier sessions. Others are untouched.
func TestSyncCoalescedReauthorizationInterrupts(t *testing.T) {
	rekeyed := userB
	rekeyed.UUID = "44444444-4444-4444-8444-444444444444"
	for name, events := range map[string][]controlplane.Event{
		"remove then add": {
			{Type: controlplane.EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{userB}},
			{Type: controlplane.EventSyncUserDelta, DeltaAction: "add", DeltaUsers: []model.UserSpec{userB}},
		},
		"rekey and back": {
			{Type: controlplane.EventSyncUserDelta, DeltaAction: "add", DeltaUsers: []model.UserSpec{rekeyed}},
			{Type: controlplane.EventSyncUserDelta, DeltaAction: "add", DeltaUsers: []model.UserSpec{userB}},
		},
		"full lists": {
			{Type: controlplane.EventSyncUsers, Users: []model.UserSpec{userA}},
			{Type: controlplane.EventSyncUsers, Users: []model.UserSpec{userA, userB}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			k := newStagedKernel()
			s := servingNode(t, k, nil, userA, userB)
			k.calls = nil
			for _, e := range events {
				s.mailbox.Apply(e)
			}
			s.drainMailbox(context.Background())
			var got [][]int
			for _, c := range k.calls {
				got = append(got, ids(c.users))
			}
			if !slices.EqualFunc(got, [][]int{{1}, {1, 2}}, slices.Equal) {
				t.Fatalf("kernel lists %v, want B interrupted then restored and A kept", got)
			}
		})
	}
}

// 3. Connectivity changes coalesce without loss: a disconnect and reconnect
// between drains clear the remote devices once and poll once; a status
// during a poll asks for exactly one follow-up poll.
func TestSyncStatusCoalescesAndPollsBounded(t *testing.T) {
	ctx := context.Background()
	release := make(chan struct{})
	src := &scriptedSource{poll: func() (controlplane.Snapshot, error) {
		<-release
		return controlplane.Snapshot{Users: []model.UserSpec{userA, userB}}, nil
	}}
	s := servingNode(t, newStagedKernel(), src, userA, userB)
	for range 100 {
		s.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "add", DeltaUsers: []model.UserSpec{userC}})
	}
	s.mailbox.ApplyStatus(controlplane.StatusChange{Connected: false})
	s.mailbox.ApplyStatus(controlplane.StatusChange{Connected: true})
	s.drainMailbox(ctx)
	if !s.wsDisconnectAt.IsZero() || !s.pullActive.Load() || !hasUser(s.lastUsers, 3) {
		t.Fatal("reconnect state, poll or coalesced users lost")
	}
	// Another disconnect while that poll runs.
	s.mailbox.ApplyStatus(controlplane.StatusChange{Connected: false})
	s.mailbox.ApplyStatus(controlplane.StatusChange{Connected: true})
	s.drainMailbox(ctx)
	close(release)
	s.applyPullResult(ctx, waitPoll(t, s))
	s.applyPullResult(ctx, waitPoll(t, s))
	select {
	case <-s.pullResults:
		t.Fatal("follow-up polls did not stop")
	case <-time.After(100 * time.Millisecond):
	}
	if src.polls != 2 || s.pullActive.Load() {
		t.Fatalf("polls=%d, want the first and one follow-up", src.polls)
	}
}

// 4. A result already waiting when the connection drops cannot confirm
// the new session. The follow-up fails, so even a connected node must retry.
func TestSyncFailedPollRetries(t *testing.T) {
	ctx := context.Background()
	fail := false
	src := &scriptedSource{poll: func() (controlplane.Snapshot, error) {
		if fail {
			return controlplane.Snapshot{CurrentConfig: vmessAt(20002)}, errors.New("users unavailable")
		}
		return controlplane.Snapshot{Users: []model.UserSpec{userA, userC}}, nil
	}}
	s := servingNode(t, newStagedKernel(), src, userA, userB)
	s.wsClient = connectedPush{}
	s.pullViaAPIAsync(ctx)
	old := waitPoll(t, s)
	s.mailbox.ApplyStatus(controlplane.StatusChange{Connected: false})
	s.mailbox.ApplyStatus(controlplane.StatusChange{Connected: true})
	s.drainMailbox(ctx)
	fail = true
	s.applyPullResult(ctx, old)
	s.applyPullResult(ctx, waitPoll(t, s))
	if s.pullActive.Load() || !s.wsResyncPending.Load() || s.lastConfig.ServerPort != 20001 {
		t.Fatal("lost the new resync request or activated a partial config")
	}
	if !slices.Equal(ids(s.lastUsers), []int{1}) {
		t.Fatal("the pre-disconnect poll must still revoke B but cannot grant C")
	}
	fail = false
	s.pullBackoff.onSuccess() // simulate expiry of the failed request's backoff
	s.handlePullTick(ctx)
	if !s.pullActive.Load() {
		t.Fatal("connected node skipped the pending retry")
	}
	s.applyPullResult(ctx, waitPoll(t, s))
	if s.wsResyncPending.Load() || !hasUser(s.kernelUsers, 3) {
		t.Fatal("retry after a failed poll did not reconcile")
	}
}

func TestSyncPushInvalidatesUserETag(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{"periodic", "disconnect", "disconnect only"} {
		t.Run(mode, func(t *testing.T) {
			s, _, _, _ := restUserNode(t)
			s.wsClient = connectedPush{}
			if mode != "disconnect only" {
				s.applyUserDelta(ctx, "add", []model.UserSpec{userC})
				s.handlePullTick(ctx)
				if !hasUser(s.kernelUsers, 3) || s.pullActive.Load() {
					t.Fatal("ordinary grant must apply without an early poll")
				}
			}
			if mode == "periodic" {
				s.pullViaAPIAsync(ctx)
			} else {
				s.handleWSStatus(ctx, controlplane.StatusChange{Connected: false})
			}
			r := waitPoll(t, s)
			s.applyPullResult(ctx, r)
			if r.partialPoll || r.users == nil || hasUser(s.kernelUsers, 3) || s.wsResyncPending.Load() {
				t.Fatal("unchanged REST list did not replace the pushed state")
			}
			s.pullViaAPIAsync(ctx)
			r = waitPoll(t, s)
			s.applyPullResult(ctx, r)
			if r.partialPoll || r.users != nil {
				t.Fatal("the next unchanged poll should use the confirmed ETag")
			}
		})
	}
}

// A REST list the node accepts becomes the one its ETag confirms. A later
// unchanged poll is answered with 304 instead of a full read.
func TestSyncAcceptedRESTListKeepsETag(t *testing.T) {
	ctx := context.Background()
	for _, pushed := range []bool{false, true} {
		t.Run(fmt.Sprintf("pushed=%v", pushed), func(t *testing.T) {
			s, _, panelServer, _ := restUserNode(t)
			s.wsClient = connectedPush{}
			if pushed {
				s.applyUserDelta(ctx, "add", []model.UserSpec{userC})
			}
			panelServer.setUsers([]map[string]any{{"id": 1, "uuid": userA.UUID}})
			s.pullViaAPIAsync(ctx)
			r := waitPoll(t, s)
			s.applyPullResult(ctx, r)
			if r.partialPoll || r.users == nil || !slices.Equal(ids(s.kernelUsers), []int{1}) {
				t.Fatalf("changed REST list was not applied: users nil=%v kernel=%v", r.users == nil, ids(s.kernelUsers))
			}
			s.pullViaAPIAsync(ctx)
			r = waitPoll(t, s)
			s.applyPullResult(ctx, r)
			if r.partialPoll || r.users != nil {
				t.Fatal("the next unchanged poll should use the ETag of the accepted list")
			}
		})
	}
}

func TestSyncBootstrapRegrantNeedsFreshREST(t *testing.T) {
	for _, tc := range []struct {
		name           string
		before, during []string
	}{
		{"before start", []string{"remove", "add"}, nil},
		{"during start", nil, []string{"remove", "add"}},
		{"across start", []string{"remove"}, []string{"add"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(&panelConfigServer{
				config: map[string]any{"protocol": "vmess", "network": "tcp", "server_port": 20001},
				users:  []map[string]any{{"id": 1, "uuid": userA.UUID}, {"id": 2, "uuid": userB.UUID}},
			})
			defer server.Close()
			cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox"}}
			mb := controlplane.NewNodeMailbox()
			client := panel.NewClient(config.PanelConfig{URL: server.URL, MachineID: 1, NodeID: 1})
			s := NewWithControlPlane(cfg, controlplane.NewMachinePanelControlPlane(client, cfg.Kernel, connectedPush{}, mb))
			push := func(actions []string) {
				for _, action := range actions {
					mb.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: action, DeltaUsers: []model.UserSpec{userB}})
				}
			}
			push(tc.before)
			s.kernel = &fakeKernel{startHook: func(_ *model.NodeSpec, users []model.UserSpec) error {
				if len(tc.before) > 0 && hasUser(users, 2) {
					t.Fatal("first start reopened a revoked user")
				}
				push(tc.during)
				return nil
			}}
			ctx := context.Background()
			if err := s.initialSetup(ctx); err != nil {
				t.Fatal(err)
			}
			if !s.kernel.IsRunning() || !slices.Equal(s.kernelUsers, []model.UserSpec{userA}) {
				t.Fatal("bootstrap reopened B without confirmation")
			}
			if !s.wsResyncPending.Load() || !s.pullActive.Load() {
				t.Fatal("missing bootstrap reconciliation")
			}
			s.applyPullResult(ctx, waitPoll(t, s))
			if !hasUser(s.kernelUsers, 2) || s.wsResyncPending.Load() {
				t.Fatal("unchanged REST list did not restore B")
			}
			s.handlePullTick(ctx)
			if s.pullActive.Load() {
				t.Fatal("bootstrap reconciliation did not stop")
			}
		})
	}
}

// 5. A poll that crossed a push for another user still revokes and tightens
// the users the push did not name. Its grants wait for a re-read.
func TestSyncPollCrossingPushKeepsOtherRevocations(t *testing.T) {
	ctx := context.Background()
	release := make(chan struct{})
	tight := userC
	tight.SpeedLimit = 3
	added := model.UserSpec{ID: 9, UUID: "99999999-9999-4999-8999-999999999999"}
	src := &scriptedSource{poll: func() (controlplane.Snapshot, error) {
		<-release
		// The panel removed B, tightened C and added user 9. Its view of A
		// predates the push below.
		return controlplane.Snapshot{Users: []model.UserSpec{userA, tight, added}}, nil
	}}
	k := newStagedKernel()
	s := servingNode(t, k, src, userA, userB, userC)
	s.pullViaAPIAsync(ctx)
	pushed := userA
	pushed.SpeedLimit = 8
	s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "add", DeltaUsers: []model.UserSpec{pushed}})
	close(release)
	s.applyPullResult(ctx, waitPoll(t, s))
	got := map[int]model.UserSpec{}
	for _, u := range s.lastUsers {
		got[u.ID] = u
	}
	if _, ok := got[2]; ok {
		t.Fatal("revocation of an unrelated user was dropped")
	}
	if _, ok := got[9]; ok {
		t.Fatal("a grant from a crossed poll was accepted without a re-read")
	}
	if got[3].SpeedLimit != 3 || got[1].SpeedLimit != 8 || !s.userRefetch {
		t.Fatalf("users %+v refetch=%v", s.lastUsers, s.userRefetch)
	}
}

// 6. Device pushes never hold back recovery or a completed poll.
func TestSyncDeviceStreamDoesNotBlockRecovery(t *testing.T) {
	ctx := context.Background()
	k := newStagedKernel()
	s := servingNode(t, k, nil, userA)
	k.Stop()
	devices := func() {
		s.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncDevices,
			Devices: panel.DevicesResponse{Users: map[int][]string{1: {"192.0.2.1"}}}})
	}
	devices()
	s.drainMailbox(ctx)
	devices() // still queued
	s.handlePullTick(ctx)
	if !k.IsRunning() {
		t.Fatal("queued device pushes held back recovery")
	}
}

// 7. A config that replaces the listener and a grant in the same batch:
// the grant never reaches the listener being replaced.
func TestSyncGrantWaitsForReplacementListener(t *testing.T) {
	for _, tc := range []struct {
		name string
		keep []model.UserSpec
	}{{"one survives", []model.UserSpec{userA}}, {"none survive", nil}} {
		t.Run(tc.name, func(t *testing.T) {
			k := newStagedKernel()
			s := servingNode(t, k, nil, userA, userB)
			k.calls = nil
			next := append(slices.Clone(tc.keep), userC)
			s.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncConfig, Config: vmessAt(20002)})
			s.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "add", DeltaUsers: []model.UserSpec{userC}})
			s.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: s.lastUsers[len(tc.keep):]})
			s.drainMailbox(context.Background())
			if len(k.calls) != 2 || k.calls[0].op != "update" || !slices.Equal(k.calls[0].users, tc.keep) ||
				k.calls[1].op != "start" || k.calls[1].port != 20002 || !slices.Equal(k.calls[1].users, next) {
				t.Fatal("old listener must lose revoked users and only the replacement may grant C")
			}
		})
	}
}

func TestSyncQueuedRevocationDuringReload(t *testing.T) {
	k := newStagedKernel()
	s := servingNode(t, k, nil, userA, userB)
	k.calls = nil
	s.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{userB}})
	next := vmessAt(20001)
	next.Network = "ws"
	s.applyConfigUpdate(context.Background(), next)
	for _, call := range k.calls {
		if call.op == "reload" {
			if !slices.Equal(call.users, []model.UserSpec{userA}) {
				t.Fatal("reload reopened a queued revocation")
			}
			return
		}
	}
	t.Fatal("same-port change did not exercise reload")
}

// 8. A revocation that arrives during preflight, release, start or rollback
// is left out of every later start, including the rollback.
func TestSyncRevocationDuringListenerChange(t *testing.T) {
	revokeB := controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{userB}}
	for _, stage := range []string{"preflight", "release", "start", "inplace"} {
		t.Run(stage, func(t *testing.T) {
			k := newStagedKernel()
			s := servingNode(t, k, nil, userA, userB)
			k.calls = nil
			arrive := func() { s.mailbox.Apply(revokeB) }
			switch stage {
			case "preflight":
				k.onCheck = arrive
			case "release":
				k.onRelease = arrive
			case "inplace":
				k.inPlace = true
				k.onCheck = arrive
			}
			first := true
			k.startHook = func(spec *model.NodeSpec, users []model.UserSpec) error {
				k.calls = append(k.calls, kernelCall{op: "start", port: spec.ServerPort, users: slices.Clone(users)})
				if stage == "start" && first {
					first = false
					arrive()
				}
				if spec.ServerPort == 20002 {
					return errors.New("bind failed") // forces the rollback
				}
				return nil
			}
			s.applyConfigUpdate(context.Background(), vmessAt(20002))
			s.drainMailbox(context.Background())
			for i, c := range k.calls {
				if hasUser(c.users, 2) && (stage != "start" || i > 0) {
					t.Fatalf("call %d %+v reopened the revoked credential", i, c)
				}
			}
			if !k.IsRunning() || hasUser(s.lastUsers, 2) || s.lastConfig.ServerPort != 20001 {
				t.Fatal("previous listener was not restored with the remaining users")
			}
		})
	}
}

// 10. A failed same-port switch restores the active config with the
// latest list and keeps its backoff across later passes.
func TestSyncFailedSwitchKeepsBackoffAndLatestUsers(t *testing.T) {
	ctx := context.Background()
	k := newStagedKernel()
	s := servingNode(t, k, nil, userA, userB)
	next := vmessAt(20001)
	next.Network = "ws"
	k.startHook = func(spec *model.NodeSpec, users []model.UserSpec) error {
		k.calls = append(k.calls, kernelCall{op: "start", port: spec.ServerPort, users: slices.Clone(users)})
		if spec.Network == "ws" {
			return errors.New("bad candidate")
		}
		return nil
	}
	k.reloadErr = errors.New("restart required")
	s.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncConfig, Config: next})
	s.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{userB}})
	s.drainMailbox(ctx)
	if !k.IsRunning() || s.pendingConfig == nil || s.rebuildRetry.failures != 1 || hasUser(k.calls[len(k.calls)-1].users, 2) {
		t.Fatalf("calls %+v failures=%d", k.calls, s.rebuildRetry.failures)
	}
	starts := k.startCalls
	s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "add", DeltaUsers: []model.UserSpec{userC}})
	s.handlePullTick(ctx)
	s.applyConfigUpdate(ctx, s.pendingConfig)
	if k.startCalls != starts || s.rebuildRetry.failures != 1 {
		t.Fatal("later passes bypassed the switch backoff")
	}
}

// 11. A device snapshot pushed before a disconnect never revives; one pushed
// after the reconnect is kept.
func TestSyncDeviceSnapshotAcrossDisconnect(t *testing.T) {
	m := controlplane.NewNodeMailbox()
	m.MarkReady()
	snap := func(ip string) {
		m.Apply(controlplane.Event{Type: controlplane.EventSyncDevices, Devices: panel.DevicesResponse{Users: map[int][]string{1: {ip}}}})
	}
	snap("192.0.2.1")
	m.ApplyStatus(controlplane.StatusChange{Connected: false})
	if st := m.DrainIfReady(nil); st.HasDevices || !st.Disconnected {
		t.Fatal("pre-disconnect snapshot survived")
	}
	m.ApplyStatus(controlplane.StatusChange{Connected: true})
	snap("192.0.2.2")
	m.ApplyStatus(controlplane.StatusChange{Connected: false})
	m.ApplyStatus(controlplane.StatusChange{Connected: true})
	snap("192.0.2.3")
	st := m.DrainIfReady(nil)
	if !st.HasDevices || st.Devices.Users[1][0] != "192.0.2.3" || !st.Disconnected || !st.Connected {
		t.Fatalf("state %+v", st)
	}
}

func selfSignedManager(t *testing.T, ctx context.Context) *cert.Manager {
	t.Helper()
	m := cert.NewManager(config.CertConfig{CertMode: "self"})
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Stop)
	return m
}

// 13. A config that waits for its certificate keeps the working listener
// with the latest users (as in 10). Once the certificate is ready, the new
// listener starts with the users accepted meanwhile, never with one a queued
// push revokes, and with that certificate.
func TestSyncCertificateWaitStartsWithLatestUsers(t *testing.T) {
	ctx := context.Background()
	k := newStagedKernel()
	s := servingNode(t, k, nil, userA, userB)
	k.calls = nil
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "late.pem"), filepath.Join(dir, "late.key")
	candidate := vmessAt(20002)
	candidate.TLS = 1
	candidate.CertConfig = &config.CertConfig{CertMode: "file", CertFile: certFile, KeyFile: keyFile}
	s.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncConfig, Config: candidate})
	s.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "add", DeltaUsers: []model.UserSpec{userC}})
	s.drainMailbox(ctx)
	s.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{userB}})
	s.drainMailbox(ctx)
	if s.pendingConfig == nil || s.lastConfig.ServerPort != 20001 || !k.IsRunning() {
		t.Fatal("config without its certificate replaced the working listener")
	}
	if !slices.Equal(ids(s.kernelUsers), []int{1, 3}) {
		t.Fatalf("working listener serves %v, want the latest users [1 3]", ids(s.kernelUsers))
	}

	pem := selfSignedManager(t, ctx).TLSCert()
	if err := os.WriteFile(certFile, pem.CertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	s.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{userA}})
	k.calls = nil
	// A 304 that still names the candidate retries it.
	s.applyPullResult(ctx, pullResult{currentConfig: candidate, wsConfigRevision: s.wsConfigRevision})
	if s.pendingConfig != nil || s.lastConfig.ServerPort != 20002 {
		t.Fatal("candidate did not start once its certificate was ready")
	}
	for _, call := range k.calls {
		if hasUser(call.users, 1) || hasUser(call.users, 2) {
			t.Fatalf("kernel calls %+v reopened a revoked user", k.calls)
		}
	}
	if last := k.calls[len(k.calls)-1]; last.op != "start" || last.port != 20002 || !slices.Equal(ids(last.users), []int{3}) {
		t.Fatalf("kernel calls %+v, want the new listener started with [3]", k.calls)
	}
	if !bytes.Equal(s.appliedState.TLS.CertPEM, pem.CertPEM) || !bytes.Equal(s.cert.TLSCert().CertPEM, pem.CertPEM) {
		t.Fatal("new listener does not use the prepared certificate")
	}
}

// 13. A candidate withdrawn or replaced while its ACME certificate is
// prepared is never applied by the late result, and the active certificate
// stays in use. The same candidate pushed again still gets its certificate
// and starts.
func TestSyncWithdrawnCandidateIgnoresLateCertificate(t *testing.T) {
	for _, via := range []string{"push", "poll", "replaced"} {
		t.Run(via, func(t *testing.T) {
			ctx := context.Background()
			k := newStagedKernel()
			s := servingNode(t, k, nil, userA)
			s.cert = selfSignedManager(t, ctx)
			active := vmessAt(20001)
			active.TLS = 1
			s.applyConfigUpdate(ctx, active)
			activeCert, activePEM := s.cert, s.appliedState.TLS.CertPEM
			if len(activePEM) == 0 || s.pendingConfig != nil {
				t.Fatal("active TLS config did not apply")
			}
			candidate := vmessAt(20002)
			candidate.TLS = 1
			candidate.CertConfig = &config.CertConfig{CertMode: "http", Domain: "node.example.test"}
			propose := func(candidate *model.NodeSpec) config.CertConfig {
				t.Helper()
				// Stands in for the ACME job, so no CA is contacted.
				s.certInFlight = true
				s.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncConfig, Config: candidate})
				s.drainMailbox(ctx)
				if s.pendingConfig == nil || s.certTarget == nil || s.lastConfig.ServerPort != 20001 {
					t.Fatal("ACME candidate is not waiting for its certificate")
				}
				return *s.certTarget
			}
			target := propose(candidate)
			k.calls = nil
			replacement := *candidate
			replacement.CertConfig = &config.CertConfig{CertMode: "http", Domain: "other.example.test"}
			switch via {
			case "push":
				s.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncConfig, Config: active})
				s.drainMailbox(ctx)
			case "poll":
				s.applyPullResult(ctx, pullResult{currentConfig: active, wsConfigRevision: s.wsConfigRevision})
			case "replaced":
				propose(&replacement)
			}
			if via == "replaced" {
				if s.certTarget == nil || s.certTarget.Domain != "other.example.test" {
					t.Fatal("replacement candidate is not the certificate target")
				}
			} else if s.pendingConfig != nil || s.certTarget != nil {
				t.Fatal("withdrawn candidate is still pending")
			}
			s.handleCertificateResult(ctx, certificateResult{config: target, manager: selfSignedManager(t, ctx)})
			if len(k.calls) != 0 || s.lastConfig.ServerPort != 20001 || (via != "replaced" && s.pendingConfig != nil) {
				t.Fatalf("late certificate applied the withdrawn candidate: calls %+v", k.calls)
			}
			if via == "replaced" && (s.certReady != nil || s.certTarget == nil || s.certTarget.Domain != "other.example.test") {
				t.Fatal("certificate for the replaced candidate was kept for its successor")
			}
			if s.cert != activeCert || !bytes.Equal(s.appliedState.TLS.CertPEM, activePEM) {
				t.Fatal("late certificate replaced the active one")
			}

			target = propose(candidate)
			next := selfSignedManager(t, ctx)
			s.handleCertificateResult(ctx, certificateResult{config: target, manager: next})
			if s.pendingConfig != nil || s.lastConfig.ServerPort != 20002 || s.cert != next ||
				!bytes.Equal(s.appliedState.TLS.CertPEM, next.TLSCert().CertPEM) {
				t.Fatal("candidate pushed again did not start with its certificate")
			}
		})
	}
}

type downPush struct{ connectedPush }

func (downPush) IsConnected() bool { return false }

// 3. The transport repeats "disconnected" after every failed dial. Only the
// disconnect itself asks for a resync; while the socket stays down, ordinary
// ticks poll with the ETag of the list the node serves.
func TestSyncRepeatedDisconnectIsOneEvent(t *testing.T) {
	ctx := context.Background()
	s, _, _, _ := restUserNode(t)
	s.wsClient = downPush{}
	s.handleWSStatus(ctx, controlplane.StatusChange{Connected: true})
	s.applyPullResult(ctx, waitPoll(t, s))
	s.handleWSStatus(ctx, controlplane.StatusChange{Connected: false})
	r := waitPoll(t, s)
	s.applyPullResult(ctx, r)
	if r.users == nil || s.wsResyncPending.Load() || s.wsDisconnectAt.IsZero() {
		t.Fatal("the disconnect did not re-read the panel in full")
	}
	for range 3 {
		s.handleWSStatus(ctx, controlplane.StatusChange{Connected: false}) // failed dial
		if s.pullActive.Load() || s.wsResyncPending.Load() {
			t.Fatal("a failed dial was taken for a new disconnect")
		}
		s.handlePullTick(ctx)
		r = waitPoll(t, s)
		s.applyPullResult(ctx, r)
		if r.partialPoll || r.users != nil {
			t.Fatal("tick while disconnected re-read the unchanged list in full")
		}
	}
}

// 4. A disconnect queued next to a finished poll result is applied first,
// whichever the loop picks: the result predates the gap and cannot grant.
func TestSyncPollResultAppliesAfterQueuedDisconnect(t *testing.T) {
	ctx := context.Background()
	src := &scriptedSource{poll: func() (controlplane.Snapshot, error) {
		return controlplane.Snapshot{Users: []model.UserSpec{userA, userC}}, nil
	}}
	s := servingNode(t, newStagedKernel(), src, userA, userB)
	s.wsClient = connectedPush{}
	s.mailbox.SeedStatus(true)
	s.pullViaAPIAsync(ctx)
	r := waitPoll(t, s)
	s.mailbox.ApplyStatus(controlplane.StatusChange{Connected: false})
	s.applyPullResult(ctx, r)
	if !slices.Equal(ids(s.kernelUsers), []int{1}) || !s.wsResyncPending.Load() || !s.pullActive.Load() {
		t.Fatalf("result from before the disconnect: kernel=%v, want the revocation only and a follow-up poll", ids(s.kernelUsers))
	}
	s.applyPullResult(ctx, waitPoll(t, s))
	if !slices.Equal(ids(s.kernelUsers), []int{1, 3}) || s.wsResyncPending.Load() {
		t.Fatal("follow-up poll did not reconcile")
	}
}

type deviceClearKernel struct {
	*fakeKernel
	clears int
}

func (k *deviceClearKernel) ClearGlobalDevices() { k.clears++ }

// 12. A machine node that starts while the shared connection is down keeps
// the device snapshot it just read over REST: "still down" is not a
// disconnect. One that really loses the connection while starting drops it.
func TestSyncBootstrapDevicesSurviveStandingDisconnect(t *testing.T) {
	for _, tc := range []struct {
		name       string
		wasUp      bool
		wantClears int
	}{{"connection already down", false, 0}, {"connection drops while starting", true, 1}} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(&panelConfigServer{
				config: map[string]any{"protocol": "vmess", "network": "tcp", "server_port": 20001},
				users:  []map[string]any{{"id": 1, "uuid": userA.UUID}},
			})
			defer server.Close()
			cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox"}}
			mb := controlplane.NewNodeMailbox()
			mb.SeedStatus(tc.wasUp)
			mb.ApplyStatus(controlplane.StatusChange{Connected: false})
			client := panel.NewClient(config.PanelConfig{URL: server.URL, MachineID: 1, NodeID: 1})
			s := NewWithControlPlane(cfg, controlplane.NewMachinePanelControlPlane(client, cfg.Kernel, downPush{}, mb))
			k := &deviceClearKernel{fakeKernel: &fakeKernel{}}
			s.kernel = k
			if err := s.initialSetup(context.Background()); err != nil {
				t.Fatal(err)
			}
			if !k.IsRunning() || k.clears != tc.wantClears {
				t.Fatalf("device snapshot cleared %d times after the REST bootstrap, want %d", k.clears, tc.wantClears)
			}
		})
	}
}

type discoveringSource struct{ kernelTestControlPlane }

func (*discoveringSource) SupportsDiscovery() bool { return true }
func (*discoveringSource) Discover(context.Context, func() map[string]interface{}) (controlplane.PushClient, error) {
	return downPush{}, nil
}

// 3. A push client adopted by discovery starts over: its first failed dial
// is recorded, so a client that never connects is re-checked later, even
// though the previous client was last seen disconnected too.
func TestSyncDiscoveredClientReportsItsFirstState(t *testing.T) {
	ctx := context.Background()
	s := servingNode(t, newStagedKernel(), &discoveringSource{}, userA)
	s.handleWSStatus(ctx, controlplane.StatusChange{Connected: false}) // previous client
	s.wsClient = nil
	s.wsDiscovery(ctx)
	if s.wsClient == nil || !s.wsDisconnectAt.IsZero() {
		t.Fatal("discovery did not adopt the new client")
	}
	s.handleWSStatus(ctx, controlplane.StatusChange{Connected: false})
	if s.wsDisconnectAt.IsZero() {
		t.Fatal("new client's failed dial was not recorded; it would never be re-checked")
	}
}

// 8. A stricter limit pushed while a listener is being replaced reaches the
// new listener with the update that also changes the limiter it reads. The
// list a start is given must not carry it early: the later update would then
// look like a repeat and be skipped (Xray sets its limiters in UpdateUsers).
func TestSyncLimitPushedDuringListenerChange(t *testing.T) {
	ctx := context.Background()
	k := newStagedKernel()
	s := servingNode(t, k, nil, userA)
	limited := userA
	limited.SpeedLimit = 1
	k.onCheck = func() {
		k.onCheck = nil
		s.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "add", DeltaUsers: []model.UserSpec{limited}})
	}
	k.calls = nil
	s.applyConfigUpdate(ctx, vmessAt(20002))
	s.drainMailbox(ctx)
	if s.lastConfig.ServerPort != 20002 || len(k.calls) == 0 {
		t.Fatalf("listener change did not complete: %+v", k.calls)
	}
	last := k.calls[len(k.calls)-1]
	if last.op != "update" || !slices.Equal(last.users, []model.UserSpec{limited}) || !slices.Equal(s.kernelUsers, []model.UserSpec{limited}) {
		t.Fatalf("kernel calls %+v: the new listener never received the limit change", k.calls)
	}
}

// 11. A disconnect that follows a short reconnect is a new disconnect even
// when both reach the service in one batch after an earlier one: devices are
// cleared and older REST device reads fenced again.
func TestSyncDisconnectAfterShortReconnect(t *testing.T) {
	ctx := context.Background()
	k := &deviceClearKernel{fakeKernel: &fakeKernel{}}
	s := servingNode(t, k, nil, userA)
	s.wsClient = downPush{}
	s.handleWSStatus(ctx, controlplane.StatusChange{Connected: true})
	s.handleWSStatus(ctx, controlplane.StatusChange{Connected: false})
	clears, revision := k.clears, s.wsDeviceRevision
	if clears != 1 {
		t.Fatalf("first disconnect cleared devices %d times", clears)
	}
	s.mailbox.ApplyStatus(controlplane.StatusChange{Connected: true})
	s.mailbox.ApplyStatus(controlplane.StatusChange{Connected: false})
	s.drainMailbox(ctx)
	if k.clears != clears+1 || s.wsDeviceRevision <= revision || s.wsDisconnectAt.IsZero() {
		t.Fatalf("second disconnect: clears=%d revision %d->%d", k.clears, revision, s.wsDeviceRevision)
	}
}

// 7, 2. A kernel that cannot hot-update users is rebuilt once per pass, on
// the listener the pass settles on: not first on the port being replaced,
// and not twice for an identity that was revoked and granted again.
func TestSyncNonHotKernelRebuildsOnce(t *testing.T) {
	for _, tc := range []struct {
		name   string
		config *model.NodeSpec
		events []controlplane.Event
		port   int
		users  []int
	}{
		{"revocation with a port change", vmessAt(20002),
			[]controlplane.Event{{Type: controlplane.EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{userB}}},
			20002, []int{1}},
		{"revoked and granted again", nil,
			[]controlplane.Event{
				{Type: controlplane.EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{userB}},
				{Type: controlplane.EventSyncUserDelta, DeltaAction: "add", DeltaUsers: []model.UserSpec{userB}}},
			20001, []int{1, 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := newStagedKernel()
			s := servingNode(t, k, nil, userA, userB)
			nonHot(k, s)
			k.calls = nil
			if tc.config != nil {
				s.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncConfig, Config: tc.config})
			}
			for _, e := range tc.events {
				s.mailbox.Apply(e)
			}
			s.drainMailbox(context.Background())
			var starts []kernelCall
			for _, c := range k.calls {
				if c.op == "start" {
					starts = append(starts, c)
				}
			}
			if len(starts) != 1 || starts[0].port != tc.port || !slices.Equal(ids(starts[0].users), tc.users) || !k.IsRunning() || s.kernelStale {
				t.Fatalf("starts %+v, want one on %d with %v", starts, tc.port, tc.users)
			}
		})
	}
}

// 1. Removing the last user stops the listener, whichever way the removal
// arrives; the next grant starts it again. A list revoked only on the
// listener being replaced does not stop anything.
func TestSyncEmptyUserListStopsListener(t *testing.T) {
	ctx := context.Background()
	for _, via := range []string{"delta", "full list", "poll"} {
		t.Run(via, func(t *testing.T) {
			k := newStagedKernel()
			s := servingNode(t, k, nil, userA)
			switch via {
			case "delta":
				s.applyUserDelta(ctx, "remove", []model.UserSpec{userA})
			case "full list":
				s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncUsers, Users: []model.UserSpec{}})
			case "poll":
				s.applyPullResult(ctx, pullResult{users: []model.UserSpec{}, userHash: computeUserHash(nil)})
			}
			if k.IsRunning() || len(s.lastUsers) != 0 {
				t.Fatal("listener kept running without users")
			}
			k.calls = nil
			s.applyUserDelta(ctx, "add", []model.UserSpec{userB})
			if !k.IsRunning() || len(k.calls) != 1 || k.calls[0].op != "start" || !slices.Equal(ids(k.calls[0].users), []int{2}) {
				t.Fatalf("next grant did not restart the listener: %+v", k.calls)
			}
		})
	}
}

// 2. On a kernel that cannot hot-update users, a rebuild that cannot run
// (here: backing off, the listener untouched) must not leave the sessions of
// a revoked-and-regranted identity running.
func TestSyncNonHotRegrantFailsClosed(t *testing.T) {
	k := newStagedKernel()
	s := servingNode(t, k, nil, userA, userB)
	nonHot(k, s)
	s.userRebuildRetry = rebuildBackoff{key: rebuildKey(s.lastConfig, s.appliedState.CustomConfig), retryAt: time.Now().Add(time.Minute)}
	k.calls = nil
	s.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{userB}})
	s.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "add", DeltaUsers: []model.UserSpec{userB}})
	s.drainMailbox(context.Background())
	last := k.calls[len(k.calls)-1]
	if !k.IsRunning() || last.op != "start" || !slices.Equal(ids(last.users), []int{1, 2}) {
		t.Fatalf("the interrupted sessions were not ended by a fresh listener: %+v", k.calls)
	}
}

// 10. A kernel that cannot start is tried once per pass, not twice.
func TestSyncStoppedKernelStartsOncePerPass(t *testing.T) {
	k := newStagedKernel()
	s := servingNode(t, k, nil, userA)
	k.Stop()
	starts := 0
	k.startHook = func(*model.NodeSpec, []model.UserSpec) error { starts++; return errors.New("cannot start") }
	s.handlePullTick(context.Background())
	if got := starts; got != 1 {
		t.Fatalf("start attempts in one pass = %d, want 1", got)
	}
}

// nonHot makes k refuse user updates the way a kernel without hot updates
// does: only a list with other identities than the one it serves.
func nonHot(k *stagedKernel, s *Service) {
	record := k.onUpdateUsers
	k.onUpdateUsers = func(users []model.UserSpec) {
		record(users)
		k.updateErr = nil
		if !slices.Equal(ids(users), ids(s.kernelUsers)) {
			k.updateErr = errors.New("users need a restart")
		}
	}
}

// 8. A pass without a user change that has to fail closed (queued
// revocation, no hot update, rebuild backing off) restarts the listener in
// the same pass and not a poll interval later.
func TestSyncFailClosedRestartsInTheSamePass(t *testing.T) {
	k := newStagedKernel()
	s := servingNode(t, k, nil, userA, userB)
	nonHot(k, s)
	s.userRebuildRetry = rebuildBackoff{key: rebuildKey(s.lastConfig, s.appliedState.CustomConfig), retryAt: time.Now().Add(time.Minute)}
	k.calls = nil
	s.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{userB}})
	s.applyConfigUpdate(context.Background(), s.lastConfig)
	last := k.calls[len(k.calls)-1]
	if !k.IsRunning() || last.op != "start" || !slices.Equal(ids(last.users), []int{1}) {
		t.Fatalf("listener was not restarted without the revoked user: %+v", k.calls)
	}
}

// meteredKernel still holds unreported traffic when it is stopped.
type meteredKernel struct{ *stagedKernel }

func (k meteredKernel) GetUserTraffic(context.Context) (map[int][2]int64, map[int]map[string]bool, int, error) {
	return map[int][2]int64{1: {700, 700}}, nil, 0, nil
}

// A listener stopped because every user it serves has a queued revocation
// still reports their last traffic.
func TestSyncAllQueuedRevokedCollectsTraffic(t *testing.T) {
	staged := newStagedKernel()
	s := servingNode(t, meteredKernel{staged}, nil, userA, userB)
	nonHot(staged, s)
	s.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{userA, userB}})
	s.applyConfigUpdate(context.Background(), s.lastConfig)
	if got := s.tracker.FlushTraffic()[1]; got != [2]int64{700, 700} {
		t.Fatalf("traffic collected at the stop = %v, want [700 700]", got)
	}
}
