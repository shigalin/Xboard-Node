package service

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
)

type nonEmptyUsersKernel struct {
	*stagedKernel
	checkErr error
}

func (k *nonEmptyUsersKernel) CheckConfig(_ *model.NodeSpec, users []model.UserSpec, _ kernel.TLSCert) error {
	if k.checkErr != nil {
		return k.checkErr
	}
	if len(users) == 0 {
		return errors.New("missing users")
	}
	return nil
}

func (k *nonEmptyUsersKernel) CanReplaceInPlace(*model.NodeSpec) bool { return false }
func (k *nonEmptyUsersKernel) ReleaseListeners() bool                 { k.running = false; return true }

func (k *nonEmptyUsersKernel) Reload(spec *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	if len(users) == 0 {
		return errors.New("missing users")
	}
	return k.stagedKernel.Reload(spec, users, tls)
}

func (k *nonEmptyUsersKernel) Start(spec *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	if len(users) == 0 {
		return errors.New("missing users")
	}
	return k.stagedKernel.Start(spec, users, tls)
}

func TestSyncQueuedRevocationOfAllUsersDoesNotFailOrPoisonBackoff(t *testing.T) {
	staged := newStagedKernel()
	k := &nonEmptyUsersKernel{stagedKernel: staged}
	s := servingNode(t, k, nil, userA)

	// Queue a push that removes userA and grants userB before a config reload arrives.
	s.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{userA}})
	s.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "add", DeltaUsers: []model.UserSpec{userB}})

	spec2 := &model.NodeSpec{Protocol: s.lastConfig.Protocol, ServerPort: s.lastConfig.ServerPort, Routes: []model.RouteRule{{ID: 1, Action: "block", Match: []string{"example.com"}}}}
	s.applyConfigUpdate(context.Background(), spec2)

	// Must not poison rebuildRetry backoff.
	if s.rebuildRetry.deferred(rebuildKey(spec2, s.appliedState.CustomConfig)) {
		t.Fatal("queued revocation of all active users poisoned rebuildRetry backoff")
	}

	// Next pass drains mailbox and starts spec2 with userB immediately.
	s.drainMailbox(context.Background())
	if !k.IsRunning() {
		t.Fatal("kernel did not start after draining mailbox with userB")
	}
	last := staged.calls[len(staged.calls)-1]
	if last.op != "start" || !slices.Equal(ids(last.users), []int{userB.ID}) {
		t.Fatalf("expected start with [userB], got %+v", staged.calls)
	}
	if s.lastConfig == nil || computeConfigHash(s.lastConfig) != computeConfigHash(spec2) {
		t.Fatal("spec2 was not applied after mailbox drain")
	}

	// An invalid candidate must still be rejected by CheckConfig even when all
	// active users have a queued revocation.
	kBad := &nonEmptyUsersKernel{stagedKernel: newStagedKernel()}
	sBad := servingNode(t, kBad, nil, userA)
	origHash := sBad.lastConfigHash
	sBad.mailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{userA}})
	badSpec := &model.NodeSpec{Protocol: sBad.lastConfig.Protocol, ServerPort: sBad.lastConfig.ServerPort + 1}
	kBad.checkErr = errors.New("invalid config")
	sBad.applyConfigUpdate(context.Background(), badSpec)
	if sBad.lastConfigHash != origHash || !kBad.IsRunning() {
		t.Fatal("invalid candidate was committed or stopped running listener despite CheckConfig error")
	}
}
