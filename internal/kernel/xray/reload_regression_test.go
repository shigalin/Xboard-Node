package xray

import (
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
)

func TestXrayReloadFailureDoesNotMutateRunningLimits(t *testing.T) {
	userA := model.UserSpec{ID: 1, UUID: "11111111-1111-4111-8111-111111111111", DeviceLimit: 2}
	userB := model.UserSpec{ID: 2, UUID: "22222222-2222-4222-8222-222222222222", DeviceLimit: 5}

	ld := &LimitDispatcher{
		emailToUID:   map[string]int{userEmail(1): 1},
		deviceLimits: map[string]int{userEmail(1): 2},
		uuidByUID:    map[int]string{1: userA.UUID},
	}
	x, _ := newStatsBackedXray(t, []model.UserSpec{userA}, ld)
	x.nodeConfig = &model.NodeSpec{Protocol: "vless", ServerPort: 10001}
	x.lastKernelHash = kernel.ComputeHash(x.nodeConfig, x.users)

	// Force Reload to take the restart path with an invalid config so x.Start fails.
	badSpec := &model.NodeSpec{
		Protocol:   "vless",
		ServerPort: -1,
	}
	x.cfg = config.KernelConfig{Type: "xray"}
	if err := x.Reload(badSpec, []model.UserSpec{userB}, kernel.TLSCert{}); err == nil {
		t.Fatal("expected Reload with invalid config to fail")
	}

	ld.mu.RLock()
	uidA := ld.emailToUID[userEmail(1)]
	uidB := ld.emailToUID[userEmail(2)]
	ld.mu.RUnlock()
	if uidA != 1 || uidB != 0 {
		t.Fatalf("failed Reload mutated running LimitDispatcher: uidA=%d uidB=%d, want 1 and 0", uidA, uidB)
	}
}
