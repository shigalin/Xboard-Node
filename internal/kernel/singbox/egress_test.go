package singbox

import (
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
)

// blockEgressProbe makes kernel.DetectEgress block until the test ends, and
// reports each call on the returned channel.
func blockEgressProbe(t *testing.T) (calls *atomic.Int32, entered <-chan struct{}) {
	t.Helper()
	orig := kernel.DetectEgress
	calls = new(atomic.Int32)
	enteredCh := make(chan struct{}, 16)
	release := make(chan struct{})
	t.Cleanup(func() { kernel.DetectEgress = orig })
	t.Cleanup(sync.OnceFunc(func() { close(release) }))
	kernel.DetectEgress = func() kernel.EgressProfile {
		calls.Add(1)
		select {
		case enteredCh <- struct{}{}:
		default:
		}
		<-release
		return kernel.EgressProfile{HasIPv4: true}
	}
	return calls, enteredCh
}

func within[T any](t *testing.T, what string, fn func() T) T {
	t.Helper()
	done := make(chan T, 1)
	go func() { done <- fn() }()
	select {
	case v := <-done:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("%s waited for the egress probe", what)
		panic("unreachable")
	}
}

// User updates rebuild the config only to swap inbound users. They reuse the
// profile the running config was built with, so a slow route probe does not
// hold them up.
func TestUserUpdatesDoNotProbeEgress(t *testing.T) {
	origDetect := kernel.DetectEgress
	kernel.DetectEgress = func() kernel.EgressProfile { return kernel.EgressProfile{HasIPv4: true} }
	t.Cleanup(func() { kernel.DetectEgress = origDetect })
	alice := model.UserSpec{ID: 1, UUID: "11111111-1111-4111-8111-111111111111"}
	bob := model.UserSpec{ID: 2, UUID: "22222222-2222-4222-8222-222222222222"}
	carol := model.UserSpec{ID: 3, UUID: "33333333-3333-4333-8333-333333333333"}
	s, err := startOnFreePort(t, []model.UserSpec{alice, bob}, func() *SingBox {
		return New(config.KernelConfig{Type: "singbox", ConfigDir: t.TempDir(), LogLevel: "error"})
	})
	if err != nil {
		t.Fatal(err)
	}

	calls, entered := blockEgressProbe(t)
	if err := within(t, "AddUsers", func() error { _, err := s.AddUsers([]model.UserSpec{carol}); return err }); err != nil {
		t.Errorf("AddUsers: %v", err)
	}
	if err := within(t, "RemoveUsers", func() error { _, err := s.RemoveUsers([]model.UserSpec{bob}); return err }); err != nil {
		t.Errorf("RemoveUsers: %v", err)
	}
	if err := within(t, "UpdateUsers", func() error { _, _, err := s.UpdateUsers([]model.UserSpec{alice, bob}); return err }); err != nil {
		t.Errorf("UpdateUsers: %v", err)
	}
	within(t, "CanReplaceInPlace", func() bool { return s.CanReplaceInPlace(s.nodeConfig) })
	if n := calls.Load(); n != 0 {
		t.Errorf("user updates probed the routes %d times, want 0", n)
	}

	// Control: a build that needs a new profile does reach the blocked probe.
	go func() { _ = s.CheckConfig(s.nodeConfig, s.users, s.tls) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("CheckConfig did not probe the routes")
	}
}

// A dns section in the custom config replaces the generated one, so building
// the config does not need the egress profile at all. Top-level keys match
// without regard to case, as sing-box's own decoder does. CheckConfig builds
// the config as Start and Reload do, without holding the instance lock.
func TestCustomDNSSkipsEgressProbe(t *testing.T) {
	users := []model.UserSpec{{ID: 1, UUID: "11111111-1111-4111-8111-111111111111"}}
	spec := &model.NodeSpec{Protocol: "socks", ListenIP: "127.0.0.1", ServerPort: freePort(t)}
	calls, entered := blockEgressProbe(t)
	for _, key := range []string{"dns", "DNS", "Dns"} {
		dns := map[string]any{
			"servers": []any{map[string]any{"type": "udp", "tag": "resolver", "server": "127.0.0.1"}},
		}
		kcfg := config.KernelConfig{Type: "singbox", ConfigDir: t.TempDir(), LogLevel: "error", CustomConfigData: map[string]any{key: dns}}
		if err := within(t, "a build with a custom "+key+" section", func() error {
			return New(kcfg).CheckConfig(spec, users, kernel.TLSCert{})
		}); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		if got := within(t, "buildConfig with a custom "+key+" section", func() any {
			return buildConfig(kcfg, spec, users, kernel.TLSCert{})["dns"]
		}); !reflect.DeepEqual(got, dns) {
			t.Errorf("%s: generated dns = %v, want the custom section", key, got)
		}
	}
	if n := calls.Load(); n != 0 {
		t.Errorf("builds with a custom dns section probed the routes %d times, want 0", n)
	}

	// Control: without the custom dns section, the build reaches the probe.
	plain := New(config.KernelConfig{Type: "singbox", ConfigDir: t.TempDir(), LogLevel: "error"})
	go func() { _ = plain.CheckConfig(spec, users, kernel.TLSCert{}) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("a build without a custom dns section did not probe the routes")
	}
}
