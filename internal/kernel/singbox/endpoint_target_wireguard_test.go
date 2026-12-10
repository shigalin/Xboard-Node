//go:build with_wireguard

package singbox

import (
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
)

// A native endpoint is a route target sing-box knows and the node's tag
// collection does not. It may also be the exact direct or block when a local
// tag such as Direct or Block has removed the built-in one: such configs ran
// on 579d7e1 and must be applied. Needs the WireGuard endpoint, so it runs
// in make test-tagged only.
func TestEndpointAsRouteTarget(t *testing.T) {
	endpoint := func(tag string) map[string]any {
		return map[string]any{"type": "wireguard", "tag": tag, "address": []any{"10.9.0.2/32"},
			"private_key": "YNXtAzepDqRv9H52osJVDQnznT5AM11eCK3ESpwSt04=",
			"peers": []any{map[string]any{"address": "127.0.0.1", "port": 51820,
				"public_key": "Z1XXLsKYkYxuiYjJIkRvtIKFepCYHTgON+GwPq7SOV4=", "allowed_ips": []any{"0.0.0.0/0"}}}}
	}
	for _, tc := range []struct {
		name     string
		static   map[string]any
		endpoint string
		action   model.RouteAction
	}{
		{"endpoint by its tag", nil, "wg", model.RouteAction{Type: "route", Target: "wg"}},
		{"endpoint direct under a local Direct, route target", map[string]any{"type": "direct", "tag": "Direct"}, "direct", model.RouteAction{Type: "route", Target: "direct"}},
		{"endpoint direct under a local Direct, direct action", map[string]any{"type": "direct", "tag": "Direct"}, "direct", model.RouteAction{Type: "direct"}},
		{"endpoint block under a local Block, block action", map[string]any{"type": "block", "tag": "Block"}, "block", model.RouteAction{Type: "block"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kcfg := config.KernelConfig{Type: "singbox", CustomConfigData: map[string]any{"endpoints": []any{endpoint(tc.endpoint)}}}
			if tc.static != nil {
				kcfg.CustomOutbound = []map[string]any{tc.static}
			}
			spec := &model.NodeSpec{Protocol: "socks", ListenIP: "127.0.0.1", ServerPort: 1080, KernelType: "singbox",
				CustomRouteRules: []model.CustomRouteRule{{Match: model.RouteMatch{Domains: []string{"example.com"}}, Action: tc.action}}}
			if err := model.ValidateNodeSpec(spec, kcfg); err != nil {
				t.Fatal("validation refused:", err)
			}
			if err := New(kcfg).CheckConfig(spec, testUsers, kernel.TLSCert{}); err != nil {
				t.Fatal("CheckConfig refused:", err)
			}
		})
	}
}
