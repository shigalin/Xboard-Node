package singbox

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/sagernet/sing-box/include"
)

// The kernel keeps the custom config between builds, and the generated
// config shares its rule maps. Rewriting the keys must leave the custom
// config as it was read, so every rebuild starts from the same input.
func TestCanonicalizeRuleKeysKeepsCustomConfig(t *testing.T) {
	custom := map[string]any{
		"dns": map[string]any{
			"servers": []any{map[string]any{"type": "local", "tag": "l"}},
			"Rules":   []any{map[string]any{"DOMAIN": "a.example", "action": "reject"}},
		},
		"route": map[string]any{
			"rules": []any{
				map[string]any{"type": "logical", "mode": "or", "action": "reject",
					"rules": []any{map[string]any{"DOMAIN": "b.example"}}},
				map[string]any{"Domain_Suffix": []any{"c.example"}, "action": "reject"},
			},
		},
	}
	before, err := json.Marshal(custom)
	if err != nil {
		t.Fatal(err)
	}
	kcfg := config.KernelConfig{Type: "singbox", LogLevel: "error", CustomConfigData: custom}
	spec := &model.NodeSpec{Protocol: "socks", ListenIP: "127.0.0.1", ServerPort: 1080}
	ctx := include.Context(context.Background())

	for build := range 2 {
		cfg := buildConfig(kcfg, spec, testUsers, kernel.TLSCert{})
		canonicalizeRuleKeys(ctx, cfg)

		dnsRules := cfg["dns"].(M)["Rules"].([]any)
		if want := (M{"domain": "a.example", "action": "reject"}); !reflect.DeepEqual(dnsRules[0], want) {
			t.Errorf("build %d: dns rule = %v, want %v", build, dnsRules[0], want)
		}
		routeRules := cfg["route"].(M)["rules"].([]M)
		child := routeRules[0]["rules"].([]any)[0]
		if want := (M{"domain": "b.example"}); !reflect.DeepEqual(child, want) {
			t.Errorf("build %d: logical child = %v, want %v", build, child, want)
		}
		if want := (M{"domain_suffix": []any{"c.example"}, "action": "reject"}); !reflect.DeepEqual(routeRules[1], want) {
			t.Errorf("build %d: route rule = %v, want %v", build, routeRules[1], want)
		}
		after, err := json.Marshal(custom)
		if err != nil {
			t.Fatal(err)
		}
		if string(after) != string(before) {
			t.Fatalf("build %d changed the custom config:\n got: %s\nwant: %s", build, after, before)
		}
	}
}
