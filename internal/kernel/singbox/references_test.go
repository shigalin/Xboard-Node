package singbox

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/sagernet/sing-box/option"
	singJSON "github.com/sagernet/sing/common/json"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
)

// The node resolves the references it writes; raw route rules and static
// outbounds keep what they wrote.
func TestBuildConfigResolvesOnlyNodeReferences(t *testing.T) {
	spec := &model.NodeSpec{Protocol: "socks", ServerPort: 1080,
		CustomOutbounds: []model.OutboundConfig{{Tag: "us-proxy", Protocol: "http", ProxyTag: " NAT ",
			Settings: map[string]any{"server": "127.0.0.1", "server_port": 2}}},
		CustomRouteRules: []model.CustomRouteRule{{Name: "r", Match: model.RouteMatch{Domains: []string{"a.example"}},
			Action: model.RouteAction{Type: "route", Target: "US-Proxy "}}},
		CustomRoutes: []map[string]any{{"domain": []string{"b.example"}, "outbound": "US-Proxy"}},
	}
	static := map[string]any{"tag": "nat", "type": "http", "server": "127.0.0.1", "server_port": 3, "detour": "US-Proxy"}
	cfg := buildConfig(config.KernelConfig{CustomOutbound: []map[string]any{static}}, spec, nil, kernel.TLSCert{})
	var nodeTarget, rawTarget any
	for _, rule := range cfg["route"].(M)["rules"].([]M) {
		if domains, ok := rule["domain"].([]string); ok && len(domains) == 1 {
			switch domains[0] {
			case "a.example":
				nodeTarget = rule["outbound"]
			case "b.example":
				rawTarget = rule["outbound"]
			}
		}
	}
	if nodeTarget != "us-proxy" || rawTarget != "US-Proxy" {
		t.Fatalf("route outbounds: node %v (want us-proxy), raw %v (want US-Proxy)", nodeTarget, rawTarget)
	}

	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	opts, err := singJSON.UnmarshalExtendedContext[option.Options](boxContext(context.Background()), data)
	if err != nil {
		t.Fatal(err)
	}
	adjustDecodedOptions(&opts, spec)
	detour := map[string]string{}
	for _, ob := range opts.Outbounds {
		if wrapper, ok := ob.Options.(option.DialerOptionsWrapper); ok {
			detour[ob.Tag] = wrapper.TakeDialerOptions().Detour
		}
	}
	if detour["us-proxy"] != "nat" || detour["nat"] != "US-Proxy" {
		t.Fatalf("detours: panel %q (want nat), static %q (want US-Proxy as written)", detour["us-proxy"], detour["nat"])
	}
}
