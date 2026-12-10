package xray

import (
	"strings"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
)

func staticHTTP(tag, via string) map[string]any {
	m := map[string]any{"tag": tag, "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": 1}}
	if via != "" {
		m["streamSettings"] = map[string]any{"sockopt": map[string]any{"dialerProxy": via}}
	}
	return m
}

// A broken chain is refused only when a panel outbound dials through it;
// one among static outbounds alone keeps starting, as it did before.
func TestCheckDialerProxiesScope(t *testing.T) {
	panel := func(proxyTag string) []model.OutboundConfig {
		return []model.OutboundConfig{{Tag: "us-proxy", Protocol: "http", ProxyTag: proxyTag,
			Settings: map[string]any{"address": "127.0.0.1", "port": 2}}}
	}
	for _, tc := range []struct {
		name    string
		panel   []model.OutboundConfig
		static  []map[string]any
		wantErr string
	}{
		{name: "static loop alone", static: []map[string]any{staticHTTP("a", "b"), staticHTTP("b", "a")}},
		{name: "static missing target alone", static: []map[string]any{staticHTTP("a", "gone")}},
		{name: "panel chain into a static loop", panel: panel("a"),
			static: []map[string]any{staticHTTP("a", "b"), staticHTTP("b", "a")}, wantErr: "us-proxy -> a -> b -> a loops"},
		{name: "panel chain to a missing target", panel: panel("a"),
			static: []map[string]any{staticHTTP("a", "gone")}, wantErr: "us-proxy -> a -> gone reaches an outbound that does not exist"},
		{name: "panel loop through static", panel: panel("a"),
			static: []map[string]any{staticHTTP("a", "us-proxy")}, wantErr: "us-proxy -> a -> us-proxy loops"},
		{name: "panel chain that ends", panel: panel("a"), static: []map[string]any{staticHTTP("a", "direct")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := &model.NodeSpec{Protocol: "socks", ServerPort: 1080, CustomOutbounds: tc.panel}
			cfg, err := parseConfig(buildConfig(config.KernelConfig{CustomOutbound: tc.static}, spec, nil, kernel.TLSCert{}))
			if err != nil {
				t.Fatal(err)
			}
			err = checkDialerProxies(cfg, spec.CustomOutbounds)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

// The node resolves the references it writes; raw route rules and static
// outbounds keep what they wrote.
func TestBuildConfigResolvesOnlyNodeReferences(t *testing.T) {
	spec := &model.NodeSpec{Protocol: "socks", ServerPort: 1080,
		CustomOutbounds: []model.OutboundConfig{{Tag: "us-proxy", Protocol: "http", ProxyTag: " NAT ",
			Settings: map[string]any{"address": "127.0.0.1", "port": 2}}},
		CustomRouteRules: []model.CustomRouteRule{{Name: "r", Match: model.RouteMatch{Domains: []string{"a.example"}},
			Action: model.RouteAction{Type: "route", Target: "US-Proxy "}}},
		CustomRoutes: []map[string]any{{"domain": []string{"b.example"}, "outboundTag": "US-Proxy"}},
	}
	cfg := buildConfig(config.KernelConfig{CustomOutbound: []map[string]any{staticHTTP("nat", "US-Proxy")}}, spec, nil, kernel.TLSCert{})
	var nodeTarget, rawTarget any
	for _, rule := range cfg["routing"].(M)["rules"].([]M) {
		if domains, ok := rule["domain"].([]string); ok && len(domains) == 1 {
			switch domains[0] {
			case "a.example":
				nodeTarget = rule["outboundTag"]
			case "b.example":
				rawTarget = rule["outboundTag"]
			}
		}
	}
	if nodeTarget != "us-proxy" || rawTarget != "US-Proxy" {
		t.Fatalf("route targets: node %v (want us-proxy), raw %v (want US-Proxy)", nodeTarget, rawTarget)
	}
	dialerProxy := map[any]any{}
	for _, ob := range cfg["outbounds"].([]M) {
		stream, _ := ob["streamSettings"].(M)
		sockopt, _ := stream["sockopt"].(M)
		dialerProxy[ob["tag"]] = sockopt["dialerProxy"]
	}
	if dialerProxy["us-proxy"] != "nat" || dialerProxy["nat"] != "US-Proxy" {
		t.Fatalf("dialerProxy: panel %v (want nat), static %v (want US-Proxy as written)", dialerProxy["us-proxy"], dialerProxy["nat"])
	}
}
