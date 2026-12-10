package model

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/panel"
)

// A route target and a panel outbound's proxy_tag may name a custom config
// outbound, spelled exactly, on both kernels.
func TestNodeSpecFromPanelValidated_CustomConfigOutboundsAsTargets(t *testing.T) {
	dir := t.TempDir()
	customConfigPath := filepath.Join(dir, "custom.json")
	if err := os.WriteFile(customConfigPath, []byte(`{"outbounds":[{"tag":"wg-exit","protocol":"wireguard"}]}`), 0o644); err != nil {
		t.Fatalf("write custom config: %v", err)
	}
	validateFor := func(kernelType, proxyTag, target string) error {
		_, err := NodeSpecFromPanelValidated(&panel.NodeConfig{
			Protocol:   "shadowsocks",
			ServerPort: 8388,
			CustomOutbounds: []panel.OutboundConfig{{
				Tag:      "proxy",
				Protocol: "socks",
				ProxyTag: proxyTag,
				Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080},
			}},
			CustomRouteRules: []panel.CustomRouteRule{{
				Action: panel.RouteAction{Type: "route", Target: target},
				Match:  panel.RouteMatch{DomainSuffixes: []string{"example.com"}},
			}},
		}, config.KernelConfig{Type: kernelType, CustomConfig: customConfigPath})
		return err
	}
	validate := func(proxyTag, target string) error { return validateFor("xray", proxyTag, target) }
	if err := validate("", "wg-exit"); err != nil {
		t.Fatalf("route target naming a custom config outbound refused: %v", err)
	}
	if err := validate("", "WG-Exit"); err == nil || !strings.Contains(err.Error(), `action.target references unknown outbound "WG-Exit"`) {
		t.Fatalf("route target in another case: error = %v, want it refused", err)
	}
	if err := validate("wg-exit", "proxy"); err != nil {
		t.Fatalf("proxy_tag naming a custom config outbound refused: %v", err)
	}
	if err := validate("WG-Exit", "proxy"); err == nil || !strings.Contains(err.Error(), `proxy_tag references unknown outbound "WG-Exit"`) {
		t.Fatalf("proxy_tag in another case: error = %v, want it refused", err)
	}
	if err := os.WriteFile(customConfigPath, []byte(`{"outbounds":[{"tag":"wg-exit","type":"direct"}]}`), 0o644); err != nil {
		t.Fatalf("write custom config: %v", err)
	}
	if err := validateFor("singbox", "", "wg-exit"); err != nil {
		t.Fatalf("sing-box route target naming a custom config outbound refused: %v", err)
	}
	if err := validateFor("singbox", "", "WG-Exit"); err == nil || !strings.Contains(err.Error(), `action.target references unknown outbound "WG-Exit"`) {
		t.Fatalf("sing-box route target in another case: error = %v, want it refused", err)
	}
	if err := validateFor("singbox", "wg-exit", "proxy"); err != nil {
		t.Fatalf("sing-box proxy_tag naming a custom config outbound refused: %v", err)
	}
	if err := validateFor("singbox", "WG-Exit", "proxy"); err == nil || !strings.Contains(err.Error(), `proxy_tag references unknown outbound "WG-Exit"`) {
		t.Fatalf("sing-box proxy_tag in another case: error = %v, want it refused", err)
	}

	// A tag with spaces around it is matched as written: the kernel receives
	// it unchanged.
	if err := os.WriteFile(customConfigPath, []byte(`{"outbounds":[{"tag":" wg-exit ","protocol":"wireguard"}]}`), 0o644); err != nil { // Xray again
		t.Fatalf("write custom config: %v", err)
	}
	if err := validate("", " wg-exit "); err != nil {
		t.Fatalf("route target naming a spaced custom config tag exactly refused: %v", err)
	}
	if err := validate("", "wg-exit"); err == nil || !strings.Contains(err.Error(), `action.target references unknown outbound "wg-exit"`) {
		t.Fatalf("route target without the spaces: error = %v, want it refused", err)
	}
}

func TestNodeSpecFromPanelValidated_RejectsDuplicateTagsAcrossSources(t *testing.T) {
	dir := t.TempDir()
	customConfigPath := filepath.Join(dir, "custom.yaml")
	if err := os.WriteFile(customConfigPath, []byte("outbounds:\n  - tag: warp\n    protocol: wireguard\n"), 0o644); err != nil {
		t.Fatalf("write custom config: %v", err)
	}

	_, err := NodeSpecFromPanelValidated(&panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 8388,
		CustomOutbounds: []panel.OutboundConfig{{
			Tag:      "warp",
			Protocol: "socks",
			Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080},
		}},
	}, config.KernelConfig{
		Type:         "singbox",
		CustomConfig: customConfigPath,
		CustomOutbound: []map[string]any{{
			"tag":      "proxy",
			"protocol": "socks",
		}},
	})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), `custom_outbounds[0].tag duplicates "warp" from kernel.custom_config.outbounds[0]`) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateOutboundTagCollisions_RejectsDuplicateRawSources(t *testing.T) {
	err := validateOutboundTagCollisions(nil, []outboundTagSource{
		{Tag: "warp", Source: "kernel.custom_outbound[0]"},
		{Tag: "warp", Source: "kernel.custom_config.outbounds[0]"},
	})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), `kernel.custom_config.outbounds[0].tag duplicates "warp" from kernel.custom_outbound[0]`) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestNodeSpecFromPanelValidated_RejectsCustomConfigForOtherKernel(t *testing.T) {
	dir := t.TempDir()
	singboxPath := filepath.Join(dir, "singbox.json")
	if err := os.WriteFile(singboxPath, []byte(`{"route":{"rules":[{"domain_suffix":["blocked.example"],"action":"reject"}]}}`), 0o644); err != nil {
		t.Fatalf("write custom config: %v", err)
	}
	xrayPath := filepath.Join(dir, "xray.json")
	if err := os.WriteFile(xrayPath, []byte(`{"routing":{"rules":[{"domain":["blocked.example"],"outboundTag":"block"}]}}`), 0o644); err != nil {
		t.Fatalf("write custom config: %v", err)
	}
	sharedPath := filepath.Join(dir, "shared.json")
	if err := os.WriteFile(sharedPath, []byte(`{"outbounds":[{"tag":"wg-exit","protocol":"wireguard"}]}`), 0o644); err != nil {
		t.Fatalf("write custom config: %v", err)
	}

	// Hysteria v2 moves an xray-configured node to sing-box; the sing-box rules then apply.
	if _, err := NodeSpecFromPanelValidated(&panel.NodeConfig{Protocol: "hysteria", Version: 2, ServerPort: 443},
		config.KernelConfig{Type: "xray", CustomConfig: singboxPath}); err != nil {
		t.Fatalf("sing-box custom config rejected for a node selected onto sing-box: %v", err)
	}
	// XHTTP selects Xray, which must reject sing-box route.rules instead of ignoring them.
	_, err := NodeSpecFromPanelValidated(&panel.NodeConfig{Protocol: "vless", Network: "xhttp", ServerPort: 443},
		config.KernelConfig{Type: "singbox", CustomConfig: singboxPath})
	if err == nil || !strings.Contains(err.Error(), `sing-box-only keys [route]`) {
		t.Fatalf("expected Xray to reject sing-box route rules, got %v", err)
	}
	// Hysteria v2 moves an xray-configured node to sing-box, which would ignore routing.rules.
	_, err = NodeSpecFromPanelValidated(&panel.NodeConfig{Protocol: "hysteria", Version: 2, ServerPort: 443},
		config.KernelConfig{Type: "xray", CustomConfig: xrayPath})
	if err == nil || !strings.Contains(err.Error(), `xray-only keys [routing]`) {
		t.Fatalf("expected sing-box to reject xray routing rules, got %v", err)
	}
	// Xray's decoder matches keys case-insensitively, so the canonical
	// spelling and other case variants must be caught too.
	mixedCasePath := filepath.Join(dir, "mixed.json")
	if err := os.WriteFile(mixedCasePath, []byte(`{"fakeDns":{"ipPool":"198.18.0.0/15"},"Routing":{"rules":[]}}`), 0o644); err != nil {
		t.Fatalf("write custom config: %v", err)
	}
	_, err = NodeSpecFromPanelValidated(&panel.NodeConfig{Protocol: "hysteria", Version: 2, ServerPort: 443},
		config.KernelConfig{Type: "xray", CustomConfig: mixedCasePath})
	if err == nil || !strings.Contains(err.Error(), `xray-only keys [Routing fakeDns]`) {
		t.Fatalf("expected case-insensitive match on xray keys, got %v", err)
	}
	// Top-level keys shared by both formats are not dialect markers; the
	// kernel's own parser judges their contents.
	for _, kernelType := range []string{"singbox", "xray"} {
		if _, err := NodeSpecFromPanelValidated(&panel.NodeConfig{Protocol: "vless", Network: "tcp", ServerPort: 443},
			config.KernelConfig{Type: kernelType, CustomConfig: sharedPath}); err != nil {
			t.Fatalf("shared custom config rejected on %s: %v", kernelType, err)
		}
	}
}

func TestLoadCustomConfigForKernelRejectsForeignDNSOptions(t *testing.T) {
	for _, tc := range []struct {
		kernel, own, other, field string
	}{
		{"xray", `{"dns":{"disableCache":true}}`, `{"dns":{"disable_expire":true}}`, "dns.disable_expire"},
		{"singbox", `{"dns":{"disable_expire":true}}`, `{"dns":{"disableCache":true}}`, "dns.disableCache"},
	} {
		t.Run(tc.kernel, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "custom.json")
			if err := os.WriteFile(path, []byte(tc.own), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadCustomConfigForKernel(path, tc.kernel); err != nil {
				t.Fatalf("rejected native DNS option: %v", err)
			}
			if err := os.WriteFile(path, []byte(tc.other), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadCustomConfigForKernel(path, tc.kernel); err == nil || !strings.Contains(err.Error(), tc.field) {
				t.Fatalf("expected foreign option %s to be rejected, got %v", tc.field, err)
			}
		})
	}
}

// The kernels add direct and block unless a panel or kernel.custom_outbound
// outbound has that tag in lower case. A tag such as Direct is allowed (a
// config 7f79189 ran, its first outbound the default), but then direct does
// not exist, and on Xray a reference to it is refused.
func TestValidateNodeSpec_BuiltinOutboundReferences(t *testing.T) {
	panelOut := func(tag, proxyTag string) OutboundConfig {
		return OutboundConfig{Tag: tag, Protocol: "socks", ProxyTag: proxyTag, Settings: map[string]any{"address": "2.2.2.2", "port": 1080}}
	}
	rule := func(actionType, target string) []CustomRouteRule {
		return []CustomRouteRule{{Match: RouteMatch{DomainSuffixes: []string{"example.com"}}, Action: RouteAction{Type: actionType, Target: target}}}
	}
	for _, tc := range []struct {
		name    string
		panel   []OutboundConfig
		static  string
		rules   []CustomRouteRule
		wantErr string
	}{
		{name: "built-in direct", panel: []OutboundConfig{panelOut("a", "direct")}, rules: rule("direct", "")},
		{name: "static direct replaces it", static: "direct", panel: []OutboundConfig{panelOut("a", "direct")}, rules: rule("route", "direct")},
		{name: "static Direct without references", static: "Direct"},
		{name: "static Direct named exactly", static: "Direct", rules: rule("route", "Direct")},
		{name: "proxy_tag to removed direct", static: "Direct", panel: []OutboundConfig{panelOut("a", "direct")},
			wantErr: `custom_outbounds[0].proxy_tag references unknown outbound "direct"`},
		{name: "route target to removed direct", static: "Direct", rules: rule("route", "direct"),
			wantErr: `custom_route_rules[0].action.target references unknown outbound "direct"`},
		{name: "direct action with direct removed", static: "Direct", rules: rule("direct", ""),
			wantErr: `custom_route_rules[0].action.type "direct" needs an outbound tagged exactly "direct"`},
		// A removed block is still accepted on Xray: a connection sent to
		// a tag that does not exist is closed, which is what block asks for.
		{name: "proxy_tag to removed block", panel: []OutboundConfig{panelOut("BLOCK", ""), panelOut("a", "block")}},
		{name: "block action with block removed", static: "Block", rules: rule("block", "")},
		{name: "route target to removed block", static: "Block", rules: rule("route", "block")},
		{name: "removed direct with block removed too", static: "Direct", panel: []OutboundConfig{panelOut("Block", "")}, rules: rule("direct", ""),
			wantErr: `custom_route_rules[0].action.type "direct" needs an outbound tagged exactly "direct"`},
	} {
		// On sing-box direct and block are accepted by name: an endpoint
		// may be the direct the node cannot see, and sing-box refuses a
		// missing one before start. So validation accepts every case here.
		t.Run("singbox/"+tc.name, func(t *testing.T) {
			spec := &NodeSpec{Protocol: "shadowsocks", ServerPort: 8388, Cipher: "aes-128-gcm", KernelType: "singbox",
				CustomOutbounds: tc.panel, CustomRouteRules: tc.rules}
			kcfg := config.KernelConfig{Type: "singbox", CustomConfigData: map[string]any{}}
			if tc.static != "" {
				kcfg.CustomOutbound = []map[string]any{{"tag": tc.static, "type": "direct"}}
			}
			if err := ValidateNodeSpec(spec, kcfg); err != nil {
				t.Fatalf("refused: %v", err)
			}
		})
		t.Run(tc.name, func(t *testing.T) {
			spec := &NodeSpec{Protocol: "shadowsocks", ServerPort: 8388, Cipher: "aes-128-gcm", KernelType: "xray",
				CustomOutbounds: tc.panel, CustomRouteRules: tc.rules}
			kcfg := config.KernelConfig{Type: "xray", CustomConfigData: map[string]any{}}
			if tc.static != "" {
				kcfg.CustomOutbound = []map[string]any{{"tag": tc.static, "protocol": "freedom"}}
			}
			err := ValidateNodeSpec(spec, kcfg)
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

// On Xray a proxy_tag chain may continue through a local outbound's own
// dialerProxy. A chain that loops back that way starts on Xray, and one
// connection through it grows the process without bound, so validation
// refuses it. A chain that does not loop is accepted, and an outbound the
// node cannot read with certainty is left to the kernel as before.
func TestValidateNodeSpec_XrayLoopThroughLocalOutbound(t *testing.T) {
	local := func(tag string, extra map[string]any) map[string]any {
		outbound := map[string]any{"tag": tag, "protocol": "http", "settings": map[string]any{"address": "3.3.3.3", "port": 8080}}
		for key, value := range extra {
			outbound[key] = value
		}
		return outbound
	}
	dialerProxy := func(tag string) map[string]any {
		return map[string]any{"streamSettings": map[string]any{"sockopt": map[string]any{"dialerProxy": tag}}}
	}
	panelOut := func(tag, proxyTag string) OutboundConfig {
		return OutboundConfig{Tag: tag, Protocol: "socks", ProxyTag: proxyTag, Settings: map[string]any{"address": "2.2.2.2", "port": 1080}}
	}
	for _, tc := range []struct {
		name    string
		kernel  string
		panel   []OutboundConfig
		static  []map[string]any
		custom  []any
		wantErr string
	}{
		{name: "loop through kernel.custom_outbound", kernel: "xray", panel: []OutboundConfig{panelOut("a", "nat")},
			static: []map[string]any{local("nat", dialerProxy("a"))}, wantErr: `custom_outbounds[0].proxy_tag chain loops back to "a"`},
		{name: "loop through the custom config", kernel: "xray", panel: []OutboundConfig{panelOut("a", "nat")},
			custom: []any{local("nat", dialerProxy("a"))}, wantErr: `custom_outbounds[0].proxy_tag chain loops back to "a"`},
		{name: "loop with keys in another case", kernel: "xray", panel: []OutboundConfig{panelOut("a", "nat")},
			static:  []map[string]any{local("nat", map[string]any{"StreamSettings": map[string]any{"SockOpt": map[string]any{"DialerProxy": "a"}}})},
			wantErr: `custom_outbounds[0].proxy_tag chain loops back to "a"`},
		{name: "loop among local outbounds behind a panel outbound", kernel: "xray", panel: []OutboundConfig{panelOut("a", "n1")},
			static:  []map[string]any{local("n1", dialerProxy("n2")), local("n2", dialerProxy("n1"))},
			wantErr: `custom_outbounds[0].proxy_tag chain loops back to "n1"`},
		{name: "chain through a local outbound to another panel outbound", kernel: "xray",
			panel: []OutboundConfig{panelOut("a", "nat"), panelOut("b", "")}, static: []map[string]any{local("nat", dialerProxy("b"))}},
		{name: "local outbound without onward hop", kernel: "xray", panel: []OutboundConfig{panelOut("a", "nat")},
			static: []map[string]any{local("nat", nil)}},
		{name: "loop through a local outbound that spells tag in another case", kernel: "xray", panel: []OutboundConfig{panelOut("a", "n1")},
			static: []map[string]any{local("n1", dialerProxy("n2")),
				{"Tag": "n2", "protocol": "http", "settings": map[string]any{"address": "3.3.3.3", "port": 8080}, "streamSettings": dialerProxy("n1")["streamSettings"]}},
			wantErr: `custom_outbounds[0].proxy_tag chain loops back to "n1"`},
		// A loopback outbound re-enters routing and never dials.
		{name: "loopback outbound's dialerProxy is not a hop", kernel: "xray", panel: []OutboundConfig{panelOut("a", "lb")},
			static: []map[string]any{{"tag": "lb", "protocol": "loopback", "settings": map[string]any{"inboundTag": "x"},
				"streamSettings": dialerProxy("a")["streamSettings"]}}},
		// Which of two spellings Xray takes is not guessed.
		{name: "a key spelled twice is not read", kernel: "xray", panel: []OutboundConfig{panelOut("a", "nat"), panelOut("b", "")},
			static: []map[string]any{local("nat", map[string]any{"STREAMSETTINGS": dialerProxy("a")["streamSettings"],
				"streamSettings": dialerProxy("a")["streamSettings"]})}},
		// sing-box does not read these fields and refuses its own loops.
		{name: "sing-box is not checked here", kernel: "singbox", panel: []OutboundConfig{panelOut("a", "nat")},
			static: []map[string]any{local("nat", dialerProxy("a"))}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := &NodeSpec{Protocol: "shadowsocks", ServerPort: 8388, Cipher: "aes-128-gcm", KernelType: tc.kernel, CustomOutbounds: tc.panel}
			kcfg := config.KernelConfig{Type: tc.kernel, CustomOutbound: tc.static, CustomConfigData: map[string]any{}}
			if tc.custom != nil {
				kcfg.CustomConfigData["outbounds"] = tc.custom
			}
			err := ValidateNodeSpec(spec, kcfg)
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
