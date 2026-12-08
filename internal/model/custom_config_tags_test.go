package model

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/panel"
)

func TestNodeSpecFromPanelValidated_AllowsTargetsFromCustomConfigOutbounds(t *testing.T) {
	dir := t.TempDir()
	customConfigPath := filepath.Join(dir, "custom.json")
	if err := os.WriteFile(customConfigPath, []byte(`{"outbounds":[{"tag":"wg-exit","protocol":"wireguard"}]}`), 0o644); err != nil {
		t.Fatalf("write custom config: %v", err)
	}

	_, err := NodeSpecFromPanelValidated(&panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 8388,
		CustomOutbounds: []panel.OutboundConfig{{
			Tag:      "proxy",
			Protocol: "socks",
			ProxyTag: "wg-exit",
			Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080},
		}},
		CustomRouteRules: []panel.CustomRouteRule{{
			Action: panel.RouteAction{Type: "route", Target: "wg-exit"},
			Match:  panel.RouteMatch{DomainSuffixes: []string{"example.com"}},
		}},
	}, config.KernelConfig{Type: "singbox", CustomConfig: customConfigPath})
	if err != nil {
		t.Fatalf("expected custom_config outbound tags to be available, got %v", err)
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

// Both kernels match top-level keys without regard to case, so the node does
// too: "Outbounds" is the outbounds section, and its tags count for routes.
// Two spellings of one key are rejected on every path that loads the config.
func TestCustomConfigTopLevelKeysIgnoreCase(t *testing.T) {
	write := func(t *testing.T, body string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "custom.json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	node := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 8388,
		CustomRouteRules: []panel.CustomRouteRule{{
			Action: panel.RouteAction{Type: "route", Target: "wg-exit"},
			Match:  panel.RouteMatch{DomainSuffixes: []string{"example.com"}},
		}},
	}
	for _, kernelType := range []string{"xray", "singbox"} {
		t.Run(kernelType, func(t *testing.T) {
			path := write(t, `{"Outbounds":[{"tag":"wg-exit","protocol":"wireguard"}],"DNS":{"servers":[]}}`)
			loaded, err := LoadCustomConfigForKernel(path, kernelType)
			if err != nil {
				t.Fatalf("LoadCustomConfigForKernel: %v", err)
			}
			if _, ok := loaded["outbounds"]; !ok {
				t.Errorf("loaded keys = %v, want outbounds", mapKeysOf(loaded))
			}
			if _, ok := loaded["dns"]; !ok {
				t.Errorf("loaded keys = %v, want dns", mapKeysOf(loaded))
			}
			if _, err := NodeSpecFromPanelValidated(node, config.KernelConfig{Type: kernelType, CustomConfig: path}); err != nil {
				t.Errorf("route to an outbound under \"Outbounds\" rejected: %v", err)
			}

			conflict := write(t, `{"dns":{"servers":[]},"DNS":{"servers":[]}}`)
			if _, err := LoadCustomConfigForKernel(conflict, kernelType); err == nil || !strings.Contains(err.Error(), `"DNS"`) || !strings.Contains(err.Error(), `"dns"`) {
				t.Errorf("LoadCustomConfigForKernel with two spellings = %v, want an error naming both", err)
			}
			if _, err := NodeSpecFromPanelValidated(node, config.KernelConfig{Type: kernelType, CustomConfig: conflict}); err == nil || !strings.Contains(err.Error(), "keep one spelling") {
				t.Errorf("validation of a file with two spellings = %v, want an error", err)
			}
			snapshot := map[string]any{"outbounds": []any{map[string]any{"tag": "wg-exit"}}, "Outbounds": []any{}}
			if _, err := NodeSpecFromPanelValidated(node, config.KernelConfig{Type: kernelType, CustomConfigData: snapshot}); err == nil || !strings.Contains(err.Error(), "keep one spelling") {
				t.Errorf("validation of a snapshot with two spellings = %v, want an error", err)
			}
		})
	}
}

func mapKeysOf(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

// Keys match as the kernels' decoders match them, by Unicode simple case
// folding rather than lower-casing: "dnſ" is the dns section, so with "dns"
// it is two spellings of one key, while "routİng" is no key the decoders
// know and must not become routing.
func TestCustomConfigKeysFoldLikeTheDecoders(t *testing.T) {
	for key, want := range map[string]string{"DNS": "dns", "dnſ": "dns", "Routing": "routing", "routİng": "routİng", "burstObservatory": "burstobservatory"} {
		if got := CustomConfigKey(key); got != want {
			t.Errorf("CustomConfigKey(%q) = %q, want %q", key, got, want)
		}
	}
	for _, kernelType := range []string{"xray", "singbox"} {
		t.Run(kernelType, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "custom.json")
			if err := os.WriteFile(path, []byte(`{"dns":{"servers":[]},"dnſ":{"servers":[]}}`), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadCustomConfigForKernel(path, kernelType); err == nil || !strings.Contains(err.Error(), "keep one spelling") {
				t.Errorf("LoadCustomConfigForKernel(dns and dnſ) = %v, want two spellings rejected", err)
			}
		})
	}
	path := filepath.Join(t.TempDir(), "custom.json")
	if err := os.WriteFile(path, []byte(`{"routİng":{"domainStrategy":"IPOnDemand"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadCustomConfigForKernel(path, "xray")
	if err != nil {
		t.Fatalf("LoadCustomConfigForKernel(routİng): %v", err)
	}
	if _, ok := loaded["routing"]; ok {
		t.Errorf("loaded keys = %v: routİng became routing, which Xray would not read it as", mapKeysOf(loaded))
	}
	if _, err := LoadCustomConfigForKernel(path, "singbox"); err != nil {
		t.Errorf("routİng taken for Xray's routing on sing-box: %v", err)
	}
}

// CustomConfigKey matches a key to a field exactly when encoding/json, which
// Xray decodes with, does. sing-box's decoder copies its folding.
func TestCustomConfigKeyAgreesWithEncodingJSON(t *testing.T) {
	var field struct {
		Value any `json:"burstObservatory"`
	}
	const name = "burstObservatory"
	extra := []rune{'İ', 'ı', 'ſ', 'K', 'ǅ'}
	checked := 0
	for i, base := range name {
		variants := append([]rune{}, extra...)
		for r := unicode.SimpleFold(base); r != base; r = unicode.SimpleFold(r) {
			variants = append(variants, r)
		}
		for _, r := range variants {
			key := name[:i] + string(r) + name[i+1:]
			field.Value = nil
			body, _ := json.Marshal(map[string]int{key: 1})
			if err := json.Unmarshal(body, &field); err != nil {
				t.Fatal(err)
			}
			decoded := field.Value != nil
			if folded := CustomConfigKey(key) == CustomConfigKey(name); folded != decoded {
				t.Errorf("key %q: encoding/json matches it %v, CustomConfigKey %v", key, decoded, folded)
			}
			checked++
		}
	}
	if checked < len(name)*len(extra) {
		t.Fatalf("checked %d keys", checked)
	}
}

// CustomConfigValue reads a field as encoding/json, which Xray decodes with,
// reads it from the sorted encoding of m: for every set of spellings of one
// key and every mix of values and nulls, for a string field (null leaves it)
// and a list field (null clears it). sing-box's decoder copies encoding/json.
func TestCustomConfigValueAgreesWithEncodingJSON(t *testing.T) {
	spellings := []string{"TAG", "Tag", "tag"}
	strs := []any{"a", "b", nil}
	lists := []any{[]any{"a"}, []any{"b"}, nil}
	checked := 0
	for mask := 1; mask < 1<<len(spellings); mask++ {
		var keys []string
		for i, key := range spellings {
			if mask&(1<<i) != 0 {
				keys = append(keys, key)
			}
		}
		for combo := 0; combo < pow(3, len(keys)); combo++ {
			strMap, listMap := map[string]any{}, map[string]any{}
			for i, key := range keys {
				pick := combo / pow(3, i) % 3
				strMap[key], listMap[key] = strs[pick], lists[pick]
			}
			var decoded struct {
				Tag string `json:"tag"`
			}
			var decodedList struct {
				Tag []any `json:"tag"`
			}
			strJSON, _ := json.Marshal(strMap)
			listJSON, _ := json.Marshal(listMap)
			if err := json.Unmarshal(strJSON, &decoded); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(listJSON, &decodedList); err != nil {
				t.Fatal(err)
			}
			got, _ := CustomConfigValue(strMap, "tag", false)
			gotStr, _ := got.(string)
			if gotStr != decoded.Tag {
				t.Errorf("%s: CustomConfigValue = %q, encoding/json reads %q", strJSON, gotStr, decoded.Tag)
			}
			gotList, _ := CustomConfigValue(listMap, "tag", true)
			if fmt.Sprint(gotList) != fmt.Sprint(decodedList.Tag) && !(gotList == nil && decodedList.Tag == nil) {
				t.Errorf("%s: CustomConfigValue = %v, encoding/json reads %v", listJSON, gotList, decodedList.Tag)
			}
			checked++
		}
	}
	if checked != 3+3+3+9+9+9+27 {
		t.Fatalf("checked %d maps", checked)
	}
}

func pow(base, exp int) int {
	out := 1
	for range exp {
		out *= base
	}
	return out
}

// On Xray a route may target an outbound whose tag is spelled "Tag", in
// either custom source: Xray reads it as the tag. (sing-box rejects that
// spelling in an outbound when it decodes the config.)
func TestCustomOutboundTagIgnoresCase(t *testing.T) {
	node := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 8388,
		CustomRouteRules: []panel.CustomRouteRule{{
			Action: panel.RouteAction{Type: "route", Target: "wg-exit"},
			Match:  panel.RouteMatch{DomainSuffixes: []string{"example.com"}},
		}},
	}
	path := filepath.Join(t.TempDir(), "custom.json")
	if err := os.WriteFile(path, []byte(`{"outbounds":[{"Tag":"wg-exit","protocol":"wireguard"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NodeSpecFromPanelValidated(node, config.KernelConfig{Type: "xray", CustomConfig: path}); err != nil {
		t.Errorf("route to custom_config outbound \"Tag\" rejected: %v", err)
	}
	raw := config.KernelConfig{Type: "xray", CustomOutbound: []map[string]any{{"Tag": "wg-exit", "protocol": "socks"}}}
	if _, err := NodeSpecFromPanelValidated(node, raw); err != nil {
		t.Errorf("route to custom_outbound \"Tag\" rejected: %v", err)
	}
}
