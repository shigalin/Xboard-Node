package xray

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	applog "github.com/xtls/xray-core/app/log"
	apppolicy "github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/router"
	xlog "github.com/xtls/xray-core/common/log"
	xraytls "github.com/xtls/xray-core/transport/internet/tls"
	"google.golang.org/protobuf/proto"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
)

var testKernelCfg = config.KernelConfig{
	Type:     "xray",
	LogLevel: "warn",
}

var testUsersPanel = []panel.User{
	{ID: 1, UUID: "279d4f89-3a2c-488d-a67c-2d39a72acdde"},
	{ID: 5, UUID: "4d5965c8-a60c-452a-a943-af83ec0bb0db"},
}

var testUsers = model.UserSpecsFromPanel(testUsersPanel)

func testNodeSpec(nc *panel.NodeConfig) *model.NodeSpec { return model.NodeSpecFromPanel(nc) }

func TestBuildConfigCloudflareRealIP(t *testing.T) {
	for _, tt := range []struct {
		protocol, network string
		proxyProtocol     bool
		want              bool
	}{
		{protocol: "vless", network: "ws", want: true},
		{protocol: "vless", network: "xhttp", want: true},
		{protocol: "vless", network: "splithttp", want: true},
		{protocol: "vless", network: "httpupgrade", want: true},
		{protocol: "vless", network: "grpc", want: true},
		{protocol: "vless", network: "tcp"},
		{protocol: "vless", network: "ws", proxyProtocol: true},
		{protocol: "vmess", network: "ws"},
		{protocol: "trojan", network: "ws"},
	} {
		name := tt.protocol + "/" + tt.network
		if tt.proxyProtocol {
			name += "/proxy-protocol"
		}
		t.Run(name, func(t *testing.T) {
			spec := testNodeSpec(&panel.NodeConfig{
				Protocol: tt.protocol, Network: tt.network, ServerPort: 8080,
				AcceptProxyProtocol: tt.proxyProtocol,
			})
			cfg, err := parseConfig(buildConfig(testKernelCfg, spec, testUsers, kernel.TLSCert{}))
			if err != nil {
				t.Fatal(err)
			}
			settings, err := cfg.Inbound[0].GetReceiverSettings().GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			sockopt := settings.(*proxyman.ReceiverConfig).GetStreamSettings().GetSocketSettings()
			if got := sockopt.GetCloudflareRealIp(); got != tt.want {
				t.Errorf("parsed cloudflareRealIP = %v, want %v", got, tt.want)
			}
			if got := sockopt.GetAcceptProxyProtocol(); got != tt.proxyProtocol {
				t.Errorf("parsed acceptProxyProtocol = %v, want %v", got, tt.proxyProtocol)
			}
		})
	}
}

func TestBuildConfigProxyProtocolTrustedIPs(t *testing.T) {
	trusted := []any{"203.0.113.10", "198.51.100.0/24"}
	for _, tt := range []struct {
		name, protocol, network string
		value                   any
		proxyProtocol           bool
		want                    M
	}{
		{name: "vmess tcp", protocol: "vmess", network: "tcp", value: trusted,
			want: M{"proxyProtocolTrustedIPs": []string{"203.0.113.10", "198.51.100.0/24"}}},
		{name: "with acceptProxyProtocol", protocol: "trojan", network: "tcp", value: trusted, proxyProtocol: true,
			want: M{"acceptProxyProtocol": true, "proxyProtocolTrustedIPs": []string{"203.0.113.10", "198.51.100.0/24"}}},
		{name: "vless ws keeps cloudflareRealIP", protocol: "vless", network: "ws", value: trusted,
			want: M{"cloudflareRealIP": true, "proxyProtocolTrustedIPs": []string{"203.0.113.10", "198.51.100.0/24"}}},
		{name: "empty list", protocol: "vmess", network: "tcp", value: []any{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			spec := testNodeSpec(&panel.NodeConfig{
				Protocol: tt.protocol, Network: tt.network, ServerPort: 8080,
				AcceptProxyProtocol: tt.proxyProtocol,
				NetworkSettings:     map[string]any{"proxyProtocolTrustedIPs": tt.value},
			})
			cfg := buildConfig(testKernelCfg, spec, testUsers, kernel.TLSCert{})
			parsed, err := parseConfig(cfg)
			if err != nil {
				t.Fatal(err)
			}
			inbound := cfg["inbounds"].([]M)[0]
			sockopt, _ := inbound["streamSettings"].(M)["sockopt"].(M)
			wantSockopt := M{"tcpKeepAliveIdle": 30, "tcpKeepAliveInterval": 10, "tcpUserTimeout": int64(300000)}
			maps.Copy(wantSockopt, tt.want)
			if !reflect.DeepEqual(sockopt, wantSockopt) {
				t.Fatalf("sockopt = %#v, want %#v", sockopt, wantSockopt)
			}
			settings, err := parsed.Inbound[0].GetReceiverSettings().GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			got := settings.(*proxyman.ReceiverConfig).GetStreamSettings().GetSocketSettings().GetProxyProtocolTrustedIps()
			want, _ := tt.want["proxyProtocolTrustedIPs"].([]string)
			if !reflect.DeepEqual(got, want) && !(len(got) == 0 && len(want) == 0) {
				t.Fatalf("parsed proxyProtocolTrustedIps = %v, want %v", got, want)
			}
		})
	}
}

func testRouteRules(r []panel.RouteRule) []model.RouteRule {
	if r == nil {
		return nil
	}
	return model.NodeSpecFromPanel(&panel.NodeConfig{Routes: r}).Routes
}

func TestBuildConfig_OutboundPriority(t *testing.T) {
	kcfg := config.KernelConfig{
		LogLevel: "info",
		CustomOutbound: []map[string]any{
			{"tag": "block", "protocol": "dns"}, // Local static override
		},
	}
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		CustomOutbounds: []panel.OutboundConfig{
			{Tag: "direct", Protocol: "socks", Settings: map[string]any{"address": "1.2.3.4"}}, // Panel override
		},
	}

	cfg := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	outbounds := cfg["outbounds"].([]M)

	// Since we overrode both 'direct' and 'block', the result should contain
	// exactly these two custom outbounds, without auto-generated defaults.
	if len(outbounds) != 2 {
		t.Errorf("outbounds: got %d, want 2", len(outbounds))
	}

	foundDirect := false
	foundBlock := false

	for _, o := range outbounds {
		tag := o["tag"].(string)
		if tag == "direct" {
			foundDirect = true
			if o["protocol"] != "socks" {
				t.Errorf("expected 'direct' protocol to be 'socks' (panel priority), got %v", o["protocol"])
			}
		}
		if tag == "block" {
			foundBlock = true
			if o["protocol"] != "dns" {
				t.Errorf("expected 'block' protocol to be 'dns' (static config priority), got %v", o["protocol"])
			}
		}
	}

	if !foundDirect || !foundBlock {
		t.Errorf("missing outbounds: direct=%v, block=%v", foundDirect, foundBlock)
	}
}

func TestBuildConfig_AllProtocols_ValidJSON(t *testing.T) {
	protocols := []struct {
		name string
		nc   panel.NodeConfig
	}{
		{
			name: "vmess",
			nc: panel.NodeConfig{
				Protocol:   "vmess",
				ServerPort: 10086,
				Network:    "ws",
				TLS:        1,
				NetworkSettings: map[string]interface{}{
					"path": "/vmess",
					"host": "example.com",
				},
			},
		},
		{
			name: "vless",
			nc: panel.NodeConfig{
				Protocol:   "vless",
				ServerPort: 443,
				Network:    "tcp",
				TLS:        2,
				Flow:       "xtls-rprx-vision",
				TLSSettings: map[string]interface{}{
					"private_key": "test-pk",
					"short_id":    "abcd",
					"server_name": "www.example.com",
					"dest":        "www.example.com:443",
				},
			},
		},
		{
			name: "trojan",
			nc: panel.NodeConfig{
				Protocol:   "trojan",
				ServerPort: 443,
				Network:    "grpc",
				TLS:        1,
				ServerName: "example.com",
				NetworkSettings: map[string]interface{}{
					"service_name": "trojan-grpc",
				},
			},
		},
		{
			name: "shadowsocks-aes",
			nc: panel.NodeConfig{
				Protocol:   "shadowsocks",
				ServerPort: 8388,
				Cipher:     "aes-128-gcm",
			},
		},
		{
			name: "shadowsocks-2022",
			nc: panel.NodeConfig{
				Protocol:   "shadowsocks",
				ServerPort: 8388,
				Cipher:     "2022-blake3-aes-128-gcm",
				ServerKey:  "test-server-key",
			},
		},
		{
			name: "socks",
			nc: panel.NodeConfig{
				Protocol:   "socks",
				ServerPort: 1080,
			},
		},
		{
			name: "http",
			nc: panel.NodeConfig{
				Protocol:   "http",
				ServerPort: 8080,
			},
		},
	}

	for _, tc := range protocols {
		t.Run(tc.name, func(t *testing.T) {
			cfg := buildConfig(testKernelCfg, testNodeSpec(&tc.nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})

			data, err := json.Marshal(cfg)
			if err != nil {
				t.Fatalf("marshal failed: %v", err)
			}

			var parsed map[string]interface{}
			if err := json.Unmarshal(data, &parsed); err != nil {
				t.Fatalf("invalid JSON: %v", err)
			}

			// Check required top-level fields
			for _, key := range []string{"log", "stats", "policy", "outbounds", "routing"} {
				if _, ok := parsed[key]; !ok {
					t.Errorf("missing top-level key: %s", key)
				}
			}

			if _, ok := parsed["inbounds"]; !ok {
				t.Error("missing inbounds")
			}

			t.Logf("config size: %d bytes", len(data))
		})
	}
}

func TestBuildConfig_VMess_Users(t *testing.T) {
	nc := panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 10086,
	}
	cfg := buildConfig(testKernelCfg, testNodeSpec(&nc), testUsers, kernel.TLSCert{})
	data, _ := json.Marshal(cfg)

	var parsed map[string]interface{}
	json.Unmarshal(data, &parsed)

	inbounds := parsed["inbounds"].([]interface{})
	ib := inbounds[0].(map[string]interface{})

	if ib["protocol"] != "vmess" {
		t.Errorf("expected protocol vmess, got %v", ib["protocol"])
	}

	settings := ib["settings"].(map[string]interface{})
	clients := settings["clients"].([]interface{})

	if len(clients) != 2 {
		t.Fatalf("expected 2 clients, got %d", len(clients))
	}

	c1 := clients[0].(map[string]interface{})
	if c1["email"] != "user@1" {
		t.Errorf("expected email user@1, got %v", c1["email"])
	}
	if c1["id"] != "279d4f89-3a2c-488d-a67c-2d39a72acdde" {
		t.Errorf("unexpected UUID: %v", c1["id"])
	}
}

func TestBuildConfig_VLESS_Flow(t *testing.T) {
	nc := panel.NodeConfig{
		Protocol:   "vless",
		ServerPort: 443,
		Flow:       "xtls-rprx-vision",
		TLS:        2,
		TLSSettings: map[string]interface{}{
			"private_key": "pk",
			"server_name": "example.com",
		},
	}
	cfg := buildConfig(testKernelCfg, testNodeSpec(&nc), testUsers, kernel.TLSCert{})
	data, _ := json.Marshal(cfg)

	var parsed map[string]interface{}
	json.Unmarshal(data, &parsed)

	inbounds := parsed["inbounds"].([]interface{})
	ib := inbounds[0].(map[string]interface{})
	settings := ib["settings"].(map[string]interface{})
	clients := settings["clients"].([]interface{})
	c1 := clients[0].(map[string]interface{})

	if c1["flow"] != "xtls-rprx-vision" {
		t.Errorf("expected flow xtls-rprx-vision, got %v", c1["flow"])
	}

	ss := ib["streamSettings"].(map[string]interface{})
	if ss["security"] != "reality" {
		t.Errorf("expected security reality, got %v", ss["security"])
	}
}

func TestBuildRouting_Default(t *testing.T) {
	routing := buildRouting(nil, nil, nil)
	rules := routing["rules"].([]M)

	if len(rules) != 1 {
		t.Fatalf("expected 1 default rule, got %d", len(rules))
	}

	if rules[0]["outboundTag"] != "block" {
		t.Errorf("expected block outbound, got %v", rules[0]["outboundTag"])
	}
	ips := rules[0]["ip"].([]string)
	if len(ips) < 5 {
		t.Errorf("expected multiple private CIDRs, got %d", len(ips))
	}
}

func TestBuildRouting_WithRules(t *testing.T) {
	rules := []panel.RouteRule{
		{
			ID:     1,
			Match:  []string{"*.baidu.com", "*.qq.com", "10.0.0.0/8"},
			Action: "block",
		},
		{
			ID:     2,
			Match:  []string{"*.google.com"},
			Action: "direct",
		},
	}

	routing := buildRouting(testRouteRules(rules), nil, nil)
	xrayRules := routing["rules"].([]M)

	// 1 default + 2 domain rules + 1 IP rule = 4
	if len(xrayRules) != 4 {
		t.Fatalf("expected 4 rules, got %d", len(xrayRules))
	}

	// Rule 1: domains block
	r1 := xrayRules[1]
	domains := r1["domain"].([]string)
	if len(domains) != 2 {
		t.Fatalf("expected 2 domains, got %d", len(domains))
	}
	if domains[0] != "domain:baidu.com" || domains[1] != "domain:qq.com" {
		t.Errorf("unexpected domains: %v", domains)
	}
	if r1["outboundTag"] != "block" {
		t.Errorf("expected block, got %v", r1["outboundTag"])
	}

	// Rule 2: IP block
	r2 := xrayRules[2]
	ips := r2["ip"].([]string)
	if len(ips) != 1 || ips[0] != "10.0.0.0/8" {
		t.Errorf("unexpected IPs: %v", ips)
	}

	// Rule 3: direct
	r3 := xrayRules[3]
	if r3["outboundTag"] != "direct" {
		t.Errorf("expected direct, got %v", r3["outboundTag"])
	}
}

func TestBuildRouting_WithCustomRouteRules(t *testing.T) {
	customRules := []model.CustomRouteRule{
		{
			Name: "proxy-web",
			Match: model.RouteMatch{
				Domains:        []string{"full.example.com"},
				DomainSuffixes: []string{"example.org"},
				Ports:          []string{"80", "443-445"},
				Networks:       []string{"tcp", "udp"},
				SourceCIDRs:    []string{"192.168.1.0/24"},
				SourcePorts:    []string{"1000-1002"},
			},
			Action: model.RouteAction{Type: "route", Target: "warp-jp"},
		},
	}

	routing := buildRouting(nil, customRules, nil)
	xrayRules := routing["rules"].([]M)
	if len(xrayRules) != 6 {
		t.Fatalf("expected 6 rules, got %d", len(xrayRules))
	}
	if xrayRules[0]["outboundTag"] != "warp-jp" {
		t.Fatalf("expected first custom outbound warp-jp, got %v", xrayRules[0]["outboundTag"])
	}
	if got := xrayRules[0]["domain"].([]string); len(got) != 2 || got[0] != "full.example.com" || got[1] != "domain:example.org" {
		t.Fatalf("unexpected custom domains: %v", got)
	}
	if got := xrayRules[1]["port"]; got != "80,443-445" {
		t.Fatalf("unexpected port matcher: %v", got)
	}
	if got := xrayRules[2]["network"]; got != "tcp,udp" {
		t.Fatalf("unexpected network matcher: %v", got)
	}
	if got := xrayRules[3]["source"].([]string); len(got) != 1 || got[0] != "192.168.1.0/24" {
		t.Fatalf("unexpected source cidr matcher: %v", got)
	}
	if got := xrayRules[4]["sourcePort"]; got != "1000-1002" {
		t.Fatalf("unexpected source port matcher: %v", got)
	}
}

func TestBuildRouting_StructuredCustomRulesRemainFirst(t *testing.T) {
	raw := []map[string]any{{"type": "field", "domain": []string{"keyword:raw"}, "outboundTag": "raw-tag"}}
	custom := []model.CustomRouteRule{{
		Match:  model.RouteMatch{DomainSuffixes: []string{"structured.example"}},
		Action: model.RouteAction{Type: "direct"},
	}}
	routing := buildRouting(nil, custom, raw)
	xrayRules := routing["rules"].([]M)
	if xrayRules[0]["outboundTag"] != "direct" {
		t.Fatalf("expected structured rule first, got %v", xrayRules[0]["outboundTag"])
	}
	if xrayRules[1]["outboundTag"] != "raw-tag" {
		t.Fatalf("expected raw custom rule second, got %v", xrayRules[1]["outboundTag"])
	}
}

func TestBuildConfig_LogLevel(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"debug", "debug"},
		{"info", "info"},
		{"warn", "warning"},
		{"error", "error"},
		{"", "warning"},
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			result := xrayLogLevel(tc.input)
			if result != tc.expected {
				t.Errorf("xrayLogLevel(%q) = %q, want %q", tc.input, result, tc.expected)
			}
		})
	}
}

func TestBuildConfig_StatsEnabled(t *testing.T) {
	nc := panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 10086,
	}
	cfg := buildConfig(testKernelCfg, testNodeSpec(&nc), testUsers, kernel.TLSCert{})
	data, _ := json.Marshal(cfg)

	var parsed map[string]interface{}
	json.Unmarshal(data, &parsed)

	// Verify stats is enabled
	if _, ok := parsed["stats"]; !ok {
		t.Error("stats not enabled")
	}

	// Verify policy enables user stats
	policy := parsed["policy"].(map[string]interface{})
	levels := policy["levels"].(map[string]interface{})
	level0 := levels["0"].(map[string]interface{})

	if v, ok := level0["statsUserUplink"]; !ok || v != true {
		t.Error("statsUserUplink not enabled")
	}
	if v, ok := level0["statsUserDownlink"]; !ok || v != true {
		t.Error("statsUserDownlink not enabled")
	}
}

func TestBuildConfig_Shadowsocks_MultiUserTraditional(t *testing.T) {
	nc := panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 8388,
		Cipher:     "aes-128-gcm",
	}
	cfg := buildConfig(testKernelCfg, testNodeSpec(&nc), testUsers, kernel.TLSCert{})
	data, _ := json.Marshal(cfg)

	var parsed map[string]interface{}
	json.Unmarshal(data, &parsed)

	inbounds := parsed["inbounds"].([]interface{})
	ib := inbounds[0].(map[string]interface{})
	settings := ib["settings"].(map[string]interface{})

	if settings["method"] != "aes-128-gcm" {
		t.Errorf("expected method aes-128-gcm, got %v", settings["method"])
	}
	clients := settings["clients"].([]interface{})
	if len(clients) != len(testUsers) {
		t.Fatalf("expected %d clients, got %d", len(testUsers), len(clients))
	}
	c0 := clients[0].(map[string]interface{})
	if c0["method"] != "aes-128-gcm" {
		t.Errorf("expected per-user method aes-128-gcm, got %v", c0["method"])
	}
	if c0["password"] != testUsers[0].UUID {
		t.Errorf("expected password %s, got %v", testUsers[0].UUID, c0["password"])
	}
}

func TestBuildConfig_Shadowsocks_MultiUser(t *testing.T) {
	nc := panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 8388,
		Cipher:     "2022-blake3-aes-128-gcm",
		ServerKey:  "server-key",
	}
	cfg := buildConfig(testKernelCfg, testNodeSpec(&nc), testUsers, kernel.TLSCert{})
	data, _ := json.Marshal(cfg)

	var parsed map[string]interface{}
	json.Unmarshal(data, &parsed)

	inbounds := parsed["inbounds"].([]interface{})
	ib := inbounds[0].(map[string]interface{})
	settings := ib["settings"].(map[string]interface{})

	if settings["password"] != "server-key" {
		t.Errorf("expected server key, got %v", settings["password"])
	}
	clients := settings["clients"].([]interface{})
	if len(clients) != 2 {
		t.Fatalf("expected 2 clients, got %d", len(clients))
	}
}

func TestBuildConfig_SocksStats(t *testing.T) {
	nc := panel.NodeConfig{
		Protocol:   "socks",
		ServerPort: 1080,
	}
	cfg := buildConfig(testKernelCfg, testNodeSpec(&nc), testUsers, kernel.TLSCert{})
	data, _ := json.Marshal(cfg)

	var parsed map[string]interface{}
	json.Unmarshal(data, &parsed)

	inbounds := parsed["inbounds"].([]interface{})
	ib := inbounds[0].(map[string]interface{})
	settings := ib["settings"].(map[string]interface{})
	accounts := settings["accounts"].([]interface{})

	if len(accounts) == 0 {
		t.Fatal("no accounts in socks config")
	}

	a1 := accounts[0].(map[string]interface{})
	if a1["email"] != "user@1" {
		t.Errorf("expected email user@1 for socks account, got %v", a1["email"])
	}
}

func TestEchPEMToBase64(t *testing.T) {
	// Valid ECH KEYS PEM
	rawBytes := []byte{0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x03, 0xCA, 0xFE, 0x00}
	pemBlock := &pem.Block{Type: "ECH KEYS", Bytes: rawBytes}
	pemStr := string(pem.EncodeToMemory(pemBlock))

	result := echPEMToBase64([]byte(pemStr))
	expected := base64.StdEncoding.EncodeToString(rawBytes)
	if result != expected {
		t.Errorf("echPEMToBase64 got %q, want %q", result, expected)
	}

	// Wrong PEM type should return empty
	wrongBlock := &pem.Block{Type: "ECH CONFIGS", Bytes: rawBytes}
	wrongPEM := string(pem.EncodeToMemory(wrongBlock))
	if got := echPEMToBase64([]byte(wrongPEM)); got != "" {
		t.Errorf("echPEMToBase64 should reject ECH CONFIGS, got %q", got)
	}

	// Invalid PEM should return empty
	if got := echPEMToBase64([]byte("-----BEGIN GARBAGE-----\nwhat\n-----END GARBAGE-----")); got != "" {
		t.Errorf("echPEMToBase64 should reject invalid PEM, got %q", got)
	}

	// Raw base64 passthrough
	raw := "AAQDQKDIAAMD"
	if got := echPEMToBase64([]byte(raw)); got != raw {
		t.Errorf("echPEMToBase64 raw passthrough: got %q, want %q", got, raw)
	}
}

func TestExtractECHServerKeys(t *testing.T) {
	rawBytes := []byte{0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x03, 0xCA, 0xFE, 0x00}
	pemBlock := &pem.Block{Type: "ECH KEYS", Bytes: rawBytes}
	pemStr := string(pem.EncodeToMemory(pemBlock))

	tests := []struct {
		name   string
		tls    map[string]interface{}
		expect string
	}{
		{"no ech", map[string]interface{}{}, ""},
		{"disabled", map[string]interface{}{"ech": map[string]interface{}{"enabled": false, "key": pemStr}}, ""},
		{"enabled with key", map[string]interface{}{"ech": map[string]interface{}{"enabled": true, "key": pemStr}}, base64.StdEncoding.EncodeToString(rawBytes)},
		{"enabled no key", map[string]interface{}{"ech": map[string]interface{}{"enabled": true}}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractECHServerKeys(tt.tls)
			if got != tt.expect {
				t.Errorf("got %q, want %q", got, tt.expect)
			}
		})
	}
}

func TestApplyStreamSettings_XHTTPExtraDoesNotMutateSpec(t *testing.T) {
	nc := testNodeSpec(&panel.NodeConfig{
		Protocol:   "vless",
		ServerPort: 443,
		Network:    "xhttp",
		NetworkSettings: map[string]interface{}{
			"path":  "/x",
			"extra": map[string]interface{}{"xmux": []interface{}{}, "sockopt": map[string]interface{}{"tcpFastOpen": []interface{}{}, "mark": 1}},
		},
	})
	before, _ := json.Marshal(nc)

	base := M{}
	applyStreamSettings(base, nc, kernel.TLSCert{})

	after, _ := json.Marshal(nc)
	if string(before) != string(after) {
		t.Fatalf("spec mutated by config generation:\nbefore %s\nafter  %s", before, after)
	}
	extra := base["streamSettings"].(M)["xhttpSettings"].(M)["extra"].(map[string]interface{})
	if _, ok := extra["xmux"]; ok {
		t.Fatal("empty xmux array was not stripped from the generated config")
	}
	sockopt := extra["sockopt"].(map[string]interface{})
	if _, ok := sockopt["tcpFastOpen"]; ok {
		t.Fatal("nested empty array was not stripped from the generated config")
	}
	if sockopt["mark"] != 1 {
		t.Fatalf("nested value lost: %v", sockopt)
	}
}

func TestBuildTrojan_DefaultTLSDoesNotMutateSpec(t *testing.T) {
	nc := testNodeSpec(&panel.NodeConfig{Protocol: "trojan", ServerPort: 443, TLS: 0})
	before, _ := json.Marshal(nc)

	inbound := buildTrojan(M{}, nc, testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})

	after, _ := json.Marshal(nc)
	if string(before) != string(after) {
		t.Fatalf("spec mutated by config generation:\nbefore %s\nafter  %s", before, after)
	}
	if security := inbound["streamSettings"].(M)["security"]; security != "tls" {
		t.Fatalf("trojan without tls flag but with certificates must default to TLS, got %v", security)
	}
}

func TestMergeCustomXray_UsesServiceSnapshotOverFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "custom.json")
	if err := os.WriteFile(path, []byte(`{"routing":{"rules":[{"domain":["from-file.example"],"outboundTag":"block"}]}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	kcfg := config.KernelConfig{Type: "xray", CustomConfig: path, CustomConfigData: map[string]any{
		"routing": map[string]any{"rules": []any{map[string]any{"domain": []any{"from-snapshot.example"}, "outboundTag": "block"}}},
	}}
	cfg := buildConfig(kcfg, testNodeSpec(&panel.NodeConfig{Protocol: "vless", ServerPort: 443}), testUsers, kernel.TLSCert{})
	data, _ := json.Marshal(cfg)
	if !strings.Contains(string(data), "from-snapshot.example") || strings.Contains(string(data), "from-file.example") {
		t.Fatalf("expected the service snapshot to be merged instead of the file, got %s", data)
	}
	// An empty snapshot means "no custom config" even when the file exists.
	kcfg.CustomConfigData = map[string]any{}
	cfg = buildConfig(kcfg, testNodeSpec(&panel.NodeConfig{Protocol: "vless", ServerPort: 443}), testUsers, kernel.TLSCert{})
	data, _ = json.Marshal(cfg)
	if strings.Contains(string(data), "from-file.example") {
		t.Fatalf("empty snapshot still merged the file: %s", data)
	}
}

func TestBuildConfig_CustomOutboundProxyTagAndBlockParseCleanly(t *testing.T) {
	spec := testNodeSpec(&panel.NodeConfig{
		Protocol:   "vless",
		ServerPort: 8080,
		CustomOutbounds: []panel.OutboundConfig{{
			Tag:      "chained-socks",
			Protocol: "socks",
			ProxyTag: "direct",
			Settings: map[string]any{"address": "2.2.2.2", "port": 1080},
		}},
	})
	cfg, err := parseConfig(buildConfig(testKernelCfg, spec, testUsers, kernel.TLSCert{}))
	if err != nil {
		t.Fatalf("parseConfig failed with chained custom outbound: %v", err)
	}
	var dialerProxy string
	var foundBlock bool
	for _, ob := range cfg.Outbound {
		switch ob.Tag {
		case "chained-socks":
			sender, err := ob.GetSenderSettings().GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			dialerProxy = sender.(*proxyman.SenderConfig).GetStreamSettings().GetSocketSettings().GetDialerProxy()
		case "block":
			foundBlock = true
		}
	}
	if dialerProxy != "direct" {
		t.Fatalf("chained outbound dialerProxy = %q, want direct", dialerProxy)
	}
	if !foundBlock {
		t.Fatal("default block outbound missing from parsed config")
	}
}

func TestBuildConfig_DefaultDirectPreservesIsolationAndDefaults(t *testing.T) {
	spec := testNodeSpec(&panel.NodeConfig{Protocol: "vless", ServerPort: 443, TLS: 1, ServerName: "example.com"})
	raw := buildConfig(testKernelCfg, spec, testUsers, kernel.TLSCert{})
	if _, exists := raw["dns"]; exists {
		t.Fatalf("default config must not inject global xray dns block, got %v", raw["dns"])
	}
	cfg, err := parseConfig(raw)
	if err != nil {
		t.Fatalf("parseConfig failed: %v", err)
	}

	// Default direct outbound must not set sockopt.domainStrategy (which routes
	// through Xray's process-global dnsClient and breaks multi-instance isolation).
	for _, ob := range cfg.Outbound {
		if ob.Tag != "direct" {
			continue
		}
		if ob.SenderSettings == nil {
			continue
		}
		sender, err := ob.GetSenderSettings().GetInstance()
		if err != nil {
			t.Fatal(err)
		}
		if so := sender.(*proxyman.SenderConfig).GetStreamSettings().GetSocketSettings(); so != nil {
			if so.DomainStrategy != 0 || so.Tfo != 0 || so.TcpCongestion != "" {
				t.Errorf("unexpected default direct sockopt: strategy=%v tfo=%d cc=%q", so.DomainStrategy, so.Tfo, so.TcpCongestion)
			}
		}
	}

	// Inbound must preserve Xray defaults (no forced TFO, CC, or session resumption).
	receiver, err := cfg.Inbound[0].GetReceiverSettings().GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	stream := receiver.(*proxyman.ReceiverConfig).GetStreamSettings()
	if stream.GetSocketSettings().GetTfo() != 0 || stream.GetSocketSettings().GetTcpCongestion() != "" {
		t.Errorf("inbound must not force TFO or CC: tfo=%d cc=%q", stream.GetSocketSettings().GetTfo(), stream.GetSocketSettings().GetTcpCongestion())
	}
	sec, err := stream.SecuritySettings[0].GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	if sec.(*xraytls.Config).EnableSessionResumption {
		t.Error("expected EnableSessionResumption=false (preserve Xray anti-fingerprinting default)")
	}
}

// Top-level custom keys match without regard to case, as Xray's own decoder
// does: "DNS", "Outbounds" and "Routing" merge like their lower-case names,
// "Inbounds" stays protected, and a camelCase key Xray knows still decodes
// after the node lowers it.
func TestMergeCustomXray_TopLevelKeysIgnoreCase(t *testing.T) {
	custom := map[string]any{
		"DNS":       map[string]any{"servers": []any{"1.1.1.1"}},
		"Outbounds": []any{map[string]any{"tag": "custom-exit", "protocol": "freedom"}},
		"Routing":   map[string]any{"rules": []any{map[string]any{"domain": []any{"custom.example"}, "outboundTag": "custom-exit"}}},
		"Inbounds":  []any{map[string]any{"tag": "custom-in", "port": 1, "protocol": "dokodemo-door"}},
		"burstObservatory": map[string]any{
			"subjectSelector": []any{"custom-exit"},
			"pingConfig":      map[string]any{"destination": "https://example.com", "interval": "1m"},
		},
	}
	kcfg := testKernelCfg
	kcfg.CustomConfigData = custom
	raw := buildConfig(kcfg, testNodeSpec(&panel.NodeConfig{Protocol: "vless", ServerPort: 443}), testUsers, kernel.TLSCert{})
	for key := range raw {
		if key != strings.ToLower(key) {
			t.Errorf("generated config has top-level key %q, want lower case only", key)
		}
	}
	if !reflect.DeepEqual(raw["dns"], custom["DNS"]) {
		t.Errorf("dns = %v, want the custom DNS section", raw["dns"])
	}
	rules := raw["routing"].(M)["rules"].([]M)
	if len(rules) == 0 || rules[0]["outboundTag"] != "custom-exit" {
		t.Errorf("routing rules = %v, want the custom rule first", rules)
	}

	cfg, err := parseConfig(raw)
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	var exit bool
	for _, ob := range cfg.Outbound {
		exit = exit || ob.Tag == "custom-exit"
	}
	if !exit {
		t.Error("custom outbound under \"Outbounds\" missing from the parsed config")
	}
	for _, in := range cfg.Inbound {
		if in.Tag == "custom-in" {
			t.Error("custom inbound under \"Inbounds\" replaced the panel-managed inbounds")
		}
	}
	var burst bool
	for _, app := range cfg.App {
		burst = burst || strings.Contains(app.Type, "burst")
	}
	if !burst {
		t.Error("burstObservatory lowered to burstobservatory did not decode")
	}
}

// Custom log and policy fields the node does not set take effect under any
// spelling of the key. The node's own log settings and the stats switches it
// counts traffic with win, also against a custom field spelled in another
// case that would otherwise reach them through Xray's case-folding decoder.
func TestMergeCustomXray_LogAndPolicyKeepGeneratedFields(t *testing.T) {
	for _, keys := range [][2]string{{"log", "policy"}, {"Log", "Policy"}} {
		t.Run(keys[0], func(t *testing.T) {
			kcfg := testKernelCfg
			kcfg.CustomConfigData = map[string]any{
				keys[0]: map[string]any{"maskAddress": "half", "dnsLog": true, "access": "/tmp/custom-access.log", "loglevel": "debug"},
				keys[1]: map[string]any{
					"levels": map[string]any{
						"0": map[string]any{"handshake": 7, "statsuseruplink": false},
						"1": map[string]any{"connIdle": 602},
					},
					"system": map[string]any{"statsoutbounduplink": false},
				},
			}
			cfg, err := parseConfig(buildConfig(kcfg, testNodeSpec(&panel.NodeConfig{Protocol: "vless", ServerPort: 443}), testUsers, kernel.TLSCert{}))
			if err != nil {
				t.Fatalf("parseConfig: %v", err)
			}
			var logCfg *applog.Config
			var policyCfg *apppolicy.Config
			for _, app := range cfg.App {
				inst, err := app.GetInstance()
				if err != nil {
					t.Fatal(err)
				}
				switch c := inst.(type) {
				case *applog.Config:
					logCfg = c
				case *apppolicy.Config:
					policyCfg = c
				}
			}
			if logCfg == nil || policyCfg == nil {
				t.Fatalf("parsed config lacks log (%v) or policy (%v)", logCfg, policyCfg)
			}
			if logCfg.MaskAddress != "half" || !logCfg.EnableDnsLog {
				t.Errorf("log = %v, want the custom maskAddress and dnsLog", logCfg)
			}
			if logCfg.AccessLogType != applog.LogType_Console || logCfg.ErrorLogLevel != xlog.Severity_Warning {
				t.Errorf("log = %v, want the generated access log and level", logCfg)
			}
			level0, level1 := policyCfg.Level[0], policyCfg.Level[1]
			if level0.GetTimeout().GetHandshake().GetValue() != 7 || level1.GetTimeout().GetConnectionIdle().GetValue() != 602 {
				t.Errorf("policy levels = %v, want the custom timeouts", policyCfg.Level)
			}
			if !level0.GetStats().GetUserUplink() || !policyCfg.GetSystem().GetStats().GetOutboundUplink() {
				t.Errorf("policy = %v, want the generated stats switches", policyCfg)
			}
		})
	}
}

// Fields inside routing, and the tag of a custom_outbound, match without
// regard to case, as Xray's decoder matches them: "Rules" are prepended,
// "DomainStrategy" replaces the generated one, and a custom_outbound tagged
// "Tag":"direct" takes the place of the default direct outbound.
func TestMergeCustomXray_NestedKeysIgnoreCase(t *testing.T) {
	kcfg := testKernelCfg
	kcfg.CustomConfigData = map[string]any{"routing": map[string]any{
		"Rules":          []any{map[string]any{"domain": []any{"nested.example"}, "outboundTag": "block"}},
		"DomainStrategy": "IPIfNonMatch",
	}}
	kcfg.CustomOutbound = []map[string]any{{"Tag": "direct", "protocol": "freedom"}}
	cfg, err := parseConfig(buildConfig(kcfg, testNodeSpec(&panel.NodeConfig{Protocol: "vless", ServerPort: 443}), testUsers, kernel.TLSCert{}))
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	var routing *router.Config
	for _, app := range cfg.App {
		inst, err := app.GetInstance()
		if err != nil {
			t.Fatal(err)
		}
		if r, ok := inst.(*router.Config); ok {
			routing = r
		}
	}
	if routing == nil {
		t.Fatal("parsed config has no router")
	}
	if routing.DomainStrategy != router.Config_IpIfNonMatch {
		t.Errorf("domainStrategy = %v, want the custom IPIfNonMatch", routing.DomainStrategy)
	}
	if len(routing.Rule) < 2 || !strings.Contains(fmt.Sprint(routing.Rule[0].Domain), "nested.example") {
		t.Errorf("rules = %v, want the custom rule first and the generated ones after", routing.Rule)
	}
	direct := 0
	for _, ob := range cfg.Outbound {
		if ob.Tag == "direct" {
			direct++
		}
	}
	if direct != 1 {
		t.Errorf("outbounds tagged direct = %d, want 1", direct)
	}
}

// xrayPolicyOf parses a config through Xray's loader and returns its policy.
func xrayPolicyOf(t *testing.T, raw M) *apppolicy.Config {
	t.Helper()
	cfg, err := parseConfig(raw)
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	for _, app := range cfg.App {
		inst, err := app.GetInstance()
		if err != nil {
			t.Fatal(err)
		}
		if p, ok := inst.(*apppolicy.Config); ok {
			return p
		}
	}
	t.Fatal("parsed config has no policy")
	return nil
}

// The custom policy takes effect as Xray reads it on its own: level numbers
// by value ("00" is level 0), duplicate spellings and nulls as Xray resolves
// them, the same every time. The stats switches the node counts traffic with
// stay on whatever the custom policy says.
func TestMergeCustomXray_PolicyAsXrayReadsIt(t *testing.T) {
	cases := map[string]map[string]any{
		"level 00":       {"levels": map[string]any{"00": map[string]any{"handshake": 7, "statsUserUplink": false}}},
		"level 0 and 00": {"levels": map[string]any{"0": map[string]any{"handshake": 5}, "00": map[string]any{"handshake": 7, "statsUserDownlink": false}}},
		"two spellings":  {"Levels": map[string]any{"1": map[string]any{"handshake": 7}}, "levels": map[string]any{"1": map[string]any{"handshake": 9}, "0": map[string]any{"connIdle": 30}}},
		"null levels":    {"levels": nil, "System": map[string]any{"statsOutboundUplink": false}},
		"null level":     {"levels": map[string]any{"0": nil, "1": map[string]any{"handshake": 3}}},
		"system":         {"system": map[string]any{"statsInboundUplink": false}, "SYSTEM": map[string]any{"statsOutboundDownlink": false}},
	}
	for name, custom := range cases {
		t.Run(name, func(t *testing.T) {
			// What Xray reads from the custom policy alone.
			alone, err := parseConfig(M{"policy": custom})
			if err != nil {
				t.Fatalf("Xray rejects the custom policy alone: %v", err)
			}
			var want *apppolicy.Config
			for _, app := range alone.App {
				if inst, _ := app.GetInstance(); inst != nil {
					if p, ok := inst.(*apppolicy.Config); ok {
						want = p
					}
				}
			}
			kcfg := testKernelCfg
			kcfg.CustomConfigData = map[string]any{"policy": custom}
			spec := testNodeSpec(&panel.NodeConfig{Protocol: "vless", ServerPort: 443})
			first := xrayPolicyOf(t, buildConfig(kcfg, spec, testUsers, kernel.TLSCert{}))
			for range 30 {
				if got := xrayPolicyOf(t, buildConfig(kcfg, spec, testUsers, kernel.TLSCert{})); !proto.Equal(got, first) {
					t.Fatalf("the same custom policy gave %v, then %v", first, got)
				}
			}
			if s := first.Level[0].GetStats(); !s.GetUserUplink() || !s.GetUserDownlink() {
				t.Errorf("level 0 stats = %v, want both user switches on", s)
			}
			if s := first.GetSystem().GetStats(); !s.GetInboundUplink() || !s.GetInboundDownlink() || !s.GetOutboundUplink() || !s.GetOutboundDownlink() {
				t.Errorf("system stats = %v, want all switches on", s)
			}
			for level, policy := range want.GetLevel() {
				if got := first.Level[level].GetTimeout(); !proto.Equal(got, policy.GetTimeout()) {
					t.Errorf("level %d timeout = %v, want %v as Xray reads the custom policy", level, got, policy.GetTimeout())
				}
			}
		})
	}
}

// A custom policy or log Xray cannot read is not dropped: the config is
// rejected, as Xray would reject it.
func TestMergeCustomXray_UnreadableSectionIsRejected(t *testing.T) {
	for name, custom := range map[string]map[string]any{
		"level number": {"policy": map[string]any{"levels": map[string]any{"first": map[string]any{}}}},
		"field type":   {"policy": map[string]any{"levels": map[string]any{"0": map[string]any{"handshake": "slow"}}}},
		"log type":     {"log": map[string]any{"maskAddress": 3}},
		"section type": {"Log": "quiet"},
	} {
		kcfg := testKernelCfg
		kcfg.CustomConfigData = custom
		if _, err := parseConfig(buildConfig(kcfg, testNodeSpec(&panel.NodeConfig{Protocol: "vless", ServerPort: 443}), testUsers, kernel.TLSCert{})); err == nil {
			t.Errorf("%s: config accepted, want Xray to reject it", name)
		}
	}
}

// Generated routes need exact tags. A mixed-case direct tag must still keep
// the configured first outbound as Xray's fallback.
func TestBuildConfig_DefaultOutboundsMatchTagsExactly(t *testing.T) {
	for name, tc := range map[string]struct {
		panelTag string
		raw      map[string]any
		native   map[string]any
		natives  []any
		want     []string
	}{
		// 7f79189 read only the exact "tag" key of static outbounds when
		// deciding whether they supplied direct or block.
		"Tag Direct":    {raw: M{"Tag": "Direct", "protocol": "freedom"}, want: []string{"direct", "Direct", "block"}},
		"Tag direct":    {raw: M{"Tag": "direct", "protocol": "freedom"}, want: []string{"direct", "block"}},
		"Tag Block":     {raw: M{"Tag": "Block", "protocol": "blackhole"}, want: []string{"direct", "Block", "block"}},
		"tag Direct":    {raw: M{"tag": "Direct", "protocol": "freedom"}, want: []string{"Direct", "block", "direct"}},
		"tag direct":    {raw: M{"tag": "direct", "protocol": "freedom"}, want: []string{"direct", "block"}},
		"panel Direct":  {panelTag: "Direct", want: []string{"Direct", "block", "direct"}},
		"panel BLOCK":   {panelTag: "BLOCK", want: []string{"direct", "BLOCK", "block"}},
		"panel block":   {panelTag: "block", want: []string{"direct", "block"}},
		"native direct": {native: M{"tag": "direct", "protocol": "freedom"}, want: []string{"direct", "block"}},
		"native block":  {native: M{"tag": "block", "protocol": "blackhole"}, want: []string{"direct", "block"}},
		// A native direct replaces the generated one, which is the default
		// outbound, so it moves to the front.
		"native direct after panel": {panelTag: "pwarp", native: M{"tag": "direct", "protocol": "freedom"},
			want: []string{"direct", "pwarp", "block"}},
		"native direct after native": {natives: []any{
			M{"tag": "proxy", "protocol": "socks", "settings": M{"servers": []any{M{"address": "127.0.0.1", "port": 1081}}}},
			M{"tag": "direct", "protocol": "freedom"},
		}, want: []string{"direct", "block", "proxy"}},
	} {
		t.Run(name, func(t *testing.T) {
			kcfg := testKernelCfg
			if tc.raw != nil {
				kcfg.CustomOutbound = []map[string]any{tc.raw}
			}
			if tc.native != nil {
				kcfg.CustomConfigData = M{"outbounds": []any{tc.native}}
			}
			if tc.natives != nil {
				kcfg.CustomConfigData = M{"outbounds": tc.natives}
			}
			node := &panel.NodeConfig{Protocol: "vless", ServerPort: 443}
			if tc.panelTag != "" {
				node.CustomOutbounds = []panel.OutboundConfig{{Tag: tc.panelTag, Protocol: "socks",
					Settings: M{"servers": []any{M{"address": "127.0.0.1", "port": 1081}}}}}
			}
			spec, err := model.NodeSpecFromPanelValidated(node, kcfg)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := parseConfig(buildConfig(kcfg, spec, testUsers, kernel.TLSCert{}))
			if err != nil {
				t.Fatalf("parseConfig: %v", err)
			}
			var got []string
			for _, ob := range cfg.Outbound {
				got = append(got, ob.Tag)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("outbounds = %v, want %v", got, tc.want)
			}
		})
	}
}
