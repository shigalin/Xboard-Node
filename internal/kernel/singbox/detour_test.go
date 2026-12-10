package singbox

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/option"
	singJSON "github.com/sagernet/sing/common/json"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
)

// A panel proxy_tag of direct drops the detour only when direct has no
// options, which sing-box refuses as a detour; a direct with options is
// dialed through. Echo and tunnel counts cannot tell the two apart, so this
// reads the detour the kernel is given.
func TestPanelDetourToDirect(t *testing.T) {
	withOptions := map[string]any{"tag": "direct", "type": "direct", "connect_timeout": "5s"}
	for _, tc := range []struct {
		name       string
		direct     map[string]any
		native     bool // set the detour in settings instead of proxy_tag
		wantDetour string
	}{
		{name: "built-in direct", wantDetour: ""},
		{name: "direct with options", direct: withOptions, wantDetour: "direct"},
		{name: "native detour to built-in direct", native: true, wantDetour: ""},
		{name: "native detour to direct with options", direct: withOptions, native: true, wantDetour: "direct"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outbound := model.OutboundConfig{Tag: "us-proxy", Protocol: "http", ProxyTag: "direct", Settings: map[string]any{"server": "127.0.0.1", "server_port": 2}}
			if tc.native {
				outbound.ProxyTag = ""
				outbound.Settings["detour"] = "direct"
			}
			spec := &model.NodeSpec{Protocol: "socks", ServerPort: 1080, CustomOutbounds: []model.OutboundConfig{outbound}}
			kcfg := config.KernelConfig{}
			if tc.direct != nil {
				kcfg.CustomOutbound = []map[string]any{tc.direct}
			}
			data, err := json.Marshal(buildConfig(kcfg, spec, nil, kernel.TLSCert{}))
			if err != nil {
				t.Fatal(err)
			}
			opts, err := singJSON.UnmarshalExtendedContext[option.Options](boxContext(context.Background()), data)
			if err != nil {
				t.Fatal(err)
			}
			adjustDecodedOptions(&opts, spec)
			for _, ob := range opts.Outbounds {
				if ob.Tag != "us-proxy" {
					continue
				}
				if got := ob.Options.(option.DialerOptionsWrapper).TakeDialerOptions().Detour; got != tc.wantDetour {
					t.Fatalf("detour = %q, want %q", got, tc.wantDetour)
				}
				return
			}
			t.Fatal("us-proxy not in the decoded options")
		})
	}
}

// settings is native: a detour there passes validation, so a chain it breaks
// must be refused by sing-box before start, also when it loops through a
// proxy_tag.
func TestNativeDetourRefusedBeforeStart(t *testing.T) {
	http := func(extra map[string]any) map[string]any {
		m := map[string]any{"server": "127.0.0.1", "server_port": 2}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	for _, tc := range []struct {
		name      string
		outbounds []model.OutboundConfig
		wantErr   string
	}{
		{"loop through proxy_tag", []model.OutboundConfig{
			{Tag: "a", Protocol: "http", Settings: http(map[string]any{"detour": "b"})},
			{Tag: "b", Protocol: "http", ProxyTag: "a", Settings: http(nil)},
		}, "circular outbound dependency"},
		{"missing target", []model.OutboundConfig{
			{Tag: "a", Protocol: "http", Settings: http(map[string]any{"detour": "nope"})},
		}, "dependency[nope] not found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := &model.NodeSpec{Protocol: "socks", ListenIP: "127.0.0.1", ServerPort: 1080, KernelType: "singbox", CustomOutbounds: tc.outbounds}
			kcfg := config.KernelConfig{Type: "singbox", CustomConfigData: map[string]any{}}
			if err := model.ValidateNodeSpec(spec, kcfg); err != nil {
				t.Fatal("validation refused native settings:", err)
			}
			err := New(kcfg).CheckConfig(spec, testUsers, kernel.TLSCert{})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("CheckConfig error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}
