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

// The node's detour adjustment must never leave a connection to fail at the
// first dial: each combination of detour source, chain length and target
// kind either is refused before start or, after the adjustment, has no
// detour naming an empty direct. sing-box fails a detour only at the first
// dial when it names an empty direct; a missing target is refused at start.
func TestDetourAdjustmentNeverBreaksFirstDial(t *testing.T) {
	http := func(extra map[string]any) map[string]any {
		m := map[string]any{"server": "127.0.0.1", "server_port": 2}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	direct := func(extra map[string]any) map[string]any {
		m := map[string]any{"type": "direct"}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	directWithOptions := map[string]any{"tag": "direct", "type": "direct", "connect_timeout": "5s"}
	for _, tc := range []struct {
		name      string
		outbounds []model.OutboundConfig
		static    []map[string]any
		refused   bool              // refused before start
		detours   map[string]string // want the detour of these outbounds after the adjustment
	}{
		{name: "proxy_tag to built-in direct", outbounds: []model.OutboundConfig{
			{Tag: "p", Protocol: "http", ProxyTag: "direct", Settings: http(nil)}},
			detours: map[string]string{"p": ""}},
		{name: "native detour to built-in direct", outbounds: []model.OutboundConfig{
			{Tag: "p", Protocol: "http", Settings: http(map[string]any{"detour": "direct"})}},
			detours: map[string]string{"p": ""}},
		{name: "proxy_tag to direct with options", outbounds: []model.OutboundConfig{
			{Tag: "p", Protocol: "http", ProxyTag: "direct", Settings: http(nil)}},
			static: []map[string]any{directWithOptions}, detours: map[string]string{"p": "direct"}},
		{name: "native detour to local empty direct", outbounds: []model.OutboundConfig{
			{Tag: "p", Protocol: "http", Settings: http(map[string]any{"detour": "nat"})}},
			static: []map[string]any{{"type": "direct", "tag": "nat"}}, detours: map[string]string{"p": ""}},
		{name: "two hops ending at direct", outbounds: []model.OutboundConfig{
			{Tag: "p", Protocol: "http", ProxyTag: "hop", Settings: http(nil)},
			{Tag: "hop", Protocol: "http", ProxyTag: "direct", Settings: http(nil)}},
			detours: map[string]string{"p": "hop", "hop": ""}},
		{name: "to a panel direct without detour", outbounds: []model.OutboundConfig{
			{Tag: "p", Protocol: "http", ProxyTag: "hop", Settings: http(nil)},
			{Tag: "hop", Protocol: "http", Settings: direct(nil)}},
			detours: map[string]string{"p": ""}},
		{name: "panel direct with proxy_tag direct", outbounds: []model.OutboundConfig{
			{Tag: "p", Protocol: "http", ProxyTag: "hop", Settings: http(nil)},
			{Tag: "hop", Protocol: "http", ProxyTag: "direct", Settings: direct(nil)}},
			refused: true},
		{name: "panel direct with native detour", outbounds: []model.OutboundConfig{
			{Tag: "p", Protocol: "http", Settings: http(map[string]any{"detour": "hop"})},
			{Tag: "hop", Protocol: "http", Settings: direct(map[string]any{"detour": "direct"})}},
			refused: true},
		{name: "panel direct with options and proxy_tag direct", outbounds: []model.OutboundConfig{
			{Tag: "p", Protocol: "http", ProxyTag: "hop", Settings: http(nil)},
			{Tag: "hop", Protocol: "http", ProxyTag: "direct", Settings: direct(map[string]any{"connect_timeout": "5s"})}},
			refused: true},
		{name: "panel directs chained", outbounds: []model.OutboundConfig{
			{Tag: "p", Protocol: "http", ProxyTag: "a", Settings: http(nil)},
			{Tag: "a", Protocol: "http", ProxyTag: "b", Settings: direct(nil)},
			{Tag: "b", Protocol: "http", ProxyTag: "direct", Settings: direct(nil)}},
			refused: true},
		{name: "local outbound through a panel direct", outbounds: []model.OutboundConfig{
			{Tag: "hop", Protocol: "http", ProxyTag: "direct", Settings: direct(nil)}},
			static:  []map[string]any{{"type": "http", "tag": "nat", "server": "127.0.0.1", "server_port": 3, "detour": "hop"}},
			refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := &model.NodeSpec{Protocol: "socks", ListenIP: "127.0.0.1", ServerPort: 1080, KernelType: "singbox", CustomOutbounds: tc.outbounds}
			kcfg := config.KernelConfig{Type: "singbox", CustomConfigData: map[string]any{}, CustomOutbound: tc.static}
			if err := model.ValidateNodeSpec(spec, kcfg); err != nil {
				t.Fatal("validation refused:", err)
			}
			checkErr := New(kcfg).CheckConfig(spec, testUsers, kernel.TLSCert{})
			if tc.refused {
				// A direct keeps its detour, which sing-box refuses.
				if checkErr == nil || !strings.Contains(checkErr.Error(), "`detour` is not supported in direct context") {
					t.Fatalf("CheckConfig error = %v, want the direct's detour refused", checkErr)
				}
				return
			}
			if checkErr != nil {
				t.Fatal("CheckConfig refused:", checkErr)
			}

			data, err := json.Marshal(buildConfig(kcfg, spec, testUsers, kernel.TLSCert{}))
			if err != nil {
				t.Fatal(err)
			}
			opts, err := singJSON.UnmarshalExtendedContext[option.Options](boxContext(context.Background()), data)
			if err != nil {
				t.Fatal(err)
			}
			adjustDecodedOptions(&opts, spec)
			emptyDirect := make(map[string]bool)
			for _, ob := range opts.Outbounds {
				if d, ok := ob.Options.(*option.DirectOutboundOptions); ok && ob.Type == "direct" && isEmptyDirect(d) {
					emptyDirect[ob.Tag] = true
				}
			}
			got := make(map[string]string)
			for _, ob := range opts.Outbounds {
				wrapper, ok := ob.Options.(option.DialerOptionsWrapper)
				if !ok {
					continue
				}
				detour := wrapper.TakeDialerOptions().Detour
				got[ob.Tag] = detour
				if emptyDirect[detour] {
					t.Errorf("outbound %q dials through the empty direct %q and fails at the first dial", ob.Tag, detour)
				}
			}
			for tag, want := range tc.detours {
				if got[tag] != want {
					t.Errorf("detour of %q = %q, want %q", tag, got[tag], want)
				}
			}
		})
	}
}
