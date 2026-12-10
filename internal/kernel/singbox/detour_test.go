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

// A panel proxy_tag of direct drops the detour only when direct has no
// options, which sing-box refuses as a detour; a direct with options is
// dialed through. Echo and tunnel counts cannot tell the two apart, so this
// reads the detour the kernel is given.
func TestPanelDetourToDirect(t *testing.T) {
	for _, tc := range []struct {
		name       string
		direct     map[string]any
		wantDetour string
	}{
		{name: "built-in direct", wantDetour: ""},
		{name: "direct with options", direct: map[string]any{"tag": "direct", "type": "direct", "connect_timeout": "5s"}, wantDetour: "direct"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := &model.NodeSpec{Protocol: "socks", ServerPort: 1080, CustomOutbounds: []model.OutboundConfig{
				{Tag: "us-proxy", Protocol: "http", ProxyTag: "direct", Settings: map[string]any{"server": "127.0.0.1", "server_port": 2}}}}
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
