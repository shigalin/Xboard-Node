package singbox

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singJSON "github.com/sagernet/sing/common/json"
)

// The custom config golden test holds the node to 7f79189's handling of
// kernel.custom_config and kernel.custom_outbound. The golden file was
// written by this test on 7f79189 with XBN_GOLDEN_WRITE set to its path.
// A config that loaded, validated and started there must give the same
// generated config here and still start; one it refused must still be
// refused by the node. The one accepted difference is the dns section the
// node generates when the custom config has none (f2ee418).
//
// Rules records the route and dns rules sing-box decodes from the
// generated config. For a config both versions start, the rules the
// current sing-box decodes after canonicalizeRuleKeys must equal the rules
// 7f79189's sing-box decoded, so its rule matching is unchanged.

type goldenCase struct {
	Name     string           `json:"name"`
	Kernel   string           `json:"kernel"`
	Custom   string           `json:"custom"`
	Static   []map[string]any `json:"static"`
	PanelTag string           `json:"panel_tag"`
}

type goldenResult struct {
	LoadErr     bool            `json:"load_err"`
	ValidateErr bool            `json:"validate_err"`
	KernelErr   bool            `json:"kernel_err"`
	Config      json.RawMessage `json:"config,omitempty"`
	Rules       json.RawMessage `json:"rules,omitempty"`
	Errors      []string        `json:"errors,omitempty"`
}

func loadGoldenCases(t *testing.T, kernelType string) []goldenCase {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "testdata", "custom_config_corpus.json"))
	if err != nil {
		t.Fatal(err)
	}
	var all, cases []goldenCase
	if err := json.Unmarshal(data, &all); err != nil {
		t.Fatal(err)
	}
	for _, tc := range all {
		if tc.Kernel == kernelType {
			cases = append(cases, tc)
		}
	}
	return cases
}

func runGoldenCase(t *testing.T, tc goldenCase) goldenResult {
	var result goldenResult
	kcfg := config.KernelConfig{Type: "singbox", ConfigDir: t.TempDir(), LogLevel: "error"}
	kcfg.CustomOutbound = tc.Static
	if tc.Custom != "" {
		name := "custom.yaml"
		if strings.HasPrefix(strings.TrimSpace(tc.Custom), "{") {
			name = "custom.json"
		}
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, []byte(tc.Custom), 0o600); err != nil {
			t.Fatal(err)
		}
		kcfg.CustomConfig = path
		custom, err := model.LoadCustomConfigForKernel(path, "singbox")
		if err != nil {
			result.LoadErr = true
			result.Errors = append(result.Errors, err.Error())
			return result
		}
		kcfg.CustomConfigData = custom
	}
	node := &panel.NodeConfig{Protocol: "socks", ServerPort: 1080,
		Routes: []panel.RouteRule{{ID: 1, Match: []string{"blocked.example"}, Action: "block"}}}
	if tc.PanelTag != "" {
		node.CustomOutbounds = []panel.OutboundConfig{{Tag: tc.PanelTag, Protocol: "socks",
			Settings: M{"server": "127.0.0.1", "server_port": 1081}}}
	}
	spec, err := model.NodeSpecFromPanelValidated(node, kcfg)
	if err != nil {
		result.ValidateErr = true
		result.Errors = append(result.Errors, err.Error())
		return result
	}
	spec.ListenIP = "127.0.0.1"
	cfg := buildConfig(kcfg, spec, testUsers, kernel.TLSCert{})
	if result.Config, err = json.Marshal(cfg); err != nil {
		t.Fatal(err)
	}
	result.Rules = decodedRules(t, cfg)
	if err := New(kcfg).CheckConfig(spec, testUsers, kernel.TLSCert{}); err != nil {
		result.KernelErr = true
		result.Errors = append(result.Errors, err.Error())
	}
	return result
}

func TestCustomConfigMatchesGolden(t *testing.T) {
	cases := loadGoldenCases(t, "singbox")
	results := make(map[string]goldenResult, len(cases))
	for _, tc := range cases {
		results[tc.Name] = runGoldenCase(t, tc)
	}
	if out := os.Getenv("XBN_GOLDEN_WRITE"); out != "" {
		data, err := json.MarshalIndent(results, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(out, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	data, err := os.ReadFile(filepath.Join("..", "testdata", "custom_config_golden_singbox.json"))
	if err != nil {
		t.Fatal(err)
	}
	var golden map[string]goldenResult
	if err := json.Unmarshal(data, &golden); err != nil {
		t.Fatal(err)
	}
	if len(golden) != len(cases) {
		t.Fatalf("golden has %d cases, corpus %d", len(golden), len(cases))
	}
	for _, tc := range cases {
		want, ok := golden[tc.Name]
		if !ok {
			t.Errorf("%s: missing from golden", tc.Name)
			continue
		}
		compareGolden(t, tc.Name, want, results[tc.Name])
	}
}

// refusedSince7f79189 lists configs 7f79189's sing-box started that the
// current one refuses, with the reason the difference is kept.
var refusedSince7f79189 = map[string]string{
	// Upstream c04cd3a61 decodes reject and route-options actions strictly,
	// in route and dns rules: a key that is neither a matcher nor a field of
	// the action fails the config. 7f79189's sing-box ignored such keys.
	// Accepted; the release notes say so.
	"singbox/route reject with outbound":        `route.rules[0].outbound: json: unknown field "outbound"`,
	"singbox/route route-options with outbound": `route.rules[0].outbound: json: unknown field "outbound"`,
	"singbox/dns reject with server":            `dns.rules[0].server: json: unknown field "server"`,
	"singbox/route Action reject":               `route.rules[0].Action: json: unknown field "Action"`,

	// The node prepends custom rules to "rules" only; "Rules" is copied
	// as it is. 7f79189's sing-box decoded both lists into one slice in
	// turn, so the first panel rule took the custom rule's matcher and
	// action: the private network block applied only to a.example. The
	// current sing-box refuses the merged rule instead.
	"singbox/route Rules": `route.rules[0].outbound: json: unknown field "outbound"`,
}

func compareGolden(t *testing.T, name string, want, got goldenResult) {
	t.Helper()
	if got.LoadErr != want.LoadErr || got.ValidateErr != want.ValidateErr {
		t.Errorf("%s: load/validate error = %v/%v, 7f79189 %v/%v (%v)", name,
			got.LoadErr, got.ValidateErr, want.LoadErr, want.ValidateErr, got.Errors)
		return
	}
	if want.Config == nil {
		return
	}
	var wantCfg, gotCfg map[string]any
	if err := json.Unmarshal(want.Config, &wantCfg); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(got.Config, &gotCfg); err != nil {
		t.Fatal(err)
	}
	if _, ok := wantCfg["dns"]; !ok {
		// f2ee418 generates a dns section when the custom config has none.
		if !generatedDNS(gotCfg["dns"]) {
			t.Errorf("%s: dns = %v, want the generated section", name, gotCfg["dns"])
		}
		delete(gotCfg, "dns")
	}
	wantJSON, _ := json.Marshal(wantCfg)
	gotJSON, _ := json.Marshal(gotCfg)
	if !bytes.Equal(wantJSON, gotJSON) {
		t.Errorf("%s: generated config differs from 7f79189\n got: %s\nwant: %s", name, gotJSON, wantJSON)
	}
	if refused, ok := refusedSince7f79189[name]; ok {
		if !got.KernelErr || !strings.Contains(strings.Join(got.Errors, "; "), refused) {
			t.Errorf("%s: kernel errors = %v, want one containing %q", name, got.Errors, refused)
		}
		return
	}
	if got.KernelErr && !want.KernelErr {
		t.Errorf("%s: sing-box refuses a config 7f79189 started: %v", name, got.Errors)
	}
	if !want.KernelErr && !got.KernelErr && !rulesEqual(t, want.Rules, got.Rules) {
		t.Errorf("%s: decoded rules differ from 7f79189\n got: %s\nwant: %s", name, got.Rules, want.Rules)
	}
}

func rulesEqual(t *testing.T, a, b json.RawMessage) bool {
	t.Helper()
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	var x, y any
	if err := json.Unmarshal(a, &x); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &y); err != nil {
		t.Fatal(err)
	}
	xa, _ := json.Marshal(x)
	ya, _ := json.Marshal(y)
	return bytes.Equal(xa, ya)
}

// decodedRules returns the route and dns rules sing-box decodes from cfg,
// or nil when it cannot decode cfg.
func decodedRules(t *testing.T, cfg M) json.RawMessage {
	t.Helper()
	ctx := include.Context(context.Background())
	canonicalizeRuleKeys(ctx, cfg)
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	opts, err := singJSON.UnmarshalExtendedContext[option.Options](ctx, data)
	if err != nil {
		return nil
	}
	// Lists that are absent or empty are left out: the dns section the node
	// generates has no rules.
	rules := map[string]any{}
	if opts.Route != nil && len(opts.Route.Rules) > 0 {
		rules["route"] = opts.Route.Rules
	}
	if opts.DNS != nil && len(opts.DNS.Rules) > 0 {
		rules["dns"] = opts.DNS.Rules
	}
	data, err = singJSON.MarshalContext(ctx, rules)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func generatedDNS(v any) bool {
	dns, ok := v.(map[string]any)
	if !ok || len(dns) != 2 {
		return false
	}
	servers, _ := dns["servers"].([]any)
	if len(servers) != 1 {
		return false
	}
	server, _ := servers[0].(map[string]any)
	strategy, _ := dns["strategy"].(string)
	return len(server) == 2 && server["type"] == "local" && server["tag"] == "local" &&
		(strategy == "prefer_ipv4" || strategy == "prefer_ipv6")
}
