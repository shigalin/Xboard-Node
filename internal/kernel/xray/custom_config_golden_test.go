package xray

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	xrayCore "github.com/xtls/xray-core/core"

	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
)

// The custom config golden test holds the node to 7f79189's handling of
// kernel.custom_config and kernel.custom_outbound. The golden file was
// written by this test on 7f79189 with XBN_GOLDEN_WRITE set to its path.
// A config that loaded, validated and started there must give the same
// generated config here and still start; one it refused must still be
// refused by the node.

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
	kcfg := testKernelCfg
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
		custom, err := model.LoadCustomConfigForKernel(path, "xray")
		if err != nil {
			result.LoadErr = true
			result.Errors = append(result.Errors, err.Error())
			return result
		}
		kcfg.CustomConfigData = custom
	}
	node := &panel.NodeConfig{Protocol: "vless", ServerPort: 443,
		Routes: []panel.RouteRule{{ID: 1, Match: []string{"blocked.example"}, Action: "block"}}}
	if tc.PanelTag != "" {
		node.CustomOutbounds = []panel.OutboundConfig{{Tag: tc.PanelTag, Protocol: "socks",
			Settings: M{"servers": []any{M{"address": "127.0.0.1", "port": 1081}}}}}
	}
	spec, err := model.NodeSpecFromPanelValidated(node, kcfg)
	if err != nil {
		result.ValidateErr = true
		result.Errors = append(result.Errors, err.Error())
		return result
	}
	cfgMap := buildConfig(kcfg, spec, testUsers, kernel.TLSCert{})
	if result.Config, err = json.Marshal(cfgMap); err != nil {
		t.Fatal(err)
	}
	pb, err := parseConfig(cfgMap)
	if err == nil {
		var inst *xrayCore.Instance
		if inst, err = xrayCore.New(pb); err == nil {
			inst.Close()
		}
	}
	if err != nil {
		result.KernelErr = true
		result.Errors = append(result.Errors, err.Error())
	}
	return result
}

func TestCustomConfigMatchesGolden(t *testing.T) {
	cases := loadGoldenCases(t, "xray")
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
	data, err := os.ReadFile(filepath.Join("..", "testdata", "custom_config_golden_xray.json"))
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
	if !jsonEqual(t, want.Config, got.Config) {
		t.Errorf("%s: generated config differs from 7f79189\n got: %s\nwant: %s", name, got.Config, want.Config)
	}
	if got.KernelErr && !want.KernelErr {
		t.Errorf("%s: Xray refuses a config 7f79189 started: %v", name, got.Errors)
	}
}

func jsonEqual(t *testing.T, a, b []byte) bool {
	t.Helper()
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
