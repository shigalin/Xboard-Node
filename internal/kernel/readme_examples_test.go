package kernel_test

import (
	"encoding/json"
	"os"
	"regexp"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/kernel/singbox"
	"github.com/cedar2025/xboard-node/internal/kernel/xray"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
)

// The outbound examples in the README pass validation and the check of the
// kernel they are written for, and are refused for the other kernel: the
// formats are not interchangeable.
func TestReadmeOutboundExamples(t *testing.T) {
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	blocks := regexp.MustCompile("(?s)<!-- example: (xray|singbox) (panel|local) -->\n```(?:json|yaml)\n(.*?)```").FindAllStringSubmatch(string(readme), -1)
	if len(blocks) != 4 {
		t.Fatalf("found %d marked examples in the README, want 4", len(blocks))
	}
	check := func(kernelType string, nc *panel.NodeConfig, kcfg config.KernelConfig) error {
		kcfg.Type = kernelType
		kcfg.CustomConfigData = map[string]any{}
		nc.Protocol, nc.ListenIP, nc.ServerPort = "socks", "127.0.0.1", 1080
		spec, err := model.NodeSpecFromPanelValidated(nc, kcfg)
		if err != nil {
			return err
		}
		var k interface {
			CheckConfig(*model.NodeSpec, []model.UserSpec, kernel.TLSCert) error
		} = xray.New(kcfg)
		if kernelType == "singbox" {
			k = singbox.New(kcfg)
		}
		return k.CheckConfig(spec, []model.UserSpec{{ID: 1, UUID: "0b1f4c0e-6f0a-4e0b-9c53-5a8f3b7d2a11"}}, kernel.TLSCert{})
	}
	for _, block := range blocks {
		kernelType, source, text := block[1], block[2], block[3]
		t.Run(kernelType+" "+source, func(t *testing.T) {
			other := "singbox"
			if kernelType == "singbox" {
				other = "xray"
			}
			build := func() (*panel.NodeConfig, config.KernelConfig) {
				nc, kcfg := &panel.NodeConfig{}, config.KernelConfig{}
				if source == "panel" {
					if err := json.Unmarshal([]byte(text), nc); err != nil {
						t.Fatal(err)
					}
					if len(nc.CustomOutbounds) == 0 || len(nc.CustomRouteRules) == 0 {
						t.Fatal("example decoded without outbounds or route rules")
					}
					return nc, kcfg
				}
				var file struct {
					Kernel config.KernelConfig `yaml:"kernel"`
				}
				if err := yaml.Unmarshal([]byte(text), &file); err != nil {
					t.Fatal(err)
				}
				if len(file.Kernel.CustomOutbound) == 0 || file.Kernel.Type != kernelType {
					t.Fatalf("example decoded as kernel %q with %d outbounds", file.Kernel.Type, len(file.Kernel.CustomOutbound))
				}
				// A panel outbound chained through the local one.
				settings := map[string]any{"server": "127.0.0.1", "server_port": 2}
				if kernelType == "xray" {
					settings = map[string]any{"address": "127.0.0.1", "port": 2}
				}
				nc.CustomOutbounds = []panel.OutboundConfig{{Tag: "p", Protocol: "http", ProxyTag: "tls-proxy", Settings: settings}}
				return nc, file.Kernel
			}
			nc, kcfg := build()
			if err := check(kernelType, nc, kcfg); err != nil {
				t.Fatalf("refused on %s: %v", kernelType, err)
			}
			nc, kcfg = build()
			if err := check(other, nc, kcfg); err == nil {
				t.Fatalf("accepted on %s, the kernel it is not written for", other)
			}
		})
	}
}
