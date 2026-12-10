package kernel_test

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"
	"testing"
	"time"

	"golang.org/x/net/proxy"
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

// The README says which trojan and vless panel outbounds Xray accepts
// without TLS: private, loopback and link-local addresses and local names,
// and vless with a VLESS Encryption value to any address.
func TestReadmeXrayOutboundsWithoutTLS(t *testing.T) {
	id := "0b1f4c0e-6f0a-4e0b-9c53-5a8f3b7d2a11"
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// The client value xray vlessenc prints for X25519 authentication.
	vlessEncryption := "mlkem768x25519plus.native.0rtt." + base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	check := func(protocol string, settings map[string]any) error {
		kcfg := config.KernelConfig{Type: "xray", CustomConfigData: map[string]any{}}
		nc := &panel.NodeConfig{Protocol: "socks", ListenIP: "127.0.0.1", ServerPort: 1080,
			CustomOutbounds: []panel.OutboundConfig{{Tag: "o", Protocol: protocol, Settings: settings}}}
		spec, err := model.NodeSpecFromPanelValidated(nc, kcfg)
		if err != nil {
			return err
		}
		return xray.New(kcfg).CheckConfig(spec, []model.UserSpec{{ID: 1, UUID: id}}, kernel.TLSCert{})
	}
	for _, tc := range []struct {
		address string
		private bool
	}{
		{"1.2.3.4", false}, {"example.com", false},
		{"10.0.0.1", true}, {"192.168.1.1", true}, {"127.0.0.1", true}, {"fd00::1", true}, {"localhost", true},
	} {
		t.Run(tc.address, func(t *testing.T) {
			for _, c := range []struct {
				protocol string
				settings map[string]any
				wantOK   bool
			}{
				{"trojan", map[string]any{"address": tc.address, "port": 1, "password": "p"}, tc.private},
				{"vless", map[string]any{"address": tc.address, "port": 1, "id": id, "encryption": "none"}, tc.private},
				{"vless", map[string]any{"address": tc.address, "port": 1, "id": id, "encryption": vlessEncryption}, true},
			} {
				err := check(c.protocol, c.settings)
				if (err == nil) != c.wantOK {
					t.Errorf("%s encryption=%v: err = %v, want accepted %v", c.protocol, c.settings["encryption"], err, c.wantOK)
				}
			}
		})
	}
	if err := check("vless", map[string]any{"address": "10.0.0.1", "port": 1, "id": id}); err == nil {
		t.Error("vless without encryption accepted; the README says it is needed")
	}
}

// The README says a panel vless outbound with Vision needs VLESS
// Encryption on Xray: with "none" it starts and TCP through it fails.
// Xray checks this only when it dials, so this dials: client -> Xray SOCKS
// inbound -> the vless outbound -> a sing-box VLESS server -> echo. The
// case without flow is the control that the path works.
func TestReadmeXrayVisionNeedsEncryption(t *testing.T) {
	const uuid = "11111111-1111-4111-8111-111111111111"
	users := []model.UserSpec{{ID: 1, UUID: uuid}}
	echoPort := startEcho(t)
	serverPort := freeTCPPort(t)
	server := singbox.New(config.KernelConfig{Type: "singbox", ConfigDir: t.TempDir(), LogLevel: "error", CustomConfigData: map[string]any{}})
	t.Cleanup(server.Stop)
	// The node's own rules send private addresses to block; the echo is one.
	serverSpec := &model.NodeSpec{Protocol: "vless", ListenIP: "127.0.0.1", ServerPort: serverPort, KernelType: "singbox",
		CustomRouteRules: []model.CustomRouteRule{{Name: "to-echo",
			Match:  model.RouteMatch{IPCIDRs: []string{"127.0.0.1/32"}, Ports: []string{strconv.Itoa(echoPort)}},
			Action: model.RouteAction{Type: "direct"}}}}
	if err := server.Start(serverSpec, users, kernel.TLSCert{}); err != nil {
		t.Fatal("VLESS server did not start:", err)
	}
	for _, tc := range []struct {
		flow   string
		wantOK bool
	}{
		{"", true},
		{"xtls-rprx-vision", false},
	} {
		t.Run("flow="+tc.flow, func(t *testing.T) {
			port := freeTCPPort(t)
			spec := &model.NodeSpec{Protocol: "socks", ListenIP: "127.0.0.1", ServerPort: port, KernelType: "xray",
				CustomOutbounds: []model.OutboundConfig{{Tag: "up", Protocol: "vless", Settings: map[string]any{
					"address": "127.0.0.1", "port": serverPort, "id": uuid, "encryption": "none", "flow": tc.flow}}},
				CustomRouteRules: []model.CustomRouteRule{{Name: "to-up",
					Match:  model.RouteMatch{IPCIDRs: []string{"127.0.0.1/32"}, Ports: []string{strconv.Itoa(echoPort)}},
					Action: model.RouteAction{Type: "route", Target: "up"}}},
			}
			kcfg := config.KernelConfig{Type: "xray", ConfigDir: t.TempDir(), LogLevel: "error", CustomConfigData: map[string]any{}}
			if err := model.ValidateNodeSpec(spec, kcfg); err != nil {
				t.Fatal("validation refused:", err)
			}
			node := xray.New(kcfg)
			t.Cleanup(node.Stop)
			if err := node.Start(spec, users, kernel.TLSCert{}); err != nil {
				t.Fatal("Xray did not start:", err)
			}
			dialer, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", port),
				&proxy.Auth{User: uuid, Password: uuid}, &net.Dialer{Timeout: 3 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			echoErr := func() error {
				conn, err := dialer.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", echoPort))
				if err != nil {
					return err
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(3 * time.Second))
				if _, err := io.WriteString(conn, "ping"); err != nil {
					return err
				}
				reply := make([]byte, 4)
				if _, err := io.ReadFull(conn, reply); err != nil {
					return fmt.Errorf("no echo within 3 s: %w", err)
				}
				return nil
			}()
			if (echoErr == nil) != tc.wantOK {
				t.Fatalf("echo error = %v, want success %v", echoErr, tc.wantOK)
			}
		})
	}
}
