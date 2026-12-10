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
	"testing"
	"time"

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
// Xray checks this when it dials: after connecting to the server and
// before it writes the VLESS request header (proxy/vless/outbound,
// "XTLS only supports TLS and REALITY directly for now"). So the upstream
// records what it receives: a connection with no bytes is Xray giving up,
// not a server refusing. Without flow, the header arrives (the control).
func TestReadmeXrayVisionNeedsEncryption(t *testing.T) {
	const uuid = "11111111-1111-4111-8111-111111111111"
	users := []model.UserSpec{{ID: 1, UUID: uuid}}
	for _, tc := range []struct {
		flow        string
		wantRequest bool
	}{
		{"", true},
		{"xtls-rprx-vision", false},
	} {
		t.Run("flow="+tc.flow, func(t *testing.T) {
			upstream, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { upstream.Close() })
			// The first read of the first connection, within 3 s: the request,
			// or 0 bytes and the error that ended it.
			type firstRead struct {
				n   int
				err error
			}
			received := make(chan firstRead, 1)
			go func() {
				conn, err := upstream.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				conn.SetReadDeadline(time.Now().Add(3 * time.Second))
				n, err := conn.Read(make([]byte, 1024))
				received <- firstRead{n, err}
			}()

			port := freeTCPPort(t)
			target := fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t)) // never reached
			spec := &model.NodeSpec{Protocol: "socks", ListenIP: "127.0.0.1", ServerPort: port, KernelType: "xray",
				CustomOutbounds: []model.OutboundConfig{{Tag: "up", Protocol: "vless", Settings: map[string]any{
					"address": "127.0.0.1", "port": upstream.Addr().(*net.TCPAddr).Port, "id": uuid, "encryption": "none", "flow": tc.flow}}},
				CustomRouteRules: []model.CustomRouteRule{{Name: "to-up",
					Match:  model.RouteMatch{IPCIDRs: []string{"127.0.0.1/32"}},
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
			conn, err := dialSOCKS(port, uuid, target)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if _, err := io.WriteString(conn, "ping"); err != nil {
				t.Fatal(err)
			}
			select {
			case r := <-received:
				if (r.n > 0) != tc.wantRequest {
					t.Fatalf("upstream received %d bytes, want the VLESS request %v", r.n, tc.wantRequest)
				}
				if !tc.wantRequest && isTimeout(r.err) {
					t.Fatalf("upstream waited 3 s with neither a request nor a close (%v); want Xray to close it", r.err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Xray did not connect to the upstream within 5 s")
			}
		})
	}
}
