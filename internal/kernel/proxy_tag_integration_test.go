package kernel_test

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/proxy"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/kernel/singbox"
	"github.com/cedar2025/xboard-node/internal/kernel/xray"
	"github.com/cedar2025/xboard-node/internal/model"
)

// connectProxy is an HTTP CONNECT proxy that counts the tunnels it opens.
type connectProxy struct {
	port     int
	connects atomic.Int32
}

func startConnectProxy(t *testing.T) *connectProxy {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	p := &connectProxy{port: listener.Addr().(*net.TCPAddr).Port}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				reader := bufio.NewReader(conn)
				req, err := http.ReadRequest(reader)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				upstream, err := net.DialTimeout("tcp", req.Host, 3*time.Second)
				if err != nil {
					io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer upstream.Close()
				p.connects.Add(1)
				io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
				go io.Copy(upstream, reader)
				io.Copy(conn, upstream)
			}()
		}
	}()
	return p
}

func startEcho(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

// A panel outbound's proxy_tag must mean the same on both kernels, and any
// proxy_tag the node's validation accepts must work at the first dial: a
// kernel that starts and then fails every connection is the defect. Traffic
// goes client -> node SOCKS inbound -> panel http outbound "us-proxy" (proxy
// A) and, when chained through "hop", through proxy B first.
func TestPanelProxyTagChainsOnBothKernels(t *testing.T) {
	type kernelCase struct {
		name   string
		start  func(config.KernelConfig) kernel.Kernel
		http   func(port int) map[string]any
		direct map[string]any // a direct outbound with options, overriding the default
	}
	kernels := []kernelCase{
		{"xray", func(k config.KernelConfig) kernel.Kernel { return xray.New(k) },
			func(port int) map[string]any { return map[string]any{"address": "127.0.0.1", "port": port} },
			map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{"domainStrategy": "AsIs"}}},
		{"singbox", func(k config.KernelConfig) kernel.Kernel { return singbox.New(k) },
			func(port int) map[string]any { return map[string]any{"server": "127.0.0.1", "server_port": port} },
			map[string]any{"tag": "direct", "type": "direct", "connect_timeout": "5s"}},
	}
	cases := []struct {
		proxyTag string
		override bool // replace the default direct with one that has options
		wantOK   bool
		viaHop   bool
	}{
		{proxyTag: "direct", wantOK: true},
		{proxyTag: "Direct", wantOK: true},
		{proxyTag: "direct", override: true, wantOK: true},
		{proxyTag: "hop", wantOK: true, viaHop: true},
		{proxyTag: "HOP", wantOK: true, viaHop: true},
		{proxyTag: "block", wantOK: false},
	}
	const uuid = "11111111-1111-4111-8111-111111111111"
	users := []model.UserSpec{{ID: 1, UUID: uuid}}
	for _, k := range kernels {
		for _, tc := range cases {
			name := fmt.Sprintf("%s/%s", k.name, tc.proxyTag)
			if tc.override {
				name += "/direct-with-options"
			}
			t.Run(name, func(t *testing.T) {
				echoPort := startEcho(t)
				proxyA, proxyB := startConnectProxy(t), startConnectProxy(t)
				port := freeTCPPort(t)
				spec := &model.NodeSpec{Protocol: "socks", ListenIP: "127.0.0.1", ServerPort: port,
					CustomOutbounds: []model.OutboundConfig{
						{Tag: "us-proxy", Protocol: "http", ProxyTag: tc.proxyTag, Settings: k.http(proxyA.port)},
						{Tag: "hop", Protocol: "http", Settings: k.http(proxyB.port)},
					},
					CustomRouteRules: []model.CustomRouteRule{{Name: "to-us-proxy",
						Match:  model.RouteMatch{IPCIDRs: []string{"127.0.0.1/32"}, Ports: []string{strconv.Itoa(echoPort)}},
						Action: model.RouteAction{Type: "route", Target: "us-proxy"}}},
				}
				kcfg := config.KernelConfig{Type: k.name, ConfigDir: t.TempDir(), LogLevel: "error", CustomConfigData: map[string]any{}}
				if tc.override {
					kcfg.CustomOutbound = []map[string]any{k.direct}
				}
				if err := model.ValidateNodeSpec(spec, kcfg); err != nil {
					t.Fatal("node validation refused the chain:", err)
				}
				server := k.start(kcfg)
				t.Cleanup(server.Stop)
				if err := server.Start(spec, users, kernel.TLSCert{}); err != nil {
					t.Fatal("kernel did not start:", err)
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
				if tc.wantOK {
					if echoErr != nil {
						t.Fatalf("first connection through proxy_tag %q failed: %v", tc.proxyTag, echoErr)
					}
					if proxyA.connects.Load() != 1 {
						t.Fatalf("us-proxy tunnels = %d, want 1", proxyA.connects.Load())
					}
					want := int32(0)
					if tc.viaHop {
						want = 1
					}
					if got := proxyB.connects.Load(); got != want {
						t.Fatalf("hop tunnels = %d, want %d", got, want)
					}
					return
				}
				if echoErr == nil || proxyA.connects.Load() != 0 {
					t.Fatalf("proxy_tag %q reached the target (err %v, tunnels %d); want every connection refused",
						tc.proxyTag, echoErr, proxyA.connects.Load())
				}
			})
		}
	}
}
