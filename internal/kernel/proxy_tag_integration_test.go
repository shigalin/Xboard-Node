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

// References the node writes, a panel outbound's proxy_tag and a route
// target, must mean the same on both kernels, and any reference the node's
// validation accepts must work at the first dial or be refused before start:
// a kernel that starts and then fails or hangs every connection is the
// defect. Traffic goes client -> node SOCKS inbound -> panel http outbound
// "us-proxy" (proxy A) and, when chained, through the panel outbound "hop"
// (proxy B) or the static outbound "nat" (proxy C) first.
func TestPanelProxyTagChainsOnBothKernels(t *testing.T) {
	type kernelCase struct {
		name   string
		start  func(config.KernelConfig) kernel.Kernel
		http   func(port int) map[string]any
		direct map[string]any // a direct outbound with options, overriding the default
		// static returns a static http outbound; via, when set, chains it.
		static func(tag string, port int, via string) map[string]any
	}
	kernels := []kernelCase{
		{"xray", func(k config.KernelConfig) kernel.Kernel { return xray.New(k) },
			func(port int) map[string]any { return map[string]any{"address": "127.0.0.1", "port": port} },
			map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{"domainStrategy": "AsIs"}},
			func(tag string, port int, via string) map[string]any {
				m := map[string]any{"tag": tag, "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": port}}
				if via != "" {
					m["streamSettings"] = map[string]any{"sockopt": map[string]any{"dialerProxy": via}}
				}
				return m
			}},
		{"singbox", func(k config.KernelConfig) kernel.Kernel { return singbox.New(k) },
			func(port int) map[string]any { return map[string]any{"server": "127.0.0.1", "server_port": port} },
			map[string]any{"tag": "direct", "type": "direct", "connect_timeout": "5s"},
			func(tag string, port int, via string) map[string]any {
				m := map[string]any{"tag": tag, "type": "http", "server": "127.0.0.1", "server_port": port}
				if via != "" {
					m["detour"] = via
				}
				return m
			}},
	}
	cases := []struct {
		name      string
		proxyTag  string
		target    string // route target; "us-proxy" when empty
		override  bool   // replace the default direct with one that has options
		staticTag string // tag of the static outbound "nat"; "nat" when empty
		staticVia string // the static outbound's own chain
		wantOK    bool
		refused   bool // refused before start
		via       string
	}{
		{name: "direct", proxyTag: "direct", wantOK: true},
		{name: "Direct", proxyTag: "Direct", wantOK: true},
		{name: "spaced-direct", proxyTag: " direct ", wantOK: true},
		{name: "direct-with-options", proxyTag: "direct", override: true, wantOK: true},
		{name: "hop", proxyTag: "hop", wantOK: true, via: "hop"},
		{name: "HOP", proxyTag: "HOP", wantOK: true, via: "hop"},
		{name: "spaced-hop", proxyTag: " hop ", wantOK: true, via: "hop"},
		{name: "static", proxyTag: "NAT", wantOK: true, via: "nat"},
		{name: "spaced-static-tag", proxyTag: "nat", staticTag: " nat ", wantOK: true, via: "nat"},
		{name: "route-target-case", target: "US-Proxy", wantOK: true},
		{name: "route-target-spaced", target: " us-proxy ", wantOK: true},
		{name: "block", proxyTag: "block", wantOK: false},
		{name: "loop-through-static", proxyTag: "nat", staticVia: "us-proxy", refused: true},
		{name: "loop-through-static-case", proxyTag: "NAT", staticVia: "us-proxy", refused: true},
	}
	const uuid = "11111111-1111-4111-8111-111111111111"
	users := []model.UserSpec{{ID: 1, UUID: uuid}}
	for _, k := range kernels {
		for _, tc := range cases {
			t.Run(k.name+"/"+tc.name, func(t *testing.T) {
				echoPort := startEcho(t)
				proxyA, proxyB, proxyC := startConnectProxy(t), startConnectProxy(t), startConnectProxy(t)
				port := freeTCPPort(t)
				target := tc.target
				if target == "" {
					target = "us-proxy"
				}
				staticTag := tc.staticTag
				if staticTag == "" {
					staticTag = "nat"
				}
				spec := &model.NodeSpec{Protocol: "socks", ListenIP: "127.0.0.1", ServerPort: port,
					CustomOutbounds: []model.OutboundConfig{
						{Tag: "us-proxy", Protocol: "http", ProxyTag: tc.proxyTag, Settings: k.http(proxyA.port)},
						{Tag: "hop", Protocol: "http", Settings: k.http(proxyB.port)},
					},
					CustomRouteRules: []model.CustomRouteRule{{Name: "to-us-proxy",
						Match:  model.RouteMatch{IPCIDRs: []string{"127.0.0.1/32"}, Ports: []string{strconv.Itoa(echoPort)}},
						Action: model.RouteAction{Type: "route", Target: target}}},
				}
				kcfg := config.KernelConfig{Type: k.name, ConfigDir: t.TempDir(), LogLevel: "error", CustomConfigData: map[string]any{}}
				kcfg.CustomOutbound = []map[string]any{k.static(staticTag, proxyC.port, tc.staticVia)}
				if tc.override {
					kcfg.CustomOutbound = append(kcfg.CustomOutbound, k.direct)
				}
				if err := model.ValidateNodeSpec(spec, kcfg); err != nil {
					t.Fatal("node validation refused the config:", err)
				}
				server := k.start(kcfg)
				t.Cleanup(server.Stop)
				checker, ok := server.(interface {
					CheckConfig(*model.NodeSpec, []model.UserSpec, kernel.TLSCert) error
				})
				if !ok {
					t.Fatal("kernel has no CheckConfig")
				}
				checkErr := checker.CheckConfig(spec, users, kernel.TLSCert{})
				startErr := server.Start(spec, users, kernel.TLSCert{})
				if tc.refused {
					if checkErr == nil || startErr == nil {
						t.Fatalf("broken chain not refused before start: CheckConfig %v, Start %v", checkErr, startErr)
					}
					return
				}
				if checkErr != nil {
					t.Fatal("CheckConfig refused the config:", checkErr)
				}
				if startErr != nil {
					t.Fatal("kernel did not start:", startErr)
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
						t.Fatalf("first connection failed: %v", echoErr)
					}
					if proxyA.connects.Load() != 1 {
						t.Fatalf("us-proxy tunnels = %d, want 1", proxyA.connects.Load())
					}
					wantB, wantC := int32(0), int32(0)
					switch tc.via {
					case "hop":
						wantB = 1
					case "nat":
						wantC = 1
					}
					if got := proxyB.connects.Load(); got != wantB {
						t.Fatalf("hop tunnels = %d, want %d", got, wantB)
					}
					if got := proxyC.connects.Load(); got != wantC {
						t.Fatalf("nat tunnels = %d, want %d", got, wantC)
					}
					return
				}
				if echoErr == nil || proxyA.connects.Load() != 0 {
					t.Fatalf("reached the target (err %v, tunnels %d); want every connection refused",
						echoErr, proxyA.connects.Load())
				}
			})
		}
	}
}
