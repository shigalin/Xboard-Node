package kernel_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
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

// dialSOCKS opens a connection to target through the node's SOCKS inbound.
// The 3 s deadline covers the TCP connect and the SOCKS handshake.
func dialSOCKS(port int, uuid, target string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	dialer, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", port), &proxy.Auth{User: uuid, Password: uuid}, nil)
	if err != nil {
		return nil, err
	}
	conn, err := dialer.(proxy.ContextDialer).DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, fmt.Errorf("SOCKS dial to %s through port %d: %w", target, port, err)
	}
	return conn, nil
}

// isTimeout reports whether err is a deadline passing: a peer that stayed
// silent, as opposed to one that refused or closed.
func isTimeout(err error) bool {
	var netErr net.Error
	return errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) ||
		(errors.As(err, &netErr) && netErr.Timeout())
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

// A panel outbound's proxy_tag names another panel outbound or the built-in
// direct or block, spelled exactly; it must mean the same on both kernels and
// work at the first dial, and validation must refuse anything else. A route
// target may also name a static outbound, spelled exactly. Traffic goes
// client -> node SOCKS inbound -> the route target: the panel http outbound
// "us-proxy" (proxy A), chained through "hop" (proxy B) when asked, or the
// static http outbound "nat" (proxy C).
func TestPanelProxyTagChainsOnBothKernels(t *testing.T) {
	type kernelCase struct {
		name   string
		start  func(config.KernelConfig) kernel.Kernel
		http   func(port int) map[string]any
		direct map[string]any // a direct outbound with options, overriding the default
		static func(tag string, port int) map[string]any
	}
	kernels := []kernelCase{
		{"xray", func(k config.KernelConfig) kernel.Kernel { return xray.New(k) },
			func(port int) map[string]any { return map[string]any{"address": "127.0.0.1", "port": port} },
			map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{"domainStrategy": "AsIs"}},
			func(tag string, port int) map[string]any {
				return map[string]any{"tag": tag, "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": port}}
			}},
		{"singbox", func(k config.KernelConfig) kernel.Kernel { return singbox.New(k) },
			func(port int) map[string]any { return map[string]any{"server": "127.0.0.1", "server_port": port} },
			map[string]any{"tag": "direct", "type": "direct", "connect_timeout": "5s"},
			func(tag string, port int) map[string]any {
				return map[string]any{"tag": tag, "type": "http", "server": "127.0.0.1", "server_port": port}
			}},
	}
	cases := []struct {
		name     string
		proxyTag string
		target   string // route target; "us-proxy" when empty
		override bool   // replace the default direct with one that has options
		static   string // tag of the static outbound; "nat" when empty
		only     string // kernel the case applies to; both when empty
		detour   any    // settings.detour of us-proxy; unset when nil
		refused  bool   // refused by validation
		wantOK   bool
		tunnels  [3]int32 // want tunnels through proxies A, B and C
	}{
		{name: "direct", proxyTag: "direct", wantOK: true, tunnels: [3]int32{1, 0, 0}},
		{name: "direct-with-options", proxyTag: "direct", override: true, wantOK: true, tunnels: [3]int32{1, 0, 0}},
		{name: "hop", proxyTag: "hop", wantOK: true, tunnels: [3]int32{1, 1, 0}},
		{name: "block", proxyTag: "block"},
		{name: "route-to-static", target: "nat", wantOK: true, tunnels: [3]int32{0, 0, 1}},
		{name: "route-to-spaced-static", static: " nat ", target: " nat ", wantOK: true, tunnels: [3]int32{0, 0, 1}},
		{name: "route-to-spaced-static-trimmed", static: " nat ", target: "nat", refused: true},
		{name: "Direct", proxyTag: "Direct", refused: true},
		{name: "HOP", proxyTag: "HOP", refused: true},
		{name: "spaced-hop", proxyTag: " hop ", refused: true},
		// A proxy_tag may name a local outbound, as on 579d7e1.
		{name: "chain-through-static", proxyTag: "nat", wantOK: true, tunnels: [3]int32{1, 0, 1}},
		{name: "chain-through-static-case", proxyTag: "NAT", refused: true},
		{name: "route-target-case", target: "US-Proxy", refused: true},
		{name: "route-target-spaced", target: " us-proxy ", refused: true},
		// Native settings pass through: an empty detour is no detour on
		// either kernel. Xray ignores a detour; sing-box gets it as written,
		// and a detour to the empty direct fails at the first dial.
		{name: "settings-detour-empty", detour: "", wantOK: true, tunnels: [3]int32{1, 0, 0}},
		{name: "settings-detour-direct", detour: "direct", only: "xray", wantOK: true, tunnels: [3]int32{1, 0, 0}},
		{name: "settings-detour-direct", detour: "direct", only: "singbox"},
		// On Xray a local Block removes the built-in block, and a
		// reference to block still blocks: Xray closes a connection sent
		// to a tag that does not exist. Such configs ran on 579d7e1.
		// (sing-box refuses to start without the block its own rules name.)
		{name: "removed-block-route-target", only: "xray", static: "Block", target: "block"},
		{name: "removed-block-proxy-tag", only: "xray", static: "Block", proxyTag: "block"},
	}
	const uuid = "11111111-1111-4111-8111-111111111111"
	users := []model.UserSpec{{ID: 1, UUID: uuid}}
	for _, k := range kernels {
		for _, tc := range cases {
			if tc.only != "" && tc.only != k.name {
				continue
			}
			t.Run(k.name+"/"+tc.name, func(t *testing.T) {
				echoPort := startEcho(t)
				proxies := [3]*connectProxy{startConnectProxy(t), startConnectProxy(t), startConnectProxy(t)}
				port := freeTCPPort(t)
				target := tc.target
				if target == "" {
					target = "us-proxy"
				}
				staticTag := tc.static
				if staticTag == "" {
					staticTag = "nat"
				}
				usSettings := k.http(proxies[0].port)
				if tc.detour != nil {
					usSettings["detour"] = tc.detour
				}
				spec := &model.NodeSpec{Protocol: "socks", ListenIP: "127.0.0.1", ServerPort: port,
					CustomOutbounds: []model.OutboundConfig{
						{Tag: "us-proxy", Protocol: "http", ProxyTag: tc.proxyTag, Settings: usSettings},
						{Tag: "hop", Protocol: "http", Settings: k.http(proxies[1].port)},
					},
					CustomRouteRules: []model.CustomRouteRule{{Name: "to-target",
						Match:  model.RouteMatch{IPCIDRs: []string{"127.0.0.1/32"}, Ports: []string{strconv.Itoa(echoPort)}},
						Action: model.RouteAction{Type: "route", Target: target}}},
				}
				kcfg := config.KernelConfig{Type: k.name, ConfigDir: t.TempDir(), LogLevel: "error", CustomConfigData: map[string]any{},
					CustomOutbound: []map[string]any{k.static(staticTag, proxies[2].port)}}
				if tc.override {
					kcfg.CustomOutbound = append(kcfg.CustomOutbound, k.direct)
				}
				err := model.ValidateNodeSpec(spec, kcfg)
				if tc.refused {
					if err == nil || !strings.Contains(err.Error(), "references unknown outbound") {
						t.Fatalf("validation error = %v, want the reference refused", err)
					}
					return
				}
				if err != nil {
					t.Fatal("node validation refused the config:", err)
				}
				server := k.start(kcfg)
				t.Cleanup(server.Stop)
				if err := server.Start(spec, users, kernel.TLSCert{}); err != nil {
					t.Fatal("kernel did not start:", err)
				}

				echoErr := func() error {
					conn, err := dialSOCKS(port, uuid, fmt.Sprintf("127.0.0.1:%d", echoPort))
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
				got := [3]int32{proxies[0].connects.Load(), proxies[1].connects.Load(), proxies[2].connects.Load()}
				if tc.wantOK {
					if echoErr != nil {
						t.Fatalf("first connection failed: %v", echoErr)
					}
					if got != tc.tunnels {
						t.Fatalf("tunnels through us-proxy, hop, nat = %v, want %v", got, tc.tunnels)
					}
					return
				}
				if echoErr == nil || got[0] != 0 {
					t.Fatalf("reached the target (err %v, tunnels %v); want every connection refused", echoErr, got)
				}
				if isTimeout(echoErr) {
					t.Fatalf("connection timed out (%v); want it refused or closed", echoErr)
				}
			})
		}
	}
}
