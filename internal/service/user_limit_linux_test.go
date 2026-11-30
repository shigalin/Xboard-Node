package service

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/model"
	"golang.org/x/net/proxy"
)

// Use real listeners and distinct IPv4 sources in Linux, where the entire
// loopback range can be bound without configuring interface aliases.
func TestUserDeltaAppliesDeviceLimitToLiveAdmission(t *testing.T) {
	target, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			conn, err := target.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()

	const uuid = "11111111-1111-4111-8111-111111111111"
	secondUser := model.UserSpec{ID: 2, UUID: "22222222-2222-4222-8222-222222222222", DeviceLimit: 1}
	for _, kernelType := range []string{"singbox", "xray"} {
		for _, test := range []struct {
			name       string
			from, to   int
			addSecond  bool // in the same delta
			thenSecond bool // in a delta of its own afterwards
		}{
			{"raise", 1, 2, false, false},
			{"unlimited", 1, 0, false, false},
			{"lower", 2, 1, false, false},
			{"raise with new user", 1, 2, true, false},
			{"raise then new user", 1, 2, false, true},
			{"lower then new user", 2, 1, false, true},
		} {
			t.Run(kernelType+"/"+test.name, func(t *testing.T) {
				// The kernel listens on all addresses, and earlier connections
				// can hold a port on 127.0.0.2 that is free on 127.0.0.1.
				reserved, err := net.Listen("tcp", ":0")
				if err != nil {
					t.Fatal(err)
				}
				port := reserved.Addr().(*net.TCPAddr).Port
				inbound := fmt.Sprintf("127.0.0.1:%d", port)
				reserved.Close()

				dir := t.TempDir()
				cfg := &config.Config{Kernel: config.KernelConfig{Type: kernelType, ConfigDir: dir, LogLevel: "error"}}
				if kernelType == "singbox" {
					cfg.Kernel.CustomRoute = []map[string]any{{"ip_cidr": []string{"127.0.0.1/32"}, "outbound": "direct"}}
				} else {
					cfg.Kernel.CustomConfig = filepath.Join(dir, "echo.json")
					body := fmt.Sprintf(`{"outbounds":[{"protocol":"freedom","tag":"test-echo","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1/32"],"port":"%d"}]}}],"routing":{"rules":[{"type":"field","ip":["127.0.0.1/32"],"port":"%d","outboundTag":"test-echo"}]}}`, target.Addr().(*net.TCPAddr).Port, target.Addr().(*net.TCPAddr).Port)
					if err := os.WriteFile(cfg.Kernel.CustomConfig, []byte(body), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				s := NewWithControlPlane(cfg, &kernelTestControlPlane{})
				s.kernel.SetDeviceLimitFunc(s.limiter.GetDeviceLimitByUUID)
				s.devices.SetDeviceLimiter(s.limiter)
				t.Cleanup(s.kernel.Stop)
				users := []model.UserSpec{{ID: 1, UUID: uuid, DeviceLimit: test.from}}
				s.updateUserState(users)
				s.lastConfig = &model.NodeSpec{Protocol: "socks", ListenIP: "127.0.0.1", ServerPort: port}
				if !s.startKernel(s.lastConfig, users) {
					t.Fatal("start kernel")
				}

				dial := func(ip, credential string) net.Conn {
					t.Helper()
					dialer, err := proxy.SOCKS5("tcp4", inbound, &proxy.Auth{User: credential, Password: credential}, &net.Dialer{
						LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}, Timeout: 2 * time.Second,
					})
					if err != nil {
						t.Fatal(err)
					}
					conn, err := dialer.Dial("tcp", target.Addr().String())
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { conn.Close() })
					return conn
				}
				echo := func(conn net.Conn) {
					t.Helper()
					conn.SetDeadline(time.Now().Add(2 * time.Second))
					if _, err := conn.Write([]byte("x")); err != nil {
						t.Fatalf("write echo: %v", err)
					}
					var result [1]byte
					if _, err := io.ReadFull(conn, result[:]); err != nil || result[0] != 'x' {
						t.Fatalf("read echo: %q, %v", result, err)
					}
				}

				first := dial("127.0.0.2", uuid)
				echo(first)
				delta := []model.UserSpec{{ID: 1, UUID: uuid, DeviceLimit: test.to}}
				if test.addSecond {
					delta = append(delta, secondUser)
				}
				event := controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "add", DeltaUsers: delta}
				s.handleWSEvent(t.Context(), event)
				s.handleWSEvent(t.Context(), event) // duplicate delivery is harmless
				s.handleWSEvent(t.Context(), controlplane.Event{Type: controlplane.EventSyncUsers, Users: delta})
				if test.thenSecond {
					// The kernel adds to the users it keeps, which must have the new limit.
					s.handleWSEvent(t.Context(), controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "add", DeltaUsers: []model.UserSpec{secondUser}})
				}
				echo(first)
				second := dial("127.0.0.3", uuid)
				echo(second)

				ips, _ := s.devices.Snapshot()
				if got := ips[1]; !got["127.0.0.3"] || got["127.0.0.2"] != (test.to != 1) {
					t.Fatalf("after limit %d to %d, active IPs: %v", test.from, test.to, got)
				}
				if test.to != 1 {
					echo(first)
				}
				if test.addSecond || test.thenSecond {
					echo(dial("127.0.0.3", secondUser.UUID))
				}
			})
		}
	}
}
