package controlplane

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/cedar2025/xboard-node/internal/config"
	panelapi "github.com/cedar2025/xboard-node/internal/panel"
)

func TestPanelControlPlaneInitialRejectsInvalidCustomOutbounds(t *testing.T) {
	server := newPanelTestServer(`{"protocol":"shadowsocks","server_port":8388,"custom_outbounds":[{"tag":"proxy","protocol":"socks","proxy_tag":"missing","settings":{"server":"2.2.2.2","server_port":1080}}]}`)
	defer server.Close()

	cp := NewPanelControlPlane(config.PanelConfig{URL: server.URL, Token: "token", NodeID: 1}, config.WSConfig{}, config.KernelConfig{Type: "singbox"})
	_, err := cp.Initial(context.Background(), nil)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), `initial config normalize: validate custom outbounds: custom_outbounds[0].proxy_tag references unknown outbound "missing"`) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestPanelControlPlanePollRejectsInvalidCustomOutbounds(t *testing.T) {
	server := newPanelTestServer(`{"protocol":"shadowsocks","server_port":8388,"custom_outbounds":[{"tag":"proxy","protocol":"socks","proxy_tag":"missing","settings":{"server":"2.2.2.2","server_port":1080}}]}`)
	defer server.Close()

	cp := NewPanelControlPlane(config.PanelConfig{URL: server.URL, Token: "token", NodeID: 1}, config.WSConfig{}, config.KernelConfig{Type: "singbox"})
	snapshot, err := cp.Poll(context.Background())
	if err != nil {
		t.Fatalf("poll with an invalid config must still deliver users: %v", err)
	}
	if snapshot.Config != nil {
		t.Fatal("invalid config was returned as applicable")
	}
	if snapshot.CurrentConfig == nil || snapshot.CurrentConfig.ServerPort != 8388 {
		t.Fatalf("invalid config was not reported as the panel's current config: %#v", snapshot.CurrentConfig)
	}
	if snapshot.CurrentConfigErr == nil || !strings.Contains(snapshot.CurrentConfigErr.Error(), `validate custom outbounds: custom_outbounds[0].proxy_tag references unknown outbound "missing"`) {
		t.Fatalf("unexpected error: %v", snapshot.CurrentConfigErr)
	}
	if len(snapshot.Users) == 0 {
		t.Fatal("users from the same poll were dropped")
	}
}

func TestTranslateWSEventRejectsInvalidCustomOutbounds(t *testing.T) {
	translated, err := TranslateWSEvent(panelapi.WSEvent{
		Type: panelapi.WSEventSyncConfig,
		Config: &panelapi.NodeConfig{
			Protocol:   "shadowsocks",
			ServerPort: 8388,
			CustomOutbounds: []panelapi.OutboundConfig{
				{Tag: "proxy", Protocol: "socks", ProxyTag: "missing", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}},
			},
		},
	}, config.KernelConfig{Type: "singbox"})
	if err != nil {
		t.Fatalf("an invalid config event must still reach the service: %v", err)
	}
	if translated.Config != nil {
		t.Fatal("invalid config was translated as applicable")
	}
	if translated.ConfigErr == nil || !strings.Contains(translated.ConfigErr.Error(), `translate node config: validate custom outbounds: custom_outbounds[0].proxy_tag references unknown outbound "missing"`) {
		t.Fatalf("unexpected error: %v", translated.ConfigErr)
	}
}

func newPanelTestServer(configBody string) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v2/server/handshake", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"websocket":{"enabled":false},"settings":{"push_interval":60,"pull_interval":60}}`))
	})
	mux.HandleFunc("/api/v1/server/UniProxy/config", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(configBody))
	})
	mux.HandleFunc("/api/v1/server/UniProxy/user", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"users":[{"id":1,"uuid":"11111111-1111-1111-1111-111111111111"}]}`))
	})
	return httptest.NewServer(mux)
}

func TestTranslateWSEventRejectsUnsupportedProtocolForKernel(t *testing.T) {
	translated, err := TranslateWSEvent(panelapi.WSEvent{
		Type: panelapi.WSEventSyncConfig,
		Config: &panelapi.NodeConfig{
			Protocol:   "shadowsocks",
			ServerPort: 8388,
			CustomOutbounds: []panelapi.OutboundConfig{
				{Tag: "hy2", Protocol: "hysteria2", Settings: map[string]any{"server": "2.2.2.2", "server_port": 8443}},
			},
		},
	}, config.KernelConfig{Type: "xray"})
	if err != nil || translated.Config != nil {
		t.Fatalf("expected an event carrying ConfigErr, got config=%v err=%v", translated.Config, err)
	}
	if translated.ConfigErr == nil || !strings.Contains(translated.ConfigErr.Error(), `translate node config: validate custom outbounds: custom_outbounds[0].protocol "hysteria2" is not supported by kernel "xray"`) {
		t.Fatalf("unexpected error: %v", translated.ConfigErr)
	}
}

// The two clients deliberately overlap. A pong proves the old reader processed
// the preceding snapshot, even when the mailbox correctly ignored it.
func TestPushReplacementIgnoresOldClient(t *testing.T) {
	sockets := make(chan *websocket.Conn, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var up websocket.Upgrader
		if c, err := up.Upgrade(w, r, nil); err == nil {
			sockets <- c
		}
	}))
	defer server.Close()
	p := NewPanelControlPlane(config.PanelConfig{NodeID: 1}, config.WSConfig{}, config.KernelConfig{})
	p.mailbox.MarkReady()
	start := func() (*websocket.Conn, func()) {
		client := p.newPushClient(nil, "ws"+strings.TrimPrefix(server.URL, "http"))
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { client.Run(ctx); close(done) }()
		t.Cleanup(cancel)
		select {
		case c := <-sockets:
			t.Cleanup(func() { c.Close() })
			return c, func() {
				cancel()
				c.Close()
				select {
				case <-done:
				case <-time.After(2 * time.Second):
					t.Fatal("waiting for old client to exit")
				}
			}
		case <-time.After(2 * time.Second):
			t.Fatal("waiting for WS upgrade")
			return nil, nil
		}
	}
	snapshot := func(c *websocket.Conn, id int) {
		t.Helper()
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if err := c.WriteJSON(map[string]any{"event": "sync.users", "data": map[string]any{"users": []panelapi.User{{ID: id}}}}); err != nil {
			t.Fatal(err)
		}
		if err := c.WriteJSON(map[string]string{"event": "ping"}); err != nil {
			t.Fatal(err)
		}
		var reply struct{ Event string }
		if err := c.ReadJSON(&reply); err != nil || reply.Event != "pong" {
			t.Fatalf("waiting for pong: %v", err)
		}
	}
	old, stopOld := start()
	current, _ := start()
	snapshot(current, 2)
	snapshot(old, 1)
	stopOld()
	b := p.mailbox.DrainIfReady(nil)
	if !b.Connected || b.Disconnected || len(b.Users) != 1 || b.Users[0].ID != 2 {
		t.Fatalf("obsolete client changed mailbox: connected=%t disconnect=%t kept current user=%t", b.Connected, b.Disconnected, len(b.Users) == 1 && b.Users[0].ID == 2)
	}
}
