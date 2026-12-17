package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	stdnet "net"
	"strings"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	xrayProxy "github.com/xtls/xray-core/proxy"
)

// injectedAddFailure passes every call to the running core except adding
// the account equal to fail.
type injectedAddFailure struct {
	xrayProxy.UserManager
	fail *protocol.MemoryUser
}

func (m *injectedAddFailure) AddUser(ctx context.Context, user *protocol.MemoryUser) error {
	if user.Account.Equals(m.fail.Account) {
		return errors.New("injected authenticator failure")
	}
	return m.UserManager.AddUser(ctx, user)
}

// Xray cancels an account's context on removal, and legacy Shadowsocks keeps
// a cancelled context when the same account object is added back. A failed
// update must still leave the restored user able to open new TCP and UDP
// sessions, with the cipher the node started with whichever spelling of it
// the panel sent.
func TestFailedUpdateRestoresUsableShadowsocksAccount(t *testing.T) {
	for _, cipher := range []string{"aes-128-gcm", "aead_aes_128_gcm"} {
		t.Run(cipher, func(t *testing.T) { testFailedUpdateRestoresShadowsocks(t, cipher) })
	}
}

func testFailedUpdateRestoresShadowsocks(t *testing.T, cipher string) {
	echoTCP := testTCPListener(t)
	go func() {
		for {
			conn, err := echoTCP.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	echoUDP, err := stdnet.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echoUDP.Close() })
	go func() {
		packet := make([]byte, 2048)
		for {
			n, from, err := echoUDP.ReadFrom(packet)
			if err != nil {
				return
			}
			echoUDP.WriteTo(packet[:n], from)
		}
	}()
	tcpPort := echoTCP.Addr().(*stdnet.TCPAddr).Port
	udpPort := echoUDP.LocalAddr().(*stdnet.UDPAddr).Port

	listener := testTCPListener(t)
	port := listener.Addr().(*stdnet.TCPAddr).Port
	listener.Close()
	kcfg := config.KernelConfig{Type: "xray", LogLevel: "error",
		CustomRoute: []map[string]any{{"type": "field", "ip": []string{"127.0.0.1/32"}, "outboundTag": "direct"}},
		CustomOutbound: []map[string]any{{"tag": "direct", "protocol": "freedom", "settings": M{
			"finalRules": []M{{"action": "allow", "ip": []string{"127.0.0.1/32"},
				"port": fmt.Sprintf("%d,%d", tcpPort, udpPort)}}}}},
	}
	nc := model.NodeSpecFromPanel(&panel.NodeConfig{Protocol: "shadowsocks", Cipher: cipher, ServerPort: port})
	nc.ListenIP = "127.0.0.1"
	old := model.UserSpec{ID: 1, UUID: "11111111-1111-4111-8111-111111111111"}
	replacement := model.UserSpec{ID: 1, UUID: "22222222-2222-4222-8222-222222222222"}
	server := New(kcfg)
	t.Cleanup(server.Stop)
	if err := server.Start(nc, []model.UserSpec{old}, kernel.TLSCert{}); err != nil {
		t.Fatal("could not start Shadowsocks server:", err)
	}

	// echo reports whether a session opened with password reaches the echo
	// servers over TCP and over UDP.
	echo := func(password string) (tcpErr, udpErr error) {
		t.Helper()
		clientJSON, err := json.Marshal(M{"log": M{"loglevel": "none"}, "outbounds": []M{{"protocol": "shadowsocks",
			"settings": M{"address": "127.0.0.1", "port": port, "method": cipher, "password": password}}}})
		if err != nil {
			t.Fatal(err)
		}
		pb, err := serial.LoadJSONConfig(strings.NewReader(string(clientJSON)))
		if err != nil {
			t.Fatal(err)
		}
		xrayCreationMu.Lock()
		client, err := xrayCore.New(pb)
		xrayCreationMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		if err := client.Start(); err != nil {
			t.Fatal(err)
		}
		tcpErr = func() error {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			conn, err := xrayCore.Dial(ctx, client, net.TCPDestination(net.LocalHostIP, net.Port(tcpPort)))
			if err != nil {
				return err
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := io.WriteString(conn, "tcp ping"); err != nil {
				return err
			}
			reply := make([]byte, len("tcp ping"))
			if _, err := io.ReadFull(conn, reply); err != nil {
				return fmt.Errorf("no TCP echo within 3 s: %w", err)
			}
			return nil
		}()
		udpAttempt := func() error {
			// A rejected TCP dial may consume its entire timeout. Give UDP its own
			// budget and cancel the connection since DialUDP ignores read deadlines.
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			conn, err := xrayCore.DialUDP(ctx, client)
			if err != nil {
				return err
			}
			defer conn.Close()
			timer := time.AfterFunc(time.Second, cancel)
			defer timer.Stop()
			target := &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: udpPort}
			reply := make([]byte, 64)
			if _, err := conn.WriteTo([]byte("udp ping"), target); err != nil {
				return err
			}
			n, _, err := conn.ReadFrom(reply)
			if err != nil {
				return err
			}
			if string(reply[:n]) != "udp ping" {
				return errors.New("unexpected UDP echo")
			}
			return nil
		}
		// UDP may drop the first datagram while the session starts.
		for range 3 {
			if udpErr = udpAttempt(); udpErr == nil {
				break
			}
		}
		return tcpErr, udpErr
	}

	if tcpErr, udpErr := echo(old.UUID); tcpErr != nil || udpErr != nil {
		t.Fatalf("user cannot connect before the update: tcp=%v udp=%v", tcpErr, udpErr)
	}
	um, err := server.getUserManager()
	if err != nil {
		t.Fatal(err)
	}
	failed, err := toMemoryUser("shadowsocks", nc, replacement)
	if err != nil {
		t.Fatal(err)
	}
	if err := applyUserChanges(&injectedAddFailure{UserManager: um, fail: failed}, "shadowsocks", nc,
		[]model.UserSpec{replacement}, []model.UserSpec{old}); err == nil {
		t.Fatal("update with an injected failure reported success")
	}
	if tcpErr, udpErr := echo(old.UUID); tcpErr != nil || udpErr != nil {
		t.Fatalf("restored user cannot open new sessions: tcp=%v udp=%v", tcpErr, udpErr)
	}

	// Control: the same check sees a user that is really gone.
	if err := applyUserChanges(um, "shadowsocks", nc, nil, []model.UserSpec{old}); err != nil {
		t.Fatal(err)
	}
	if tcpErr, udpErr := echo(old.UUID); tcpErr == nil || udpErr == nil {
		t.Fatalf("removed user still connects: tcp=%v udp=%v", tcpErr, udpErr)
	}
}
