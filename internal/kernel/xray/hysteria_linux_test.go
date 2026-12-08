package xray

import (
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/cedar2025/xboard-node/internal/cert"
	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/model"
)

// quic-go cannot size the socket behind a UDP mask, so the listener's own
// socket options are the only thing that enlarges its buffers.
func TestHysteriaMaskedListenerBufferSizes(t *testing.T) {
	sysctl := func(name string) int {
		data, err := os.ReadFile("/proc/sys/net/core/" + name)
		if err != nil {
			t.Skip(err)
		}
		value, err := strconv.Atoi(strings.TrimSpace(string(data)))
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	// Linux caps SO_RCVBUF/SO_SNDBUF at the sysctl and reports twice the value.
	wantRcv := 2 * min(16<<20, sysctl("rmem_max"))
	wantSnd := 2 * min(16<<20, sysctl("wmem_max"))
	if wantRcv == sysctl("rmem_default") && wantSnd == sysctl("wmem_default") {
		t.Skip("the system defaults equal the expected sizes")
	}

	manager := cert.NewManager(config.CertConfig{CertMode: "self", CertDir: t.TempDir()})
	if err := manager.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer manager.Stop()
	for _, obfs := range []string{"salamander", "gecko"} {
		t.Run(obfs, func(t *testing.T) {
			listener, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := listener.LocalAddr().(*net.UDPAddr).Port
			listener.Close()
			cfg := config.KernelConfig{Type: "xray", LogLevel: "error", ConfigDir: t.TempDir()}
			node := &model.NodeSpec{Protocol: "hysteria", Version: 2, ListenIP: "127.0.0.1", ServerPort: port, Obfs: obfs, ObfsPassword: "test-password"}
			server := New(cfg)
			defer server.Stop()
			if err := server.Start(node, testUsers, manager.TLSCert()); err != nil {
				t.Fatal(err)
			}

			fd := udpSocketOnPort(t, port)
			rcv, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF)
			if err != nil {
				t.Fatal(err)
			}
			snd, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF)
			if err != nil {
				t.Fatal(err)
			}
			if rcv != wantRcv || snd != wantSnd {
				t.Fatalf("SO_RCVBUF=%d SO_SNDBUF=%d, want %d and %d", rcv, snd, wantRcv, wantSnd)
			}
		})
	}
}

// udpSocketOnPort finds the descriptor of this process's UDP socket bound to
// 127.0.0.1:port.
func udpSocketOnPort(t *testing.T, port int) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skip(err)
	}
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		if kind, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE); err != nil || kind != syscall.SOCK_DGRAM {
			continue
		}
		if addr, err := syscall.Getsockname(fd); err == nil {
			if inet4, ok := addr.(*syscall.SockaddrInet4); ok && inet4.Port == port {
				return fd
			}
		}
	}
	t.Fatalf("no UDP socket bound to port %d", port)
	return -1
}
