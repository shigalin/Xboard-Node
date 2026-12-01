package limiter

import (
	"encoding/binary"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"
)

func TestReadTCPPeersListsOnlyTheClientsOfThePort(t *testing.T) {
	for _, address := range []string{"127.0.0.1:0", "[::]:0"} {
		listen := func() (net.Listener, net.Conn) {
			listener, err := net.Listen("tcp", address)
			if err != nil {
				t.Skip(err)
			}
			t.Cleanup(func() { listener.Close() })
			go func() {
				for {
					conn, err := listener.Accept()
					if err != nil {
						return
					}
					t.Cleanup(func() { conn.Close() })
					conn.Write([]byte("x"))
					time.AfterFunc(400*time.Millisecond, func() { conn.Write([]byte("x")) })
				}
			}()
			client, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", portOf(listener.Addr())))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { client.Close() })
			client.Read(make([]byte, 1))
			return listener, client
		}
		listener, client := listen()
		second, other := listen()
		time.Sleep(500 * time.Millisecond)

		port := uint16(netip.MustParseAddrPort(listener.Addr().String()).Port())
		peers, err := ReadTCPPeers(port)
		if err != nil {
			t.Fatal(err)
		}
		// Accepted sockets on [::] hold the IPv4 client as a mapped address.
		source := TCPSource{Port: port, Client: netip.MustParseAddrPort(client.LocalAddr().String())}
		peer, ok := peers[source]
		if len(peers) != 1 || !ok {
			t.Fatalf("%s: peers = %v, want only %v (not %v)", address, peers, source, other.LocalAddr())
		}
		// It acknowledged data 100ms ago and never sent any itself.
		if peer.Silent < 50*time.Millisecond || peer.Silent > 350*time.Millisecond || peer.Unanswered != 0 {
			t.Fatalf("%s: peer = %+v, want about 100ms since its last acknowledgement", address, peer)
		}
		otherSource := TCPSource{Port: netip.MustParseAddrPort(second.Addr().String()).Port(), Client: netip.MustParseAddrPort(other.LocalAddr().String())}
		both, err := ReadTCPPeers(port, otherSource.Port)
		if _, ok := both[otherSource]; err != nil || len(both) != 2 || !ok {
			t.Fatalf("%s: peers of both ports = %v, %v", address, both, err)
		}
		client.Close()
		time.Sleep(100 * time.Millisecond)
		if peers, err = ReadTCPPeers(port); err != nil || len(peers) != 0 {
			t.Fatalf("%s: peers = %v, %v after the client closed", address, peers, err)
		}
	}
}

// Both connections have the same client end, so a session cannot be told to
// belong to one of them.
func TestReadTCPPeersMarksConnectionsToSeveralAddressesOfTheNode(t *testing.T) {
	listener, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
		}
	}()
	port := netip.MustParseAddrPort(listener.Addr().String()).Port()
	var client *net.TCPAddr
	for i, address := range []string{"127.0.0.2", "127.0.0.3", "127.0.0.4"} {
		dialer := net.Dialer{Control: func(_, _ string, conn syscall.RawConn) error {
			return conn.Control(func(fd uintptr) { syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1) })
		}}
		if client != nil {
			dialer.LocalAddr = client
		} else {
			dialer.LocalAddr = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}
		}
		conn, err := dialer.Dial("tcp4", net.JoinHostPort(address, portOf(listener.Addr())))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		client = conn.LocalAddr().(*net.TCPAddr)
		peers, err := ReadTCPPeers(port, port) // listing one twice is not two connections
		source := TCPSource{Port: port, Client: netip.MustParseAddrPort(client.String())}
		if peer, ok := peers[source]; err != nil || !ok || len(peers) != 1 || peer.Ambiguous != (i > 0) {
			t.Fatalf("%d connections: peers = %v, %v", i+1, peers, err)
		}
	}
}

func TestReadTCPPeersIgnoresUnsupportedAddressFamily(t *testing.T) {
	for _, unsupported := range []error{syscall.ENOENT, syscall.EAFNOSUPPORT, syscall.EPROTONOSUPPORT} {
		var queried []byte
		err := readTCPPeersForPorts([]uint16{443}, func(_ uint32, family byte, _ uint16) error {
			queried = append(queried, family)
			if family == syscall.AF_INET6 {
				return unsupported
			}
			return nil
		})
		if err != nil {
			t.Fatalf("unsupported AF_INET6 (%v) failed IPv4 read: %v", unsupported, err)
		}
		if len(queried) != 2 {
			t.Fatalf("queried %d families, want 2", len(queried))
		}
	}
	if err := readTCPPeersForPorts([]uint16{443}, func(_ uint32, _ byte, _ uint16) error {
		return syscall.ENOENT
	}); err != syscall.ENOENT {
		t.Fatalf("all families unsupported: got %v, want ENOENT", err)
	}
	if err := readTCPPeersForPorts([]uint16{443}, func(_ uint32, family byte, _ uint16) error {
		if family == syscall.AF_INET6 {
			return syscall.EACCES
		}
		return nil
	}); err != syscall.EACCES {
		t.Fatalf("real AF_INET6 error: got %v, want EACCES", err)
	}
}

// The kernel can return this status in NLMSG_DONE for a dump, even when it
// sent no NLMSG_ERROR. Only an actual success can stand for an empty table.
func TestTCPDumpCompletionStatus(t *testing.T) {
	for _, code := range []int32{0, -int32(syscall.ENOENT), -int32(syscall.EACCES)} {
		data := binary.NativeEndian.AppendUint32(nil, uint32(code))
		var want error
		if code < 0 {
			want = syscall.Errno(-code)
		}
		if got := tcpDumpStatus(data); got != want {
			t.Fatalf("DONE(%d): got %v, want %v", code, got, want)
		}
	}
	if tcpDumpStatus(nil) != nil || tcpDumpStatus([]byte{1}) == nil || tcpDumpStatus(binary.NativeEndian.AppendUint32(nil, 1)) == nil {
		t.Fatal("invalid or empty completion status misclassified")
	}
}

func portOf(addr net.Addr) string {
	_, port, _ := net.SplitHostPort(addr.String())
	return port
}
