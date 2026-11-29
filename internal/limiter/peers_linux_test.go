package limiter

import (
	"net"
	"net/netip"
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
		_, other := listen()
		time.Sleep(500 * time.Millisecond)

		port := int(netip.MustParseAddrPort(listener.Addr().String()).Port())
		peers, err := ReadTCPPeers(port)
		if err != nil {
			t.Fatal(err)
		}
		// Accepted sockets on [::] hold the IPv4 client as a mapped address.
		source := netip.MustParseAddrPort(client.LocalAddr().String())
		peer, ok := peers[source]
		if len(peers) != 1 || !ok {
			t.Fatalf("%s: peers = %v, want only %v (not %v)", address, peers, source, other.LocalAddr())
		}
		// It acknowledged data 100ms ago and never sent any itself.
		if peer.Silent < 50*time.Millisecond || peer.Silent > 350*time.Millisecond || peer.Unanswered != 0 {
			t.Fatalf("%s: peer = %+v, want about 100ms since its last acknowledgement", address, peer)
		}
		client.Close()
		time.Sleep(100 * time.Millisecond)
		if peers, err = ReadTCPPeers(port); err != nil || len(peers) != 0 {
			t.Fatalf("%s: peers = %v, %v after the client closed", address, peers, err)
		}
	}
	for _, port := range []int{0, -1, 65536} {
		if _, err := ReadTCPPeers(port); err == nil {
			t.Fatalf("port %d was accepted", port)
		}
	}
}

func portOf(addr net.Addr) string {
	_, port, _ := net.SplitHostPort(addr.String())
	return port
}
