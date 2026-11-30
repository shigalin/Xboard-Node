package limiter

import (
	"net/netip"
	"time"
)

// Nodes probe an idle client this often, so a client that has not acknowledged
// anything for PeerStale is away. A phone asleep or an app in the background
// still acknowledges: its system does, not the app. An away client may only
// have lost its network for a while. Its connections stay open for PeerGone
// but no longer take one of the account's places.
const (
	TCPKeepAliveIdle     = 30 * time.Second
	TCPKeepAliveInterval = 10 * time.Second
	PeerStale            = 45 * time.Second
	PeerGone             = 5 * time.Minute
)

// TCPSource identifies a TCP connection by the node's port and the client end.
// The zero value is a session that does not run over a known one.
type TCPSource struct {
	Port         uint16
	Client       netip.AddrPort
	ProxyHeaders bool // listener metadata, not part of the socket's identity
}

// TCPPeers holds what the kernel knows about the clients of established TCP
// connections. A client behind a relay that sends PROXY headers, a CDN, or a
// UDP protocol has no connection here under its own address, so nothing is
// known about it.
type TCPPeers map[TCPSource]TCPPeer

func (p TCPPeers) peer(source TCPSource) (TCPPeer, bool) {
	source.ProxyHeaders = false
	peer, ok := p[source]
	return peer, ok
}

type TCPPeer struct {
	Silent     time.Duration // since the client last acknowledged anything
	Unanswered int           // data retransmissions and keepalive probes in a row
	// A client can connect to several addresses of the node from the same port.
	// Nothing is known then: a session can belong to either connection.
	Ambiguous bool
	local     netip.Addr
}

func (p TCPPeer) connected() bool { return !p.Ambiguous && p.Silent <= PeerStale }

// away requires failed attempts as well: a connection that nothing was sent
// on, not even a probe, has been silent for no reason to worry.
func (p TCPPeer) away() bool { return !p.Ambiguous && p.Silent > PeerStale && p.Unanswered >= 2 }

func (p TCPPeer) gone() bool { return p.away() && p.Silent > PeerGone }
