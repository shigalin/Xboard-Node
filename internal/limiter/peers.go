package limiter

import (
	"net/netip"
	"time"
)

// Nodes probe an idle client this often, so a client that has not acknowledged
// anything for PeerStale is gone. A phone asleep or an app in the background
// still acknowledges: its system does, not the app.
const (
	TCPKeepAliveIdle     = 30 * time.Second
	TCPKeepAliveInterval = 10 * time.Second
	PeerStale            = 45 * time.Second
)

// TCPPeers maps the client end of each TCP connection established on a local
// port to what the kernel knows about the client. A client behind a relay that
// sends PROXY headers, a CDN, or a UDP protocol has no connection here under
// its own address, so nothing is known about it.
type TCPPeers map[netip.AddrPort]TCPPeer

type TCPPeer struct {
	Silent     time.Duration // since the client last acknowledged anything
	Unanswered int           // data retransmissions and keepalive probes in a row
}

func (p TCPPeer) connected() bool { return p.Silent <= PeerStale }

// gone requires failed attempts as well: a connection that nothing was sent
// on, not even a probe, has been silent for no reason to worry.
func (p TCPPeer) gone() bool { return p.Silent > PeerStale && p.Unanswered >= 2 }
