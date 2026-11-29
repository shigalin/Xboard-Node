//go:build !linux

package limiter

// ReadTCPPeers is only implemented on Linux, where nodes run.
func ReadTCPPeers(...uint16) (TCPPeers, error) { return nil, nil }
