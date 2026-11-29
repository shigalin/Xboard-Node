//go:build !linux

package limiter

// ReadTCPPeers is only implemented on Linux, where nodes run.
func ReadTCPPeers(int) (TCPPeers, error) { return nil, nil }
