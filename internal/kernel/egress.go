package kernel

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	// egressCacheTTL caches the local routing table probe so high-QPS dialing
	// does not issue two UDP connect(2) syscalls per connection while still
	// adapting to host route changes within 30 seconds.
	egressCacheTTL = 30 * time.Second

	// Public routable anycast endpoints used only with UDP connect(2) to query
	// the kernel routing table without sending any network packets. Using
	// routable public prefixes avoids false negatives on hosts that null-route
	// RFC 5737 / RFC 3849 documentation ranges.
	ipv4RouteProbeAddr = "1.1.1.1:53"
	ipv6RouteProbeAddr = "[2606:4700:4700::1111]:53"
)

// EgressProfile describes the host's outbound address-family routing.
type EgressProfile struct {
	HasIPv4 bool
	HasIPv6 bool
}

// PreferIPv6 reports whether the host has only IPv6 egress routing.
// Dual-stack hosts (which may have degraded or blackholed IPv6) keep IPv4
// preferred while still falling back to IPv6 when IPv4 fails or stalls.
func (p EgressProfile) PreferIPv6() bool {
	return !p.HasIPv4 && p.HasIPv6
}

// DetectEgress inspects the local routing table without transmitting packets.
// Tests may replace this variable to simulate different host topologies.
var DetectEgress = detectEgressCached

var (
	egressCacheMu     sync.Mutex
	egressCacheVal    EgressProfile
	egressCacheExpiry time.Time
	// egressCacheStored is set once a probe has stored egressCacheVal.
	egressCacheStored bool
	// egressProbing is set while the probe that stores runs. Only that probe
	// stores, so stored results follow the order the routes were sampled.
	egressProbing bool
)

func detectEgressCached() EgressProfile {
	now := time.Now()
	egressCacheMu.Lock()
	if now.Before(egressCacheExpiry) {
		p := egressCacheVal
		egressCacheMu.Unlock()
		return p
	}
	// Callers that miss while a probe runs do not wait: DetectEgress has no
	// deadline, and a dial must not wait past its own. They take the cached
	// value, or before any probe has stored one, probe without storing.
	if egressProbing {
		p, stored := egressCacheVal, egressCacheStored
		egressCacheMu.Unlock()
		if stored {
			return p
		}
		return probeEgress()
	}
	egressProbing = true
	egressCacheMu.Unlock()

	defer func() {
		egressCacheMu.Lock()
		egressProbing = false
		egressCacheMu.Unlock()
	}()
	p := probeEgress()

	egressCacheMu.Lock()
	egressCacheVal = p
	egressCacheStored = true
	egressCacheExpiry = time.Now().Add(egressCacheTTL)
	egressCacheMu.Unlock()
	return p
}

// DetectEgressContext is the cached detection, bounded by ctx. A probe has no
// deadline of its own, and a dial must not wait past its own. A probe still
// running when ctx ends finishes in the background and stores its result.
func DetectEgressContext(ctx context.Context) (EgressProfile, error) {
	egressCacheMu.Lock()
	p, fresh := egressCacheVal, time.Now().Before(egressCacheExpiry)
	egressCacheMu.Unlock()
	if fresh {
		return p, nil
	}
	done := make(chan EgressProfile, 1)
	go func() { done <- detectEgressCached() }()
	select {
	case p := <-done:
		return p, nil
	case <-ctx.Done():
		return EgressProfile{}, ctx.Err()
	}
}

// probeEgress queries the routing table. Tests replace it to control timing.
var probeEgress = func() EgressProfile {
	return EgressProfile{
		HasIPv4: hasUDPRoute("udp4", ipv4RouteProbeAddr),
		HasIPv6: hasUDPRoute("udp6", ipv6RouteProbeAddr),
	}
}

// hasUDPRoute uses connect(2) on a UDP socket to query the kernel's routing
// table (including policy routing) without emitting any network packets.
func hasUDPRoute(network, address string) bool {
	conn, err := net.Dial(network, address)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// PartitionDialIPs deduplicates, unmaps 4-in-6 addresses (preserving IPv6
// link-local zones), and partitions addrs into primary and fallback address
// families for two-lane Happy Eyeballs dialing. If the preferred family has no
// addresses, the remaining family is promoted to primaries.
func PartitionDialIPs(addrs []netip.Addr, preferIPv6 bool) (primaries, fallbacks []netip.Addr) {
	if len(addrs) == 0 {
		return nil, nil
	}
	seen := make(map[netip.Addr]struct{}, len(addrs))
	v4 := make([]netip.Addr, 0, len(addrs))
	v6 := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		addr = addr.Unmap()
		if !addr.IsValid() {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		if addr.Is4() {
			v4 = append(v4, addr)
		} else {
			v6 = append(v6, addr)
		}
	}
	if preferIPv6 {
		primaries, fallbacks = v6, v4
	} else {
		primaries, fallbacks = v4, v6
	}
	if len(primaries) == 0 {
		return fallbacks, nil
	}
	return primaries, fallbacks
}

// systemResolver is configured like net.DefaultResolver but merges only the
// dialer's own lookups. A resolver merges concurrent lookups of one name, and
// net.Dialer keys them by "tcp", so it never joins a net.LookupIP that Xray's
// local DNS started. Joining one would return an answer begun before an
// /etc/hosts change.
var systemResolver = &net.Resolver{}

// LookupSystemIPs resolves host with the system resolver, preserving
// /etc/hosts priority, search domains, DNS TTL semantics, context cancellation,
// and IPv6 link-local zone identifiers.
func LookupSystemIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr.Unmap()}, nil
	}
	ipAddrs, err := systemResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	addrs := make([]netip.Addr, 0, len(ipAddrs))
	for _, item := range ipAddrs {
		if addr, ok := netip.AddrFromSlice(item.IP); ok {
			addr = addr.Unmap()
			if item.Zone != "" && addr.Is6() {
				addr = addr.WithZone(item.Zone)
			}
			addrs = append(addrs, addr)
		}
	}
	return addrs, nil
}
