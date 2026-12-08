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

// DetectEgress returns a fresh profile, waiting for the probe if it must. It
// is for building a sing-box config, which keeps the profile until the next
// rebuild. Tests may replace this variable to simulate host topologies.
var DetectEgress = defaultEgress.wait

// EgressForDial returns the profile a dial orders address families by. It
// never waits: a probe has no deadline, and one slow probe must not hold up
// dials. It returns the stored value, stale or not, and before any probe has
// stored one, the zero profile, which tries IPv4 first. The profile only
// orders the families; both are still dialed, and on a host without an IPv4
// route the IPv4 attempts fail at once and the IPv6 lane starts.
func EgressForDial() EgressProfile {
	return defaultEgress.now()
}

var defaultEgress = &egressCache{probe: probeRoutes, ttl: egressCacheTTL}

// egressCache keeps these together:
//   - At most one probe runs. Every caller that misses starts it or shares it,
//     so callers that keep missing do not leave probes behind.
//   - Only that probe stores, so stored results follow the order the routes
//     were sampled.
//   - Dials never wait for the probe (now).
//   - Config builds wait for it (wait), so a sing-box config is never built on
//     a zero or expired profile.
//   - A fresh value is returned under the lock alone.
type egressCache struct {
	probe func() EgressProfile
	ttl   time.Duration

	mu     sync.Mutex
	val    EgressProfile
	expiry time.Time
	// stored is set once a probe has stored val.
	stored bool
	// running is the probe that runs, or nil.
	running *egressProbeRun
}

// egressProbeRun is one probe. Its result is set before done is closed.
type egressProbeRun struct {
	done   chan struct{}
	result EgressProfile
}

// lookup returns the cached value when it can answer now: fresh, or stored
// and staleOK. Otherwise it returns the running probe. An expired value starts
// a probe if none runs, whatever the caller then does.
func (c *egressCache) lookup(staleOK bool) (EgressProfile, bool, *egressProbeRun) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Now().Before(c.expiry) {
		return c.val, true, nil
	}
	run := c.running
	if run == nil {
		run = &egressProbeRun{done: make(chan struct{})}
		c.running = run
		go c.run(run)
	}
	if staleOK && c.stored {
		return c.val, true, nil
	}
	return EgressProfile{}, false, run
}

func (c *egressCache) run(run *egressProbeRun) {
	p := c.probe()
	c.mu.Lock()
	c.val = p
	c.stored = true
	c.expiry = time.Now().Add(c.ttl)
	c.running = nil
	c.mu.Unlock()
	run.result = p
	close(run.done)
}

func (c *egressCache) now() EgressProfile {
	p, _, _ := c.lookup(true)
	return p
}

func (c *egressCache) wait() EgressProfile {
	p, ok, run := c.lookup(false)
	if ok {
		return p
	}
	<-run.done
	return run.result
}

// probeRoutes queries the routing table.
func probeRoutes() EgressProfile {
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
