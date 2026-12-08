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
	// does not issue two UDP connect(2) syscalls per connection. A background
	// refresh runs this often too, so the stored profile lags route changes
	// by at most one TTL plus one probe.
	egressCacheTTL = 30 * time.Second

	// egressFirstWait bounds how long a config build waits for the very first
	// probe of the process. The probe is two UDP connect(2) calls: measured
	// at most 1.06 ms on macOS and 0.44 ms on Linux, so 100 ms is about 100
	// times the worst seen. Past it the build takes the zero profile, which
	// prefers IPv4 like the pre-probe default.
	egressFirstWait = 100 * time.Millisecond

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

// DetectEgress returns the profile a sing-box config is built with. It
// returns the stored profile, which the background refresh keeps within one
// TTL of the routes. Before any probe has stored one, it waits for the first
// probe until egressFirstWait after the cache was first used, then returns the
// zero profile. Tests may replace this variable to simulate host topologies.
var DetectEgress = defaultEgress.wait

// EgressForDial returns the profile a dial orders address families by. It
// never waits: it returns the stored profile, and before any probe has stored
// one, the zero profile, which tries IPv4 first. The profile only orders the
// families; both are still dialed, and on a host without an IPv4 route the
// IPv4 attempts fail at once and the IPv6 lane starts.
func EgressForDial() EgressProfile {
	return defaultEgress.now()
}

var defaultEgress = &egressCache{
	probe:        probeRoutes,
	ttl:          egressCacheTTL,
	firstWait:    egressFirstWait,
	refreshEvery: egressCacheTTL,
}

// egressCache keeps these together:
//   - No caller waits for a probe, except a config build before any probe has
//     stored a value, and that only until firstWait after first use.
//   - At most one probe runs. Every caller that finds the value expired, and
//     the background refresh, start it or share it.
//   - Only that probe stores, so stored values follow the order the routes
//     were sampled.
//   - The background refresh keeps the stored value within one refresh
//     interval of the routes, so callers can use it without waiting.
//   - A stored value is returned under the lock alone.
type egressCache struct {
	probe     func() EgressProfile
	ttl       time.Duration
	firstWait time.Duration
	// refreshEvery is the background refresh interval; 0 disables it.
	refreshEvery time.Duration
	// stop ends the background refresh. Nil runs it for the process.
	stop <-chan struct{}

	mu     sync.Mutex
	val    EgressProfile
	expiry time.Time
	// stored is set once a probe has stored val.
	stored bool
	// running is the probe that runs, or nil.
	running *egressProbeRun
	// firstDeadline ends the wait for the first probe. It is set on first use.
	firstDeadline time.Time
	// refreshing is set once the background refresh has started.
	refreshing bool
}

// egressProbeRun is one probe. Its result is set before done is closed.
type egressProbeRun struct {
	done   chan struct{}
	result EgressProfile
}

// lookup returns the stored value, or the zero profile and stored == false.
// An expired or missing value starts a probe if none runs, and run is the
// probe that runs. The first lookup starts the background refresh.
func (c *egressCache) lookup() (p EgressProfile, stored bool, run *egressProbeRun, firstDeadline time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if c.firstDeadline.IsZero() {
		c.firstDeadline = now.Add(c.firstWait)
	}
	if !c.refreshing && c.refreshEvery > 0 {
		c.refreshing = true
		go c.refreshLoop()
	}
	if !now.Before(c.expiry) {
		c.startLocked()
	}
	return c.val, c.stored, c.running, c.firstDeadline
}

// startLocked starts a probe unless one runs.
func (c *egressCache) startLocked() {
	if c.running != nil {
		return
	}
	run := &egressProbeRun{done: make(chan struct{})}
	c.running = run
	go c.run(run)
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

func (c *egressCache) refreshLoop() {
	ticker := time.NewTicker(c.refreshEvery)
	defer ticker.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-ticker.C:
			c.mu.Lock()
			c.startLocked()
			c.mu.Unlock()
		}
	}
}

func (c *egressCache) now() EgressProfile {
	p, _, _, _ := c.lookup()
	return p
}

func (c *egressCache) wait() EgressProfile {
	p, stored, run, firstDeadline := c.lookup()
	if stored {
		return p
	}
	remaining := time.Until(firstDeadline)
	if remaining <= 0 {
		return EgressProfile{}
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	select {
	case <-run.done:
		return run.result
	case <-timer.C:
		return EgressProfile{}
	}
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
