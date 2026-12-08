package xray

import (
	"context"
	stdnet "net"
	"net/netip"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"

	"github.com/cedar2025/xboard-node/internal/kernel"
)

const (
	// defaultFallbackDelay sits inside RFC 8305 Section 5's recommended
	// 100–250ms Connection Attempt Delay band (faster than Go's 300ms RFC 6555
	// default while avoiding unnecessary duplicate SYN bursts on normal links).
	defaultFallbackDelay = 150 * time.Millisecond
	// defaultDialTimeout matches Xray's DefaultSystemDialer net.Dialer.Timeout
	// (transport/internet/system_dialer.go:139) so multi-address dialing keeps
	// the same overall timeout budget as upstream.
	defaultDialTimeout = 16 * time.Second
	// defaultMinAttemptTimeout matches Go net.Dialer's partialDeadline floor
	// (net/dial.go) when spreading the overall budget across sequential addrs.
	defaultMinAttemptTimeout = 2 * time.Second
)

var defaultSystemDialer = &systemDialer{
	inner:             &internet.DefaultSystemDialer{},
	lookup:            kernel.LookupSystemIPs,
	detectEgress:      kernel.DetectEgressContext,
	fallbackDelay:     defaultFallbackDelay,
	dialTimeout:       defaultDialTimeout,
	minAttemptTimeout: defaultMinAttemptTimeout,
}

func init() {
	internet.UseAlternativeSystemDialer(defaultSystemDialer)
}

// systemDialer wraps Xray's DefaultSystemDialer for TCP domain destinations
// with native system DNS resolution (preserving /etc/hosts priority, search
// domains, real DNS TTLs, context cancellation, IPv6 link-local zones, and
// multi-instance isolation without touching Xray's process-global dnsClient)
// and Go-stdlib-style two-lane Happy Eyeballs dialing (primaries vs fallbacks)
// that prefers IPv4 on dual-stack/broken-IPv6 hosts and IPv6 on IPv6-only
// hosts. Non-TCP networks (UDP, Unix sockets) and IP literals pass straight
// through to DefaultSystemDialer.
type systemDialer struct {
	inner             internet.SystemDialer
	lookup            func(ctx context.Context, host string) ([]netip.Addr, error)
	detectEgress      func(ctx context.Context) (kernel.EgressProfile, error)
	fallbackDelay     time.Duration
	dialTimeout       time.Duration
	minAttemptTimeout time.Duration
}

func (d *systemDialer) DestIpAddress() xnet.IP {
	return d.inner.DestIpAddress()
}

func (d *systemDialer) Dial(ctx context.Context, src xnet.Address, dest xnet.Destination, sockopt *internet.SocketConfig) (xnet.Conn, error) {
	// Only intercept TCP domain destinations. UDP (including local DNS such as
	// udp+local://localhost), Unix domain sockets, and IP literals pass
	// straight through to DefaultSystemDialer.
	if dest.Network != xnet.Network_TCP || !dest.Address.Family().IsDomain() || d.lookup == nil {
		return d.inner.Dial(ctx, src, dest, sockopt)
	}

	// Share a single overall deadline across DNS resolution and TCP dialing,
	// matching Go net.Dialer{Timeout: 16s} inside Xray's DefaultSystemDialer.
	totalTimeout := d.dialTimeout
	if totalTimeout <= 0 {
		totalTimeout = defaultDialTimeout
	}
	overallDeadline := time.Now().Add(totalTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(overallDeadline) {
		overallDeadline = ctxDeadline
	}
	dialCtx, cancel := context.WithDeadline(ctx, overallDeadline)
	defer cancel()

	addrs, err := d.lookup(dialCtx, dest.Address.Domain())
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return d.inner.Dial(dialCtx, src, dest, sockopt)
	}

	preferIPv6 := false
	if d.detectEgress != nil {
		egress, err := d.detectEgress(dialCtx)
		if err != nil {
			return nil, err
		}
		preferIPv6 = egress.PreferIPv6()
	}
	primaries, fallbacks := partitionDialAddrs(addrs, src, preferIPv6)
	if len(primaries) == 0 {
		return nil, &stdnet.AddrError{Err: "no suitable address found", Addr: dest.Address.Domain()}
	}

	return d.dialParallel(dialCtx, src, dest.Port, primaries, fallbacks, sockopt)
}

func partitionDialAddrs(addrs []netip.Addr, src xnet.Address, preferIPv6 bool) (primaries, fallbacks []netip.Addr) {
	// Only filter by IP family when src is a concrete local IP. Both 0.0.0.0
	// and :: are unspecified wildcards (Go's native TCP dialer on Linux
	// dual-stack sockets allows binding :: to reach IPv4 destinations).
	if src != nil && src.Family().IsIP() && !src.IP().IsUnspecified() {
		wantV4 := src.Family().IsIPv4()
		filtered := make([]netip.Addr, 0, len(addrs))
		for _, addr := range addrs {
			addr = addr.Unmap()
			if addr.IsValid() && addr.Is4() == wantV4 {
				filtered = append(filtered, addr)
			}
		}
		if len(filtered) == 0 {
			return nil, nil
		}
		addrs = filtered
	}
	return kernel.PartitionDialIPs(addrs, preferIPv6)
}

// xnetAddressForDial converts a resolved netip.Addr into an Xray address while
// preserving any IPv6 link-local zone identifier (e.g. "fe80::10%lo").
// Xray's xnet.IPAddress stores only raw IP bytes and drops zones; wrapping a
// zoned literal in brackets as a DomainAddress makes Destination.NetAddr()
// produce "[fe80::10%lo]:port", which Go's net.Dialer parses directly with its
// zone intact and without another DNS lookup.
func xnetAddressForDial(addr netip.Addr) xnet.Address {
	if addr.Zone() != "" {
		return xnet.DomainAddress("[" + addr.String() + "]")
	}
	return xnet.IPAddress(addr.AsSlice())
}

// dialParallel mirrors Go stdlib net.sysDialer.dialParallel: it races two
// independent address-family lanes (primaries at T=0, fallbacks after
// fallbackDelay or immediately if primaries fails first). Separating address
// families into two lanes ensures slow/stalled candidates in one family never
// evict or starve a lone reachable candidate in the other family, while each
// lane spreads the shared deadline evenly across its own candidates via
// dialSerial.
func (d *systemDialer) dialParallel(ctx context.Context, src xnet.Address, port xnet.Port, primaries, fallbacks []netip.Addr, sockopt *internet.SocketConfig) (xnet.Conn, error) {
	if len(fallbacks) == 0 {
		return d.dialSerial(ctx, src, port, primaries, sockopt)
	}

	delay := d.fallbackDelay
	if delay <= 0 {
		delay = defaultFallbackDelay
	}

	returned := make(chan struct{})
	defer close(returned)

	type dialResult struct {
		conn    xnet.Conn
		err     error
		primary bool
		done    bool
	}
	results := make(chan dialResult)

	startRacer := func(racerCtx context.Context, primary bool) {
		ras := primaries
		if !primary {
			ras = fallbacks
		}
		conn, err := d.dialSerial(racerCtx, src, port, ras, sockopt)
		select {
		case results <- dialResult{conn: conn, err: err, primary: primary, done: true}:
		case <-returned:
			if conn != nil {
				_ = conn.Close()
			}
		}
	}

	var primary, fallback dialResult

	primaryCtx, primaryCancel := context.WithCancel(ctx)
	defer primaryCancel()
	go startRacer(primaryCtx, true)

	fallbackTimer := time.NewTimer(delay)
	defer fallbackTimer.Stop()

	for {
		select {
		case <-fallbackTimer.C:
			fallbackCtx, fallbackCancel := context.WithCancel(ctx)
			defer fallbackCancel()
			go startRacer(fallbackCtx, false)

		case res := <-results:
			if res.err == nil && res.conn != nil {
				return res.conn, nil
			}
			if res.primary {
				primary = res
			} else {
				fallback = res
			}
			if primary.done && fallback.done {
				return nil, primary.err
			}
			if res.primary && fallbackTimer.Stop() {
				fallbackTimer.Reset(0)
			}
		}
	}
}

// dialSerial mirrors Go stdlib net.sysDialer.dialSerial, distributing the
// remaining context deadline across remaining addresses via partialDialDeadline.
func (d *systemDialer) dialSerial(ctx context.Context, src xnet.Address, port xnet.Port, addrs []netip.Addr, sockopt *internet.SocketConfig) (xnet.Conn, error) {
	minAttempt := d.minAttemptTimeout
	if minAttempt <= 0 {
		minAttempt = defaultMinAttemptTimeout
	}

	var firstErr error
	for i, addr := range addrs {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}

		attemptCtx := ctx
		var attemptCancel context.CancelFunc
		if deadline, ok := ctx.Deadline(); ok {
			pd, err := partialDialDeadline(time.Now(), deadline, len(addrs)-i, minAttempt)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				break
			}
			if pd.Before(deadline) {
				attemptCtx, attemptCancel = context.WithDeadline(ctx, pd)
			}
		}

		ipDest := xnet.Destination{
			Network: xnet.Network_TCP,
			Address: xnetAddressForDial(addr),
			Port:    port,
		}
		conn, err := d.inner.Dial(attemptCtx, src, ipDest, sockopt)
		if attemptCancel != nil {
			attemptCancel()
		}
		if err == nil && conn != nil {
			return conn, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		return nil, context.DeadlineExceeded
	}
	return nil, firstErr
}

func partialDialDeadline(now, deadline time.Time, addrsRemaining int, minAttempt time.Duration) (time.Time, error) {
	remaining := deadline.Sub(now)
	if remaining <= 0 {
		return time.Time{}, context.DeadlineExceeded
	}
	timeout := remaining / time.Duration(addrsRemaining)
	if timeout < minAttempt {
		if remaining < minAttempt {
			timeout = remaining
		} else {
			timeout = minAttempt
		}
	}
	return now.Add(timeout), nil
}
