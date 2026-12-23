// Package netguard restricts outgoing connections to permitted targets. The
// resolved address is checked for every connection attempt, so redirects and
// changing DNS answers cannot bypass the rules.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

var ErrBlocked = errors.New("target address is not permitted")

// Private ranges are reachable only when a policy allows them.
var private = mustPrefixes("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")

type Policy struct {
	// AllowPrivate opens all private ranges, for services that normally live
	// inside the local network.
	AllowPrivate bool
	// Allow opens individual private networks.
	Allow []netip.Prefix
	// AllowLoopback is only set by tests that run against local servers.
	AllowLoopback bool
}

func (p Policy) Check(addr netip.Addr) error {
	addr = addr.Unmap()
	switch {
	case addr.IsLoopback():
		if p.AllowLoopback {
			return nil
		}
		return fmt.Errorf("%w: %s", ErrBlocked, addr)
	case addr.IsUnspecified(), addr.IsLinkLocalUnicast(), addr.IsMulticast(), !addr.IsValid():
		return fmt.Errorf("%w: %s", ErrBlocked, addr)
	}
	if p.AllowPrivate {
		return nil
	}
	for _, n := range private {
		if n.Contains(addr) {
			for _, a := range p.Allow {
				if a.Contains(addr) {
					return nil
				}
			}
			return fmt.Errorf("%w: %s", ErrBlocked, addr)
		}
	}
	return nil
}

func (p Policy) dialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout: timeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return err
			}
			return p.Check(ap.Addr())
		},
	}
}

// Transport returns an HTTP transport that enforces the policy.
func (p Policy) Transport() *http.Transport {
	d := p.dialer(10 * time.Second)
	return &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return d.DialContext(ctx, network, addr)
		},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       60 * time.Second,
		ForceAttemptHTTP2:     true,
	}
}

func mustPrefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}
