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
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/idna"
)

var (
	ErrBlocked = errors.New("target address is not permitted")
	// ErrPrivate reports a private address that a policy could allow.
	ErrPrivate = errors.New("private target address is not permitted")
)

// Private ranges are reachable only when a policy allows them.
var private = mustPrefixes("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")

type Policy struct {
	// Allow opens individual private networks.
	Allow []netip.Prefix
	// Hosts may have private addresses. Redirects to other hosts stay blocked.
	Hosts []string
	// AllowLoopback is only set by tests that run against local servers.
	AllowLoopback bool
}

// WithHost returns a copy in which the host of the address may be private.
func (p Policy) WithHost(address string) Policy {
	if u, err := url.Parse(address); err == nil && u.Hostname() != "" {
		p.Hosts = append(slices.Clone(p.Hosts), hostName(u.Hostname()))
	}
	return p
}

// hostName brings a name into the form that the HTTP client dials.
func hostName(name string) string {
	if ascii, err := idna.Lookup.ToASCII(name); err == nil {
		name = ascii
	}
	return strings.ToLower(name)
}

// Check decides about an address that was reached through the given host.
func (p Policy) Check(host string, addr netip.Addr) error {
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
	if slices.Contains(p.Hosts, hostName(host)) {
		return nil
	}
	for _, n := range private {
		if n.Contains(addr) {
			for _, a := range p.Allow {
				if a.Contains(addr) {
					return nil
				}
			}
			return fmt.Errorf("%w: %s", ErrPrivate, addr)
		}
	}
	return nil
}

func (p Policy) dialer(host string) *net.Dialer {
	return &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return err
			}
			return p.Check(host, ap.Addr())
		},
	}
}

// Transport returns an HTTP transport that enforces the policy.
func (p Policy) Transport() *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return p.dialer(host).DialContext(ctx, network, addr)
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
