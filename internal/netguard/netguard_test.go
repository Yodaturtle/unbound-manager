package netguard

import (
	"errors"
	"net/netip"
	"testing"
)

func TestPolicy(t *testing.T) {
	closed := Policy{}
	host := closed.WithHost("https://Firewall.Example.com:8443/path")
	address := closed.WithHost("https://[fd00::1]")
	network := Policy{Allow: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}}
	for _, c := range []struct {
		name   string
		policy Policy
		host   string
		addr   string
		want   error
	}{
		{"public", closed, "example.com", "192.0.2.1", nil},
		{"private", closed, "firewall.example.com", "10.0.0.1", ErrPrivate},
		{"private as mapped address", closed, "firewall.example.com", "::ffff:10.0.0.1", ErrPrivate},
		{"shared", closed, "firewall.example.com", "100.64.0.1", ErrPrivate},
		{"local IPv6", closed, "firewall.example.com", "fd00::1", ErrPrivate},
		{"permitted host", host, "FIREWALL.example.com", "10.0.0.1", nil},
		{"permitted address", address, "fd00::1", "fd00::1", nil},
		{"other host", host, "other.example.com", "10.0.0.1", ErrPrivate},
		{"loopback of a permitted host", host, "firewall.example.com", "127.0.0.1", ErrBlocked},
		{"link-local of a permitted host", host, "firewall.example.com", "169.254.169.254", ErrBlocked},
		{"unspecified", host, "firewall.example.com", "0.0.0.0", ErrBlocked},
		{"permitted network", network, "any.example.com", "10.1.2.3", nil},
		{"other network", network, "any.example.com", "10.2.2.3", ErrPrivate},
	} {
		if err := c.policy.Check(c.host, netip.MustParseAddr(c.addr)); !errors.Is(err, c.want) {
			t.Errorf("%s: want %v, got %v", c.name, c.want, err)
		}
	}
	if len(closed.Hosts) != 0 {
		t.Error("the original policy was changed")
	}
}
