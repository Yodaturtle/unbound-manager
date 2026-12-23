// Package dnsquery sends test queries to a DNS server.
package dnsquery

import (
	"context"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"unbound-dns-manager/internal/apperr"
)

type Answer struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	TTL   uint32 `json:"ttl"`
	Value string `json:"value"`
}

type Result struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	RCode    string   `json:"rcode"`
	Answers  []Answer `json:"answers"`
	Secure   bool     `json:"secure"`
	Local    bool     `json:"local"`
	Blocked  string   `json:"blocked,omitempty"`
	Millis   float64  `json:"millis"`
	Server   string   `json:"server"`
	Resolver string   `json:"resolver"`
}

// Types offered for test queries.
var Types = []string{"A", "AAAA", "CNAME", "MX", "TXT", "PTR", "NS", "SOA", "SRV", "CAA", "DS", "DNSKEY", "HTTPS"}

// Lookup resolves name at the given server. Large answers are repeated over TCP.
func Lookup(ctx context.Context, host string, port int, name, qtype string) (*Result, error) {
	t, ok := dns.StringToType[strings.ToUpper(qtype)]
	if !ok {
		return nil, apperr.Bad("invalid_type").On("type")
	}
	name = strings.TrimSpace(name)
	if ip := net.ParseIP(name); ip != nil {
		rev, err := dns.ReverseAddr(name)
		if err != nil {
			return nil, apperr.Bad("invalid_domain").On("name")
		}
		name, t = rev, dns.TypePTR
	}
	if _, valid := dns.IsDomainName(name); name == "" || !valid {
		return nil, apperr.Bad("invalid_domain").On("name")
	}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(strings.ToLower(name)), t)
	m.SetEdns0(1232, false)
	m.AuthenticatedData = true
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	c := &dns.Client{Timeout: 8 * time.Second}
	start := time.Now()
	res, _, err := c.ExchangeContext(ctx, m, addr)
	if err == nil && res.Truncated {
		c.Net = "tcp"
		res, _, err = c.ExchangeContext(ctx, m, addr)
	}
	if err != nil {
		return nil, apperr.Unavailable("dns_no_answer").With("server", addr).Wrap(err)
	}
	r := &Result{Name: strings.TrimSuffix(m.Question[0].Name, "."), Type: dns.TypeToString[t], RCode: dns.RcodeToString[res.Rcode], Answers: []Answer{},
		Secure: res.AuthenticatedData, Local: res.Authoritative, Millis: float64(time.Since(start).Microseconds()) / 1000, Server: addr}
	if r.Name == "" {
		r.Name = "."
	}
	for _, rr := range res.Answer {
		h := rr.Header()
		r.Answers = append(r.Answers, Answer{Name: strings.TrimSuffix(h.Name, "."), Type: dns.TypeToString[h.Rrtype], TTL: h.Ttl, Value: strings.TrimPrefix(rr.String(), h.String())})
	}
	return r, nil
}
