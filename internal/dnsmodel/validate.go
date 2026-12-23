package dnsmodel

import (
	"net/netip"
	"net/url"
	"strings"

	"golang.org/x/net/idna"

	"unbound-dns-manager/internal/apperr"
	"unbound-dns-manager/internal/config"
)

const (
	maxTTL         = 2147483647
	maxDescription = 255
)

// RecordTypes lists the record types that all backends support.
var RecordTypes = []string{"A", "AAAA", "MX", "TXT"}

// ACLActions lists the supported access rules.
var ACLActions = []string{"allow", "deny", "refuse", "allow_snoop", "deny_non_local", "refuse_non_local"}

// NormalizeName converts a domain name to its lower-case ASCII form.
func NormalizeName(raw string) (string, bool) {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if name == "" {
		return "", false
	}
	if ascii, err := idna.Lookup.ToASCII(name); err == nil {
		name = ascii
	} else if !isASCII(name) {
		return "", false
	}
	if len(name) > 253 {
		return "", false
	}
	for _, label := range strings.Split(name, ".") {
		if !validLabel(label) {
			return "", false
		}
	}
	return name, true
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 126 || s[i] < 33 {
			return false
		}
	}
	return true
}

func validLabel(l string) bool {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for _, c := range l {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func normalizeHost(raw string, wildcard bool) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "@" {
		return "", true
	}
	if raw == "*" {
		return "*", wildcard
	}
	return NormalizeName(raw)
}

func cleanText(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, strings.TrimSpace(s))
	if r := []rune(s); len(r) > maxDescription {
		s = string(r[:maxDescription])
	}
	return s
}

func checkTTL(ttl *int, field string) error {
	if ttl != nil && (*ttl < 0 || *ttl > maxTTL) {
		return apperr.Bad("invalid_ttl").On(field)
	}
	return nil
}

// Normalize validates the record and brings it into canonical form.
func (r *Record) Normalize() error {
	var ok bool
	if r.Zone, ok = NormalizeName(r.Zone); !ok {
		return apperr.Bad("invalid_zone").On("zone")
	}
	if r.Host, ok = normalizeHost(r.Host, true); !ok || len(r.Name()) > 253 {
		return apperr.Bad("invalid_host").On("host")
	}
	if err := checkTTL(r.TTL, "ttl"); err != nil {
		return err
	}
	r.Description = cleanText(r.Description)
	r.Type = strings.ToUpper(strings.TrimSpace(r.Type))
	switch r.Type {
	case "A", "AAAA":
		a, err := netip.ParseAddr(strings.TrimSpace(r.Value))
		if err != nil || a.Zone() != "" || a.Is4In6() || a.Is4() != (r.Type == "A") {
			if r.Type == "A" {
				return apperr.Bad("invalid_ipv4").On("ipv4")
			}
			return apperr.Bad("invalid_ipv6").On("ipv6")
		}
		r.Value, r.Priority = a.String(), 0
		if r.Host == "*" {
			r.PTR = false
		}
	case "MX":
		if r.Value, ok = NormalizeName(r.Value); !ok {
			return apperr.Bad("invalid_target").On("value")
		}
		if r.Priority < 0 || r.Priority > 65535 {
			return apperr.Bad("invalid_priority").On("priority")
		}
		r.PTR = false
	case "TXT":
		if r.Value == "" || len(r.Value) > 255 || strings.ContainsAny(r.Value, "\r\n\x00") {
			return apperr.Bad("invalid_txt").On("value")
		}
		r.PTR, r.Priority = false, 0
	default:
		return apperr.Bad("invalid_type").On("type")
	}
	r.Sync = nil
	return nil
}

func (a *Alias) normalize() error {
	var ok bool
	if a.Zone, ok = NormalizeName(a.Zone); !ok {
		return apperr.Bad("invalid_zone").On("zone")
	}
	if a.Host, ok = normalizeHost(a.Host, false); !ok || len(JoinName(a.Host, a.Zone)) > 253 {
		return apperr.Bad("invalid_host").On("host")
	}
	target := strings.TrimSpace(a.Target)
	wildcard := strings.HasPrefix(target, "*.")
	if a.Target, ok = NormalizeName(strings.TrimPrefix(target, "*.")); !ok {
		return apperr.Bad("invalid_target").On("target")
	}
	if wildcard {
		a.Target = "*." + a.Target
	}
	a.Description = cleanText(a.Description)
	return nil
}

func (z *Zone) normalize() error {
	var ok bool
	if z.Name, ok = NormalizeName(z.Name); !ok {
		return apperr.Bad("invalid_zone").On("name")
	}
	z.Description = cleanText(z.Description)
	return checkTTL(z.DefaultTTL, "defaultTtl")
}

func (f *Forward) normalize() error {
	f.Domain = strings.TrimSpace(f.Domain)
	if f.Domain == "." {
		f.Domain = ""
	}
	if f.Domain != "" {
		var ok bool
		if f.Domain, ok = NormalizeName(f.Domain); !ok {
			return apperr.Bad("invalid_domain").On("domain")
		}
	}
	a, err := netip.ParseAddr(strings.TrimSpace(f.Server))
	if err != nil || a.Zone() != "" {
		return apperr.Bad("invalid_address").On("server")
	}
	f.Server = a.String()
	if f.Port == 0 {
		f.Port = 53
		if f.TLS {
			f.Port = 853
		}
	}
	if f.Port < 1 || f.Port > 65535 {
		return apperr.Bad("invalid_port").On("port")
	}
	if !f.TLS {
		f.TLSName = ""
	}
	if f.TLSName = strings.TrimSpace(f.TLSName); f.TLSName != "" {
		var ok bool
		if f.TLSName, ok = NormalizeName(f.TLSName); !ok {
			return apperr.Bad("invalid_tls_name").On("tlsName")
		}
	}
	f.Description = cleanText(f.Description)
	f.Sync = nil
	return nil
}

func (a *ACL) normalize() error {
	if a.Name = cleanText(a.Name); a.Name == "" {
		return apperr.Bad("name_required").On("name")
	}
	if !contains(ACLActions, a.Action) {
		return apperr.Bad("invalid_action").On("action")
	}
	nets, err := normalizeNetworks(a.Networks)
	if err != nil {
		return err
	}
	if len(nets) == 0 {
		return apperr.Bad("networks_required").On("networks")
	}
	a.Networks, a.Description, a.Sync = nets, cleanText(a.Description), nil
	return nil
}

func normalizeNetworks(in []string) ([]string, error) {
	out := []string{}
	for _, n := range in {
		if n = strings.TrimSpace(n); n == "" {
			continue
		}
		p, err := config.ParsePrefix(n)
		if err != nil {
			return nil, apperr.Bad("invalid_network").With("value", n).On("networks")
		}
		if s := p.String(); !contains(out, s) {
			out = append(out, s)
		}
	}
	return out, nil
}

func normalizeDomains(in []string, field string) ([]string, error) {
	out := []string{}
	for _, d := range in {
		if d = strings.TrimSpace(d); d == "" {
			continue
		}
		name, ok := NormalizeName(strings.TrimPrefix(d, "*."))
		if !ok {
			return nil, apperr.Bad("invalid_domain_entry").With("value", d).On(field)
		}
		if !contains(out, name) {
			out = append(out, name)
		}
	}
	return out, nil
}

func (b *Blocklist) normalize() error {
	if b.Name = cleanText(b.Name); b.Name == "" {
		return apperr.Bad("name_required").On("name")
	}
	var err error
	if b.Allow, err = normalizeDomains(b.Allow, "allow"); err != nil {
		return err
	}
	if b.Block, err = normalizeDomains(b.Block, "block"); err != nil {
		return err
	}
	if b.Wildcards, err = normalizeDomains(b.Wildcards, "wildcards"); err != nil {
		return err
	}
	if b.Networks, err = normalizeNetworks(b.Networks); err != nil {
		return err
	}
	urls := []string{}
	for _, raw := range b.URLs {
		if raw = strings.TrimSpace(raw); raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
			return apperr.Bad("invalid_url").With("value", raw).On("urls")
		}
		if !contains(urls, raw) {
			urls = append(urls, raw)
		}
	}
	b.URLs = urls
	providers := []string{}
	for _, p := range b.Providers {
		if p = strings.TrimSpace(p); p != "" && !strings.ContainsAny(p, ", \t") && !contains(providers, p) {
			providers = append(providers, p)
		}
	}
	b.Providers = providers
	if b.Address = strings.TrimSpace(b.Address); b.Address != "" {
		a, err := netip.ParseAddr(b.Address)
		if err != nil || !a.Is4() {
			return apperr.Bad("invalid_ipv4").On("address")
		}
		b.Address = a.String()
	}
	b.Sync = nil
	return nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
