package resolver

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/miekg/dns"

	"unbound-dns-manager/internal/config"
	"unbound-dns-manager/internal/dnsmodel"
)

// Input contains everything the configuration depends on.
type Input struct {
	Data       *dnsmodel.Dataset
	Options    Options
	DefaultTTL int
	// ManagerNetworks always keep access so that tests continue to work.
	ManagerNetworks []netip.Prefix
	// Blocklists lists the response policy files in evaluation order.
	Blocklists []PolicyFile
}

// PolicyFile is one rendered response policy zone.
type PolicyFile struct {
	Name     string
	File     string
	Networks []string
}

// LocalData is the part of the configuration that can be changed at runtime.
type LocalData struct {
	Zones map[string]string   // zone name -> type
	Names map[string][]string // owner name -> resource records
}

const zoneTransparent = "transparent"

func escapeText(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 32 || c > 126 || c == '"' || c == '\\' || c == '\'' {
			fmt.Fprintf(&b, "\\%03d", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func rdata(r *dnsmodel.Record) string {
	switch r.Type {
	case "MX":
		return fmt.Sprintf("MX %d %s.", r.Priority, r.Value)
	case "TXT":
		return `TXT "` + escapeText(r.Value) + `"`
	}
	return r.Type + " " + r.Value
}

// BuildLocalData converts records and aliases to local zones and data.
func BuildLocalData(in Input) LocalData {
	ld := LocalData{Zones: map[string]string{}, Names: map[string][]string{}}
	ds := in.Data
	wildcard := map[string]bool{}
	for _, r := range ds.Records {
		if r.Enabled && r.Host == "*" {
			wildcard[r.Zone] = true
		}
	}
	for _, f := range ds.Forwards {
		// Reserved names are answered locally by default. An explicit zone hands
		// them to the configured server.
		if f.Enabled && f.Domain != "" {
			ld.Zones[f.Domain] = zoneTransparent
		}
	}
	for _, name := range ds.ZoneNames() {
		kind := zoneTransparent
		if z := ds.Zones[name]; z != nil && z.Exclusive {
			kind = "static"
		}
		if wildcard[name] {
			kind = "redirect"
		}
		ld.Zones[name] = kind
	}
	if in.Options.flag("browser_dns") {
		ld.Zones["use-application-dns.net"] = "always_nxdomain"
	}
	ttl := func(r *dnsmodel.Record, zone string) int {
		if r.TTL != nil {
			return *r.TTL
		}
		if z := ds.Zones[zone]; z != nil && z.DefaultTTL != nil {
			return *z.DefaultTTL
		}
		return in.DefaultTTL
	}
	add := func(host, zone string, ttl int, data string) {
		owner := dnsmodel.JoinName(host, zone)
		if host == "*" {
			owner = zone
		} else if wildcard[zone] && host != "" {
			// Redirect zones cannot contain further names, so each one becomes
			// a zone of its own.
			ld.Zones[owner] = zoneTransparent
		}
		line := fmt.Sprintf("%s. %d IN %s", owner, ttl, data)
		for _, have := range ld.Names[owner] {
			if have == line {
				return
			}
		}
		ld.Names[owner] = append(ld.Names[owner], line)
	}
	for _, r := range ds.Records {
		if !r.Enabled {
			continue
		}
		add(r.Host, r.Zone, ttl(r, r.Zone), rdata(r))
		if r.PTR && r.IsAddress() {
			if rev, err := dns.ReverseAddr(r.Value); err == nil {
				rev = strings.TrimSuffix(rev, ".")
				ld.Names[rev] = append(ld.Names[rev], fmt.Sprintf("%s. %d IN PTR %s.", rev, ttl(r, r.Zone), r.Name()))
			}
		}
	}
	for _, l := range ds.Links {
		r := ds.Records[l.RecordID]
		if l.Enabled && r != nil && r.Enabled {
			add(l.Host, l.Zone, ttl(r, r.Zone), rdata(r))
		}
	}
	for n := range ld.Names {
		sort.Strings(ld.Names[n])
	}
	return ld
}

type access struct {
	net    netip.Prefix
	action string
	tags   []string
}

// buildAccess merges access rules with the networks of the blocklists. Unbound
// uses only the most specific entry for a client, so every entry carries the
// action and all tags that apply to its network.
func buildAccess(in Input) (list []access, tags map[string]string) {
	rules := map[netip.Prefix]string{
		netip.MustParsePrefix("0.0.0.0/0"): "refuse",
		netip.MustParsePrefix("::/0"):      "refuse",
	}
	for _, id := range sortedKeys(in.Data.ACLs) {
		a := in.Data.ACLs[id]
		if !a.Enabled {
			continue
		}
		for _, n := range a.Networks {
			if p, err := config.ParsePrefix(n); err == nil {
				rules[p] = a.Action
			}
		}
	}
	for _, p := range append([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}, in.ManagerNetworks...) {
		rules[p] = "allow"
	}
	actionFor := func(p netip.Prefix) string {
		best, action := -1, "refuse"
		for q, a := range rules {
			if q.Addr().Is4() == p.Addr().Is4() && q.Bits() <= p.Bits() && q.Contains(p.Addr()) && q.Bits() > best {
				best, action = q.Bits(), a
			}
		}
		return action
	}
	tags = map[string]string{}
	nets := map[netip.Prefix]bool{}
	for p := range rules {
		nets[p] = true
	}
	scoped := map[string][]netip.Prefix{}
	for i, b := range in.Blocklists {
		if len(b.Networks) == 0 {
			continue
		}
		tag := fmt.Sprintf("list%d", i)
		tags[b.Name] = tag
		for _, n := range b.Networks {
			if p, err := config.ParsePrefix(n); err == nil {
				scoped[tag] = append(scoped[tag], p)
				nets[p] = true
			}
		}
	}
	for p := range nets {
		e := access{net: p, action: actionFor(p)}
		for _, tag := range sortedKeys(scoped) {
			for _, q := range scoped[tag] {
				if q.Addr().Is4() == p.Addr().Is4() && q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
					e.tags = append(e.tags, tag)
					break
				}
			}
		}
		list = append(list, e)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].net.Bits() != list[j].net.Bits() {
			return list[i].net.Bits() < list[j].net.Bits()
		}
		return list[i].net.String() < list[j].net.String()
	})
	return list, tags
}

var rebindingNetworks = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10", "::ffff:0:0/96"}

func yes(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// Render writes the complete policy part of unbound.conf.
func Render(in Input) string {
	o := in.Options
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	line("# Generated automatically. Changes are overwritten.")
	line("server:")
	modules := []string{"respip"}
	if o.flag("dns64") {
		modules = append(modules, "dns64")
	}
	if o.flag("dnssec") {
		modules = append(modules, "validator")
	}
	line(`  module-config: "%s iterator"`, strings.Join(modules, " "))
	if o.flag("dns64") {
		line("  dns64-prefix: %s", o.text("dns64_prefix"))
	}
	line("  verbosity: %d", o.num("verbosity"))
	line("  log-servfail: %s", yes(o.flag("log_servfail")))
	line("  log-queries: no")
	line("  extended-statistics: yes")
	line("  statistics-cumulative: yes")
	line("  num-threads: %d", o.num("threads"))
	line("  so-reuseport: yes")
	cache := o.num("cache_mb")
	line("  msg-cache-size: %dm", max(cache/3, 2))
	line("  rrset-cache-size: %dm", max(cache*2/3, 4))
	line("  cache-min-ttl: %d", o.num("min_ttl"))
	line("  cache-max-ttl: %d", o.num("max_ttl"))
	line("  cache-max-negative-ttl: %d", o.num("max_negative_ttl"))
	line("  prefetch: %s", yes(o.flag("prefetch")))
	line("  prefetch-key: %s", yes(o.flag("prefetch")))
	line("  serve-expired: %s", yes(o.flag("serve_expired")))
	if o.flag("serve_expired") {
		line("  serve-expired-ttl: %d", o.num("serve_expired_ttl"))
		line("  serve-expired-client-timeout: 1800")
	}
	line("  edns-buffer-size: %d", o.num("edns_buffer"))
	line("  hide-identity: %s", yes(o.flag("hide_server")))
	line("  hide-version: %s", yes(o.flag("hide_server")))
	line("  aggressive-nsec: %s", yes(o.flag("aggressive_nsec") && o.flag("dnssec")))
	line("  qname-minimisation: yes")
	line("  qname-minimisation-strict: %s", yes(o.flag("qname_strict")))
	line("  harden-glue: yes")
	line("  harden-dnssec-stripped: %s", yes(o.flag("dnssec")))
	line("  harden-below-nxdomain: yes")
	line("  minimal-responses: yes")
	if o.text("outgoing") == "ipv4" {
		line("  prefer-ip4: yes")
		line("  do-not-query-address: ::/0")
	}

	domains := map[string]bool{}
	for _, d := range o.list("private_domains") {
		domains[d] = true
	}
	for _, f := range in.Data.Forwards {
		if f.Enabled && f.Domain != "" {
			domains[f.Domain] = true
		}
	}
	if o.flag("rebinding") {
		for _, n := range rebindingNetworks {
			line("  private-address: %s", n)
		}
		for _, d := range sortedKeys(domains) {
			line(`  private-domain: "%s."`, d)
		}
	}
	insecure := map[string]bool{}
	for _, f := range in.Data.Forwards {
		if f.Enabled && f.Insecure && f.Domain != "" {
			insecure[f.Domain] = true
		}
	}
	for _, d := range sortedKeys(insecure) {
		line(`  domain-insecure: "%s."`, d)
	}

	entries, tags := buildAccess(in)
	if len(tags) > 0 {
		all := []string{}
		for _, t := range tags {
			all = append(all, t)
		}
		sort.Strings(all)
		line(`  define-tag: "%s"`, strings.Join(all, " "))
	}
	for _, e := range entries {
		line("  access-control: %s %s", e.net, e.action)
		if len(e.tags) > 0 {
			line(`  access-control-tag: %s "%s"`, e.net, strings.Join(e.tags, " "))
		}
	}

	ld := BuildLocalData(in)
	for _, z := range sortedKeys(ld.Zones) {
		line(`  local-zone: "%s." %s`, z, ld.Zones[z])
	}
	for _, n := range sortedKeys(ld.Names) {
		for _, rr := range ld.Names[n] {
			line("  local-data: '%s'", rr)
		}
	}

	groups := map[string][]*dnsmodel.Forward{}
	for _, id := range sortedKeys(in.Data.Forwards) {
		f := in.Data.Forwards[id]
		if f.Enabled && (f.Domain != "" || o.Mode == ModeForward) {
			groups[f.Domain] = append(groups[f.Domain], f)
		}
	}
	for _, d := range sortedKeys(groups) {
		line("forward-zone:")
		line(`  name: "%s."`, d)
		first, tcp, tls := false, false, false
		for _, f := range groups[d] {
			first, tcp, tls = first || f.First, tcp || f.TCP, tls || f.TLS
			addr := fmt.Sprintf("%s@%d", f.Server, f.Port)
			if f.TLS && f.TLSName != "" {
				addr += "#" + f.TLSName
			}
			line("  forward-addr: %s", addr)
		}
		line("  forward-tls-upstream: %s", yes(tls))
		line("  forward-tcp-upstream: %s", yes(tcp && !tls))
		line("  forward-first: %s", yes(first))
	}

	for _, p := range in.Blocklists {
		line("rpz:")
		line(`  name: "%s."`, p.Name)
		line(`  zonefile: "%s"`, p.File)
		if t := tags[p.Name]; t != "" {
			line(`  tags: "%s"`, t)
		}
	}
	return b.String()
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
