// Package resolver operates the bundled Unbound service: it renders the
// configuration, transfers changes and supervises the process.
package resolver

import (
	"encoding/json"

	"unbound-dns-manager/internal/option"
)

// Resolution modes.
const (
	ModeRecursive = "recursive"
	ModeForward   = "forward"
)

// Schema lists the options of the bundled resolver.
var Schema = option.Schema{
	{Key: "dnssec", Group: "protection", Type: option.Bool, Default: true},
	{Key: "rebinding", Group: "protection", Type: option.Bool, Default: true},
	{Key: "private_domains", Group: "protection", Type: option.Domain, Default: []string{}, ShowIf: "rebinding"},
	{Key: "browser_dns", Group: "protection", Type: option.Bool, Default: false},
	{Key: "hide_server", Group: "protection", Type: option.Bool, Default: true, Advanced: true},
	{Key: "aggressive_nsec", Group: "protection", Type: option.Bool, Default: true, Advanced: true},
	{Key: "qname_strict", Group: "protection", Type: option.Bool, Default: false, Advanced: true},

	{Key: "prefetch", Group: "cache", Type: option.Bool, Default: true},
	{Key: "serve_expired", Group: "cache", Type: option.Bool, Default: false},
	{Key: "serve_expired_ttl", Group: "cache", Type: option.Int, Default: 86400, Min: 0, Max: 604800, Unit: "seconds", ShowIf: "serve_expired"},
	{Key: "cache_mb", Group: "cache", Type: option.Int, Default: 64, Min: 8, Max: 4096, Unit: "megabytes"},
	{Key: "min_ttl", Group: "cache", Type: option.Int, Default: 0, Min: 0, Max: 3600, Unit: "seconds", Advanced: true},
	{Key: "max_ttl", Group: "cache", Type: option.Int, Default: 86400, Min: 60, Max: 604800, Unit: "seconds", Advanced: true},
	{Key: "max_negative_ttl", Group: "cache", Type: option.Int, Default: 3600, Min: 0, Max: 86400, Unit: "seconds", Advanced: true},

	{Key: "outgoing", Group: "network", Type: option.Select, Default: "both", Choices: []string{"both", "ipv4"}},
	{Key: "dns64", Group: "network", Type: option.Bool, Default: false, Advanced: true},
	{Key: "dns64_prefix", Group: "network", Type: option.Text, Default: "64:ff9b::/96", ShowIf: "dns64", Advanced: true},
	{Key: "edns_buffer", Group: "network", Type: option.Int, Default: 1232, Min: 512, Max: 4096, Unit: "bytes", Advanced: true},
	{Key: "threads", Group: "network", Type: option.Int, Default: 2, Min: 1, Max: 32, Advanced: true},

	{Key: "log_servfail", Group: "logging", Type: option.Bool, Default: false},
	{Key: "verbosity", Group: "logging", Type: option.Int, Default: 1, Min: 0, Max: 3, Advanced: true},
}

// Options contains the resolution mode and all option values.
type Options struct {
	Mode   string         `json:"mode"`
	Values map[string]any `json:"values"`
}

// ParseOptions reads stored options and fills in defaults.
func ParseOptions(raw string) Options {
	var o Options
	_ = json.Unmarshal([]byte(raw), &o)
	if o.Mode != ModeForward {
		o.Mode = ModeRecursive
	}
	stored := o.Values
	o.Values = map[string]any{}
	for _, d := range Schema {
		o.Values[d.Key] = d.Default
		if v, ok := stored[d.Key]; ok {
			if clean, err := Schema.Validate(map[string]any{d.Key: v}); err == nil {
				o.Values[d.Key] = clean[d.Key]
			}
		}
	}
	return o
}

func (o Options) flag(key string) bool { b, _ := o.Values[key].(bool); return b }
func (o Options) num(key string) int   { n, _ := o.Values[key].(int); return n }
func (o Options) text(key string) string {
	s, _ := o.Values[key].(string)
	return s
}
func (o Options) list(key string) []string {
	l, _ := o.Values[key].([]string)
	return l
}
