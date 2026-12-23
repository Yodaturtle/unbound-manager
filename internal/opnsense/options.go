package opnsense

import (
	"context"
	"strconv"
	"strings"

	"unbound-dns-manager/internal/apperr"
	"unbound-dns-manager/internal/option"
)

// Schema lists the options of the firewall model. Keys consist of section and
// field; fields that a firewall version does not know are left out.
var Schema = buildSchema()

func buildSchema() option.Schema {
	var s option.Schema
	b := func(group, key string, advanced bool) {
		s = append(s, option.Option{Key: key, Group: group, Type: option.Bool, Default: false, Advanced: advanced})
	}
	n := func(group, key string, minimum, maximum int, unit string) {
		s = append(s, option.Option{Key: key, Group: group, Type: option.Int, Min: minimum, Max: maximum, Unit: unit, Optional: true, Advanced: true})
	}
	add := func(o option.Option) { s = append(s, o) }

	b("service", "general.enabled", false)
	add(option.Option{Key: "general.port", Group: "service", Type: option.Int, Min: 1, Max: 65535, Default: 53})
	b("service", "forwarding.enabled", false)
	add(option.Option{Key: "acls.default_action", Group: "service", Type: option.Select, Choices: []string{"allow", "deny", "refuse"}, Default: "allow"})

	b("protection", "general.dnssec", false)
	b("protection", "advanced.hideidentity", true)
	b("protection", "advanced.hideversion", true)
	b("protection", "advanced.dnssecstripped", true)
	b("protection", "advanced.belownxdomain", true)
	b("protection", "advanced.aggressivensec", true)
	b("protection", "advanced.qnameminstrict", true)
	add(option.Option{Key: "advanced.privatedomain", Group: "protection", Type: option.Domain, Advanced: true})
	add(option.Option{Key: "advanced.privateaddress", Group: "protection", Type: option.List, Advanced: true})
	add(option.Option{Key: "advanced.insecuredomain", Group: "protection", Type: option.Domain, Advanced: true})

	b("dhcp", "general.regdhcp", false)
	add(option.Option{Key: "general.regdhcpdomain", Group: "dhcp", Type: option.Text, ShowIf: "general.regdhcp"})
	b("dhcp", "general.regdhcpstatic", false)
	b("dhcp", "general.noreglladdr6", true)
	b("dhcp", "general.noregrecords", true)
	b("dhcp", "general.noarecords", true)
	b("dhcp", "general.txtsupport", true)

	b("cache", "advanced.prefetch", false)
	b("cache", "advanced.prefetchkey", true)
	b("cache", "general.cacheflush", true)
	b("cache", "advanced.serveexpired", false)
	n("cache", "advanced.serveexpiredttl", 0, 2147483647, "seconds")
	n("cache", "advanced.serveexpiredreplyttl", 0, 2147483647, "seconds")
	b("cache", "advanced.serveexpiredttlreset", true)
	n("cache", "advanced.serveexpiredclienttimeout", 0, 60000, "milliseconds")
	add(option.Option{Key: "advanced.msgcachesize", Group: "cache", Type: option.Text, Advanced: true})
	add(option.Option{Key: "advanced.rrsetcachesize", Group: "cache", Type: option.Text, Advanced: true})
	n("cache", "advanced.cacheminttl", 0, 2147483647, "seconds")
	n("cache", "advanced.cachemaxttl", 0, 2147483647, "seconds")
	n("cache", "advanced.cachemaxnegativettl", 0, 2147483647, "seconds")

	b("network", "general.dns64", true)
	add(option.Option{Key: "general.dns64prefix", Group: "network", Type: option.Text, ShowIf: "general.dns64", Advanced: true})
	b("network", "general.enable_wpad", true)
	add(option.Option{Key: "general.local_zone_type", Group: "network", Type: option.Select, Default: "transparent", Advanced: true,
		Choices: []string{"transparent", "typetransparent", "static", "refuse", "deny", "inform", "inform_deny", "always_transparent", "always_refuse", "always_nxdomain", "nodefault"}})
	n("network", "advanced.outgoingnumtcp", 0, 1000000, "")
	n("network", "advanced.incomingnumtcp", 0, 1000000, "")
	n("network", "advanced.numqueriesperthread", 0, 1000000, "")
	n("network", "advanced.outgoingrange", 0, 1000000, "")
	n("network", "advanced.jostletimeout", 0, 1000000, "milliseconds")
	n("network", "advanced.discardtimeout", 0, 1000000, "milliseconds")
	n("network", "advanced.infrahostttl", 0, 2147483647, "seconds")
	b("network", "advanced.infrakeepprobing", true)
	n("network", "advanced.infracachenumhosts", 0, 100000000, "")
	n("network", "advanced.unwantedreplythreshold", 0, 2147483647, "")

	b("logging", "general.stats", false)
	b("logging", "advanced.extendedstatistics", true)
	b("logging", "advanced.logqueries", true)
	b("logging", "advanced.logreplies", true)
	b("logging", "advanced.logtagqueryreply", true)
	b("logging", "advanced.logservfail", true)
	b("logging", "advanced.loglocalactions", true)
	add(option.Option{Key: "advanced.logverbosity", Group: "logging", Type: option.Select, Choices: []string{"0", "1", "2", "3", "4", "5"}, Default: "1", Advanced: true})
	add(option.Option{Key: "advanced.valloglevel", Group: "logging", Type: option.Select, Choices: []string{"0", "1", "2"}, Default: "0", Advanced: true})
	return s
}

func (c *Client) model(ctx context.Context) (map[string]map[string]any, error) {
	var res struct {
		Unbound map[string]map[string]any `json:"unbound"`
	}
	if err := c.get(ctx, "/api/unbound/settings/get", nil, &res); err != nil {
		return nil, err
	}
	if res.Unbound == nil {
		return nil, apperr.Unavailable("opnsense_response")
	}
	return res.Unbound, nil
}

// Options reads the current values directly from the firewall.
func (b *Backend) Options(ctx context.Context) (option.Schema, map[string]any, error) {
	c, err := b.Client(ctx)
	if err != nil {
		return nil, nil, err
	}
	m, err := c.model(ctx)
	if err != nil {
		return nil, nil, err
	}
	schema, values := option.Schema{}, map[string]any{}
	for _, o := range Schema {
		section, field, _ := strings.Cut(o.Key, ".")
		raw, ok := m[section][field]
		if !ok {
			continue
		}
		schema = append(schema, o)
		switch o.Type {
		case option.Bool:
			values[o.Key] = isOn(raw)
		case option.Int:
			values[o.Key] = nil
			if n := optionalInt(raw); n != nil {
				values[o.Key] = *n
			}
		case option.List, option.Domain:
			values[o.Key] = csv(raw)
		default:
			values[o.Key] = plain(raw)
		}
	}
	return schema, values, nil
}

func (b *Backend) SetOptions(ctx context.Context, in map[string]any) error {
	clean, err := Schema.Validate(in)
	if err != nil {
		return err
	}
	c, err := b.Client(ctx)
	if err != nil {
		return err
	}
	sections := map[string]map[string]any{}
	for key, v := range clean {
		section, field, _ := strings.Cut(key, ".")
		if sections[section] == nil {
			sections[section] = map[string]any{}
		}
		text := ""
		switch t := v.(type) {
		case bool:
			text = flag(t)
		case int:
			text = strconv.Itoa(t)
		case string:
			text = t
		case []string:
			text = strings.Join(t, ",")
		}
		sections[section][field] = text
	}
	if _, err := c.mutate(ctx, "/api/unbound/settings/set", map[string]any{"unbound": sections}); err != nil {
		return err
	}
	action := "reconfigure"
	if sections["general"] != nil {
		action = "reconfigure_general"
	}
	return c.post(ctx, "/api/unbound/service/"+action, nil, nil, nil)
}
