package opnsense

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"unbound-dns-manager/internal/apperr"
	"unbound-dns-manager/internal/dnsmodel"
)

// plain extracts the value of a model field. Option fields arrive either as
// plain text or as a map of choices with a "selected" marker.
func plain(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		if t {
			return "1"
		}
		return "0"
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case []any:
		parts := make([]string, len(t))
		for i, e := range t {
			parts[i] = plain(e)
		}
		return strings.Join(parts, ",")
	case map[string]any:
		var keys []string
		for k, e := range t {
			if m, ok := e.(map[string]any); ok {
				if s := plain(m["selected"]); s == "1" || s == "true" {
					keys = append(keys, k)
				}
			}
		}
		sort.Strings(keys)
		return strings.Join(keys, ",")
	}
	return fmt.Sprint(v)
}

func isOn(v any) bool { s := plain(v); return s == "1" || s == "true" }

func flag(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func csv(v any) []string {
	out := []string{}
	for _, p := range strings.FieldsFunc(plain(v), func(r rune) bool { return r == ',' || r == '\n' }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func optionalInt(v any) *int {
	n, err := strconv.Atoi(plain(v))
	if err != nil {
		return nil
	}
	return &n
}

func toInt(v any) int { n, _ := strconv.Atoi(plain(v)); return n }

// choice reduces a displayed option such as "A (IPv4 address)" to its key.
func choice(v any) string { return strings.TrimSpace(strings.SplitN(plain(v), "(", 2)[0]) }

func recordFrom(row map[string]any) *dnsmodel.Record {
	r := &dnsmodel.Record{
		Enabled: isOn(row["enabled"]), Host: strings.ToLower(plain(row["hostname"])), Zone: strings.ToLower(plain(row["domain"])),
		Type: strings.ToUpper(choice(row["rr"])), TTL: optionalInt(row["ttl"]), PTR: isOn(row["addptr"]), Description: plain(row["description"]),
	}
	switch r.Type {
	case "MX":
		r.Value, r.Priority, r.PTR = strings.ToLower(plain(row["mx"])), toInt(row["mxprio"]), false
	case "TXT":
		r.Value, r.PTR = plain(row["txtdata"]), false
	default:
		r.Value = plain(row["server"])
	}
	return r
}

func recordTo(r *dnsmodel.Record) map[string]any {
	ttl := ""
	if r.TTL != nil {
		ttl = strconv.Itoa(*r.TTL)
	}
	m := map[string]any{
		"enabled": flag(r.Enabled), "hostname": r.Host, "domain": r.Zone, "rr": r.Type, "ttl": ttl, "description": r.Description,
		"server": "", "mx": "", "mxprio": "", "txtdata": "", "addptr": flag(r.PTR && r.IsAddress()),
	}
	switch r.Type {
	case "MX":
		m["mx"], m["mxprio"] = r.Value, strconv.Itoa(r.Priority)
	case "TXT":
		m["txtdata"] = r.Value
	default:
		m["server"] = r.Value
	}
	return m
}

func forwardFrom(row map[string]any, tls bool) *dnsmodel.Forward {
	f := &dnsmodel.Forward{
		Enabled: isOn(row["enabled"]), Domain: plain(row["domain"]), TLS: tls, Server: plain(row["server"]), Port: toInt(row["port"]),
		TLSName: plain(row["verify"]), First: isOn(row["forward_first"]), TCP: isOn(row["forward_tcp_upstream"]), Description: plain(row["description"]),
	}
	if f.Port == 0 {
		f.Port = 53
		if tls {
			f.Port = 853
		}
	}
	return f
}

func forwardTo(f *dnsmodel.Forward) map[string]any {
	return map[string]any{
		"enabled": flag(f.Enabled), "domain": f.Domain, "server": f.Server, "port": strconv.Itoa(f.Port), "verify": f.TLSName,
		"forward_first": flag(f.First), "forward_tcp_upstream": flag(f.TCP), "description": f.Description,
	}
}

func aclFrom(row map[string]any) *dnsmodel.ACL {
	return &dnsmodel.ACL{
		Enabled: isOn(row["enabled"]), Name: plain(row["name"]), Action: strings.NewReplacer(" ", "_", "-", "_").Replace(strings.ToLower(plain(row["action"]))),
		Networks: csv(row["networks"]), Description: plain(row["description"]),
	}
}

func aclTo(a *dnsmodel.ACL) map[string]any {
	return map[string]any{"enabled": flag(a.Enabled), "name": a.Name, "action": a.Action, "networks": strings.Join(a.Networks, ","), "description": a.Description}
}

func blocklistFrom(row map[string]any) *dnsmodel.Blocklist {
	b := &dnsmodel.Blocklist{
		Enabled: isOn(row["enabled"]), Name: plain(row["description"]), Providers: csv(row["type"]), URLs: csv(row["lists"]), Allow: csv(row["allowlists"]),
		Block: csv(row["blocklists"]), Wildcards: csv(row["wildcards"]), Networks: csv(row["source_nets"]), NXDomain: isOn(row["nxdomain"]), Address: plain(row["address"]),
	}
	return b
}

func blocklistTo(b *dnsmodel.Blocklist) map[string]any {
	return map[string]any{
		"enabled": flag(b.Enabled), "description": b.Name, "type": strings.Join(b.Providers, ","), "lists": strings.Join(b.URLs, ","),
		"allowlists": strings.Join(b.Allow, ","), "blocklists": strings.Join(b.Block, ","), "wildcards": strings.Join(b.Wildcards, ","),
		"source_nets": strings.Join(b.Networks, ","), "nxdomain": flag(b.NXDomain), "address": b.Address,
	}
}

// remote is an object as it exists on the firewall.
type remote struct {
	id    string
	value any
	// record is the remote record an alias refers to.
	record string
}

// fetch reads all objects of one kind.
func (c *Client) fetch(ctx context.Context, kind string) ([]remote, error) {
	var out []remote
	const base = "/api/unbound/settings/"
	collect := func(path string, conv func(map[string]any) any) error {
		rows, err := c.search(ctx, base+path)
		if err != nil {
			return err
		}
		for _, r := range rows {
			if id := plain(r["uuid"]); id != "" && !isOn(r["isAlias"]) {
				out = append(out, remote{id: id, value: conv(r)})
			}
		}
		return nil
	}
	var err error
	switch kind {
	case dnsmodel.KindRecord:
		err = collect("search_host_override", func(r map[string]any) any { return recordFrom(r) })
	case dnsmodel.KindForward:
		if err = collect("search_forward", func(r map[string]any) any { return forwardFrom(r, false) }); err == nil {
			err = collect("search_dot", func(r map[string]any) any { return forwardFrom(r, true) })
		}
	case dnsmodel.KindACL:
		err = collect("search_acl", func(r map[string]any) any { return aclFrom(r) })
	case dnsmodel.KindBlocklist:
		// Displayed list names differ from their identifiers on older versions,
		// so the complete object is read where necessary.
		var rows []map[string]any
		if rows, err = c.search(ctx, base+"search_dnsbl"); err != nil {
			return nil, err
		}
		for _, r := range rows {
			id := plain(r["uuid"])
			if strings.Contains(plain(r["type"]), " ") {
				var d struct {
					Blocklist map[string]any `json:"blocklist"`
				}
				if err = c.get(ctx, base+"get_dnsbl/"+id, nil, &d); err != nil {
					return nil, err
				}
				r["type"] = d.Blocklist["type"]
			}
			out = append(out, remote{id: id, value: blocklistFrom(r)})
		}
	case dnsmodel.KindAlias:
		var rows []map[string]any
		if rows, err = c.search(ctx, base+"search_host_alias"); err != nil {
			return nil, err
		}
		for _, r := range rows {
			id, host := plain(r["uuid"]), plain(r["host"])
			if uuid.Validate(host) != nil {
				var d struct {
					Alias map[string]any `json:"alias"`
				}
				if err = c.get(ctx, base+"get_host_alias/"+id, nil, &d); err != nil {
					return nil, err
				}
				host = plain(d.Alias["host"])
			}
			out = append(out, remote{id: id, record: host, value: &dnsmodel.Link{
				Enabled: isOn(r["enabled"]), Host: strings.ToLower(plain(r["hostname"])), Zone: strings.ToLower(plain(r["domain"])), Description: plain(r["description"]),
			}})
		}
	}
	return out, err
}

// send transfers a single change and returns the identifier of new objects.
func (c *Client) send(ctx context.Context, kind, action, remoteID string, value any, recordID string) (string, error) {
	var endpoint, wrapper string
	var body map[string]any
	switch kind {
	case dnsmodel.KindRecord:
		endpoint, wrapper = "host_override", "host"
		if v, ok := value.(*dnsmodel.Record); ok {
			body = recordTo(v)
		}
	case dnsmodel.KindAlias:
		endpoint, wrapper = "host_alias", "alias"
		if v, ok := value.(*dnsmodel.Link); ok {
			body = map[string]any{"enabled": flag(v.Enabled), "host": recordID, "hostname": v.Host, "domain": v.Zone, "description": v.Description}
		}
	case dnsmodel.KindForward:
		endpoint, wrapper = "forward", "dot"
		if v, ok := value.(*dnsmodel.Forward); ok {
			body = forwardTo(v)
			if v.TLS {
				endpoint = "dot"
			}
		}
	case dnsmodel.KindACL:
		endpoint, wrapper = "acl", "acl"
		if v, ok := value.(*dnsmodel.ACL); ok {
			body = aclTo(v)
		}
	case dnsmodel.KindBlocklist:
		endpoint, wrapper = "dnsbl", "blocklist"
		if v, ok := value.(*dnsmodel.Blocklist); ok {
			body = blocklistTo(v)
		}
	default:
		return "", fmt.Errorf("unsupported kind %q", kind)
	}
	const base = "/api/unbound/settings/"
	switch action {
	case "add":
		id, err := c.mutate(ctx, base+"add_"+endpoint, map[string]any{wrapper: body})
		if err == nil && id == "" {
			err = apperr.Unavailable("opnsense_response")
		}
		return id, err
	case "set":
		_, err := c.mutate(ctx, base+"set_"+endpoint+"/"+remoteID, map[string]any{wrapper: body})
		return remoteID, err
	case "delete":
		_, err := c.mutate(ctx, base+"del_"+endpoint+"/"+remoteID, nil)
		return remoteID, err
	}
	return "", fmt.Errorf("unsupported action %q", action)
}
