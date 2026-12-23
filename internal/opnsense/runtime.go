package opnsense

import (
	"cmp"
	"context"
	"encoding/json"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"unbound-dns-manager/internal/apperr"
	"unbound-dns-manager/internal/dnsmodel"
	"unbound-dns-manager/internal/dnsquery"
	"unbound-dns-manager/internal/service"
	"unbound-dns-manager/internal/settings"
	"unbound-dns-manager/internal/store"
)

func (b *Backend) ServiceStatus(ctx context.Context) (service.Status, error) {
	c, err := b.Client(ctx)
	if err != nil {
		return service.Status{}, err
	}
	var s struct {
		Status string `json:"status"`
	}
	err = c.get(ctx, "/api/unbound/service/status", nil, &s)
	return service.Status{Running: s.Status == "running"}, err
}

// Control starts, stops or restarts the service or clears its cache.
func (b *Backend) Control(ctx context.Context, action string) error {
	c, err := b.Client(ctx)
	if err != nil {
		return err
	}
	b.work.Lock()
	defer b.work.Unlock()
	switch action {
	case "start", "stop", "restart":
		return c.post(ctx, "/api/unbound/service/"+action, nil, nil, nil)
	case "flush":
		return c.flush(ctx)
	}
	return apperr.Bad("unknown_action")
}

// flush clears the cache. The API has no direct command, but a restart drops
// the cache while the corresponding option is set.
func (c *Client) flush(ctx context.Context) error {
	m, err := c.model(ctx)
	if err != nil {
		return err
	}
	set := func(v string) error {
		_, err := c.mutate(ctx, "/api/unbound/settings/set", map[string]any{"unbound": map[string]any{"general": map[string]any{"cacheflush": v}}})
		return err
	}
	enabled := isOn(m["general"]["cacheflush"])
	if !enabled {
		if err := set("1"); err != nil {
			return err
		}
	}
	err = c.post(ctx, "/api/unbound/service/restart", nil, nil, nil)
	if !enabled {
		if restoreErr := set("0"); err == nil {
			err = restoreErr
		}
	}
	return err
}

func (b *Backend) Stats(ctx context.Context) (*service.Stats, error) {
	c, err := b.Client(ctx)
	if err != nil {
		return nil, err
	}
	s := &service.Stats{Top: []service.Count{}, TopBlocked: []service.Count{}, History: []service.Point{}, Queries: true}
	var enabled map[string]any
	if err := c.get(ctx, "/api/unbound/overview/is_enabled", nil, &enabled); err != nil {
		return nil, err
	}
	if s.Enabled = isOn(enabled["enabled"]); !s.Enabled {
		s.Queries = false
		return s, nil
	}
	type part struct {
		Total json.Number `json:"total"`
	}
	type top struct {
		Total     json.Number `json:"total"`
		Percent   json.Number `json:"pcnt"`
		Blocklist string      `json:"blocklist"`
		Policy    string      `json:"latest_policy_uuid"`
	}
	var raw struct {
		Total      json.Number     `json:"total"`
		Blocked    part            `json:"blocked"`
		Local      part            `json:"local"`
		Resolved   part            `json:"resolved"`
		StartTime  json.Number     `json:"start_time"`
		ListSize   json.Number     `json:"blocklist_size"`
		Top        json.RawMessage `json:"top"`
		TopBlocked json.RawMessage `json:"top_blocked"`
	}
	if err := c.get(ctx, "/api/unbound/overview/totals/20", nil, &raw); err != nil {
		return nil, err
	}
	num := func(n json.Number) int64 { f, _ := n.Float64(); return int64(f) }
	s.Total, s.Blocked, s.ListSize = num(raw.Total), num(raw.Blocked.Total), num(raw.ListSize)
	s.Cached = max(s.Total-num(raw.Resolved.Total)-s.Blocked, 0)
	if t := num(raw.StartTime); t > 0 {
		s.Since = store.Time(time.Unix(t, 0))
	}
	counts := func(raw json.RawMessage) []service.Count {
		var m map[string]top // an empty result arrives as a list
		_ = json.Unmarshal(raw, &m)
		out := []service.Count{}
		for name, v := range m {
			p, _ := v.Percent.Float64()
			out = append(out, service.Count{Name: strings.TrimSuffix(name, "."), Count: num(v.Total), Percent: p, List: v.Blocklist, Policy: v.Policy})
		}
		slices.SortFunc(out, func(a, z service.Count) int {
			return cmp.Or(cmp.Compare(z.Count, a.Count), cmp.Compare(a.Name, z.Name))
		})
		return out
	}
	s.Top, s.TopBlocked = counts(raw.Top), counts(raw.TopBlocked)
	var rolling json.RawMessage
	if err := c.get(ctx, "/api/unbound/overview/_rolling/24", nil, &rolling); err == nil {
		var points map[string]map[string]any
		_ = json.Unmarshal(rolling, &points)
		hours := map[int64]*service.Point{}
		for stamp, v := range points {
			t, err := strconv.ParseInt(stamp, 10, 64)
			if err != nil {
				continue
			}
			h := t - t%3600
			if hours[h] == nil {
				hours[h] = &service.Point{Time: store.Time(time.Unix(h, 0))}
			}
			hours[h].Total += int64(toInt(v["total"]))
			hours[h].Blocked += int64(toInt(v["blocked"]))
			hours[h].Cached += int64(toInt(v["cached"]) + toInt(v["local"]))
		}
		for _, p := range hours {
			s.History = append(s.History, *p)
		}
		slices.SortFunc(s.History, func(a, z service.Point) int { return cmp.Compare(a.Time, z.Time) })
	}
	return s, nil
}

func (b *Backend) ResetStats(ctx context.Context) error {
	c, err := b.Client(ctx)
	if err != nil {
		return err
	}
	return c.post(ctx, "/api/unbound/overview/reset", nil, nil, nil)
}

// Query is a single entry of the firewall's query log. It is passed on for
// display and never stored.
type Query struct {
	Time   string `json:"time"`
	Client string `json:"client"`
	Domain string `json:"domain"`
	Type   string `json:"type"`
	Action string `json:"action"`
	Source string `json:"source"`
	RCode  string `json:"rcode"`
	List   string `json:"list"`
	Policy string `json:"policy"`
}

func (b *Backend) Queries(ctx context.Context, search string) ([]Query, error) {
	c, err := b.Client(ctx)
	if err != nil {
		return nil, err
	}
	var g grid
	if err := c.post(ctx, "/api/unbound/overview/search_queries", nil, map[string]any{"current": 1, "rowCount": 1000, "searchPhrase": search, "sort": map[string]any{}}, &g); err != nil {
		return nil, err
	}
	out := []Query{}
	for _, r := range g.Rows {
		q := Query{Time: plain(r["time"]), Client: plain(r["client"]), Domain: strings.TrimSuffix(plain(r["domain"]), "."), Type: plain(r["type"]),
			Action: plain(r["action"]), Source: plain(r["source"]), RCode: plain(r["rcode"]), List: plain(r["blocklist"]), Policy: plain(r["uuid"])}
		if t, err := strconv.ParseInt(q.Time, 10, 64); err == nil {
			q.Time = store.Time(time.Unix(t, 0))
		}
		out = append(out, q)
	}
	return out, nil
}

func (b *Backend) Logs(ctx context.Context, search, severity string, since time.Time) ([]service.LogLine, error) {
	c, err := b.Client(ctx)
	if err != nil {
		return nil, err
	}
	q := url.Values{"searchPhrase": {search}, "severity": {severity}, "validFrom": {"0"}}
	if !since.IsZero() {
		q.Set("validFrom", strconv.FormatInt(since.Unix(), 10))
	}
	var g grid
	if err := c.post(ctx, "/api/diagnostics/log/core/resolver", q, map[string]any{"current": 1, "rowCount": 1000, "searchPhrase": search, "severity": severity, "validFrom": q.Get("validFrom"), "sort": map[string]any{}}, &g); err != nil {
		return nil, err
	}
	out := []service.LogLine{}
	for _, r := range g.Rows {
		out = append(out, service.LogLine{Time: plain(r["timestamp"]), Level: strings.ToLower(plain(r["severity"])), Message: plain(r["line"])})
	}
	return out, nil
}

// Listings of the diagnostics API.
var tables = map[string]string{
	"cache": "dumpcache", "servers": "dumpinfra", "data": "listlocaldata", "zones": "listlocalzones", "insecure": "listinsecure", "counters": "stats",
}

func (b *Backend) Table(ctx context.Context, name string) (service.Table, error) {
	path, ok := tables[name]
	if !ok {
		return service.Table{}, apperr.NotFound("not_found")
	}
	c, err := b.Client(ctx)
	if err != nil {
		return service.Table{}, err
	}
	var raw json.RawMessage
	if err := c.get(ctx, "/api/unbound/diagnostics/"+path, nil, &raw); err != nil {
		return service.Table{}, err
	}
	return service.RawTable(raw, 5000), nil
}

// Lease is a DHCP lease whose name the resolver actually answers.
type Lease struct {
	ID        string `json:"id"`
	Host      string `json:"host"`
	Zone      string `json:"zone"`
	Type      string `json:"type"`
	Value     string `json:"value"`
	Static    bool   `json:"static"`
	Provider  string `json:"provider"`
	Interface string `json:"interface"`
	Deletable bool   `json:"deletable"`
}

var leaseSources = []struct{ provider, path string }{
	{"isc", "/api/dhcpv4/leases/search_lease"},
	{"isc", "/api/dhcpv6/leases/search_lease"},
	{"kea-v4", "/api/kea/leases4/search"},
	{"kea-v6", "/api/kea/leases6/search"},
	{"dnsmasq", "/api/dnsmasq/leases/search"},
}

// Leases combines active DHCP leases with the local data of the resolver.
// Leases without a matching DNS answer are left out.
func (b *Backend) Leases(ctx context.Context, zones []string) ([]Lease, error) {
	c, err := b.Client(ctx)
	if err != nil {
		return nil, err
	}
	var raw struct {
		Data []map[string]any `json:"data"`
	}
	if err := c.get(ctx, "/api/unbound/diagnostics/listlocaldata", nil, &raw); err != nil {
		return nil, err
	}
	names := map[netip.Addr][]string{}
	for _, r := range raw.Data {
		a, err := netip.ParseAddr(plain(r["value"]))
		if err != nil {
			continue
		}
		if n, ok := dnsmodel.NormalizeName(plain(r["name"])); ok && !slices.Contains(names[a], n) {
			names[a] = append(names[a], n)
		}
	}
	out, seen, reached := []Lease{}, map[string]bool{}, false
	var last error
	for _, src := range leaseSources {
		rows, err := c.search(ctx, src.path)
		if err != nil {
			if apperr.CodeOf(err) != "opnsense_missing" {
				last = err
			}
			continue
		}
		reached = true
		for _, l := range rows {
			a, err := netip.ParseAddr(plain(l["address"]))
			if err != nil {
				continue
			}
			hostname := strings.ToLower(strings.TrimSuffix(plain(l["hostname"]), "."))
			if hostname == "" || !activeLease(l) {
				continue
			}
			for _, n := range names[a] {
				if n != hostname && !strings.HasPrefix(n, hostname+".") {
					continue
				}
				id := "lease|" + src.provider + "|" + a.String() + "|" + n
				if seen[id] {
					continue
				}
				seen[id] = true
				e := Lease{ID: id, Type: "A", Value: a.String(), Provider: src.provider, Deletable: src.provider != "dnsmasq",
					Static: plain(l["lease_type"]) == "static" || plain(l["type"]) == "static", Interface: cmp.Or(plain(l["if_descr"]), plain(l["interface"]))}
				if a.Is6() {
					e.Type = "AAAA"
				}
				e.Host, e.Zone = dnsmodel.SplitName(n, zones)
				out = append(out, e)
			}
		}
	}
	if !reached && last != nil {
		return nil, last
	}
	slices.SortFunc(out, func(x, y Lease) int { return cmp.Compare(x.ID, y.ID) })
	return out, nil
}

func activeLease(l map[string]any) bool {
	switch strings.ToLower(plain(l["state"])) {
	case "", "0", "active", "bound", "online":
	default:
		return false
	}
	raw := cmp.Or(plain(l["expire"]), plain(l["expires"]), plain(l["ends"]))
	if t, err := strconv.ParseInt(raw, 10, 64); err == nil && t > 0 {
		return time.Unix(t, 0).After(time.Now())
	}
	return true
}

func (b *Backend) DeleteLeases(ctx context.Context, ids []string) error {
	c, err := b.Client(ctx)
	if err != nil {
		return err
	}
	for _, id := range ids {
		parts := strings.Split(id, "|")
		if len(parts) != 4 || parts[0] != "lease" {
			return apperr.Bad("not_found")
		}
		a, err := netip.ParseAddr(parts[2])
		if err != nil {
			return apperr.Bad("not_found")
		}
		path := map[string]string{"isc": "/api/dhcpv4/leases/del_lease/", "kea-v4": "/api/kea/leases4/del_lease/", "kea-v6": "/api/kea/leases6/del_lease/"}[parts[1]]
		if path == "" {
			return apperr.Bad("lease_not_deletable")
		}
		if parts[1] == "isc" && a.Is6() {
			path = "/api/dhcpv6/leases/del_lease/"
		}
		if err := c.post(ctx, path+url.PathEscape(a.String()), nil, nil, nil); err != nil {
			return err
		}
	}
	return nil
}

const (
	cronCommand     = "unbound dnsbl"
	cronDescription = "Update Unbound DNSBLs"
)

// Schedule is the daily update time of the blocklists ("HH:MM", empty = off).
func (b *Backend) Schedule(ctx context.Context) (string, error) {
	_, job, err := b.cronJob(ctx)
	if err != nil || job == nil || !isOn(job["enabled"]) {
		return "", err
	}
	h, errH := strconv.Atoi(plain(job["hours"]))
	m, errM := strconv.Atoi(plain(job["minutes"]))
	if errH != nil || errM != nil {
		return "custom", nil
	}
	return time.Date(2000, 1, 1, h, m, 0, 0, time.UTC).Format("15:04"), nil
}

func (b *Backend) cronJob(ctx context.Context) (string, map[string]any, error) {
	c, err := b.Client(ctx)
	if err != nil {
		return "", nil, err
	}
	rows, err := c.search(ctx, "/api/cron/settings/search_jobs")
	if err != nil {
		return "", nil, err
	}
	for _, r := range rows {
		if plain(r["command"]) == cronCommand || plain(r["description"]) == cronDescription {
			var d struct {
				Job map[string]any `json:"job"`
			}
			id := plain(r["uuid"])
			err := c.get(ctx, "/api/cron/settings/get_job/"+id, nil, &d)
			return id, d.Job, err
		}
	}
	return "", nil, nil
}

// SetSchedule manages a cron job on the firewall.
func (b *Backend) SetSchedule(ctx context.Context, at string) error {
	id, _, err := b.cronJob(ctx)
	if err != nil {
		return err
	}
	c, err := b.Client(ctx)
	if err != nil {
		return err
	}
	job := map[string]any{"enabled": "0"}
	if at != "" {
		t, err := time.Parse("15:04", at)
		if err != nil {
			return apperr.Bad("invalid_time").On("time")
		}
		job = map[string]any{"enabled": "1", "minutes": strconv.Itoa(t.Minute()), "hours": strconv.Itoa(t.Hour()), "days": "*", "months": "*", "weekdays": "*",
			"who": "root", "command": cronCommand, "description": cronDescription}
	}
	switch {
	case id == "" && at == "":
		return nil
	case id == "":
		job["origin"] = "unbound-dns-manager"
		_, err = c.mutate(ctx, "/api/cron/settings/add_job", map[string]any{"job": job})
	default:
		_, err = c.mutate(ctx, "/api/cron/settings/set_job/"+id, map[string]any{"job": job})
	}
	if err != nil {
		return err
	}
	return c.post(ctx, "/api/cron/service/reconfigure", nil, nil, nil)
}

// UpdateBlocklists downloads the lists again.
func (b *Backend) UpdateBlocklists(ctx context.Context) error {
	c, err := b.Client(ctx)
	if err != nil {
		return err
	}
	return c.post(ctx, "/api/unbound/service/dnsbl", nil, nil, nil)
}

// Provider is a list that the firewall offers by name.
type Provider struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Group string `json:"group"`
}

func (b *Backend) Providers(ctx context.Context) ([]Provider, error) {
	c, err := b.Client(ctx)
	if err != nil {
		return nil, err
	}
	var d struct {
		Blocklist struct {
			Type map[string]struct {
				Value string `json:"value"`
				Group string `json:"optgroup"`
			} `json:"type"`
		} `json:"blocklist"`
	}
	if err := c.get(ctx, "/api/unbound/settings/get_dnsbl", nil, &d); err != nil {
		return nil, err
	}
	out := []Provider{}
	for id, p := range d.Blocklist.Type {
		if id != "" {
			out = append(out, Provider{ID: id, Name: p.Value, Group: p.Group})
		}
	}
	slices.SortFunc(out, func(a, z Provider) int { return cmp.Or(cmp.Compare(a.Group, z.Group), cmp.Compare(a.Name, z.Name)) })
	return out, nil
}

// Lookup sends a test query to the DNS service of the firewall.
func (b *Backend) Lookup(ctx context.Context, name, qtype string) (*dnsquery.Result, error) {
	u, err := url.Parse(b.settings.Get(settings.OPNsenseURL))
	if err != nil || u.Hostname() == "" {
		return nil, apperr.Conflict("opnsense_not_configured")
	}
	c, err := b.Client(ctx)
	if err != nil {
		return nil, err
	}
	port := 53
	if m, err := c.model(ctx); err == nil {
		if p := toInt(m["general"]["port"]); p > 0 {
			port = p
		}
	}
	res, err := dnsquery.Lookup(ctx, u.Hostname(), port, name, qtype)
	if err != nil {
		return nil, err
	}
	res.Resolver = Name
	ds, err := b.Dataset(ctx)
	if err != nil {
		return nil, err
	}
	for _, r := range ds.Records {
		res.Local = res.Local || r.Enabled && r.Name() == res.Name
	}
	for _, l := range ds.Links {
		res.Local = res.Local || l.Enabled && l.Name() == res.Name
	}
	return res, nil
}
