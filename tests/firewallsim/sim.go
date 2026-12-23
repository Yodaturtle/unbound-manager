// Package firewallsim imitates the parts of the OPNsense API that the
// application uses. It keeps saved and activated state apart like the original.
package firewallsim

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

const (
	Key    = "test-key"
	Secret = "test-secret"
)

type row map[string]string

type Sim struct {
	mu     sync.Mutex
	tables map[string]map[string]row
	Active map[string]map[string]row
	Model  map[string]map[string]any
	Leases []map[string]any
	Calls  []string
	// Fail lets the next request to a path fail after (true) or before (false)
	// it was processed.
	Fail map[string]bool
	// OldGrid returns displayed option texts like older versions.
	OldGrid bool
	Denied  map[string]bool
	Running bool
	cron    map[string]row
}

func New() *Sim {
	s := &Sim{tables: map[string]map[string]row{}, Active: map[string]map[string]row{}, Fail: map[string]bool{}, Denied: map[string]bool{}, Running: true, cron: map[string]row{},
		Model: map[string]map[string]any{
			"general": {"enabled": "1", "port": "53", "stats": "1", "dnssec": "0", "cacheflush": "0", "regdhcp": "1", "regdhcpdomain": "", "regdhcpstatic": "0",
				"local_zone_type": map[string]any{"transparent": map[string]any{"value": "transparent", "selected": 1}, "static": map[string]any{"value": "static", "selected": 0}}},
			"advanced": {"prefetch": "0", "hideidentity": "1", "cachemaxttl": "", "msgcachesize": "",
				"privatedomain": map[string]any{"example.test": map[string]any{"value": "example.test", "selected": 1}},
				"logverbosity":  map[string]any{"1": map[string]any{"value": "Level 1 (Default)", "selected": 1}}},
			"forwarding": {"enabled": "0"},
			"acls":       {"default_action": map[string]any{"allow": map[string]any{"value": "Allow", "selected": 1}, "deny": map[string]any{"value": "Deny", "selected": 0}}},
		}}
	for _, k := range []string{"host", "alias", "dot", "acl", "blocklist"} {
		s.tables[k] = map[string]row{}
	}
	return s
}

// Add inserts an object directly, as if it was created on the firewall.
func (s *Sim) Add(table string, values map[string]string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := uuid.NewString()
	s.tables[table][id] = values
	return id
}

func (s *Sim) Rows(table string) []map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []map[string]string{}
	for _, r := range s.tables[table] {
		out = append(out, r)
	}
	return out
}

func (s *Sim) ActiveRows(table string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.Active[table])
}

var endpoints = map[string]string{"host_override": "host", "host_alias": "alias", "forward": "dot", "dot": "dot", "acl": "acl", "dnsbl": "blocklist"}

func (s *Sim) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	user, pass, _ := r.BasicAuth()
	if user != Key || pass != Secret {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	path := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/"), "/")
	s.Calls = append(s.Calls, path)
	if s.Denied[path] {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	fail, broken := s.Fail[path]
	if broken {
		delete(s.Fail, path)
		if !fail {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
	}
	res, ok := s.handle(path, body)
	if broken {
		// The change took effect, but the answer is lost.
		if h, ok := w.(http.Hijacker); ok {
			if c, _, err := h.Hijack(); err == nil {
				_ = c.Close()
				return
			}
		}
	}
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}

func str(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

func (s *Sim) handle(path string, body map[string]any) (any, bool) {
	parts := strings.Split(path, "/")
	switch {
	case path == "unbound/settings/get":
		return map[string]any{"unbound": s.Model}, true
	case path == "unbound/settings/set":
		m, _ := body["unbound"].(map[string]any)
		for sec, v := range m {
			for k, val := range v.(map[string]any) {
				switch s.Model[sec][k].(type) {
				case map[string]any:
					opts := map[string]any{}
					for _, o := range strings.Split(str(val), ",") {
						opts[o] = map[string]any{"value": o, "selected": 1}
					}
					s.Model[sec][k] = opts
				default:
					s.Model[sec][k] = str(val)
				}
			}
		}
		return map[string]any{"result": "saved"}, true
	case strings.HasPrefix(path, "unbound/service/"):
		switch parts[2] {
		case "status":
			state := "stopped"
			if s.Running {
				state = "running"
			}
			return map[string]any{"status": state}, true
		case "reconfigure", "reconfigure_general", "dnsbl":
			s.Active = map[string]map[string]row{}
			for t, rows := range s.tables {
				s.Active[t] = map[string]row{}
				for id, r := range rows {
					s.Active[t][id] = r
				}
			}
		case "stop":
			s.Running = false
		default:
			s.Running = true
		}
		return map[string]any{"status": "ok"}, true
	case strings.HasPrefix(path, "unbound/settings/"):
		return s.object(parts, body)
	case strings.HasPrefix(path, "unbound/overview/"):
		return s.overview(parts[2])
	case strings.HasPrefix(path, "unbound/diagnostics/"):
		if parts[2] == "listlocaldata" {
			data := []map[string]any{}
			for _, h := range s.tables["host"] {
				if h["rr"] == "A" || h["rr"] == "AAAA" {
					data = append(data, map[string]any{"name": h["hostname"] + "." + h["domain"] + ".", "ttl": "3600", "type": "IN", "rrtype": h["rr"], "value": h["server"]})
				}
			}
			for _, l := range s.Leases {
				data = append(data, map[string]any{"name": str(l["hostname"]) + ".lan.example.", "ttl": "3600", "type": "IN", "rrtype": "A", "value": l["address"]})
			}
			return map[string]any{"status": "ok", "data": data}, true
		}
		return map[string]any{"status": "ok", "data": []map[string]any{{"host": "example.test.", "ttl": "300", "type": "IN", "rrtype": "A", "value": "192.0.2.1"}}}, true
	case path == "kea/leases4/search":
		rows := []map[string]any{}
		rows = append(rows, s.Leases...)
		return map[string]any{"rows": rows, "total": len(rows)}, true
	case strings.HasPrefix(path, "kea/leases4/del_lease/"):
		for i, l := range s.Leases {
			if l["address"] == parts[3] {
				s.Leases = append(s.Leases[:i], s.Leases[i+1:]...)
				break
			}
		}
		return map[string]any{"status": "ok"}, true
	case path == "cron/settings/search_jobs":
		rows := []map[string]any{}
		for id, j := range s.cron {
			rows = append(rows, map[string]any{"uuid": id, "command": "Update Unbound DNSBLs", "description": j["description"]})
		}
		return map[string]any{"rows": rows}, true
	case strings.HasPrefix(path, "cron/settings/get_job/"):
		return map[string]any{"job": s.cron[parts[3]]}, true
	case path == "cron/settings/add_job", strings.HasPrefix(path, "cron/settings/set_job/"):
		id := uuid.NewString()
		if len(parts) > 3 {
			id = parts[3]
		}
		if s.cron[id] == nil {
			s.cron[id] = row{}
		}
		for k, v := range body["job"].(map[string]any) {
			s.cron[id][k] = str(v)
		}
		return map[string]any{"result": "saved", "uuid": id}, true
	case path == "cron/service/reconfigure":
		return map[string]any{"status": "ok"}, true
	case path == "diagnostics/log/core/resolver":
		return map[string]any{"rows": []map[string]any{{"timestamp": time.Now().Format(time.RFC3339), "severity": "Informational", "line": "[1:0] info: service started"}}}, true
	}
	return nil, false
}

func (s *Sim) object(parts []string, body map[string]any) (any, bool) {
	action, name, _ := strings.Cut(parts[2], "_")
	table, known := endpoints[name]
	if !known {
		return nil, false
	}
	id := ""
	if len(parts) > 3 {
		id = parts[3]
	}
	rows := s.tables[table]
	switch action {
	case "search":
		out := []map[string]any{}
		ids := []string{}
		for k := range rows {
			ids = append(ids, k)
		}
		sort.Strings(ids)
		for _, k := range ids {
			r := rows[k]
			if table == "dot" && r["type"] != name {
				continue
			}
			m := map[string]any{"uuid": k}
			for f, v := range r {
				m[f] = v
			}
			if table == "host" {
				m["isAlias"] = false
				if s.OldGrid {
					m["rr"] = r["rr"] + " (address)"
				}
			}
			if table == "acl" && s.OldGrid {
				m["action"] = strings.ToUpper(r["action"][:1]) + strings.ReplaceAll(r["action"][1:], "_", " ")
			}
			if table == "alias" && s.OldGrid {
				h := s.tables["host"][r["host"]]
				m["host"] = h["hostname"] + "." + h["domain"]
			}
			out = append(out, m)
		}
		return map[string]any{"rows": out, "total": len(out)}, true
	case "get":
		if table == "blocklist" {
			types := map[string]any{"ag": map[string]any{"value": "AdGuard List", "optgroup": "General Blocklists", "selected": 0}, "sb": map[string]any{"value": "Steven Black List", "optgroup": "General Blocklists", "selected": 0}}
			for _, t := range strings.Split(rows[id]["type"], ",") {
				if m, ok := types[t].(map[string]any); ok {
					m["selected"] = 1
				}
			}
			return map[string]any{"blocklist": map[string]any{"type": types}}, true
		}
		if table == "alias" {
			hosts := map[string]any{}
			for h := range s.tables["host"] {
				sel := 0
				if h == rows[id]["host"] {
					sel = 1
				}
				hosts[h] = map[string]any{"value": h, "selected": sel}
			}
			return map[string]any{"alias": map[string]any{"host": hosts}}, true
		}
		return map[string]any{}, true
	case "add", "set":
		wrapper := table
		in, _ := body[wrapper].(map[string]any)
		r := row{}
		if action == "set" {
			old, ok := rows[id]
			if !ok {
				return map[string]any{"result": "failed"}, true
			}
			for k, v := range old {
				r[k] = v
			}
		}
		for k, v := range in {
			r[k] = str(v)
		}
		if table == "dot" {
			r["type"] = name
		}
		if bad := s.validate(table, r); len(bad) > 0 {
			return map[string]any{"result": "failed", "validations": bad}, true
		}
		if action == "add" {
			id = uuid.NewString()
		}
		rows[id] = r
		return map[string]any{"result": "saved", "uuid": id}, true
	case "del":
		if _, ok := rows[id]; !ok {
			return map[string]any{"result": "not found"}, true
		}
		if table == "host" {
			for a, r := range s.tables["alias"] {
				if r["host"] == id {
					delete(s.tables["alias"], a)
				}
			}
		}
		delete(rows, id)
		return map[string]any{"result": "deleted"}, true
	}
	return nil, false
}

func (s *Sim) validate(table string, r row) map[string]string {
	bad := map[string]string{}
	switch table {
	case "host":
		if strings.Contains(r["hostname"], "_") {
			bad["host.hostname"] = "A valid hostname must be specified."
		}
		if a, err := netip.ParseAddr(r["server"]); (r["rr"] == "A" || r["rr"] == "AAAA") && (err != nil || a.Is4() != (r["rr"] == "A")) {
			bad["host.server"] = "A valid IP address must be specified."
		}
	case "alias":
		if s.tables["host"][r["host"]] == nil {
			bad["alias.host"] = "Related item not found"
		}
	case "acl":
		for _, n := range strings.Split(r["networks"], ",") {
			if _, err := netip.ParsePrefix(n); err != nil {
				bad["acl.networks"] = "Please specify a one or more valid network segment."
			}
		}
	}
	return bad
}

func (s *Sim) overview(name string) (any, bool) {
	now := time.Now().Unix()
	switch name {
	case "is_enabled":
		return map[string]any{"enabled": s.Model["general"]["stats"]}, true
	case "totals":
		return map[string]any{"total": 1200, "start_time": now - 86400, "blocklist_size": 5400, "blocked": map[string]any{"total": 120, "pcnt": 10}, "local": map[string]any{"total": 300, "pcnt": 25},
			"resolved":    map[string]any{"total": 400, "pcnt": 33.3},
			"top":         map[string]any{"www.example.org.": map[string]any{"total": 80, "pcnt": 6.7}, "cdn.example.net.": map[string]any{"total": 41, "pcnt": 3.4}},
			"top_blocked": map[string]any{"ads.example.net.": map[string]any{"total": 60, "pcnt": 5, "blocklist": "AdGuard List", "latest_policy_uuid": ""}}}, true
	case "_rolling", "rolling":
		out := map[string]any{}
		for i := range int64(144) {
			t := now - now%600 - i*600
			out[fmt.Sprint(t)] = map[string]any{"total": 8 + i%7, "blocked": i % 3, "cached": 3 + i%2, "local": 1}
		}
		return out, true
	case "search_queries":
		return map[string]any{"rows": []map[string]any{
			{"time": now - 30, "client": "192.0.2.20", "domain": "www.example.org.", "type": "A", "action": "Pass", "source": "Recursion", "rcode": "NOERROR", "blocklist": "", "uuid": ""},
			{"time": now - 45, "client": "192.0.2.21", "domain": "ads.example.net.", "type": "A", "action": "Block", "source": "Local", "rcode": "NOERROR", "blocklist": "AdGuard List", "uuid": ""},
		}}, true
	case "reset":
		return map[string]any{"status": "ok"}, true
	}
	return nil, false
}
