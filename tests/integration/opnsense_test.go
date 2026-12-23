package integration

import (
	"context"
	"encoding/pem"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"unbound-dns-manager/internal/apperr"
	"unbound-dns-manager/internal/config"
	"unbound-dns-manager/internal/core"
	"unbound-dns-manager/internal/dnsmodel"
	"unbound-dns-manager/internal/netguard"
	"unbound-dns-manager/internal/opnsense"
	"unbound-dns-manager/internal/resolver"
	"unbound-dns-manager/internal/settings"
	"unbound-dns-manager/internal/store"
	"unbound-dns-manager/internal/trust"
	"unbound-dns-manager/tests/firewallsim"
)

type firewall struct {
	sim *firewallsim.Sim
	b   *opnsense.Backend
	st  *settings.Store
	db  *store.DB
	url string
	dir string
}

func startFirewall(t *testing.T, tlsServer bool) *firewall {
	t.Helper()
	db, st, dir := newStore(t)
	f := &firewall{sim: firewallsim.New(), st: st, db: db, dir: dir}
	var srv *httptest.Server
	if tlsServer {
		srv = httptest.NewTLSServer(f.sim)
	} else {
		srv = httptest.NewServer(f.sim)
	}
	t.Cleanup(srv.Close)
	f.url = srv.URL
	f.b = opnsense.New(db, st, &trust.Store{DB: db}, testLog(t), netguard.Policy{AllowPrivate: true, AllowLoopback: true}, "test")
	if err := st.Set(t.Context(), map[string]string{settings.OPNsenseURL: srv.URL, settings.OPNsenseKey: firewallsim.Key, settings.OPNsenseSecret: firewallsim.Secret}); err != nil {
		t.Fatal(err)
	}
	f.b.Reset()
	return f
}

func (f *firewall) run(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.b.Run(ctx, func() bool { return true }); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
}

func (f *firewall) change(t *testing.T, ch dnsmodel.Changes) {
	t.Helper()
	ds, err := f.b.Dataset(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ops, err := ds.Apply(ch, f.b.Rules())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.b.Commit(t.Context(), store.Actor{Username: "test"}, ops); err != nil {
		t.Fatal(err)
	}
}

func (f *firewall) settled(t *testing.T) {
	t.Helper()
	waitFor(t, func() bool {
		s, err := f.b.Status(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return s.Pending == 0 && len(s.Queue) == 0
	})
}

func TestFirewallSync(t *testing.T) {
	for _, old := range []bool{false, true} {
		f := startFirewall(t, false)
		f.sim.OldGrid = old
		host := f.sim.Add("host", map[string]string{"enabled": "1", "hostname": "nas", "domain": "example.com", "rr": "A", "server": "192.0.2.10", "ttl": "", "addptr": "1", "description": ""})
		f.sim.Add("alias", map[string]string{"enabled": "1", "hostname": "files", "domain": "example.com", "host": host, "description": ""})
		f.sim.Add("acl", map[string]string{"enabled": "1", "name": "guests", "action": "refuse_non_local", "networks": "198.51.100.0/24", "description": ""})
		for _, s := range f.b.Check(t.Context()) {
			if !s.OK {
				t.Fatalf("check %s: %v", s.Key, s.Error)
			}
		}
		if err := f.b.Refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
		ds, _ := f.b.Dataset(t.Context())
		if a := ds.Aliases(); len(ds.Records) != 1 || len(a) != 1 || a[0].Target != "nas.example.com" {
			t.Fatalf("old=%v: unexpected data: %+v %+v", old, ds.Records, a)
		}
		for _, a := range ds.ACLs {
			if a.Action != "refuse_non_local" {
				t.Errorf("old=%v: access rule: %+v", old, a)
			}
		}
		f.run(t)

		// Create A and AAAA together with an alias in one step.
		f.change(t, dnsmodel.Changes{Records: dnsmodel.Set[dnsmodel.Record]{Create: []dnsmodel.Record{
			{Enabled: true, Host: "web", Zone: "example.com", Type: "A", Value: "192.0.2.20"}, {Enabled: true, Host: "web", Zone: "example.com", Type: "AAAA", Value: "2001:db8::20"}}}})
		f.change(t, dnsmodel.Changes{Aliases: dnsmodel.Set[dnsmodel.Alias]{Create: []dnsmodel.Alias{{Enabled: true, Host: "www", Zone: "example.com", Target: "web.example.com"}}}})
		f.settled(t)
		if h, a := len(f.sim.Rows("host")), len(f.sim.Rows("alias")); h != 3 || a != 3 {
			t.Fatalf("firewall has %d hosts and %d aliases", h, a)
		}
		waitFor(t, func() bool { return f.sim.ActiveRows("host") == 3 })

		// Deleting the target removes its aliases as well.
		ds, _ = f.b.Dataset(t.Context())
		var del []string
		for id, r := range ds.Records {
			if r.Host == "web" {
				del = append(del, id)
			}
		}
		f.change(t, dnsmodel.Changes{Records: dnsmodel.Set[dnsmodel.Record]{Delete: del}})
		f.settled(t)
		if h, a := len(f.sim.Rows("host")), len(f.sim.Rows("alias")); h != 1 || a != 1 {
			t.Fatalf("after delete: %d hosts, %d aliases", h, a)
		}
	}
}

func TestFirewallFailures(t *testing.T) {
	f := startFirewall(t, false)
	if err := f.b.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	add := func(host, value string) {
		f.change(t, dnsmodel.Changes{Records: dnsmodel.Set[dnsmodel.Record]{Create: []dnsmodel.Record{{Enabled: true, Host: host, Zone: "example.com", Type: "A", Value: value}}}})
	}
	f.run(t)

	// The answer to a successful creation gets lost: no duplicate may appear.
	f.sim.Fail["unbound/settings/add_host_override"] = true
	add("lost", "192.0.2.30")
	f.settled(t)
	if n := len(f.sim.Rows("host")); n != 1 {
		t.Fatalf("lost answer resulted in %d entries", n)
	}

	// The firewall refuses a name: the change waits for a decision.
	add("under_score", "192.0.2.31")
	waitFor(t, func() bool { s, _ := f.b.Status(t.Context()); return s.Failed == 1 })
	s, _ := f.b.Status(t.Context())
	t.Logf("refused: %+v", s.Queue[0])
	add("later", "192.0.2.32")
	waitFor(t, func() bool { return len(f.sim.Rows("host")) == 2 })
	if err := f.b.Discard(t.Context(), []int64{s.Queue[0].ID}); err != nil {
		t.Fatal(err)
	}
	ds, _ := f.b.Dataset(t.Context())
	for _, r := range ds.Records {
		if r.Host == "under_score" {
			t.Error("discarded record remains")
		}
	}
	f.settled(t)
}

func TestFirewallCertificate(t *testing.T) {
	f := startFirewall(t, true)
	steps := f.b.Check(t.Context())
	if steps[0].OK || steps[0].Error.Code != "opnsense_certificate" {
		t.Fatalf("unknown certificate was accepted: %+v", steps[0])
	}
	tr := &trust.Store{DB: f.db}
	cert, info, err := tr.Fetch(t.Context(), f.url, netguard.Policy{AllowLoopback: true})
	if err != nil || info.Fingerprint == "" {
		t.Fatal(err)
	}
	if _, err := tr.Import(t.Context(), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})); err != nil {
		t.Fatal(err)
	}
	f.b.Reset()
	if steps = f.b.Check(t.Context()); !steps[len(steps)-1].OK {
		t.Fatalf("confirmed certificate is refused: %+v", steps)
	}
}

func TestFirewallRuntime(t *testing.T) {
	f := startFirewall(t, false)
	f.sim.Leases = []map[string]any{{"address": "192.0.2.77", "hostname": "laptop", "if_descr": "LAN", "expire": time.Now().Add(time.Hour).Unix(), "state": "0"}}
	if err := f.b.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if s, err := f.b.Stats(t.Context()); err != nil || !s.Enabled || s.Total != 1200 || len(s.Top) != 2 || len(s.TopBlocked) != 1 || len(s.History) == 0 {
		t.Errorf("stats: %+v %v", s, err)
	}
	if q, err := f.b.Queries(t.Context(), ""); err != nil || len(q) != 2 {
		t.Errorf("queries: %+v %v", q, err)
	}
	if l, err := f.b.Leases(t.Context(), []string{"example.com"}); err != nil || len(l) != 1 || l[0].Host != "laptop" || l[0].Zone != "lan.example" {
		t.Errorf("leases: %+v %v", l, err)
	}
	if err := f.b.SetSchedule(t.Context(), "03:30"); err != nil {
		t.Fatal(err)
	}
	if at, err := f.b.Schedule(t.Context()); err != nil || at != "03:30" {
		t.Errorf("schedule: %q %v", at, err)
	}
	if p, err := f.b.Providers(t.Context()); err != nil || len(p) != 2 {
		t.Errorf("providers: %+v %v", p, err)
	}
	schema, values, err := f.b.Options(t.Context())
	if err != nil || len(schema) < 10 {
		t.Fatalf("options: %d %v", len(schema), err)
	}
	t.Logf("%d options, dnssec=%v", len(schema), values["general.dnssec"])
	if err := f.b.SetOptions(t.Context(), map[string]any{"general.dnssec": true}); err != nil {
		t.Fatal(err)
	}
	if f.sim.Model["general"]["dnssec"] != "1" {
		t.Error("option was not transferred")
	}
	for _, a := range []string{"restart", "stop", "start", "flush"} {
		if err := f.b.Control(t.Context(), a); err != nil {
			t.Errorf("%s: %v", a, err)
		}
	}
	if lines, err := f.b.Logs(t.Context(), "", "", time.Time{}); err != nil || len(lines) != 1 {
		t.Errorf("logs: %+v %v", lines, err)
	}
}

// TestActivation moves the entries of the firewall to the bundled resolver.
func TestActivation(t *testing.T) {
	f := startFirewall(t, false)
	host := f.sim.Add("host", map[string]string{"enabled": "1", "hostname": "nas", "domain": "example.com", "rr": "A", "server": "192.0.2.10", "ttl": "600", "addptr": "1", "description": "x"})
	f.sim.Add("alias", map[string]string{"enabled": "1", "hostname": "files", "domain": "example.com", "host": host, "description": ""})
	cfg := config.Resolver{Dir: t.TempDir(), StateDir: t.TempDir(), Host: "127.0.0.1", Port: freePort(t), ControlPort: freePort(t)}
	res := resolver.New(f.db, f.st, cfg, f.dir, "test", testLog(t))
	s := &core.Service{DB: f.db, Settings: f.st, OPNsense: f.b, Resolver: res, Log: testLog(t)}
	actor := store.Actor{Username: "test"}
	if err := s.Change(t.Context(), actor, dnsmodel.Changes{}); apperr.CodeOf(err) != "no_backend" {
		t.Fatalf("change without backend: %v", err)
	}
	if r, err := s.Activate(t.Context(), actor, core.Activation{Target: opnsense.Name}); err != nil || !r.OK {
		t.Fatalf("%+v %v", r, err)
	}
	if r, err := s.Activate(t.Context(), actor, core.Activation{Target: resolver.Name, Transfer: "add"}); err != nil || r.OK {
		t.Fatalf("activated without a running resolver: %+v %v", r, err)
	}
	if err := res.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{}, 2)
	go func() { _ = resolver.Supervise(ctx, cfg, testLog(t)); done <- struct{}{} }()
	go func() { res.Run(ctx); done <- struct{}{} }()
	t.Cleanup(func() { cancel(); <-done; <-done })
	waitFor(t, func() bool { res.Wake(); return res.State().Applied })
	r, err := s.Activate(t.Context(), actor, core.Activation{Target: resolver.Name, Transfer: "add"})
	if err != nil || !s.IsActive(resolver.Name) || r.Copied != 2 {
		t.Fatalf("%+v %v", r, err)
	}
	q, err := s.Lookup(t.Context(), "files.example.com", "A")
	if err != nil || len(q.Answers) != 1 || q.Answers[0].TTL != 600 {
		t.Fatalf("%+v %v", q, err)
	}
	v, err := s.View(t.Context())
	if err != nil || len(v.Zones) != 1 || v.Zones[0].Records != 1 || v.Zones[0].Aliases != 1 {
		t.Fatalf("%+v %v", v, err)
	}
	events, _, err := s.DB.AuditEvents(t.Context(), store.AuditFilter{Limit: 10})
	if err != nil || !slices.ContainsFunc(events, func(e store.AuditEvent) bool { return e.Action == "backend.activate" }) {
		t.Errorf("activation is not logged: %+v %v", events, err)
	}
}
