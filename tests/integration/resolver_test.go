// Package integration runs the backends against real or simulated services.
package integration

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"unbound-dns-manager/internal/apperr"
	"unbound-dns-manager/internal/config"
	"unbound-dns-manager/internal/dnsmodel"
	"unbound-dns-manager/internal/dnsquery"
	"unbound-dns-manager/internal/resolver"
	"unbound-dns-manager/internal/secretbox"
	"unbound-dns-manager/internal/settings"
	"unbound-dns-manager/internal/store"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).Port
}

func newStore(t *testing.T) (*store.DB, *settings.Store, string) {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "app.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	box, err := secretbox.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := settings.New(db, box)
	if err != nil {
		t.Fatal(err)
	}
	return db, st, dir
}

func testLog(t *testing.T) *slog.Logger {
	return slog.New(slog.NewTextHandler(testWriter{t}, nil))
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimSpace(string(p)))
	return len(p), nil
}

// ownAddress returns a non-loopback address of the test machine.
func ownAddress(t *testing.T) netip.Addr {
	t.Helper()
	list, _ := net.InterfaceAddrs()
	for _, a := range list {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok && ip.Unmap().Is4() && !ip.Unmap().IsLoopback() {
				return ip.Unmap()
			}
		}
	}
	t.Skip("no network interface")
	return netip.Addr{}
}

func startResolver(t *testing.T) (*resolver.Backend, *settings.Store, config.Resolver) {
	t.Helper()
	if _, err := exec.LookPath("unbound"); err != nil {
		t.Skip("unbound is not installed")
	}
	db, st, dataDir := newStore(t)
	shared := t.TempDir()
	cfg := config.Resolver{Dir: shared, StateDir: t.TempDir(), Host: "127.0.0.1", Port: freePort(t), ControlPort: freePort(t)}
	b := resolver.New(db, st, cfg, dataDir, "test", testLog(t))
	if err := b.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{}, 2)
	go func() {
		if err := resolver.Supervise(ctx, cfg, slog.New(slog.DiscardHandler)); err != nil {
			t.Error(err)
		}
		done <- struct{}{}
	}()
	go func() { b.Run(ctx); done <- struct{}{} }()
	t.Cleanup(func() { cancel(); <-done; <-done })
	for range 100 {
		time.Sleep(200 * time.Millisecond)
		b.Wake()
		if s := b.State(); s.Reachable && s.Applied {
			return b, st, cfg
		}
	}
	t.Fatalf("resolver did not start: %+v", b.State())
	return nil, nil, cfg
}

func change(t *testing.T, b *resolver.Backend, ch dnsmodel.Changes) {
	t.Helper()
	ds, err := b.Dataset(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ops, err := ds.Apply(ch, b.Rules())
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Commit(t.Context(), store.Actor{Username: "test"}, ops); err != nil {
		t.Fatal(err)
	}
	if s := b.State(); !s.Applied {
		t.Fatalf("not applied: %+v %v", s.Error, s.Error.Params)
	}
}

func expect(t *testing.T, b *resolver.Backend, name, qtype, rcode string, values ...string) *dnsquery.Result {
	t.Helper()
	res, err := b.Lookup(t.Context(), name, qtype)
	if err != nil {
		t.Fatalf("%s %s: %v", name, qtype, err)
	}
	got := []string{}
	for _, a := range res.Answers {
		got = append(got, a.Value)
	}
	if res.RCode != rcode || strings.Join(got, "|") != strings.Join(values, "|") {
		t.Errorf("%s %s: want %s %v, got %s %v", name, qtype, rcode, values, res.RCode, got)
	}
	return res
}

func TestResolver(t *testing.T) {
	b, st, cfg := startResolver(t)
	a := func(host, zone, typ, value string) dnsmodel.Record {
		return dnsmodel.Record{Enabled: true, Host: host, Zone: zone, Type: typ, Value: value, PTR: host == "nas"}
	}
	uptime := func() int {
		s, err := b.ServiceStatus(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return s.Uptime
	}
	change(t, b, dnsmodel.Changes{Records: dnsmodel.Set[dnsmodel.Record]{Create: []dnsmodel.Record{
		a("nas", "lab.example.com", "A", "192.0.2.10"), a("nas", "lab.example.com", "AAAA", "2001:db8::10"), a("*", "wild.example.com", "A", "192.0.2.50"),
		a("one", "wild.example.com", "A", "192.0.2.51"), a("", "mail.example.com", "MX", "mx.example.com"), a("", "text.example.com", "TXT", `v=spf1 "a" \ -all`),
	}}})
	expect(t, b, "nas.lab.example.com", "A", "NOERROR", "192.0.2.10")
	expect(t, b, "nas.lab.example.com", "AAAA", "NOERROR", "2001:db8::10")
	expect(t, b, "any.wild.example.com", "A", "NOERROR", "192.0.2.50")
	expect(t, b, "one.wild.example.com", "A", "NOERROR", "192.0.2.51")
	expect(t, b, "192.0.2.10", "PTR", "NOERROR", "nas.lab.example.com.")
	expect(t, b, "text.example.com", "TXT", "NOERROR", `"v=spf1 \"a\" \\ -all"`)
	if r := expect(t, b, "nas.lab.example.com", "A", "NOERROR", "192.0.2.10"); !r.Local {
		t.Error("local answer is not marked")
	}

	// Aliases and single changes arrive without a restart of the service.
	change(t, b, dnsmodel.Changes{Aliases: dnsmodel.Set[dnsmodel.Alias]{Create: []dnsmodel.Alias{{Enabled: true, Host: "files", Zone: "lab.example.com", Target: "nas.lab.example.com"}}}})
	expect(t, b, "files.lab.example.com", "A", "NOERROR", "192.0.2.10")
	expect(t, b, "files.lab.example.com", "AAAA", "NOERROR", "2001:db8::10")
	ds, _ := b.Dataset(t.Context())
	for _, r := range ds.Records {
		if r.Name() == "nas.lab.example.com" && r.Type == "A" {
			n := *r
			n.Value = "192.0.2.11"
			change(t, b, dnsmodel.Changes{Records: dnsmodel.Set[dnsmodel.Record]{Update: []dnsmodel.Record{n}}})
		}
	}
	expect(t, b, "files.lab.example.com", "A", "NOERROR", "192.0.2.11")
	expect(t, b, "192.0.2.10", "PTR", "NXDOMAIN")
	expect(t, b, "192.0.2.11", "PTR", "NOERROR", "nas.lab.example.com.")

	// Blocklists: entries, exceptions and downloaded lists.
	addr := ownAddress(t)
	list := "# comment\n0.0.0.0 ads.example.net\n||tracker.example.net^\nallowed.example.net\n"
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(list)) }))
	l, err := net.Listen("tcp", net.JoinHostPort(addr.String(), "0"))
	if err != nil {
		t.Fatal(err)
	}
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)
	block := dnsmodel.Blocklist{Enabled: true, Name: "ads", URLs: []string{"http://127.0.0.1:9/list.txt"}, Wildcards: []string{"blocked.example.net"}, NXDomain: true, Allow: []string{"allowed.example.net"}}
	change(t, b, dnsmodel.Changes{Blocklists: dnsmodel.Set[dnsmodel.Blocklist]{Create: []dnsmodel.Blocklist{block}}})
	waitFor(t, func() bool { s, _ := b.Sources(t.Context()); return len(s) == 1 && s[0].Error != "" })
	if s, _ := b.Sources(t.Context()); s[0].Error != "target_blocked" {
		t.Errorf("private download target was not refused: %+v", s)
	}
	if err := st.Set(t.Context(), map[string]string{settings.BlocklistTargets: addr.String()}); err != nil {
		t.Fatal(err)
	}
	ds, _ = b.Dataset(t.Context())
	for _, l := range ds.Blocklists {
		block = *l
	}
	block.URLs = []string{srv.URL + "/list.txt"}
	change(t, b, dnsmodel.Changes{Blocklists: dnsmodel.Set[dnsmodel.Blocklist]{Update: []dnsmodel.Blocklist{block}}})
	waitFor(t, func() bool {
		s, _ := b.Sources(t.Context())
		return len(s) == 1 && s[0].Error == "" && s[0].Entries == 3 && b.State().Applied
	})
	for _, n := range []string{"ads.example.net", "tracker.example.net", "sub.tracker.example.net", "x.blocked.example.net"} {
		if r := expect(t, b, n, "A", "NXDOMAIN"); r.Blocked != "ads" {
			t.Errorf("%s: not reported as blocked: %+v", n, r)
		}
	}
	if r, err := b.Lookup(t.Context(), "allowed.example.net", "A"); err == nil && r.Blocked != "" {
		t.Error("exception is ignored")
	}

	// Access rules.
	res, err := dnsquery.Lookup(t.Context(), addr.String(), cfg.Port, "nas.lab.example.com", "A")
	if err != nil {
		t.Fatal(err)
	}
	if want := map[bool]string{true: "NOERROR", false: "REFUSED"}[addr.IsPrivate()]; res.RCode != want {
		t.Errorf("query from %s: %s", addr, res.RCode)
	}
	var acl *dnsmodel.ACL
	ds, _ = b.Dataset(t.Context())
	for _, x := range ds.ACLs {
		acl = x
	}
	n := *acl
	n.Networks, n.Action = []string{addr.String() + "/32"}, "refuse"
	change(t, b, dnsmodel.Changes{ACLs: dnsmodel.Set[dnsmodel.ACL]{Update: []dnsmodel.ACL{n}}})
	if res, err = dnsquery.Lookup(t.Context(), addr.String(), cfg.Port, "nas.lab.example.com", "A"); err != nil || res.RCode != "REFUSED" {
		t.Errorf("refused network got an answer: %+v %v", res, err)
	}
	expect(t, b, "nas.lab.example.com", "A", "NOERROR", "192.0.2.11")

	// Forwarding needs a server for all names.
	if err := b.SetMode(t.Context(), resolver.ModeForward); apperr.CodeOf(err) != "forward_required" {
		t.Errorf("forwarding without a server: %v", err)
	}

	if st, err := b.Stats(t.Context()); err != nil || st.Total == 0 || st.Blocked < 4 {
		t.Errorf("counters: %+v %v", st, err)
	}
	for _, name := range []string{"cache", "servers", "data", "zones", "insecure", "counters"} {
		if tab, err := b.Table(t.Context(), name); err != nil || len(tab.Columns) == 0 {
			t.Errorf("table %s: %+v %v", name, tab, err)
		}
	}
	if lines, err := b.Logs(t.Context(), "", "", time.Time{}); err != nil || len(lines) == 0 || lines[0].Time == "" {
		t.Errorf("log: %+v %v", lines, err)
	}
	if err := b.FlushName(t.Context(), "example.net"); err != nil {
		t.Error(err)
	}

	// A restart keeps the configuration.
	time.Sleep(1100 * time.Millisecond)
	before := uptime()
	if err := b.Control(t.Context(), "restart"); err != nil {
		t.Fatal(err)
	}
	if after := uptime(); after > before+2 {
		t.Errorf("service did not restart: %d %d", before, after)
	}
	expect(t, b, "files.lab.example.com", "A", "NOERROR", "192.0.2.11")

	// Every option combination must result in a valid configuration.
	for _, values := range []map[string]any{
		{"dnssec": false, "rebinding": false, "browser_dns": true, "hide_server": false, "aggressive_nsec": false, "qname_strict": true},
		{"prefetch": false, "serve_expired": true, "serve_expired_ttl": 3600, "cache_mb": 8, "min_ttl": 60, "max_ttl": 3600, "max_negative_ttl": 60},
		{"outgoing": "ipv4", "dns64": true, "dns64_prefix": "64:ff9b::/96", "edns_buffer": 1400, "threads": 1, "log_servfail": true, "verbosity": 0},
		{"dnssec": true, "rebinding": true, "private_domains": []any{"lab.example.com"}},
	} {
		if err := b.SetOptions(t.Context(), values); err != nil {
			t.Fatal(err)
		}
		if s := b.State(); !s.Applied {
			t.Errorf("options %v: %+v %v", values, s.Error, s.Error.Params)
		}
	}
	entries, _ := os.ReadDir(cfg.Dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".next") {
			t.Errorf("temporary file remains: %s", e.Name())
		}
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for range 150 {
		if ok() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("condition not reached in time")
}

// TestResolverForwarding uses a second server as upstream.
func TestResolverForwarding(t *testing.T) {
	upstream, _, ucfg := startResolver(t)
	change(t, upstream, dnsmodel.Changes{Records: dnsmodel.Set[dnsmodel.Record]{Create: []dnsmodel.Record{{Enabled: true, Host: "www", Zone: "upstream.example.org", Type: "A", Value: "198.51.100.7"}}}})
	change(t, upstream, dnsmodel.Changes{ACLs: dnsmodel.Set[dnsmodel.ACL]{Create: []dnsmodel.ACL{{Enabled: true, Name: "test", Action: "allow", Networks: []string{ownAddress(t).String() + "/32"}}}}})
	b, _, _ := startResolver(t)
	if err := b.SetOptions(t.Context(), map[string]any{"dnssec": false}); err != nil {
		t.Fatal(err)
	}
	fw := func(domain string, enabled bool) dnsmodel.Forward {
		return dnsmodel.Forward{Enabled: enabled, Domain: domain, Server: ownAddress(t).String(), Port: ucfg.Port}
	}
	change(t, b, dnsmodel.Changes{Forwards: dnsmodel.Set[dnsmodel.Forward]{Create: []dnsmodel.Forward{fw("upstream.example.org", true)}}})
	expect(t, b, "www.upstream.example.org", "A", "NOERROR", "198.51.100.7")
	change(t, b, dnsmodel.Changes{Forwards: dnsmodel.Set[dnsmodel.Forward]{Create: []dnsmodel.Forward{fw("", true)}}})
	if err := b.SetMode(t.Context(), resolver.ModeForward); err != nil {
		t.Fatal(err)
	}
	if s := b.State(); !s.Applied {
		t.Fatalf("%+v", s.Error)
	}
	ds, _ := b.Dataset(t.Context())
	for id, f := range ds.Forwards {
		if f.Domain == "" {
			ops, err := ds.Apply(dnsmodel.Changes{Forwards: dnsmodel.Set[dnsmodel.Forward]{Delete: []string{id}}}, b.Rules())
			if err != nil {
				t.Fatal(err)
			}
			if err := b.Commit(t.Context(), store.Actor{}, ops); apperr.CodeOf(err) != "forward_required" {
				t.Errorf("last server was removed: %v", err)
			}
			break
		}
	}
}
