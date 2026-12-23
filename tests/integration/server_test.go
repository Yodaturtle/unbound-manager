package integration

import (
	"database/sql"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"unbound-dns-manager/internal/apperr"
	"unbound-dns-manager/internal/auth"
	"unbound-dns-manager/internal/legacy"
	"unbound-dns-manager/internal/privacy"
	"unbound-dns-manager/internal/secretbox"
	"unbound-dns-manager/internal/settings"
	"unbound-dns-manager/internal/trust"
)

type failure struct {
	Error apperr.Error `json:"error"`
}

func TestLocalLogin(t *testing.T) {
	a := startApp(t, "127.0.0.1")
	admin := newBrowser(t, a.url)
	if s := admin.call("GET", "/state", nil, nil); s != http.StatusUnauthorized {
		t.Fatalf("state without login: %d", s)
	}
	var f failure
	if s := admin.call("POST", "/setup", obj{"username": "root", "password": "short"}, &f); s != http.StatusBadRequest || f.Error.Code != "password_length" {
		t.Errorf("weak password: %d %+v", s, f)
	}
	admin.must("POST", "/setup", obj{"username": "root", "password": "correct horse battery"}, nil)
	add := func(name, role string) {
		admin.must("POST", "/users", obj{"id": 0, "username": name, "displayName": "", "email": "", "role": role, "emergency": false, "disabled": false, "password": "another password 1"}, nil)
	}
	add("viewer", "viewer")
	add("editor", "editor")
	try := func(name, password, ip string) (int, string) {
		req, _ := http.NewRequest("POST", a.url+"/api/v1/login", strings.NewReader(`{"username":"`+name+`","password":"`+password+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", "198.51.100.200, "+ip)
		req.Header.Set("X-Forwarded-Proto", "https")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		return res.StatusCode, res.Header.Get("Set-Cookie")
	}
	if s, c := try("viewer", "another password 1", "203.0.113.1"); s != 200 || !strings.HasPrefix(c, "__Host-session=") || !strings.Contains(c, "Secure") || !strings.Contains(c, "HttpOnly") || !strings.Contains(c, "SameSite=Lax") {
		t.Errorf("cookie: %d %s", s, c)
	}
	for range 5 {
		if s, _ := try("viewer", "wrong", "203.0.113.5"); s != http.StatusUnauthorized {
			t.Fatalf("wrong password: %d", s)
		}
	}
	if s, _ := try("viewer", "another password 1", "203.0.113.6"); s != http.StatusTooManyRequests {
		t.Errorf("account is not throttled: %d", s)
	}
	if s, _ := try("editor", "another password 1", "203.0.113.5"); s != http.StatusTooManyRequests {
		t.Errorf("address is not throttled: %d", s)
	}
	if s, _ := try("editor", "another password 1", "203.0.113.7"); s != http.StatusOK {
		t.Errorf("unrelated login is throttled: %d", s)
	}
	if s, _ := try("ed\\\"\\nitor", "x", "203.0.113.8"); s != http.StatusUnauthorized {
		t.Error("unexpected status")
	}
	raw, _ := os.ReadFile(a.log)
	text := string(raw)
	if !strings.Contains(text, `auth_failed ip=203.0.113.5 user="viewer" reason=invalid_credentials`) || !strings.Contains(text, "reason=rate_limited") || !strings.Contains(text, `user="ed__itor"`) || strings.Contains(text, "198.51.100.200") {
		t.Errorf("login log:\n%s", text)
	}

	// Roles.
	vb := newBrowser(t, a.url)
	eb := newBrowser(t, a.url)
	eb.must("POST", "/login", obj{"username": "editor", "password": "another password 1"}, nil)
	if s := vb.call("POST", "/changes", obj{}, nil); s != http.StatusUnauthorized {
		t.Errorf("change without login: %d", s)
	}
	eb.must("POST", "/templates", obj{"id": 0, "name": "Proxy", "ipv4": "192.0.2.5", "ipv6": "", "ttl": nil, "description": ""}, nil)
	for _, path := range []string{"/users", "/settings/general", "/settings/connection", "/settings/identity", "/privacy", "/events", "/logs"} {
		if s := eb.call("GET", path, nil, nil); s != http.StatusForbidden {
			t.Errorf("editor reads %s: %d", path, s)
		}
	}
	if s := eb.call("POST", "/changes", obj{"forwards": obj{"create": []obj{{"server": "192.0.2.1"}}}}, nil); s != http.StatusForbidden {
		t.Errorf("editor changes forwards: %d", s)
	}

	// Requests from other sites.
	req, _ := http.NewRequest("POST", a.url+"/api/v1/logout", nil)
	req.Header.Set("Origin", "https://evil.example")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("cross-origin request: %d", res.StatusCode)
	}
	for _, h := range []string{"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"} {
		if res.Header.Get(h) == "" {
			t.Errorf("header %s is missing", h)
		}
	}

	// The emergency administrator cannot be removed.
	me := admin.user()
	if s := admin.call("POST", "/users/delete", obj{"ids": []int64{me.ID}}, nil); s != http.StatusConflict {
		t.Errorf("own account deleted: %d", s)
	}
	add("admin2", "admin")
	second := newBrowser(t, a.url)
	second.must("POST", "/login", obj{"username": "admin2", "password": "another password 1"}, nil)
	if s := second.call("POST", "/users/delete", obj{"ids": []int64{me.ID}}, &f); s != http.StatusConflict || f.Error.Code != "emergency_required" {
		t.Errorf("last emergency administrator deleted: %d %+v", s, f)
	}
	var users []auth.User
	admin.must("GET", "/users", nil, &users)
	if raw, _ := io.ReadAll(strings.NewReader(users[0].Username)); len(raw) == 0 {
		t.Error("user list is empty")
	}
	admin.must("PUT", "/me/password", obj{"current": "correct horse battery", "password": "a new long password"}, nil)
}

func TestPrivacyReport(t *testing.T) {
	a := startApp(t, "")
	admin := newBrowser(t, a.url)
	admin.must("POST", "/setup", obj{"username": "root", "password": "correct horse battery"}, nil)

	// Every column needs a classification.
	tables := map[string]bool{}
	rows, err := a.core.DB.Query(`SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var n string
		_ = rows.Scan(&n)
		tables[n] = true
		if privacy.Columns[n] == nil {
			t.Errorf("table %s is not classified", n)
		}
	}
	_ = rows.Close()
	for n := range privacy.Columns {
		if !tables[n] {
			t.Errorf("classification for unknown table %s", n)
		}
	}

	admin.must("PUT", "/settings/retention", obj{"changes": 30, "logins": 0}, nil)
	for _, lang := range []string{"en", "de"} {
		var r privacy.Report
		admin.must("GET", "/privacy?lang="+lang, nil, &r)
		if r.Schema != privacy.Schema || r.Kind != "application" || r.Version == "" || r.Scope == "" || len(r.Notices) != 8 {
			t.Errorf("head: %+v", r)
		}
		seen := map[string]privacy.Category{}
		for _, c := range r.Categories {
			if _, ok := seen[c.ID]; ok {
				t.Errorf("duplicate category %s", c.ID)
			}
			seen[c.ID] = c
			in := func(list []string, v, what string) {
				for _, x := range list {
					if x == v {
						return
					}
				}
				t.Errorf("%s: unknown %s %q", c.ID, what, v)
			}
			in(privacy.Types, c.Type, "type")
			in([]string{"active", "disabled"}, c.State, "state")
			in(privacy.Retention, c.Retention.Kind, "retention")
			in(privacy.Deletions, c.Deletion.Term, "deletion")
			for _, o := range c.Origin {
				in(privacy.Origins, o.Term, "origin")
			}
			for _, o := range c.Storage {
				in(privacy.Storages, o.Term, "storage")
			}
			if len(c.Persons) == 0 || len(c.Fields) == 0 || len(c.Origin) == 0 || len(c.Storage) == 0 || len(c.Access) == 0 || c.Retention.Text == "" || c.Purpose == "" {
				t.Errorf("%s is incomplete: %+v", c.ID, c)
			}
			for _, fl := range c.Fields {
				for _, x := range fl.Flags {
					in(c.Flags, x, "flag of a field")
				}
			}
		}
		for table, columns := range privacy.Columns {
			for _, id := range columns {
				if _, ok := seen[id]; id != "-" && !ok && id != "transfer_queue" {
					t.Errorf("%s refers to unknown category %s", table, id)
				}
			}
		}
		if p := seen["change_log"].Retention; p.Value == nil || *p.Value != 30 {
			t.Errorf("period is not live: %+v", p)
		}
		if p := seen["login_log"]; p.Retention.Kind != "forever" || p.Deletion.Term != "none" || !reflect.DeepEqual(r.Notices["forever"], []string{"login_log", "browser_settings"}) {
			t.Errorf("forever is not reported: %+v %v", p.Retention, r.Notices)
		}
		res, err := admin.c.Get(a.url + "/api/v1/privacy/export?lang=" + lang)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if strings.Contains(string(raw), "[privacy.") || strings.Contains(string(raw), "{") || !strings.Contains(res.Header.Get("Content-Disposition"), "datenschutzbericht-unbound-dns-manager-") {
			t.Errorf("export %s: %s\n%s", lang, res.Header.Get("Content-Disposition"), raw)
		}
	}
}

func TestLegacyImport(t *testing.T) {
	const key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	t.Setenv("ENCRYPTION_KEY", key)
	db, st, dir := newStore(t)
	old, err := sql.Open("sqlite", filepath.Join(dir, "unbound-manager.db"))
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, display_name TEXT, password_hash TEXT, created_at TEXT, updated_at TEXT, last_login_at TEXT)`,
		`CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT, encrypted INTEGER, updated_at TEXT)`,
		`CREATE TABLE ip_templates (id INTEGER PRIMARY KEY, name TEXT, address TEXT, family INTEGER, created_at TEXT)`,
		`CREATE TABLE trusted_certificates (id INTEGER PRIMARY KEY, pem TEXT)`,
		// The password is "previous password".
		`INSERT INTO users VALUES (1, 'admin', 'Admin', 'scrypt$16384$8$1$AAECAwQFBgcICQoLDA0ODw$HASH', '2026-01-01T00:00:00.000Z', '', NULL)`,
		`INSERT INTO settings VALUES ('opnsense.base_url', 'https://firewall.example.com', 0, ''), ('opnsense.api_key', 'SEALED', 1, ''), ('records.default_ttl', '600', 0, ''), ('instance.name', 'Home', 0, '')`,
		`INSERT INTO ip_templates VALUES (1, 'NAS', '192.0.2.10', 4, ''), (2, 'NAS v6', '2001:db8::10', 6, '')`,
	} {
		q = strings.ReplaceAll(strings.ReplaceAll(q, "HASH", legacyHash), "SEALED", legacySecret)
		if _, err := old.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	_ = old.Close()
	box, err := secretbox.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	tr := &trust.Store{DB: db}
	for range 2 { // a second start must not import again
		if err := legacy.Import(t.Context(), dir, db, st, box, tr, testLog(t)); err != nil {
			t.Fatal(err)
		}
	}
	if st.Get(settings.OPNsenseURL) != "https://firewall.example.com" || st.Get(settings.OPNsenseKey) != "previous key" || st.Get(settings.DefaultTTL) != "600" || st.Get(settings.InstanceName) != "Home" || st.Get(settings.ActiveBackend) != "opnsense" {
		t.Errorf("settings are incomplete: %s %s", st.Get(settings.OPNsenseURL), st.Get(settings.OPNsenseKey))
	}
	if l, _ := db.Templates(t.Context()); len(l) != 2 || l[1].IPv6 != "2001:db8::10" {
		t.Errorf("templates: %+v", l)
	}
	s := &auth.Service{DB: db, Settings: st, Box: box, Trust: tr, Log: testLog(t)}
	s.Init()
	for range 2 { // the hash is replaced by the first login
		if u, err := s.Login(t.Context(), "admin", "previous password", "192.0.2.1"); err != nil || !u.Emergency || u.Role != "admin" {
			t.Fatalf("login: %+v %v", u, err)
		}
	}
	var hash string
	_ = db.QueryRow(`SELECT password_hash FROM users`).Scan(&hash)
	if !strings.HasPrefix(hash, "$argon2id$") {
		t.Errorf("hash was not replaced: %s", hash)
	}
}

const (
	legacyHash   = "GtTWAYsBLr1P-nA0aYSf52OprumFwP16Vw4xsa62tl2RWO0ELujCKzS38It8Poe-xrcVo7t6W1Euog7Nb55Jtg"
	legacySecret = "v1:0RZ11oId5-JYFsi4:5_C5X62b2il1wgonQnOjHw:QnbZ4zpIjO7tJy3-"
)
