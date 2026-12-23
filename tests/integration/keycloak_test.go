package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"unbound-dns-manager/internal/auth"
	"unbound-dns-manager/internal/config"
	"unbound-dns-manager/internal/core"
	"unbound-dns-manager/internal/i18n"
	"unbound-dns-manager/internal/logbuf"
	"unbound-dns-manager/internal/netguard"
	"unbound-dns-manager/internal/opnsense"
	"unbound-dns-manager/internal/resolver"
	"unbound-dns-manager/internal/secretbox"
	"unbound-dns-manager/internal/server"
	"unbound-dns-manager/internal/settings"
	"unbound-dns-manager/internal/trust"

	product "unbound-dns-manager"
)

type app struct {
	url  string
	auth *auth.Service
	core *core.Service
	st   *settings.Store
	log  string // login log file
}

func startApp(t *testing.T, proxies string) *app {
	t.Helper()
	db, st, dir := newStore(t)
	box, err := secretbox.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	texts, err := i18n.Load(product.Locales)
	if err != nil {
		t.Fatal(err)
	}
	trusted, err := config.ParsePrefixes(proxies)
	if err != nil {
		t.Fatal(err)
	}
	local := netguard.Policy{AllowPrivate: true, AllowLoopback: true}
	tr := &trust.Store{DB: db}
	a := &app{st: st, log: dir + "/auth.log"}
	a.core = &core.Service{DB: db, Settings: st, Log: testLog(t), OPNsense: opnsense.New(db, st, tr, testLog(t), local, "test"), Resolver: resolver.New(db, st, config.Resolver{}, dir, "test", testLog(t))}
	a.auth = &auth.Service{DB: db, Settings: st, Box: box, Trust: tr, Log: testLog(t), LogFile: &auth.LogFile{Path: a.log, Log: testLog(t)}, Policy: local}
	a.auth.Init()
	srv := &server.Server{Config: &config.Config{TrustedProxies: trusted, AuthLogFile: a.log}, Core: a.core, Auth: a.auth, Trust: tr, Box: box, Texts: texts, Logs: logbuf.New(10), Log: testLog(t)}
	h, err := srv.Handler()
	if err != nil {
		t.Fatal(err)
	}
	web := httptest.NewServer(h)
	t.Cleanup(web.Close)
	a.url = web.URL
	return a
}

type browser struct {
	t    *testing.T
	c    *http.Client
	base string
}

func newBrowser(t *testing.T, base string) *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{t: t, base: base, c: &http.Client{Jar: jar, Timeout: 30 * time.Second}}
}

func (b *browser) call(method, path string, body, out any) int {
	b.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, b.base+"/api/v1"+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := b.c.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, _ := io.ReadAll(res.Body)
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			b.t.Fatalf("%s %s: %d %s", method, path, res.StatusCode, raw)
		}
	} else if res.StatusCode >= 400 {
		b.t.Logf("%s %s: %d %s", method, path, res.StatusCode, raw)
	}
	return res.StatusCode
}

func (b *browser) must(method, path string, body, out any) {
	b.t.Helper()
	if s := b.call(method, path, body, out); s != http.StatusOK {
		b.t.Fatalf("%s %s: status %d %+v", method, path, s, out)
	}
}

type sessionInfo struct {
	User *auth.User `json:"user"`
}

func (b *browser) user() *auth.User {
	var s sessionInfo
	b.must("GET", "/session", nil, &s)
	return s.User
}

// keycloak drives the administration API of a real server.
type keycloak struct {
	t     *testing.T
	base  string
	token string
}

func (k *keycloak) call(method, path string, body, out any) string {
	k.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, k.base+path, rd)
	req.Header.Set("Authorization", "Bearer "+k.token)
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		k.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode >= 300 {
		k.t.Fatalf("%s %s: %d %s", method, path, res.StatusCode, raw)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			k.t.Fatal(err)
		}
	}
	loc := res.Header.Get("Location")
	return loc[strings.LastIndex(loc, "/")+1:]
}

type obj = map[string]any

func (b *browser) oidcLogin(user, password string) string {
	b.t.Helper()
	res, err := b.c.Get(b.base + "/auth/oidc/login?return=/zones")
	if err != nil {
		b.t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	m := regexp.MustCompile(`<form[^>]+action="([^"]+)"`).FindSubmatch(raw)
	if m == nil {
		return res.Request.URL.Path + "?" + res.Request.URL.RawQuery // signed in already or refused
	}
	res, err = b.c.PostForm(html.UnescapeString(string(m[1])), url.Values{"username": {user}, "password": {password}})
	if err != nil {
		b.t.Fatal(err)
	}
	_ = res.Body.Close()
	return res.Request.URL.Path + "?" + res.Request.URL.RawQuery
}

func TestKeycloak(t *testing.T) {
	base := os.Getenv("TEST_KEYCLOAK_URL")
	if base == "" {
		t.Skip("TEST_KEYCLOAK_URL is not set")
	}
	k := &keycloak{t: t, base: base}
	res, err := http.PostForm(base+"/realms/master/protocol/openid-connect/token", url.Values{"grant_type": {"password"}, "client_id": {"admin-cli"}, "username": {"admin"}, "password": {"admin"}})
	if err != nil {
		t.Fatal(err)
	}
	var tok struct {
		Token string `json:"access_token"`
	}
	_ = json.NewDecoder(res.Body).Decode(&tok)
	_ = res.Body.Close()
	k.token = tok.Token
	realm := fmt.Sprintf("r%d", time.Now().UnixNano())
	a := startApp(t, "")
	k.call("POST", "/admin/realms", obj{"realm": realm, "enabled": true, "sslRequired": "none"}, nil)
	t.Cleanup(func() { k.call("DELETE", "/admin/realms/"+realm, nil, nil) })
	r := "/admin/realms/" + realm
	client := k.call("POST", r+"/clients", obj{"clientId": "dns app", "secret": "client-secret", "serviceAccountsEnabled": true, "standardFlowEnabled": true, "publicClient": false, "redirectUris": []string{a.url + "/auth/oidc/callback"},
		"attributes":      obj{"pkce.code.challenge.method": "S256", "post.logout.redirect.uris": a.url + "/logged-out", "backchannel.logout.url": a.url + "/auth/oidc/backchannel-logout", "backchannel.logout.session.required": "true"},
		"protocolMappers": []obj{{"name": "groups", "protocol": "openid-connect", "protocolMapper": "oidc-group-membership-mapper", "config": obj{"claim.name": "groups", "full.path": "true", "id.token.claim": "true", "access.token.claim": "true", "userinfo.token.claim": "true"}}}}, nil)
	it := k.call("POST", r+"/groups", obj{"name": "IT"}, nil)
	dns := k.call("POST", r+"/groups/"+it+"/children", obj{"name": "DNS"}, nil)
	k.call("POST", r+"/groups", obj{"name": "ITX"}, nil)
	k.call("POST", r+"/clients/"+client+"/roles", obj{"name": "dns-admin"}, nil)
	k.call("POST", r+"/roles", obj{"name": "staff"}, nil)
	k.call("POST", r+"/roles", obj{"name": "chief", "composite": true}, nil)
	var staff obj
	k.call("GET", r+"/roles/staff", nil, &staff)
	k.call("POST", r+"/roles/chief/composites", []obj{staff}, nil)
	user := func(name string) string {
		return k.call("POST", r+"/users", obj{"username": name, "enabled": true, "firstName": name, "lastName": "Example", "email": name + "@example.com", "emailVerified": true, "credentials": []obj{{"type": "password", "value": "pass", "temporary": false}}}, nil)
	}
	alice, bob, carol := user("alice"), user("bob"), user("carol")
	user("dave")
	k.call("PUT", r+"/users/"+alice+"/groups/"+dns, nil, nil)
	var chief obj
	k.call("GET", r+"/roles/chief", nil, &chief)
	k.call("POST", r+"/users/"+carol+"/role-mappings/realm", []obj{chief}, nil)

	// Setup of the application.
	admin := newBrowser(t, a.url)
	admin.must("POST", "/setup", obj{"username": "root", "displayName": "", "password": "correct horse battery", "language": "en", "publicUrl": ""}, nil)
	if s := admin.call("POST", "/setup", obj{"username": "second", "password": "correct horse battery"}, nil); s != http.StatusConflict {
		t.Errorf("setup possible twice: %d", s)
	}
	provider := obj{"profile": "keycloak", "displayName": "Company ID", "serverUrl": base, "realm": realm, "clientId": "dns app", "secretExpires": "", "tenant": "", "issuerUrl": "", "redirect": false, "logoutAlso": true, "autoCreate": true,
		"linkByEmail": true, "deleteOrphans": false, "orphanDays": 30, "directory": true, "autoSync": true, "syncMinutes": 60, "scopes": "openid profile email", "claimGroups": "groups", "claimUsername": "preferred_username", "claimName": "name", "claimEmail": "email", "skewSeconds": 60}
	save := func(secret string) int {
		return admin.call("PUT", "/settings/identity", obj{"provider": provider, "secret": secret, "maxSessionHours": 12}, nil)
	}
	if save("wrong") != 200 {
		t.Fatal("incomplete settings cannot be saved")
	}
	type view struct {
		Provider auth.ProviderView `json:"provider"`
		Mappings []auth.Mapping    `json:"mappings"`
	}
	var v view
	check := func() map[string]string {
		v = view{}
		admin.must("POST", "/identity/check", nil, &v)
		out := map[string]string{}
		for _, s := range v.Provider.State.Steps {
			out[s.Key] = s.Status
		}
		return out
	}
	if c := check(); c["public_url"] != "failed" {
		t.Errorf("missing public address is not reported: %v", c)
	}
	general := obj{"instance": "DNS", "language": "en", "accent": "", "publicUrl": a.url, "defaultTtl": 300, "idleHours": 2}
	admin.must("PUT", "/settings/general", general, nil)
	if c := check(); c["client"] != "failed" || c["discovery"] != "ok" {
		t.Errorf("wrong secret is not reported: %v", c)
	}
	if s := admin.call("POST", "/identity/activate", obj{"active": true}, nil); s != http.StatusConflict {
		t.Errorf("activated with a wrong secret: %d", s)
	}
	save("client-secret")
	if c := check(); c["client"] != "ok" || c["directory"] != "failed" {
		t.Errorf("missing directory privileges: %v", c)
	}
	// Grant the read-only roles.
	var sa struct {
		ID string `json:"id"`
	}
	k.call("GET", r+"/clients/"+client+"/service-account-user", nil, &sa)
	var rm []struct {
		ID string `json:"id"`
	}
	k.call("GET", r+"/clients?clientId=realm-management", nil, &rm)
	grant := func(names ...string) {
		var roles []obj
		for _, n := range names {
			var role obj
			k.call("GET", r+"/clients/"+rm[0].ID+"/roles/"+n, nil, &role)
			roles = append(roles, role)
		}
		k.call("POST", r+"/users/"+sa.ID+"/role-mappings/clients/"+rm[0].ID, roles, nil)
	}
	grant("query-groups")
	if c := check(); c["directory"] != "warning" {
		t.Errorf("partial privileges: %v %+v", c, v.Provider.State.Steps)
	}
	grant("view-clients", "view-realm", "query-users", "view-users")
	if c := check(); c["directory"] != "ok" {
		t.Errorf("directory: %v %+v", c, v.Provider.State.Steps)
	}
	admin.must("POST", "/identity/activate", obj{"active": true}, nil)
	admin.must("POST", "/identity/sync", nil, nil)
	var catalog []auth.Entry
	admin.must("GET", "/identity/catalog", nil, &catalog)
	if !slices.ContainsFunc(catalog, func(e auth.Entry) bool { return e.Path == "/IT/DNS" }) || !slices.ContainsFunc(catalog, func(e auth.Entry) bool { return e.Kind == auth.KindClientRole && e.Name == "dns-admin" }) {
		t.Fatalf("catalog: %+v", catalog)
	}
	mapping := func(kind, name, role string, sub bool) {
		admin.must("POST", "/identity/mappings", obj{"id": 0, "kind": kind, "externalId": "", "name": name, "subgroups": sub, "role": role, "status": ""}, nil)
	}
	mapping("group", "/IT", "editor", true)
	mapping("realm_role", "staff", "viewer", false)

	// Alice gets access through a subgroup, Bob has no mapping.
	ab := newBrowser(t, a.url)
	if at := ab.oidcLogin("alice", "pass"); !strings.HasPrefix(at, "/zones") {
		t.Fatalf("alice ended at %s", at)
	}
	if u := ab.user(); u == nil || u.Role != "editor" || !u.External || u.Email != "alice@example.com" {
		t.Fatalf("alice: %+v", u)
	}
	if s := ab.call("GET", "/users", nil, nil); s != http.StatusForbidden {
		t.Errorf("editor can list users: %d", s)
	}
	bb := newBrowser(t, a.url)
	if at := bb.oidcLogin("bob", "pass"); !strings.Contains(at, "no_access") || bb.user() != nil {
		t.Errorf("bob got access: %s", at)
	}
	// Carol gets the role through a composite role; a local account is linked.
	admin.must("POST", "/users", obj{"id": 0, "username": "local-carol", "displayName": "", "email": "Carol@Example.com", "role": "admin", "emergency": false, "disabled": false, "password": "local password 123"}, nil)
	cb := newBrowser(t, a.url)
	cb.oidcLogin("carol", "pass")
	if u := cb.user(); u == nil || u.Role != "viewer" || u.Username != "carol" {
		t.Fatalf("carol: %+v", u)
	}
	if s := newBrowser(t, a.url).call("POST", "/login", obj{"username": "carol", "password": "local password 123"}, nil); s != http.StatusUnauthorized {
		t.Errorf("linked account keeps its local password: %d", s)
	}

	// Renaming a group keeps the mapping, because it is bound to the identifier.
	k.call("PUT", r+"/groups/"+it, obj{"name": "Operations"}, nil)
	admin.must("POST", "/identity/sync", nil, nil)
	v = view{}
	admin.must("GET", "/settings/identity", nil, &v)
	if !slices.ContainsFunc(v.Mappings, func(m auth.Mapping) bool { return m.Name == "/Operations" && m.Status == "linked" }) {
		t.Errorf("mapping lost its renamed group: %+v", v.Mappings)
	}
	if u := ab.user(); u == nil || u.Role != "editor" {
		t.Errorf("alice after renaming: %+v", u)
	}
	if u := cb.user(); u == nil || u.Role != "viewer" {
		t.Errorf("carol after synchronization: %+v", u)
	}

	// Bob becomes a member and is created in advance. The session of his
	// refused login ends first, because the provider does not report every one
	// of several sessions when an administrator ends them together.
	k.call("POST", r+"/users/"+bob+"/logout", nil, nil)
	k.call("PUT", r+"/users/"+bob+"/groups/"+dns, nil, nil)
	var preview []auth.Preview
	admin.must("POST", "/identity/preview", obj{"ids": []int{}}, &preview)
	var bobSub string
	for _, x := range preview {
		if x.Username == "bob" && x.Status == "new" && x.Role == "editor" {
			bobSub = x.Subject
		}
	}
	if bobSub == "" {
		t.Fatalf("preview: %+v", preview)
	}
	admin.must("POST", "/identity/accounts", obj{"subjects": []string{bobSub}}, nil)
	bb = newBrowser(t, a.url)
	bb.oidcLogin("bob", "pass")
	if u := bb.user(); u == nil || u.Username != "bob" {
		t.Errorf("bob: %+v", u)
	}

	// Logging out at the provider ends the local session.
	k.call("POST", r+"/users/"+bob+"/logout", nil, nil)
	waitFor(t, func() bool { return bb.user() == nil })

	// Leaving the group ends the access immediately after a synchronization.
	k.call("DELETE", r+"/users/"+alice+"/groups/"+dns, nil, nil)
	k.call("DELETE", r+"/users/"+bob, nil, nil)
	var orphans []auth.User
	admin.must("GET", "/identity/orphans", nil, &orphans)
	if len(orphans) != 2 || orphans[0].OrphanReason != "unmapped" || orphans[1].OrphanReason != "deleted" || ab.user() != nil {
		t.Errorf("orphans: %+v", orphans)
	}
	admin.must("POST", "/users/delete", obj{"ids": []int64{orphans[1].ID}}, nil)

	// Test login without a session.
	res, err = admin.c.Get(a.url + "/auth/oidc/login?test=1")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	m := regexp.MustCompile(`<form[^>]+action="([^"]+)"`).FindSubmatch(raw)
	res, err = admin.c.PostForm(html.UnescapeString(string(m[1])), url.Values{"username": {"carol"}, "password": {"pass"}})
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	var outcome auth.TestResult
	admin.must("GET", "/identity/test", nil, &outcome)
	if outcome.Outcome != "linked" || outcome.Account != "carol" || outcome.Role != "viewer" || admin.user().Username != "root" || strings.Contains(fmt.Sprint(outcome.Principal.Claims), "eyJ") {
		t.Errorf("test login: %+v", outcome)
	}
	var out struct {
		Redirect string `json:"redirect"`
	}
	cb.must("POST", "/logout", nil, &out)
	if u, _ := url.Parse(out.Redirect); u == nil || !strings.HasPrefix(out.Redirect, base) || u.Query().Get("id_token_hint") == "" || u.Query().Get("post_logout_redirect_uri") != a.url+"/logged-out" {
		t.Errorf("logout address: %s", out.Redirect)
	}
	if res, err = cb.c.Get(out.Redirect); err != nil || res.Request.URL.Path != "/logged-out" {
		t.Errorf("logout at the provider: %v %v", res.Request.URL, err)
	}
	_ = res.Body.Close()
	if text, _ := os.ReadFile(a.log); !strings.Contains(string(text), `auth_success ip=127.0.0.1 user="alice" method=oidc`) || !strings.Contains(string(text), `user="bob" reason=no_mapping`) {
		t.Errorf("login log:\n%s", text)
	}
	if _, err := a.auth.ProviderView(context.Background()); err != nil {
		t.Error(err)
	}
}
