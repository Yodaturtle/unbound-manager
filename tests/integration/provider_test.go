package integration

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"unbound-dns-manager/internal/auth"
)

// fakeProvider is a minimal OpenID provider that signs arbitrary claims. It
// also answers the directory requests of Microsoft Graph.
type fakeProvider struct {
	mu     sync.Mutex
	url    string
	path   string // issuer path
	key    *rsa.PrivateKey
	signer *rsa.PrivateKey
	claims map[string]any
	codes  map[string]string // code -> nonce
	graph  map[string]any
}

func newFakeProvider(t *testing.T, path string) *fakeProvider {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeProvider{path: path, key: key, signer: key, claims: map[string]any{}, codes: map[string]string{}, graph: map[string]any{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	f.url = srv.URL
	return f
}

func (f *fakeProvider) sign(claims map[string]any) string {
	s, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: f.signer}, (&jose.SignerOptions{}).WithHeader("kid", "k1"))
	raw, _ := jwt.Signed(s).Claims(claims).Serialize()
	return raw
}

func (f *fakeProvider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	issuer := f.url + f.path
	reply := func(v any) { w.Header().Set("Content-Type", "application/json"); _ = json.NewEncoder(w).Encode(v) }
	switch {
	case r.URL.Path == f.path+"/.well-known/openid-configuration":
		reply(map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}})
	case r.URL.Path == f.path+"/keys":
		reply(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: f.key.Public(), KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	case r.URL.Path == f.path+"/authorize":
		q := r.URL.Query()
		if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		code := rand.Text()
		f.codes[code] = q.Get("nonce")
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"code": {code}, "state": {q.Get("state")}}.Encode(), http.StatusFound)
	case r.URL.Path == f.path+"/token":
		_ = r.ParseForm()
		if r.Form.Get("grant_type") == "client_credentials" {
			reply(map[string]any{"access_token": "graph-token", "token_type": "Bearer", "expires_in": 300})
			return
		}
		nonce, ok := f.codes[r.Form.Get("code")]
		if !ok || r.Form.Get("code_verifier") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		delete(f.codes, r.Form.Get("code"))
		c := map[string]any{"iss": issuer, "aud": "app", "exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(), "nonce": nonce, "sub": "subject", "sid": "s1"}
		for k, v := range f.claims {
			c[k] = v
		}
		reply(map[string]any{"access_token": "opaque", "token_type": "Bearer", "expires_in": 300, "id_token": f.sign(c)})
	default:
		if v, ok := f.graph[strings.TrimPrefix(r.URL.Path, "/graph")]; ok {
			reply(v)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeProvider) set(claims map[string]any) { f.mu.Lock(); f.claims = claims; f.mu.Unlock() }

func connected(t *testing.T, a *app, provider obj) *browser {
	t.Helper()
	admin := newBrowser(t, a.url)
	admin.must("POST", "/setup", obj{"username": "root", "password": "correct horse battery", "publicUrl": a.url}, nil)
	full := obj{"profile": "generic", "displayName": "", "serverUrl": "", "realm": "", "tenant": "", "issuerUrl": "", "clientId": "app", "secretExpires": "", "redirect": false, "logoutAlso": true, "autoCreate": true, "linkByEmail": true, "deleteOrphans": false, "orphanDays": 30,
		"directory": false, "autoSync": false, "syncMinutes": 60, "scopes": "openid", "claimGroups": "groups", "claimUsername": "preferred_username", "claimName": "name", "claimEmail": "email", "skewSeconds": 0}
	for k, v := range provider {
		full[k] = v
	}
	admin.must("PUT", "/settings/identity", obj{"provider": full, "secret": "s", "maxSessionHours": 12}, nil)
	admin.must("POST", "/identity/activate", obj{"active": true}, nil)
	return admin
}

func (b *browser) direct(path string) string {
	b.t.Helper()
	res, err := b.c.Get(b.base + path)
	if err != nil {
		b.t.Fatal(err)
	}
	_ = res.Body.Close()
	return res.Request.URL.Path + "?" + res.Request.URL.RawQuery
}

func TestGenericProvider(t *testing.T) {
	f := newFakeProvider(t, "")
	a := startApp(t, "")
	admin := connected(t, a, obj{"issuerUrl": f.url, "claimGroups": "app.groups"})
	admin.must("POST", "/identity/mappings", obj{"id": 0, "kind": "claim", "externalId": "", "name": "dns", "subgroups": false, "role": "editor", "status": ""}, nil)
	good := map[string]any{"preferred_username": "erin", "email": "ERIN@example.com", "email_verified": true, "app": map[string]any{"groups": []string{"dns"}}}
	with := func(k string, v any) map[string]any {
		c := map[string]any{}
		for x, y := range good {
			c[x] = y
		}
		c[k] = v
		return c
	}
	attempt := func(name string, claims map[string]any, want bool) *browser {
		f.set(claims)
		b := newBrowser(t, a.url)
		at := b.direct("/auth/oidc/login?return=//evil.example")
		if got := b.user() != nil; got != want {
			t.Errorf("%s: signed in %v, ended at %s", name, got, at)
		} else if want && !strings.HasPrefix(at, "/?") {
			t.Errorf("%s: open redirect to %s", name, at)
		}
		return b
	}
	attempt("wrong audience", with("aud", "other"), false)
	attempt("wrong issuer", with("iss", "https://evil.example"), false)
	attempt("wrong nonce", with("nonce", "x"), false)
	attempt("wrong azp", with("azp", "other"), false)
	attempt("expired", with("exp", time.Now().Add(-time.Hour).Unix()), false)
	attempt("no mapping", with("app", map[string]any{"groups": []string{"dnsx"}}), false)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	f.signer = other
	attempt("wrong signature", good, false)
	f.signer = f.key
	b := attempt("valid", good, true)

	// Logout tokens.
	token := func(extra map[string]any) string {
		c := map[string]any{"iss": f.url, "aud": "app", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(), "jti": rand.Text(), "sid": "s1", "events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}}}
		for k, v := range extra {
			if v == nil {
				delete(c, k)
			} else {
				c[k] = v
			}
		}
		return f.sign(c)
	}
	send := func(raw string) int {
		res, err := http.PostForm(a.url+"/auth/oidc/backchannel-logout", url.Values{"logout_token": {raw}})
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		return res.StatusCode
	}
	for name, extra := range map[string]map[string]any{"without event": {"events": nil}, "with nonce": {"nonce": "x"}, "old": {"iat": time.Now().Add(-time.Hour).Unix()}, "foreign audience": {"aud": "other"}} {
		if send(token(extra)) != http.StatusBadRequest {
			t.Errorf("logout token %s was accepted", name)
		}
	}
	if b.user() == nil {
		t.Fatal("session ended by an invalid logout token")
	}
	raw := token(nil)
	if send(raw) != http.StatusOK || b.user() != nil {
		t.Error("logout token has no effect")
	}
	if send(raw) != http.StatusBadRequest {
		t.Error("logout token was accepted twice")
	}
	b = attempt("again", good, true)
	b.direct("/auth/oidc/frontchannel-logout?iss=" + url.QueryEscape(f.url) + "&sid=s1")
	if b.user() != nil {
		t.Error("front-channel logout has no effect")
	}
	if at := newBrowser(t, a.url).direct("/auth/oidc/callback?state=x&code=y"); !strings.Contains(at, "login_expired") {
		t.Errorf("unknown state: %s", at)
	}
}

func TestEntraProvider(t *testing.T) {
	const tenant, oid, group = "11111111-2222-3333-4444-555555555555", "aaaaaaaa-0000-0000-0000-000000000001", "bbbbbbbb-0000-0000-0000-000000000001"
	f := newFakeProvider(t, "/"+tenant+"/v2.0")
	a := startApp(t, "")
	a.auth.EntraLogin, a.auth.EntraGraph = f.url, f.url+"/graph"
	page := func(v ...obj) obj { return obj{"value": v} }
	person := obj{"id": oid, "displayName": "Finn", "mail": "finn@example.com", "userPrincipalName": "finn@example.com", "accountEnabled": true}
	f.graph["/groups"] = page(obj{"id": group, "displayName": "DNS Team"})
	f.graph["/servicePrincipals"] = page(obj{"id": "sp1", "appRoles": []obj{{"id": "r1", "value": "Dns.View", "isEnabled": true}}})
	f.graph["/users/"+oid] = person
	f.graph["/users/"+oid+"/transitiveMemberOf/microsoft.graph.group"] = page(obj{"id": group})
	f.graph["/groups/"+group+"/transitiveMembers/microsoft.graph.user"] = page(person)
	f.graph["/servicePrincipals/sp1/appRoleAssignedTo"] = page(obj{"appRoleId": "r1", "principalId": oid, "principalType": "User"})
	admin := connected(t, a, obj{"profile": "entra", "tenant": tenant, "directory": true})
	admin.must("POST", "/identity/sync", nil, nil)
	admin.must("POST", "/identity/mappings", obj{"id": 0, "kind": "group", "externalId": "", "name": "DNS Team", "subgroups": false, "role": "admin", "status": ""}, nil)
	admin.must("POST", "/identity/mappings", obj{"id": 0, "kind": "app_role", "externalId": "", "name": "Dns.View", "subgroups": false, "role": "viewer", "status": ""}, nil)
	var preview []auth.Preview
	admin.must("POST", "/identity/preview", obj{"ids": []int{}}, &preview)
	if len(preview) != 1 || preview[0].Subject != tenant+"/"+oid || preview[0].Role != "admin" {
		t.Fatalf("preview: %+v", preview)
	}
	claims := map[string]any{"tid": tenant, "oid": oid, "sub": "pairwise", "preferred_username": "finn@example.com", "name": "Finn", "email": "finn@example.com", "roles": []string{"Dns.View"}}
	f.set(claims)
	b := newBrowser(t, a.url)
	b.direct("/auth/oidc/login")
	if u := b.user(); u == nil || u.Role != "viewer" {
		t.Fatalf("app role: %+v", u)
	}
	// Too many groups: the token only refers to the directory.
	claims["_claim_names"] = map[string]any{"groups": "src1"}
	claims["_claim_sources"] = map[string]any{"src1": map[string]any{"endpoint": "https://graph.example/users/x/getMemberObjects"}}
	f.set(claims)
	b = newBrowser(t, a.url)
	b.direct("/auth/oidc/login")
	if u := b.user(); u == nil || u.Role != "admin" {
		t.Fatalf("group overage: %+v", u)
	}
	admin.must("POST", "/identity/sync", nil, nil)
	if u := b.user(); u == nil || u.Role != "admin" {
		t.Errorf("after synchronization: %+v", u)
	}
	f.mu.Lock()
	delete(f.graph, "/users/"+oid)
	f.mu.Unlock()
	admin.must("POST", "/identity/sync", nil, nil)
	if b.user() != nil {
		t.Error("deleted account keeps its session")
	}
}
