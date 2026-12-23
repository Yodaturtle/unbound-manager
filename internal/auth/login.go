package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"unbound-dns-manager/internal/apperr"
	"unbound-dns-manager/internal/settings"
	"unbound-dns-manager/internal/store"
)

const flowLifetime = 10 * time.Minute

// flow is a started login. It is kept in the server-side session.
type flow struct {
	State    string    `json:"state"`
	Nonce    string    `json:"nonce"`
	Verifier string    `json:"verifier"`
	Provider int64     `json:"provider"`
	Return   string    `json:"return"`
	Test     bool      `json:"test"`
	Started  time.Time `json:"started"`
}

// SafeReturn accepts only paths inside the application.
func SafeReturn(p string) string {
	u, err := url.Parse(p)
	if err != nil || u.IsAbs() || u.Host != "" || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "\\\r\n\t") {
		return "/"
	}
	return p
}

// StartLogin returns the address of the provider's login page.
func (s *Service) StartLogin(ctx context.Context, returnTo string, test bool) (string, error) {
	p, err := s.provider(ctx)
	if err != nil {
		return "", err
	}
	if !p.Active && !test {
		return "", apperr.Conflict("provider_inactive")
	}
	if s.Settings.Get(settings.PublicURL) == "" {
		return "", apperr.Conflict("public_url_missing")
	}
	_, op, err := s.connect(ctx, p)
	if err != nil {
		return "", err
	}
	f := flow{State: oauth2.GenerateVerifier(), Nonce: oauth2.GenerateVerifier(), Verifier: oauth2.GenerateVerifier(), Provider: p.ID, Return: SafeReturn(returnTo), Test: test, Started: time.Now()}
	flows := s.openFlows(ctx)
	if len(flows) >= 5 { // parallel logins in several tabs
		flows = flows[1:]
	}
	if err := putJSON(ctx, keyFlows, append(flows, f)); err != nil {
		return "", err
	}
	return s.oauth(p, op).AuthCodeURL(f.State, oidc.Nonce(f.Nonce), oauth2.S256ChallengeOption(f.Verifier)), nil
}

func (s *Service) openFlows(ctx context.Context) []flow {
	var all, open []flow
	getJSON(ctx, keyFlows, &all)
	for _, f := range all {
		if time.Since(f.Started) < flowLifetime {
			open = append(open, f)
		}
	}
	return open
}

// Principal is the verified result of a login at the provider.
type Principal struct {
	Subject       string         `json:"subject"`
	Username      string         `json:"username"`
	Name          string         `json:"name"`
	Email         string         `json:"email"`
	EmailVerified bool           `json:"emailVerified"`
	Entries       []Entry        `json:"entries"`
	Claims        map[string]any `json:"claims"`
	sid           string
	idToken       string
}

// TestResult describes a login without a session being created.
type TestResult struct {
	Principal *Principal    `json:"principal,omitempty"`
	Mappings  []Mapping     `json:"mappings"`
	Role      string        `json:"role"`
	Account   string        `json:"account"`
	Outcome   string        `json:"outcome"` // linked, preset, email, create, denied
	Error     *apperr.Error `json:"error,omitempty"`
}

// TestOutcome returns the result of the last login test of this session.
func (s *Service) TestOutcome(ctx context.Context) *TestResult {
	r := &TestResult{}
	if !getJSON(ctx, keyTest, r) {
		return nil
	}
	return r
}

// FinishLogin handles the return from the provider. It returns the path to
// continue with.
func (s *Service) FinishLogin(ctx context.Context, query url.Values, ip string) (string, error) {
	var f *flow
	var rest []flow
	for _, o := range s.openFlows(ctx) {
		if f == nil && o.State == query.Get("state") {
			f = &o
		} else {
			rest = append(rest, o)
		}
	}
	if err := putJSON(ctx, keyFlows, rest); err != nil {
		return "", err
	}
	actor := store.Actor{ClientIP: ip}
	if f == nil {
		s.record(ctx, actor, false, "invalid_state")
		return "", apperr.Bad("login_expired")
	}
	p, err := s.provider(ctx)
	if err != nil {
		return "", err
	}
	if p.ID != f.Provider || !p.Active && !f.Test {
		return "", apperr.Conflict("provider_inactive")
	}
	pr, err := s.exchange(ctx, p, f, query)
	if f.Test {
		return "/login-test", s.finishTest(ctx, p, pr, err)
	}
	if err != nil {
		s.Log.Warn("login at the identity provider failed", "error", err.Error())
		s.record(ctx, actor, false, "provider_rejected")
		return "", apperr.Unauth("login_failed")
	}
	actor.Username = pr.Username
	u, reason, err := s.accept(ctx, actor, p, pr)
	if err != nil {
		return "", err
	}
	if u == nil {
		s.record(ctx, actor, false, reason)
		return "", apperr.Forbidden("no_access")
	}
	if err := s.SignIn(ctx, u); err != nil {
		return "", err
	}
	sealed, err := s.Box.Seal(pr.idToken)
	if err != nil {
		return "", err
	}
	m := session(ctx)
	m.Put(ctx, keyProvider, p.ID)
	m.Put(ctx, keySID, pr.sid)
	m.Put(ctx, keyIDToken, sealed)
	actor.UserID, actor.Username = u.ID, u.Username
	s.record(ctx, actor, true, "oidc")
	return f.Return, nil
}

func (s *Service) exchange(ctx context.Context, p *Provider, f *flow, query url.Values) (*Principal, error) {
	if e := query.Get("error"); e != "" {
		return nil, apperr.Unauth("provider_denied").With("message", clean(e+" "+query.Get("error_description")))
	}
	ctx, op, err := s.connect(ctx, p)
	if err != nil {
		return nil, err
	}
	token, err := s.oauth(p, op).Exchange(ctx, query.Get("code"), oauth2.VerifierOption(f.Verifier))
	if err != nil {
		return nil, apperr.Unauth("token_exchange_failed").Wrap(redact(err))
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok {
		return nil, apperr.Unauth("id_token_missing")
	}
	skew := time.Duration(p.SkewSeconds) * time.Second
	id, err := op.Verifier(&oidc.Config{ClientID: p.ClientID, Now: func() time.Time { return time.Now().Add(-skew) }}).Verify(ctx, raw)
	if err != nil {
		return nil, apperr.Unauth("id_token_invalid").Wrap(err)
	}
	claims := map[string]any{}
	if err := id.Claims(&claims); err != nil {
		return nil, err
	}
	if id.Nonce != f.Nonce || id.IssuedAt.After(time.Now().Add(skew+time.Second)) {
		return nil, apperr.Unauth("id_token_invalid")
	}
	if azp, ok := claims["azp"].(string); ok && azp != p.ClientID {
		return nil, apperr.Unauth("id_token_invalid")
	}
	pr := &Principal{Subject: id.Subject, Claims: claims, idToken: raw}
	pr.sid, _ = claims["sid"].(string)
	if err := s.evaluate(ctx, p, op, token, pr); err != nil {
		return nil, err
	}
	for _, k := range []string{"nonce", "at_hash", "c_hash", "s_hash"} {
		delete(claims, k)
	}
	return pr, nil
}

// redact removes the response body, which may contain tokens.
func redact(err error) error {
	var re *oauth2.RetrieveError
	if errors.As(err, &re) {
		return fmt.Errorf("%s %s", re.ErrorCode, clean(re.ErrorDescription))
	}
	return err
}

// claim reads a value by a path such as "realm_access.roles".
func claim(m map[string]any, path string) any {
	if v, ok := m[path]; ok {
		return v
	}
	var cur any = m
	for _, k := range strings.Split(path, ".") {
		next, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = next[k]
	}
	return cur
}

func texts(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		var out []string
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func (s *Service) evaluate(ctx context.Context, p *Provider, op *oidc.Provider, token *oauth2.Token, pr *Principal) error {
	c := pr.Claims
	text := func(path string) string { v, _ := claim(c, path).(string); return strings.TrimSpace(v) }
	pr.Username, pr.Name, pr.Email = text(p.ClaimUsername), text(p.ClaimName), text(p.ClaimEmail)
	pr.EmailVerified, _ = c["email_verified"].(bool)
	switch p.Profile {
	case ProfileKeycloak:
		groups := texts(claim(c, p.ClaimGroups))
		// Roles are part of the access token, which is verified like the ID token.
		access := map[string]any{}
		skew := time.Duration(p.SkewSeconds) * time.Second
		at, err := op.Verifier(&oidc.Config{SkipClientIDCheck: true, Now: func() time.Time { return time.Now().Add(-skew) }}).Verify(ctx, token.AccessToken)
		if err == nil {
			err = at.Claims(&access)
		}
		if err == nil && access["azp"] != p.ClientID {
			err = errors.New("access token was issued for another client")
		}
		if err != nil {
			s.Log.Warn("access token not evaluated", "error", err.Error())
			access = map[string]any{}
		}
		if len(groups) == 0 {
			groups = texts(claim(access, p.ClaimGroups))
		}
		sources := []map[string]any{access, c}
		if len(groups) == 0 && len(access) == 0 {
			if info, err := op.UserInfo(ctx, oauth2.StaticTokenSource(token)); err == nil && info.Subject == pr.Subject {
				extra := map[string]any{}
				if info.Claims(&extra) == nil {
					groups = texts(claim(extra, p.ClaimGroups))
					sources = append(sources, extra)
				}
			}
		}
		for _, g := range groups {
			if !strings.HasPrefix(g, "/") {
				g = "/" + g
			}
			pr.Entries = append(pr.Entries, Entry{Kind: KindGroup, Name: g[strings.LastIndex(g, "/")+1:], Path: g})
		}
		for _, src := range sources {
			realm := texts(claim(src, "realm_access.roles"))
			var client []string
			if ra, ok := src["resource_access"].(map[string]any); ok {
				if own, ok := ra[p.ClientID].(map[string]any); ok {
					client = texts(own["roles"])
				}
			}
			for _, r := range realm {
				pr.Entries = append(pr.Entries, Entry{Kind: KindRealmRole, Name: r})
			}
			for _, r := range client {
				pr.Entries = append(pr.Entries, Entry{Kind: KindClientRole, Name: r})
			}
			if len(realm)+len(client) > 0 {
				break
			}
		}
	case ProfileEntra:
		tid, _ := c["tid"].(string)
		oid, _ := c["oid"].(string)
		if tid == "" || oid == "" {
			return apperr.Unauth("id_token_invalid")
		}
		pr.Subject = tid + "/" + oid
		pr.EmailVerified = pr.Email != "" // the issuer guarantees the configured tenant
		ids := texts(c["groups"])
		if names, ok := c["_claim_names"].(map[string]any); ok && names["groups"] != nil && len(ids) == 0 {
			if !p.Directory {
				return apperr.Forbidden("too_many_groups")
			}
			var err error
			if ids, err = s.entra(p).groupsOf(ctx, oid); err != nil {
				return err
			}
		}
		for _, id := range ids {
			pr.Entries = append(pr.Entries, Entry{Kind: KindGroup, ID: id, Name: id})
		}
		for _, r := range texts(c["roles"]) {
			pr.Entries = append(pr.Entries, Entry{Kind: KindAppRole, Name: r})
		}
	default:
		for _, g := range texts(claim(c, p.ClaimGroups)) {
			e := Entry{Kind: KindClaim, Name: g}
			if strings.HasPrefix(g, "/") {
				e.Path = g
			}
			pr.Entries = append(pr.Entries, e)
		}
	}
	if pr.Username == "" {
		pr.Username = pr.Email
	}
	if pr.Username == "" {
		pr.Username = pr.Subject
	}
	return nil
}

// target decides which account belongs to a login.
func (s *Service) target(ctx context.Context, p *Provider, pr *Principal, role string) (u *User, outcome string, err error) {
	linked, err := s.find(ctx, `WHERE i.provider_id = ? AND i.subject = ?`, p.ID, pr.Subject)
	if err != nil {
		return nil, "", err
	}
	if len(linked) == 1 {
		return linked[0], "linked", nil
	}
	if role == "" {
		return nil, "no_mapping", nil
	}
	if p.LinkByEmail && pr.Email != "" && pr.EmailVerified {
		same, err := s.find(ctx, `WHERE u.email = ? AND i.subject IS NULL AND u.emergency = 0`, pr.Email)
		if err != nil {
			return nil, "", err
		}
		if len(same) > 1 {
			return nil, "ambiguous_email", nil
		}
		if len(same) == 1 {
			return same[0], "email", nil
		}
	}
	if p.AutoCreate {
		return nil, "create", nil
	}
	return nil, "no_account", nil
}

// accept finds or creates the account and overwrites its data and role.
func (s *Service) accept(ctx context.Context, actor store.Actor, p *Provider, pr *Principal) (*User, string, error) {
	role, _, err := s.roleFor(ctx, p, pr.Entries)
	if err != nil {
		return nil, "", err
	}
	u, outcome, err := s.target(ctx, p, pr, role)
	if err != nil {
		return nil, "", err
	}
	if u != nil && u.Disabled {
		return nil, "account_disabled", nil
	}
	if u != nil && role == "" {
		return nil, "no_mapping", s.markOrphaned(ctx, u.ID, "unmapped")
	}
	switch outcome {
	case "linked":
		err = s.updateLinked(ctx, u, pr, role)
	case "email":
		if err = s.link(ctx, p, u.ID, pr.Subject); err == nil {
			if err = s.updateLinked(ctx, u, pr, role); err == nil {
				err = s.DB.Audit(ctx, actor, store.AreaUsers, "user.link", u.Username, true, nil)
			}
		}
	case "create":
		u, err = s.createLinked(ctx, actor, p, pr, role)
	default:
		return nil, outcome, nil
	}
	if err != nil {
		return nil, "", err
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE users SET last_login_at = ? WHERE id = ?`, store.Now(), u.ID); err != nil {
		return nil, "", err
	}
	u, err = s.User(ctx, u.ID)
	return u, "", err
}

func (s *Service) link(ctx context.Context, p *Provider, id int64, subject string) error {
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO identities (provider_id, subject, user_id, created_at) VALUES (?, ?, ?, ?)`, p.ID, subject, id, store.Now()); err != nil {
			return err
		}
		_, err := tx.Exec(`UPDATE users SET password_hash = '' WHERE id = ?`, id)
		return err
	})
}

func (s *Service) freeUsername(ctx context.Context, want string, own int64) (string, error) {
	want = strings.TrimSpace(clean(want))
	for i := 1; ; i++ {
		name := want
		if i > 1 {
			name = fmt.Sprintf("%s%d", want, i)
		}
		var id int64
		err := s.DB.QueryRowContext(ctx, `SELECT id FROM users WHERE username = ?`, name).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) || err == nil && id == own {
			return name, nil
		}
		if err != nil {
			return "", err
		}
	}
}

func (s *Service) updateLinked(ctx context.Context, u *User, pr *Principal, role string) error {
	name, err := s.freeUsername(ctx, pr.Username, u.ID)
	if err != nil {
		return err
	}
	_, err = s.DB.ExecContext(ctx, `UPDATE users SET username = ?, display_name = ?, email = ?, role = ?, orphaned_since = '', orphan_reason = '' WHERE id = ?`, name, clean(pr.Name), pr.Email, role, u.ID)
	return err
}

func (s *Service) createLinked(ctx context.Context, actor store.Actor, p *Provider, pr *Principal, role string) (*User, error) {
	name, err := s.freeUsername(ctx, pr.Username, 0)
	if err != nil {
		return nil, err
	}
	var id int64
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.Exec(`INSERT INTO users (username, display_name, email, role, created_at) VALUES (?, ?, ?, ?, ?)`, name, clean(pr.Name), pr.Email, role, store.Now())
		if err != nil {
			return err
		}
		if id, err = res.LastInsertId(); err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO identities (provider_id, subject, user_id, created_at) VALUES (?, ?, ?, ?)`, p.ID, pr.Subject, id, store.Now())
		return err
	})
	if err != nil {
		return nil, err
	}
	if err := s.DB.Audit(ctx, actor, store.AreaUsers, "user.create", name, true, map[string]any{"role": role, "source": p.Label()}); err != nil {
		return nil, err
	}
	return s.User(ctx, id)
}

func (s *Service) markOrphaned(ctx context.Context, id int64, reason string) error {
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE users SET role = '', orphan_reason = ?, orphaned_since = CASE orphaned_since WHEN '' THEN ? ELSE orphaned_since END WHERE id = ?`, reason, store.Now(), id); err != nil {
			return err
		}
		_, err := tx.Exec(`DELETE FROM sessions WHERE user_id = ?`, id)
		return err
	})
}

func (s *Service) finishTest(ctx context.Context, p *Provider, pr *Principal, failure error) error {
	r := &TestResult{Mappings: []Mapping{}, Outcome: "denied"}
	if failure != nil {
		s.Log.Warn("login test failed", "error", failure.Error())
		if !errors.As(failure, &r.Error) {
			r.Error = apperr.Unavailable("provider_error")
		}
		return putJSON(ctx, keyTest, r)
	}
	var err error
	r.Principal = pr
	if r.Role, r.Mappings, err = s.roleFor(ctx, p, pr.Entries); err != nil {
		return err
	}
	u, outcome, err := s.target(ctx, p, pr, r.Role)
	if err != nil {
		return err
	}
	r.Outcome = outcome
	if u != nil {
		r.Account = u.Username
	}
	p.state.TestOK, p.state.Fingerprint = true, s.fingerprint(p)
	if err := s.saveState(ctx, p); err != nil {
		return err
	}
	return putJSON(ctx, keyTest, r)
}

// providerLogoutURL builds the logout address of the provider.
func (s *Service) providerLogoutURL(ctx context.Context, id int64, hint string) string {
	p, err := s.provider(ctx)
	if err != nil || p.ID != id || !p.LogoutAlso {
		return ""
	}
	_, op, err := s.connect(ctx, p)
	if err != nil {
		return ""
	}
	var d struct {
		EndSession string `json:"end_session_endpoint"`
	}
	if op.Claims(&d) != nil || d.EndSession == "" {
		return ""
	}
	u, err := url.Parse(d.EndSession)
	if err != nil {
		return ""
	}
	q := u.Query()
	q.Set("client_id", p.ClientID)
	q.Set("post_logout_redirect_uri", s.Settings.Get(settings.PublicURL)+"/logged-out")
	if hint != "" {
		q.Set("id_token_hint", hint)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// BackchannelLogout ends all sessions named by a logout token.
func (s *Service) BackchannelLogout(ctx context.Context, raw string) error {
	p, err := s.provider(ctx)
	if err != nil {
		return err
	}
	if p.ID == 0 {
		return apperr.Bad("logout_token_invalid")
	}
	cctx, op, err := s.connect(ctx, p)
	if err != nil {
		return apperr.Bad("logout_token_invalid").Wrap(err)
	}
	t, err := op.Verifier(&oidc.Config{ClientID: p.ClientID, SkipExpiryCheck: true}).VerifyLogout(cctx, raw)
	if err != nil {
		return apperr.Bad("logout_token_invalid").Wrap(err)
	}
	if t.TokenID == "" || !t.Expiry.IsZero() && t.Expiry.Before(time.Now().Add(-2*time.Minute)) || t.IssuedAt.Before(time.Now().Add(-5*time.Minute)) || t.IssuedAt.After(time.Now().Add(2*time.Minute)) || t.Subject == "" && t.SessionID == "" {
		return apperr.Bad("logout_token_invalid")
	}
	s.jtiMu.Lock()
	for k, at := range s.jti {
		if time.Since(at) > 10*time.Minute {
			delete(s.jti, k)
		}
	}
	_, used := s.jti[t.TokenID]
	s.jti[t.TokenID] = time.Now()
	s.jtiMu.Unlock()
	if used {
		return apperr.Bad("logout_token_invalid")
	}
	if t.SessionID != "" {
		return s.endProviderSession(ctx, p.ID, t.SessionID)
	}
	_, err = s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE provider_id = ? AND user_id IN (SELECT user_id FROM identities WHERE provider_id = ? AND subject = ?)`, p.ID, p.ID, t.Subject)
	return err
}

func (s *Service) endProviderSession(ctx context.Context, provider int64, sid string) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE provider_id = ? AND provider_session = ?`, provider, sid)
	return err
}

// FrontchannelLogout ends a session identified by issuer and session.
func (s *Service) FrontchannelLogout(ctx context.Context, issuer, sid string) error {
	p, err := s.provider(ctx)
	if err != nil {
		return err
	}
	if p.ID == 0 || sid == "" || issuer != s.issuer(p) {
		return nil
	}
	return s.endProviderSession(ctx, p.ID, sid)
}
