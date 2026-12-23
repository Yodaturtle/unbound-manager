package auth

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"unbound-dns-manager/internal/apperr"
	"unbound-dns-manager/internal/config"
	"unbound-dns-manager/internal/netguard"
	"unbound-dns-manager/internal/settings"
	"unbound-dns-manager/internal/store"
)

// Provider profiles.
const (
	ProfileKeycloak = "keycloak"
	ProfileEntra    = "entra"
	ProfileGeneric  = "generic"
)

// Provider is the configuration of an identity provider.
type Provider struct {
	ID            int64  `json:"-"`
	Active        bool   `json:"-"`
	Profile       string `json:"profile"`
	DisplayName   string `json:"displayName"`
	ServerURL     string `json:"serverUrl"`
	Realm         string `json:"realm"`
	Tenant        string `json:"tenant"`
	IssuerURL     string `json:"issuerUrl"`
	Private       bool   `json:"private"`
	ClientID      string `json:"clientId"`
	SecretExpires string `json:"secretExpires"`
	Redirect      bool   `json:"redirect"`
	LogoutAlso    bool   `json:"logoutAlso"`
	AutoCreate    bool   `json:"autoCreate"`
	LinkByEmail   bool   `json:"linkByEmail"`
	DeleteOrphans bool   `json:"deleteOrphans"`
	OrphanDays    int    `json:"orphanDays"`
	Directory     bool   `json:"directory"`
	AutoSync      bool   `json:"autoSync"`
	SyncMinutes   int    `json:"syncMinutes"`
	Scopes        string `json:"scopes"`
	ClaimGroups   string `json:"claimGroups"`
	ClaimUsername string `json:"claimUsername"`
	ClaimName     string `json:"claimName"`
	ClaimEmail    string `json:"claimEmail"`
	SkewSeconds   int    `json:"skewSeconds"`

	secret string
	state  providerState
}

// CheckStep is a single result of the connection test.
type CheckStep struct {
	Key    string         `json:"key"`
	Status string         `json:"status"` // ok, failed, skipped, warning
	Error  *apperr.Error  `json:"error,omitempty"`
	Params map[string]any `json:"params,omitempty"`
}

type providerState struct {
	// Fingerprint identifies the connection settings that were tested.
	Fingerprint string      `json:"fingerprint"`
	CheckedAt   string      `json:"checkedAt"`
	CheckOK     bool        `json:"checkOk"`
	ClientOK    bool        `json:"clientOk"`
	TestOK      bool        `json:"testOk"`
	Steps       []CheckStep `json:"steps"`
	SyncedAt    string      `json:"syncedAt"`
	SyncError   string      `json:"syncError"`
	Warnings    []string    `json:"warnings"`
}

// ProviderView is the state shown in the settings.
type ProviderView struct {
	Provider
	Status       string        `json:"status"`
	Issuer       string        `json:"issuer"`
	SecretStored bool          `json:"secretStored"`
	SecretEnv    bool          `json:"secretEnv"`
	State        providerState `json:"state"`
	PublicURL    string        `json:"publicUrl"`
	MaxHours     int           `json:"maxSessionHours"`
}

func defaultProvider() *Provider {
	return &Provider{Profile: ProfileKeycloak, LogoutAlso: true, AutoCreate: true, OrphanDays: 30, AutoSync: true, SyncMinutes: 60,
		Scopes: "openid profile email", ClaimGroups: "groups", ClaimUsername: "preferred_username", ClaimName: "name", ClaimEmail: "email", SkewSeconds: 60}
}

// provider returns the configured provider, or defaults before the first save.
func (s *Service) provider(ctx context.Context) (*Provider, error) {
	p := defaultProvider()
	var raw, sealed, state string
	err := s.DB.QueryRowContext(ctx, `SELECT id, config, client_secret, active, state FROM identity_providers ORDER BY id LIMIT 1`).Scan(&p.ID, &raw, &sealed, &p.Active, &state)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if err == nil {
		if err := errors.Join(json.Unmarshal([]byte(raw), p), json.Unmarshal([]byte(state), &p.state)); err != nil {
			return nil, err
		}
		if sealed != "" {
			if p.secret, err = s.Box.Unseal(sealed); err != nil {
				return nil, err
			}
		}
	}
	if v, ok, err := config.Value("OIDC_CLIENT_SECRET"); err != nil {
		return nil, err
	} else if ok {
		p.secret = v
	}
	return p, nil
}

func (s *Service) issuer(p *Provider) string {
	switch p.Profile {
	case ProfileKeycloak:
		if p.ServerURL != "" && p.Realm != "" {
			return p.ServerURL + "/realms/" + url.PathEscape(p.Realm)
		}
	case ProfileEntra:
		if p.Tenant != "" {
			return s.EntraLogin + "/" + p.Tenant + "/v2.0"
		}
	case ProfileGeneric:
		return p.IssuerURL
	}
	return ""
}

func (s *Service) fingerprint(p *Provider) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{s.issuer(p), p.ClientID, p.secret, p.Scopes, s.Settings.Get(settings.PublicURL)}, "\x00")))
	return hex.EncodeToString(sum[:])
}

// Label is the name shown on buttons and in notes.
func (p *Provider) Label() string {
	if p.DisplayName != "" {
		return p.DisplayName
	}
	return map[string]string{ProfileKeycloak: "Keycloak", ProfileEntra: "Microsoft Entra ID"}[p.Profile]
}

func (s *Service) ProviderView(ctx context.Context) (*ProviderView, error) {
	p, err := s.provider(ctx)
	if err != nil {
		return nil, err
	}
	_, fromEnv, err := config.Value("OIDC_CLIENT_SECRET")
	if err != nil {
		return nil, err
	}
	v := &ProviderView{Provider: *p, Status: "none", Issuer: s.issuer(p), SecretStored: p.secret != "", SecretEnv: fromEnv, State: p.state,
		PublicURL: s.Settings.Get(settings.PublicURL), MaxHours: s.Settings.Int(settings.SessionMaxHours)}
	switch {
	case p.Active && p.state.CheckOK && p.state.SyncError == "":
		v.Status = "active"
	case p.Active:
		v.Status = "active_error"
	case p.ID != 0:
		v.Status = "saved"
	}
	return v, nil
}

var tenantPattern = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

func cleanURL(raw, field string) (string, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", apperr.Bad("invalid_url").On(field)
	}
	return raw, nil
}

// SaveProvider stores the settings without testing them. An empty secret keeps
// the stored one.
func (s *Service) SaveProvider(ctx context.Context, actor store.Actor, in Provider, secret string) error {
	old, err := s.provider(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains([]string{ProfileKeycloak, ProfileEntra, ProfileGeneric}, in.Profile) {
		return apperr.Bad("invalid_profile").On("profile")
	}
	for _, f := range []struct {
		v    *string
		name string
	}{{&in.ServerURL, "serverUrl"}, {&in.IssuerURL, "issuerUrl"}} {
		if *f.v, err = cleanURL(*f.v, f.name); err != nil {
			return err
		}
	}
	in.DisplayName, in.Realm, in.ClientID = strings.TrimSpace(in.DisplayName), strings.TrimSpace(in.Realm), strings.TrimSpace(in.ClientID)
	if in.Tenant = strings.ToLower(strings.TrimSpace(in.Tenant)); in.Tenant != "" && !tenantPattern.MatchString(in.Tenant) {
		return apperr.Bad("invalid_tenant").On("tenant")
	}
	if in.SecretExpires != "" {
		if _, err := time.Parse(time.DateOnly, in.SecretExpires); err != nil {
			return apperr.Bad("invalid_date").On("secretExpires")
		}
	}
	scopes := strings.Fields(in.Scopes)
	if !slices.Contains(scopes, oidc.ScopeOpenID) {
		scopes = append([]string{oidc.ScopeOpenID}, scopes...)
	}
	in.Scopes = strings.Join(scopes, " ")
	in.OrphanDays = min(max(in.OrphanDays, 1), 3650)
	in.SyncMinutes = min(max(in.SyncMinutes, 5), 1440)
	in.SkewSeconds = min(max(in.SkewSeconds, 0), 120)
	if in.Profile == ProfileGeneric {
		in.Directory = false
	}
	d := defaultProvider()
	for _, f := range [][2]*string{{&in.ClaimGroups, &d.ClaimGroups}, {&in.ClaimUsername, &d.ClaimUsername}, {&in.ClaimName, &d.ClaimName}, {&in.ClaimEmail, &d.ClaimEmail}} {
		if *f[0] = strings.TrimSpace(*f[0]); *f[0] == "" {
			*f[0] = *f[1]
		}
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return err
	}
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		// Links and mappings belong to a certain directory. Another issuer is a
		// different provider.
		if old.ID != 0 && s.issuer(old) != "" && s.issuer(old) != s.issuer(&in) {
			var links int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM identities WHERE provider_id = ?`, old.ID).Scan(&links); err != nil {
				return err
			}
			if links > 0 {
				return apperr.Conflict("provider_in_use").With("count", links)
			}
			for _, q := range []string{`DELETE FROM directory_entries WHERE provider_id = ?`, `UPDATE role_mappings SET external_id = '', status = 'name_only' WHERE provider_id = ?`} {
				if _, err := tx.Exec(q, old.ID); err != nil {
					return err
				}
			}
		}
		if old.ID == 0 {
			_, err := tx.Exec(`INSERT INTO identity_providers (config) VALUES (?)`, string(raw))
			if err != nil {
				return err
			}
		} else if _, err := tx.Exec(`UPDATE identity_providers SET config = ? WHERE id = ?`, string(raw), old.ID); err != nil {
			return err
		}
		if secret != "" {
			sealed, err := s.Box.Seal(strings.TrimSpace(secret))
			if err != nil {
				return err
			}
			if _, err := tx.Exec(`UPDATE identity_providers SET client_secret = ?`, sealed); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.oidc.clear()
	return s.DB.Audit(ctx, actor, store.AreaSettings, "settings.identity", in.Label(), true, map[string]any{"profile": in.Profile, "secretReplaced": secret != ""})
}

func (s *Service) saveState(ctx context.Context, p *Provider) error {
	raw, err := json.Marshal(p.state)
	if err != nil {
		return err
	}
	_, err = s.DB.ExecContext(ctx, `UPDATE identity_providers SET state = ? WHERE id = ?`, string(raw), p.ID)
	return err
}

// Activate switches the connection on after a successful test, or off.
func (s *Service) Activate(ctx context.Context, actor store.Actor, on bool) error {
	p, err := s.provider(ctx)
	if err != nil {
		return err
	}
	if p.ID == 0 {
		return apperr.Conflict("provider_incomplete")
	}
	if on {
		if _, err := s.CheckProvider(ctx); err != nil {
			return err
		}
		if p, err = s.provider(ctx); err != nil {
			return err
		}
		if !p.state.CheckOK {
			return apperr.Conflict("check_failed")
		}
		if !p.state.ClientOK && !p.state.TestOK {
			return apperr.Conflict("login_test_required")
		}
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE identity_providers SET active = ? WHERE id = ?`, on, p.ID); err != nil {
		return err
	}
	return s.DB.Audit(ctx, actor, store.AreaSettings, map[bool]string{true: "identity.activate", false: "identity.deactivate"}[on], p.Label(), true, nil)
}

// cachedProvider keeps discovery results and signing keys for one hour.
type cachedProvider struct {
	mu       sync.Mutex
	issuer   string
	loaded   time.Time
	provider *oidc.Provider
	client   *http.Client
}

func (c *cachedProvider) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.provider = nil
}

func (s *Service) httpClient(ctx context.Context, p *Provider) (*http.Client, error) {
	policy := s.Policy
	if p.Private && p.Profile != ProfileEntra {
		policy = policy.WithHost(s.issuer(p))
	}
	t := policy.Transport()
	if err := s.Trust.Protect(ctx, t); err != nil {
		return nil, err
	}
	return &http.Client{Transport: t, Timeout: 15 * time.Second}, nil
}

// unreachable maps a failed request to the provider.
func unreachable(err error) error {
	switch {
	case errors.Is(err, netguard.ErrPrivate):
		return apperr.Unavailable("target_private").Wrap(err)
	case errors.Is(err, netguard.ErrBlocked):
		return apperr.Unavailable("target_blocked").Wrap(err)
	}
	return apperr.Unavailable("provider_unreachable").Wrap(err)
}

// connect returns the discovered provider and a context with its HTTP client.
func (s *Service) connect(ctx context.Context, p *Provider) (context.Context, *oidc.Provider, error) {
	issuer := s.issuer(p)
	if issuer == "" || p.ClientID == "" || p.secret == "" {
		return ctx, nil, apperr.Conflict("provider_incomplete")
	}
	s.oidc.mu.Lock()
	defer s.oidc.mu.Unlock()
	if s.oidc.provider != nil && s.oidc.issuer == issuer && time.Since(s.oidc.loaded) < time.Hour {
		return oidc.ClientContext(ctx, s.oidc.client), s.oidc.provider, nil
	}
	client, err := s.httpClient(ctx, p)
	if err != nil {
		return ctx, nil, err
	}
	ctx = oidc.ClientContext(ctx, client)
	// The key set outlives this request.
	op, err := oidc.NewProvider(oidc.ClientContext(context.WithoutCancel(ctx), client), issuer)
	if err != nil {
		var mismatch *oidc.IssuerMismatchError
		if errors.As(err, &mismatch) {
			return ctx, nil, apperr.Unavailable("issuer_mismatch").Wrap(err)
		}
		return ctx, nil, unreachable(err)
	}
	s.oidc.provider, s.oidc.client, s.oidc.issuer, s.oidc.loaded = op, client, issuer, time.Now()
	return ctx, op, nil
}

func (s *Service) oauth(p *Provider, op *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{ClientID: p.ClientID, ClientSecret: p.secret, Endpoint: op.Endpoint(), RedirectURL: s.Settings.Get(settings.PublicURL) + "/auth/oidc/callback", Scopes: strings.Fields(p.Scopes)}
}

// CheckProvider tests discovery, client credentials and directory access.
func (s *Service) CheckProvider(ctx context.Context) ([]CheckStep, error) {
	p, err := s.provider(ctx)
	if err != nil {
		return nil, err
	}
	if p.ID == 0 {
		return nil, apperr.Conflict("provider_incomplete")
	}
	s.oidc.clear()
	fp := s.fingerprint(p)
	st := providerState{Fingerprint: fp, CheckedAt: store.Now(), TestOK: p.state.TestOK && p.state.Fingerprint == fp, SyncedAt: p.state.SyncedAt, CheckOK: true}
	add := func(key, status string, err error, params map[string]any) {
		c := CheckStep{Key: key, Status: status, Params: params}
		if err != nil {
			s.Log.Warn("identity provider check", "step", key, "error", err.Error())
			if !errors.As(err, &c.Error) {
				c.Error = apperr.Unavailable("provider_error")
			}
		}
		if status == "failed" {
			st.CheckOK = false
		}
		st.Steps = append(st.Steps, c)
	}
	if s.Settings.Get(settings.PublicURL) == "" {
		add("public_url", "failed", apperr.Conflict("public_url_missing"), nil)
	} else {
		add("public_url", "ok", nil, nil)
	}
	cctx, op, err := s.connect(ctx, p)
	if err != nil {
		add("discovery", "failed", err, nil)
	} else {
		add("discovery", "ok", nil, nil)
		switch err := s.checkClient(cctx, p, op); {
		case err == nil:
			st.ClientOK = true
			add("client", "ok", nil, nil)
		case apperr.CodeOf(err) == "client_not_checkable":
			add("client", "skipped", err, nil)
		default:
			add("client", "failed", err, nil)
		}
		if p.Directory && st.CheckOK {
			entries, warnings, err := s.directory(p).catalog(cctx)
			st.Warnings = warnings
			switch {
			case err != nil:
				add("directory", "failed", err, nil)
			case len(warnings) > 0:
				add("directory", "warning", apperr.Forbidden("directory_partial"), map[string]any{"count": len(entries), "parts": warnings})
			default:
				add("directory", "ok", nil, map[string]any{"count": len(entries)})
			}
		}
	}
	p.state = st
	return st.Steps, s.saveState(ctx, p)
}

// checkClient requests a token for the application itself.
func (s *Service) checkClient(ctx context.Context, p *Provider, op *oidc.Provider) error {
	_, err := s.clientToken(ctx, p, op)
	var re *oauth2.RetrieveError
	if errors.As(err, &re) {
		switch re.ErrorCode {
		case "invalid_client":
			return apperr.Unavailable("client_invalid").Wrap(err)
		case "unauthorized_client":
			// Keycloak reports a wrong secret with the same code but another text.
			if re.Response != nil && re.Response.StatusCode == http.StatusUnauthorized && strings.Contains(strings.ToLower(re.ErrorDescription), "credentials") {
				return apperr.Unavailable("client_invalid").Wrap(err)
			}
			return apperr.Conflict("client_not_checkable")
		case "unsupported_grant_type", "invalid_scope", "invalid_grant":
			return apperr.Conflict("client_not_checkable")
		}
	}
	if err != nil {
		return unreachable(err)
	}
	return nil
}
