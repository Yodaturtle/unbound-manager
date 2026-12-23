package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/alexedwards/scs/v2"

	"unbound-dns-manager/internal/apperr"
	"unbound-dns-manager/internal/settings"
	"unbound-dns-manager/internal/store"
)

const (
	keyUser     = "user"
	keyProvider = "provider"
	keySID      = "sid"
	keyIDToken  = "id_token"
	keyFlows    = "flows"
	keyTest     = "test"
)

// sessionStore keeps sessions in the application database. Account and
// provider session are stored in columns of their own, so that sessions can be
// ended by account or by a logout request of the identity provider.
type sessionStore struct{ db *store.DB }

// loadedToken remembers which stored session a request has started with.
type loadedToken struct{ token string }

type loadedKey struct{}

// FindCtx reads a session and notes it for CommitCtx.
func (s *sessionStore) FindCtx(ctx context.Context, token string) ([]byte, bool, error) {
	data, found, err := s.Find(token)
	if l, ok := ctx.Value(loadedKey{}).(*loadedToken); ok && found && err == nil {
		l.token = token
	}
	return data, found, err
}

func (s *sessionStore) DeleteCtx(_ context.Context, token string) error { return s.Delete(token) }

func (s *sessionStore) Find(token string) ([]byte, bool, error) {
	var data []byte
	err := s.db.QueryRow(`SELECT data FROM sessions WHERE token = ? AND expires_at > ?`, token, store.Now()).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	return data, err == nil, err
}

// CommitCtx writes a session. A session that existed at the start of the request
// is only updated: if it has been ended in the meantime, it stays ended.
func (s *sessionStore) CommitCtx(ctx context.Context, token string, data []byte, expiry time.Time) error {
	l, ok := ctx.Value(loadedKey{}).(*loadedToken)
	return s.write(token, data, expiry, ok && l.token == token)
}

func (s *sessionStore) Commit(token string, data []byte, expiry time.Time) error {
	return s.write(token, data, expiry, false)
}

func (s *sessionStore) write(token string, data []byte, expiry time.Time, existing bool) error {
	_, values, err := scs.GobCodec{}.Decode(data)
	if err != nil {
		return err
	}
	var user, provider any
	sid := ""
	if v, ok := values[keyUser].(int64); ok && v > 0 {
		user = v
	}
	if v, ok := values[keyProvider].(int64); ok && v > 0 {
		provider = v
	}
	if v, ok := values[keySID].(string); ok {
		sid = v
	}
	if existing {
		_, err = s.db.Exec(`UPDATE sessions SET data = ?, expires_at = ?, user_id = ?, provider_id = ?, provider_session = ? WHERE token = ?`,
			data, store.Time(expiry), user, provider, sid, token)
		return err
	}
	_, err = s.db.Exec(`INSERT INTO sessions (token, data, expires_at, user_id, provider_id, provider_session) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (token) DO UPDATE SET data = excluded.data, expires_at = excluded.expires_at, user_id = excluded.user_id,
		provider_id = excluded.provider_id, provider_session = excluded.provider_session`, token, data, store.Time(expiry), user, provider, sid)
	return err
}

func (s *sessionStore) Delete(token string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE token = ?`, token)
	return err
}

// Sessions offers one cookie for encrypted and one for unencrypted access. The
// first one can neither be read nor overwritten through plain HTTP.
type Sessions struct {
	auth   *Service
	secure *scs.SessionManager
	plain  *scs.SessionManager
}

func (s *Service) NewSessions(onError func(http.ResponseWriter, *http.Request, error)) *Sessions {
	create := func(name string, secure bool) *scs.SessionManager {
		m := scs.New()
		m.Store = &sessionStore{db: s.DB}
		m.HashTokenInStore = true
		m.ErrorFunc = onError
		m.Cookie.Name, m.Cookie.Secure = name, secure
		m.Cookie.HttpOnly, m.Cookie.Path, m.Cookie.SameSite, m.Cookie.Persist = true, "/", http.SameSiteLaxMode, false
		return m
	}
	x := &Sessions{auth: s, secure: create("__Host-session", true), plain: create("session", false)}
	x.Reload()
	return x
}

// Reload applies changed session settings.
func (x *Sessions) Reload() {
	for _, m := range []*scs.SessionManager{x.secure, x.plain} {
		m.Lifetime = time.Duration(max(1, x.auth.Settings.Int(settings.SessionMaxHours))) * time.Hour
		m.IdleTimeout = time.Duration(max(1, x.auth.Settings.Int(settings.SessionIdleHours))) * time.Hour
	}
}

type managerKey struct{}

// Middleware selects the session manager by the protocol of the request.
func (x *Sessions) Middleware(isHTTPS func(*http.Request) bool, next http.Handler) http.Handler {
	wrap := func(m *scs.SessionManager) http.Handler {
		return m.LoadAndSave(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), managerKey{}, m)))
		}))
	}
	secure, plain := wrap(x.secure), wrap(x.plain)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(context.WithValue(r.Context(), loadedKey{}, &loadedToken{}))
		if isHTTPS(r) {
			secure.ServeHTTP(w, r)
		} else {
			plain.ServeHTTP(w, r)
		}
	})
}

func session(ctx context.Context) *scs.SessionManager {
	m, _ := ctx.Value(managerKey{}).(*scs.SessionManager)
	return m
}

// SignIn binds the session to an account and replaces its identifier.
func (s *Service) SignIn(ctx context.Context, u *User) error {
	m := session(ctx)
	if err := m.Clear(ctx); err != nil {
		return err
	}
	if err := m.RenewToken(ctx); err != nil {
		return err
	}
	m.Put(ctx, keyUser, u.ID)
	return nil
}

// RenewSessions ends all sessions of an account and continues the current one
// with a new identifier. It follows a change of the own password.
func (s *Service) RenewSessions(ctx context.Context, id int64) error {
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, id); err != nil {
		return err
	}
	return s.SignIn(ctx, &User{ID: id})
}

// Current returns the account of the session, or nil.
func (s *Service) Current(ctx context.Context) (*User, error) {
	m := session(ctx)
	if m == nil {
		return nil, nil
	}
	id, _ := m.Get(ctx, keyUser).(int64)
	if id == 0 {
		return nil, nil
	}
	u, err := s.User(ctx, id)
	var a *apperr.Error
	if errors.As(err, &a) || err == nil && (u.Disabled || u.Role == "") {
		return nil, m.Destroy(ctx)
	}
	return u, err
}

// SignOut ends the session and returns the address of the provider logout, if
// the user is to be signed out there as well.
func (s *Service) SignOut(ctx context.Context) (string, error) {
	m := session(ctx)
	target := ""
	if id, _ := m.Get(ctx, keyProvider).(int64); id > 0 {
		hint, _ := s.Box.Unseal(m.GetString(ctx, keyIDToken))
		target = s.providerLogoutURL(ctx, id, hint)
	}
	return target, m.Destroy(ctx)
}

func putJSON(ctx context.Context, key string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	session(ctx).Put(ctx, key, string(raw))
	return nil
}

func getJSON(ctx context.Context, key string, v any) bool {
	raw := session(ctx).GetString(ctx, key)
	return raw != "" && json.Unmarshal([]byte(raw), v) == nil
}
