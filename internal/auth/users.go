package auth

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"log/slog"
	"net/mail"
	"regexp"
	"strings"
	"sync"
	"time"

	"unbound-dns-manager/internal/apperr"
	"unbound-dns-manager/internal/netguard"
	"unbound-dns-manager/internal/secretbox"
	"unbound-dns-manager/internal/settings"
	"unbound-dns-manager/internal/store"
	"unbound-dns-manager/internal/trust"
)

// Roles in ascending order. Each role includes the previous ones.
const (
	RoleViewer = "viewer"
	RoleEditor = "editor"
	RoleAdmin  = "admin"
)

var ranks = map[string]int{RoleViewer: 1, RoleEditor: 2, RoleAdmin: 3}

// Service combines accounts, sessions and the identity provider.
type Service struct {
	DB       *store.DB
	Settings *settings.Store
	Box      *secretbox.Box
	Trust    *trust.Store
	Log      *slog.Logger
	LogFile  *LogFile
	Policy   netguard.Policy

	// Endpoints of Microsoft Entra ID; tests replace them.
	EntraLogin string
	EntraGraph string

	limit    *throttle
	setupMu  sync.Mutex
	oidc     cachedProvider
	syncMu   sync.Mutex
	lastSync time.Time
	jtiMu    sync.Mutex
	jti      map[string]time.Time
}

func (s *Service) Init() {
	s.limit = newThrottle()
	s.jti = map[string]time.Time{}
	if s.EntraLogin == "" {
		s.EntraLogin = "https://login.microsoftonline.com"
	}
	if s.EntraGraph == "" {
		s.EntraGraph = "https://graph.microsoft.com/v1.0"
	}
}

type User struct {
	ID            int64  `json:"id"`
	Username      string `json:"username"`
	DisplayName   string `json:"displayName"`
	Email         string `json:"email"`
	Role          string `json:"role"`
	Emergency     bool   `json:"emergency"`
	Disabled      bool   `json:"disabled"`
	External      bool   `json:"external"`
	OrphanedSince string `json:"orphanedSince"`
	OrphanReason  string `json:"orphanReason"`
	Language      string `json:"language"`
	CreatedAt     string `json:"createdAt"`
	LastLoginAt   string `json:"lastLoginAt"`
	hash          string
	subject       string
	providerID    int64
}

// Can reports whether the user has at least the given role.
func (u *User) Can(role string) bool {
	return u != nil && !u.Disabled && ranks[u.Role] >= ranks[role] && ranks[role] > 0
}

const userColumns = `u.id, u.username, u.display_name, u.email, u.role, u.emergency, u.disabled, u.orphaned_since, u.orphan_reason, u.language, u.created_at,
	u.last_login_at, u.password_hash, COALESCE(i.subject, ''), COALESCE(i.provider_id, 0) FROM users u LEFT JOIN identities i ON i.user_id = u.id `

func scanUser(r *sql.Rows) (*User, error) {
	u := &User{}
	err := r.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.Role, &u.Emergency, &u.Disabled, &u.OrphanedSince, &u.OrphanReason, &u.Language, &u.CreatedAt,
		&u.LastLoginAt, &u.hash, &u.subject, &u.providerID)
	u.External = u.subject != ""
	return u, err
}

func (s *Service) find(ctx context.Context, where string, args ...any) ([]*User, error) {
	return store.Query(ctx, s.DB, scanUser, `SELECT `+userColumns+where, args...)
}

func (s *Service) one(ctx context.Context, where string, args ...any) (*User, error) {
	l, err := s.find(ctx, where, args...)
	if err != nil {
		return nil, err
	}
	if len(l) != 1 {
		return nil, apperr.NotFound("not_found")
	}
	return l[0], nil
}

func (s *Service) Users(ctx context.Context) ([]*User, error) {
	l, err := s.find(ctx, `ORDER BY u.username`)
	if l == nil {
		l = []*User{}
	}
	return l, err
}

func (s *Service) User(ctx context.Context, id int64) (*User, error) {
	return s.one(ctx, `WHERE u.id = ?`, id)
}

// SetupRequired reports whether the first account is still missing.
func (s *Service) SetupRequired(ctx context.Context) (bool, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n == 0, err
}

var usernamePattern = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N}._@+-]{0,99}$`)

func validateUser(u *User) error {
	u.Username, u.DisplayName, u.Email = strings.TrimSpace(u.Username), strings.TrimSpace(u.DisplayName), strings.TrimSpace(u.Email)
	if !usernamePattern.MatchString(u.Username) {
		return apperr.Bad("invalid_username").On("username")
	}
	if len(u.DisplayName) > 200 {
		return apperr.Bad("text_too_long").On("displayName")
	}
	if u.Email != "" {
		if a, err := mail.ParseAddress(u.Email); err != nil || a.Address != u.Email {
			return apperr.Bad("invalid_email").On("email")
		}
	}
	if ranks[u.Role] == 0 {
		return apperr.Bad("invalid_role").On("role")
	}
	if u.Emergency && u.Role != RoleAdmin {
		return apperr.Bad("emergency_requires_admin").On("emergency")
	}
	return nil
}

func uniqueError(err error) error {
	if err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed: users.username") {
		return apperr.Conflict("username_exists").On("username")
	}
	return err
}

// Setup creates the first account. It works only once.
func (s *Service) Setup(ctx context.Context, actor store.Actor, u *User, password string) (*User, error) {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	open, err := s.SetupRequired(ctx)
	if err != nil {
		return nil, err
	}
	if !open {
		return nil, apperr.Conflict("setup_done")
	}
	u.Role, u.Emergency = RoleAdmin, true
	return s.CreateUser(ctx, actor, u, password)
}

func (s *Service) CreateUser(ctx context.Context, actor store.Actor, u *User, password string) (*User, error) {
	if err := validateUser(u); err != nil {
		return nil, err
	}
	hash, err := hashPassword(password)
	if err != nil {
		return nil, err
	}
	res, err := s.DB.ExecContext(ctx, `INSERT INTO users (username, display_name, email, password_hash, role, emergency, disabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		u.Username, u.DisplayName, u.Email, hash, u.Role, u.Emergency, u.Disabled, store.Now())
	if err != nil {
		return nil, uniqueError(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	if err := s.DB.Audit(ctx, actor, store.AreaUsers, "user.create", u.Username, true, map[string]any{"role": u.Role}); err != nil {
		return nil, err
	}
	return s.User(ctx, id)
}

// requireEmergency makes sure that a usable emergency administrator remains.
func requireEmergency(tx *sql.Tx) error {
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM users WHERE emergency = 1 AND disabled = 0 AND role = 'admin' AND password_hash <> ''`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return apperr.Conflict("emergency_required")
	}
	return nil
}

// UpdateUser changes an account. Values of linked accounts come from the
// identity provider; only blocking them is possible here.
func (s *Service) UpdateUser(ctx context.Context, actor store.Actor, in *User, password string) error {
	old, err := s.User(ctx, in.ID)
	if err != nil {
		return err
	}
	if old.External {
		if password != "" || in.Username != old.Username || in.DisplayName != old.DisplayName || in.Email != old.Email || in.Role != old.Role || in.Emergency {
			return apperr.Conflict("user_external")
		}
	} else if err := validateUser(in); err != nil {
		return err
	}
	hash := old.hash
	if password != "" {
		if hash, err = hashPassword(password); err != nil {
			return err
		}
	}
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE users SET username = ?, display_name = ?, email = ?, role = ?, emergency = ?, disabled = ?, password_hash = ? WHERE id = ?`,
			in.Username, in.DisplayName, in.Email, in.Role, in.Emergency, in.Disabled, hash, in.ID); err != nil {
			return uniqueError(err)
		}
		if password != "" || in.Disabled {
			if _, err := tx.Exec(`DELETE FROM sessions WHERE user_id = ? AND user_id <> ?`, in.ID, actor.UserID); err != nil {
				return err
			}
		}
		return requireEmergency(tx)
	})
	if err != nil {
		return err
	}
	return s.DB.Audit(ctx, actor, store.AreaUsers, "user.update", in.Username, true, map[string]any{"role": in.Role, "disabled": in.Disabled, "password": password != ""})
}

func (s *Service) DeleteUsers(ctx context.Context, actor store.Actor, ids []int64, reason string) error {
	for _, id := range ids {
		u, err := s.User(ctx, id)
		if err != nil {
			return err
		}
		if id == actor.UserID {
			return apperr.Conflict("delete_own_account")
		}
		if err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.Exec(`DELETE FROM users WHERE id = ?`, id); err != nil {
				return err
			}
			if u.External {
				return nil
			}
			return requireEmergency(tx)
		}); err != nil {
			return err
		}
		if err := s.DB.Audit(ctx, actor, store.AreaUsers, "user.delete", u.Username, true, map[string]any{"reason": reason}); err != nil {
			return err
		}
	}
	return nil
}

// ChangePassword replaces the own password.
func (s *Service) ChangePassword(ctx context.Context, actor store.Actor, current, next string) error {
	u, err := s.User(ctx, actor.UserID)
	if err != nil {
		return err
	}
	if u.External {
		return apperr.Conflict("user_external")
	}
	keys := throttleKeys(strings.ToLower(u.Username), actor.ClientIP)
	if d := s.limit.attempt(keys); d > 0 {
		return apperr.TooMany("login_throttled").With("seconds", int(d.Seconds())+1)
	}
	if !checkPassword(current, u.hash) {
		return apperr.Bad("password_wrong").On("current")
	}
	s.limit.success(keys)
	hash, err := hashPassword(next)
	if err != nil {
		return err
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE id = ?`, hash, u.ID); err != nil {
		return err
	}
	return s.DB.Audit(ctx, actor, store.AreaUsers, "user.password", u.Username, true, nil)
}

// ResetPassword sets a random password for a local account and ends its
// sessions. Without a name it selects the only emergency administrator.
func (s *Service) ResetPassword(ctx context.Context, username string) (*User, string, error) {
	where, args := `WHERE u.username = ?`, []any{username}
	if username == "" {
		where, args = `WHERE u.emergency = 1`, nil
	}
	list, err := s.find(ctx, where, args...)
	switch {
	case err != nil:
		return nil, "", err
	case len(list) == 0:
		return nil, "", errors.New("account not found")
	case len(list) > 1:
		return nil, "", errors.New("several emergency administrators exist, please name one")
	case list[0].External:
		return nil, "", errors.New("the password of this account belongs to the identity provider")
	}
	u, password := list[0], rand.Text()
	hash, err := hashPassword(password)
	if err != nil {
		return nil, "", err
	}
	if err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE users SET password_hash = ? WHERE id = ?`, hash, u.ID); err != nil {
			return err
		}
		_, err := tx.Exec(`DELETE FROM sessions WHERE user_id = ?`, u.ID)
		return err
	}); err != nil {
		return nil, "", err
	}
	return u, password, s.DB.Audit(ctx, store.Actor{Username: "system"}, store.AreaUsers, "user.password", u.Username, true, nil)
}

func (s *Service) SetLanguage(ctx context.Context, id int64, lang string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE users SET language = ? WHERE id = ?`, lang, id)
	return err
}

// record writes a login event to the change log and the login log.
func (s *Service) record(ctx context.Context, actor store.Actor, success bool, detail string) {
	s.LogFile.Write(success, actor.ClientIP, actor.Username, detail)
	action, key := "login.failed", "reason"
	if success {
		action, key = "login.success", "method"
	}
	if err := s.DB.Audit(ctx, actor, store.AreaLogin, action, actor.Username, success, map[string]any{key: detail}); err != nil {
		s.Log.Error("login event not recorded", "error", err.Error())
	}
}

// Login verifies a local account.
func (s *Service) Login(ctx context.Context, username, password, ip string) (*User, error) {
	username = strings.TrimSpace(username)
	if len(username) > 200 {
		username = username[:200]
	}
	actor := store.Actor{Username: strings.ToValidUTF8(username, "_"), ClientIP: ip}
	keys := throttleKeys(strings.ToLower(username), ip)
	if d := s.limit.attempt(keys); d > 0 {
		s.record(ctx, actor, false, "rate_limited")
		return nil, apperr.TooMany("login_throttled").With("seconds", int(d.Seconds())+1)
	}
	u, err := s.one(ctx, `WHERE u.username = ?`, username)
	var notFound *apperr.Error
	if err != nil && !errors.As(err, &notFound) {
		return nil, err
	}
	hash := dummyHash
	if u != nil && u.hash != "" {
		hash = u.hash
	}
	ok := checkPassword(password, hash)
	reason := ""
	switch {
	case u == nil || !ok || u.hash == "" || u.External:
		reason = "invalid_credentials"
	case u.Disabled:
		reason = "account_disabled"
	}
	if reason != "" {
		s.record(ctx, actor, false, reason)
		return nil, apperr.Unauth("invalid_credentials")
	}
	s.limit.success(keys)
	if _, err := s.DB.ExecContext(ctx, `UPDATE users SET last_login_at = ? WHERE id = ?`, store.Now(), u.ID); err != nil {
		return nil, err
	}
	actor.UserID, actor.Username = u.ID, u.Username
	s.record(ctx, actor, true, "password")
	return u, nil
}
