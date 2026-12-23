// Package settings provides typed access to configuration values. Values from
// the environment take precedence over values stored through the interface.
package settings

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"unbound-dns-manager/internal/apperr"
	"unbound-dns-manager/internal/config"
	"unbound-dns-manager/internal/secretbox"
	"unbound-dns-manager/internal/store"
)

// Setting keys.
const (
	InstanceName  = "instance.name"
	Language      = "instance.language"
	PublicURL     = "instance.public_url"
	AccentColor   = "instance.accent"
	DefaultTTL    = "dns.default_ttl"
	ActiveBackend = "backend.active"

	OPNsenseURL     = "opnsense.url"
	OPNsenseKey     = "opnsense.api_key"
	OPNsenseSecret  = "opnsense.api_secret" // #nosec G101 -- name of a setting
	OPNsenseTimeout = "opnsense.timeout_seconds"
	OPNsensePrivate = "opnsense.private_target"
	OPNsenseCheck   = "opnsense.last_check"
	OPNsenseApply   = "opnsense.apply_pending"

	ResolverOptions   = "resolver.options"
	ResolverCheck     = "resolver.last_check"
	BlocklistSchedule = "resolver.blocklist_schedule"
	BlocklistTargets  = "resolver.blocklist_private_targets"

	SessionMaxHours  = "session.max_hours"
	SessionIdleHours = "session.idle_hours"

	RetainChanges = "retention.changes_days"
	RetainLogins  = "retention.logins_days"
	RetainStats   = "retention.stats_days"
	RetainLog     = "retention.resolver_log_days"
)

type definition struct {
	fallback string
	secret   bool
	env      string
}

var definitions = map[string]definition{
	InstanceName:      {fallback: "Unbound DNS Manager"},
	Language:          {fallback: "en"},
	PublicURL:         {env: "PUBLIC_URL"},
	AccentColor:       {fallback: ""},
	DefaultTTL:        {fallback: "300"},
	ActiveBackend:     {},
	OPNsenseURL:       {env: "OPNSENSE_URL"},
	OPNsenseKey:       {secret: true, env: "OPNSENSE_API_KEY"},
	OPNsenseSecret:    {secret: true, env: "OPNSENSE_API_SECRET"},
	OPNsenseTimeout:   {fallback: "10"},
	OPNsensePrivate:   {fallback: "false"},
	OPNsenseCheck:     {},
	OPNsenseApply:     {},
	ResolverOptions:   {fallback: "{}"},
	ResolverCheck:     {},
	BlocklistSchedule: {fallback: "04:15"},
	BlocklistTargets:  {},
	SessionMaxHours:   {fallback: "12"},
	SessionIdleHours:  {fallback: "2"},
	RetainChanges:     {fallback: "90"},
	RetainLogins:      {fallback: "90"},
	RetainStats:       {fallback: "90"},
	RetainLog:         {fallback: "90"},
}

type Store struct {
	db    *store.DB
	box   *secretbox.Box
	env   map[string]string
	mu    sync.RWMutex
	cache map[string]string
}

func New(db *store.DB, box *secretbox.Box) (*Store, error) {
	s := &Store{db: db, box: box, env: map[string]string{}, cache: map[string]string{}}
	for key, d := range definitions {
		if d.env == "" {
			continue
		}
		v, ok, err := config.Value(d.env)
		if err != nil {
			return nil, err
		}
		if ok {
			s.env[key] = v
		}
	}
	if v, ok := s.env[PublicURL]; ok {
		clean, err := NormalizeOrigin(v)
		if err != nil {
			return nil, errors.New("PUBLIC_URL must consist of scheme, host and optional port")
		}
		s.env[PublicURL] = clean
	}
	rows, err := store.Query(context.Background(), db, func(r *sql.Rows) ([3]string, error) {
		var v [3]string
		err := r.Scan(&v[0], &v[1], &v[2])
		return v, err
	}, `SELECT key, value, encrypted FROM settings`)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if r[2] == "1" {
			if r[1], err = box.Unseal(r[1]); err != nil {
				return nil, fmt.Errorf("setting %s: %w", r[0], err)
			}
		}
		s.cache[r[0]] = r[1]
	}
	return s, nil
}

func (s *Store) Get(key string) string {
	if v, ok := s.env[key]; ok {
		return v
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if v, ok := s.cache[key]; ok {
		return v
	}
	return definitions[key].fallback
}

// FromEnv reports whether the environment fixes the value.
func (s *Store) FromEnv(key string) bool { _, ok := s.env[key]; return ok }

func (s *Store) Int(key string) int {
	n, err := strconv.Atoi(s.Get(key))
	if err != nil {
		n, _ = strconv.Atoi(definitions[key].fallback)
	}
	return n
}

// Set stores several values at once. Values fixed by the environment are skipped.
func (s *Store) Set(ctx context.Context, values map[string]string) error {
	err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		for key, value := range values {
			d, ok := definitions[key]
			if !ok {
				return fmt.Errorf("unknown setting %q", key)
			}
			if s.FromEnv(key) {
				continue
			}
			stored := value
			if d.secret && value != "" {
				var err error
				if stored, err = s.box.Seal(value); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(`INSERT INTO settings (key, value, encrypted, updated_at) VALUES (?, ?, ?, ?)
				ON CONFLICT (key) DO UPDATE SET value = excluded.value, encrypted = excluded.encrypted, updated_at = excluded.updated_at`,
				key, stored, d.secret && value != "", store.Now()); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range values {
		s.cache[k] = v
	}
	return nil
}

// Retention returns a retention period. Zero means that data is kept forever.
func (s *Store) Retention(key string) time.Duration {
	return time.Duration(s.Int(key)) * 24 * time.Hour
}

// NormalizeOrigin accepts scheme, host and optional port only.
func NormalizeOrigin(raw string) (string, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(raw), "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", apperr.Bad("invalid_origin")
	}
	return u.Scheme + "://" + strings.ToLower(u.Host), nil
}
