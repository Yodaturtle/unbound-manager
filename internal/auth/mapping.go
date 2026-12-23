package auth

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"

	"unbound-dns-manager/internal/apperr"
	"unbound-dns-manager/internal/store"
)

// Kinds of directory entries.
const (
	KindGroup      = "group"
	KindRealmRole  = "realm_role"
	KindClientRole = "client_role"
	KindAppRole    = "app_role"
	KindClaim      = "claim"
)

var profileKinds = map[string][]string{
	ProfileKeycloak: {KindGroup, KindRealmRole, KindClientRole},
	ProfileEntra:    {KindGroup, KindAppRole},
	ProfileGeneric:  {KindClaim},
}

// Entry is a group or role of the identity provider. Path is set for groups
// that form a tree.
type Entry struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	Name string `json:"name"`
	Path string `json:"path"`
}

func (e Entry) label() string {
	if e.Path != "" {
		return e.Path
	}
	return e.Name
}

// Mapping connects an entry with a role of the application.
type Mapping struct {
	ID         int64  `json:"id"`
	Kind       string `json:"kind"`
	ExternalID string `json:"externalId"`
	Name       string `json:"name"` // full path for groups with a path
	Subgroups  bool   `json:"subgroups"`
	Role       string `json:"role"`
	Status     string `json:"status"` // linked, name_only, orphaned
}

func (s *Service) mappings(ctx context.Context, provider int64) ([]Mapping, error) {
	return store.Query(ctx, s.DB, func(r *sql.Rows) (Mapping, error) {
		var m Mapping
		err := r.Scan(&m.ID, &m.Kind, &m.ExternalID, &m.Name, &m.Subgroups, &m.Role, &m.Status)
		return m, err
	}, `SELECT id, kind, external_id, name, subgroups, role, status FROM role_mappings WHERE provider_id = ? ORDER BY kind, name`, provider)
}

func (s *Service) Mappings(ctx context.Context) ([]Mapping, error) {
	p, err := s.provider(ctx)
	if err != nil {
		return nil, err
	}
	l, err := s.mappings(ctx, p.ID)
	if l == nil {
		l = []Mapping{}
	}
	return l, err
}

func (s *Service) catalogEntries(ctx context.Context, provider int64) ([]Entry, error) {
	return store.Query(ctx, s.DB, func(r *sql.Rows) (Entry, error) {
		var e Entry
		err := r.Scan(&e.Kind, &e.ID, &e.Name, &e.Path)
		return e, err
	}, `SELECT kind, external_id, name, path FROM directory_entries WHERE provider_id = ? ORDER BY kind, path, name`, provider)
}

// Catalog returns the groups and roles known from the directory.
func (s *Service) Catalog(ctx context.Context) ([]Entry, error) {
	p, err := s.provider(ctx)
	if err != nil {
		return nil, err
	}
	l, err := s.catalogEntries(ctx, p.ID)
	if l == nil {
		l = []Entry{}
	}
	return l, err
}

// SaveMapping creates or changes a mapping. An entry from the catalog is bound
// to its identifier.
func (s *Service) SaveMapping(ctx context.Context, actor store.Actor, m Mapping) error {
	p, err := s.provider(ctx)
	if err != nil {
		return err
	}
	if p.ID == 0 {
		return apperr.Conflict("provider_incomplete")
	}
	m.Name = strings.TrimSpace(m.Name)
	if !slices.Contains(profileKinds[p.Profile], m.Kind) {
		return apperr.Bad("invalid_type").On("kind")
	}
	if m.Name == "" || len(m.Name) > 1000 || strings.ContainsAny(m.Name, "\r\n\x00") {
		return apperr.Bad("required").On("name")
	}
	if ranks[m.Role] == 0 {
		return apperr.Bad("invalid_role").On("role")
	}
	if m.Kind == KindGroup && p.Profile == ProfileKeycloak && !strings.HasPrefix(m.Name, "/") {
		m.Name = "/" + m.Name
	}
	m.Status = "name_only"
	if p.Directory {
		entries, err := s.catalogEntries(ctx, p.ID)
		if err != nil {
			return err
		}
		if e := lookup(entries, m); e != nil {
			m.ExternalID, m.Name, m.Status = e.ID, e.label(), "linked"
		} else {
			m.ExternalID = ""
		}
	} else if m.Kind != KindGroup || p.Profile != ProfileEntra {
		m.ExternalID = ""
	}
	if p.Profile == ProfileEntra && m.Kind == KindGroup && m.ExternalID == "" {
		// Groups are identified by their object identifier in the token.
		m.ExternalID = strings.ToLower(m.Name)
		if !tenantPattern.MatchString(m.ExternalID) {
			return apperr.Bad("invalid_object_id").On("name")
		}
	}
	existing, err := s.mappings(ctx, p.ID)
	if err != nil {
		return err
	}
	for _, x := range existing {
		if x.ID != m.ID && x.Kind == m.Kind && (x.Name == m.Name || x.ExternalID != "" && x.ExternalID == m.ExternalID) {
			return apperr.Conflict("mapping_exists").On("name")
		}
	}
	action := "mapping.create"
	if m.ID == 0 {
		_, err = s.DB.ExecContext(ctx, `INSERT INTO role_mappings (provider_id, kind, external_id, name, subgroups, role, status) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			p.ID, m.Kind, m.ExternalID, m.Name, m.Subgroups, m.Role, m.Status)
	} else {
		action = "mapping.update"
		_, err = s.DB.ExecContext(ctx, `UPDATE role_mappings SET kind = ?, external_id = ?, name = ?, subgroups = ?, role = ?, status = ? WHERE id = ? AND provider_id = ?`,
			m.Kind, m.ExternalID, m.Name, m.Subgroups, m.Role, m.Status, m.ID, p.ID)
	}
	if err != nil {
		return err
	}
	return s.DB.Audit(ctx, actor, store.AreaSettings, action, m.Name, true, map[string]any{"kind": m.Kind, "role": m.Role})
}

func (s *Service) DeleteMappings(ctx context.Context, actor store.Actor, ids []int64) error {
	for _, id := range ids {
		var name string
		if err := s.DB.QueryRowContext(ctx, `DELETE FROM role_mappings WHERE id = ? RETURNING name`, id).Scan(&name); err != nil {
			return apperr.NotFound("not_found")
		}
		if err := s.DB.Audit(ctx, actor, store.AreaSettings, "mapping.delete", name, true, nil); err != nil {
			return err
		}
	}
	return nil
}

// lookup finds the catalog entry of a mapping by identifier or name.
func lookup(entries []Entry, m Mapping) *Entry {
	for i, e := range entries {
		if e.Kind == m.Kind && m.ExternalID != "" && e.ID == m.ExternalID {
			return &entries[i]
		}
	}
	if m.ExternalID != "" && m.Status != "" && m.Status != "name_only" {
		return nil
	}
	var found *Entry
	for i, e := range entries {
		if e.Kind == m.Kind && (e.label() == m.Name || e.Path == "" && e.Name == m.Name) {
			if found != nil {
				return nil // names are not unique everywhere
			}
			found = &entries[i]
		}
	}
	return found
}

func within(path, parent string, sub bool) bool {
	return path == parent || sub && strings.HasPrefix(path, strings.TrimSuffix(parent, "/")+"/")
}

// applies decides whether a mapping covers an entry of a login.
func applies(m Mapping, e Entry, catalog []Entry) bool {
	if m.Kind != e.Kind || m.Status == "orphaned" {
		return false
	}
	if m.ExternalID == "" || len(catalog) == 0 && e.ID == "" {
		// The status "name only" makes this comparison visible.
		return within(e.label(), m.Name, m.Subgroups && e.Path != "") || e.Path == "" && e.Name == m.Name
	}
	id, path := e.ID, e.Path
	if id == "" {
		c := lookup(catalog, Mapping{Kind: e.Kind, Name: e.label()})
		if c == nil {
			return false
		}
		id, path = c.ID, c.Path
	}
	if id == m.ExternalID {
		return true
	}
	if m.Kind == KindGroup && m.Subgroups && path != "" {
		for _, c := range catalog {
			if c.Kind == m.Kind && c.ID == m.ExternalID {
				return within(path, c.Path, true)
			}
		}
	}
	return false
}

func highest(a, b string) string {
	if ranks[b] > ranks[a] {
		return b
	}
	return a
}

// roleFor calculates the role from all mappings that apply.
func (s *Service) roleFor(ctx context.Context, p *Provider, entries []Entry) (string, []Mapping, error) {
	var catalog []Entry
	var err error
	if p.Directory {
		if catalog, err = s.catalogEntries(ctx, p.ID); err != nil {
			return "", nil, err
		}
		unknown := slices.ContainsFunc(entries, func(e Entry) bool {
			return e.ID == "" && lookup(catalog, Mapping{Kind: e.Kind, Name: e.label()}) == nil
		})
		s.syncMu.Lock()
		recent := time.Since(s.lastSync) < time.Minute
		s.syncMu.Unlock()
		if unknown && !recent {
			if err := s.SyncCatalog(ctx); err != nil {
				s.Log.Warn("directory not synchronized", "error", err.Error())
			}
			if catalog, err = s.catalogEntries(ctx, p.ID); err != nil {
				return "", nil, err
			}
		}
	}
	all, err := s.mappings(ctx, p.ID)
	if err != nil {
		return "", nil, err
	}
	role, hits := "", []Mapping{}
	for _, m := range all {
		if slices.ContainsFunc(entries, func(e Entry) bool { return applies(m, e, catalog) }) {
			hits = append(hits, m)
			role = highest(role, m.Role)
		}
	}
	return role, hits, nil
}
