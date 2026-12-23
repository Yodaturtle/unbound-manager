package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	"unbound-dns-manager/internal/apperr"
	"unbound-dns-manager/internal/store"
)

// directory reads groups, roles and members with read-only privileges.
type directory interface {
	// catalog returns all entries and the parts that could not be read.
	catalog(ctx context.Context) ([]Entry, []string, error)
	members(ctx context.Context, e Entry, subgroups bool) ([]Principal, error)
	// entriesOf returns the effective groups and roles of one account.
	entriesOf(ctx context.Context, subject string) (entries []Entry, found, enabled bool, err error)
}

func (s *Service) directory(p *Provider) directory {
	if p.Profile == ProfileEntra {
		return s.entra(p)
	}
	return &keycloakDirectory{s: s, p: p, api: strings.Replace(s.issuer(p), "/realms/", "/admin/realms/", 1)}
}

func (s *Service) clientToken(ctx context.Context, p *Provider, op *oidc.Provider) (*oauth2.Token, error) {
	c := clientcredentials.Config{ClientID: p.ClientID, ClientSecret: p.secret, TokenURL: op.Endpoint().TokenURL}
	if p.Profile == ProfileEntra {
		u, err := url.Parse(s.EntraGraph)
		if err != nil {
			return nil, err
		}
		c.Scopes = []string{u.Scheme + "://" + u.Host + "/.default"}
	}
	return c.Token(ctx)
}

// apiClient calls a directory API with a token of the application.
type apiClient struct {
	http  *http.Client
	token string
}

func (s *Service) api(ctx context.Context, p *Provider) (*apiClient, error) {
	cctx, op, err := s.connect(ctx, p)
	if err != nil {
		return nil, err
	}
	t, err := s.clientToken(cctx, p, op)
	if err != nil {
		return nil, apperr.Forbidden("directory_denied").Wrap(redact(err))
	}
	client, err := s.httpClient(ctx)
	if err != nil {
		return nil, err
	}
	return &apiClient{http: client, token: t.AccessToken}, nil
}

func (a *apiClient) get(ctx context.Context, target string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Accept", "application/json")
	res, err := a.http.Do(req)
	if err != nil {
		return apperr.Unavailable("provider_unreachable").Wrap(err)
	}
	defer func() { _ = res.Body.Close() }()
	switch {
	case res.StatusCode == http.StatusNotFound:
		return apperr.NotFound("not_found")
	case res.StatusCode == http.StatusForbidden || res.StatusCode == http.StatusUnauthorized:
		return apperr.Forbidden("directory_denied")
	case res.StatusCode != http.StatusOK:
		return apperr.Unavailable("provider_status").With("status", res.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 32<<20)).Decode(out)
}

func denied(err error) bool { return apperr.CodeOf(err) == "directory_denied" }

const pageSize = 100

// pages reads a paginated Keycloak collection.
func pages[T any](ctx context.Context, a *apiClient, target string) ([]T, error) {
	sep := "?"
	if strings.Contains(target, "?") {
		sep = "&"
	}
	var all []T
	for first := 0; ; first += pageSize {
		var page []T
		if err := a.get(ctx, fmt.Sprintf("%s%sfirst=%d&max=%d", target, sep, first, pageSize), &page); err != nil {
			return nil, err
		}
		all = append(all, page...)
		if len(page) < pageSize {
			return all, nil
		}
	}
}

type keycloakDirectory struct {
	s   *Service
	p   *Provider
	api string
}

type keycloakGroup struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Path     string `json:"path"`
	SubCount *int   `json:"subGroupCount"`
}

type keycloakRole struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type keycloakUser struct {
	ID        string `json:"id"`
	Username  string `json:"username"`
	Email     string `json:"email"`
	FirstName string `json:"firstName"`
	LastName  string `json:"lastName"`
	Verified  bool   `json:"emailVerified"`
	Enabled   *bool  `json:"enabled"`
}

func (d *keycloakDirectory) groupTree(ctx context.Context, a *apiClient, target string) ([]keycloakGroup, error) {
	level, err := pages[keycloakGroup](ctx, a, target+"?briefRepresentation=true")
	if err != nil {
		return nil, err
	}
	all := slices.Clone(level)
	for _, g := range level {
		if g.SubCount != nil && *g.SubCount == 0 {
			continue
		}
		sub, err := d.groupTree(ctx, a, d.api+"/groups/"+url.PathEscape(g.ID)+"/children")
		if err != nil {
			return nil, err
		}
		all = append(all, sub...)
	}
	return all, nil
}

func (d *keycloakDirectory) clientID(ctx context.Context, a *apiClient) (string, error) {
	var l []struct {
		ID string `json:"id"`
	}
	if err := a.get(ctx, d.api+"/clients?clientId="+url.QueryEscape(d.p.ClientID), &l); err != nil {
		return "", err
	}
	if len(l) != 1 {
		return "", apperr.Forbidden("directory_denied")
	}
	return l[0].ID, nil
}

func (d *keycloakDirectory) catalog(ctx context.Context) ([]Entry, []string, error) {
	a, err := d.s.api(ctx, d.p)
	if err != nil {
		return nil, nil, err
	}
	var out []Entry
	var missing []string
	groups, err := d.groupTree(ctx, a, d.api+"/groups")
	if err != nil {
		if !denied(err) {
			return nil, nil, err
		}
		missing = append(missing, KindGroup)
	}
	for _, g := range groups {
		out = append(out, Entry{Kind: KindGroup, ID: g.ID, Name: g.Name, Path: g.Path})
	}
	roles, err := pages[keycloakRole](ctx, a, d.api+"/roles?briefRepresentation=true")
	if err != nil {
		if !denied(err) {
			return nil, nil, err
		}
		missing = append(missing, KindRealmRole)
	}
	for _, r := range roles {
		out = append(out, Entry{Kind: KindRealmRole, ID: r.ID, Name: r.Name})
	}
	id, err := d.clientID(ctx, a)
	if err == nil {
		roles, err = pages[keycloakRole](ctx, a, d.api+"/clients/"+id+"/roles?briefRepresentation=true")
	}
	if err != nil {
		if !denied(err) {
			return nil, nil, err
		}
		roles, missing = nil, append(missing, KindClientRole)
	}
	for _, r := range roles {
		out = append(out, Entry{Kind: KindClientRole, ID: r.ID, Name: r.Name})
	}
	if len(missing) == 3 {
		return nil, missing, apperr.Forbidden("directory_denied")
	}
	return out, missing, nil
}

func (u keycloakUser) principal() Principal {
	return Principal{Subject: u.ID, Username: u.Username, Name: strings.TrimSpace(u.FirstName + " " + u.LastName), Email: u.Email, EmailVerified: u.Verified}
}

func (d *keycloakDirectory) members(ctx context.Context, e Entry, subgroups bool) ([]Principal, error) {
	a, err := d.s.api(ctx, d.p)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []Principal
	add := func(l []keycloakUser) {
		for _, u := range l {
			if !seen[u.ID] && (u.Enabled == nil || *u.Enabled) {
				seen[u.ID] = true
				out = append(out, u.principal())
			}
		}
	}
	group := func(id string, sub bool) error {
		ids := []string{id}
		if sub {
			tree, err := d.groupTree(ctx, a, d.api+"/groups/"+url.PathEscape(id)+"/children")
			if err != nil {
				return err
			}
			for _, g := range tree {
				ids = append(ids, g.ID)
			}
		}
		for _, id := range ids {
			l, err := pages[keycloakUser](ctx, a, d.api+"/groups/"+url.PathEscape(id)+"/members")
			if err != nil {
				return err
			}
			add(l)
		}
		return nil
	}
	if e.Kind == KindGroup {
		err := group(e.ID, subgroups)
		return out, err
	}
	base := d.api
	if e.Kind == KindClientRole {
		id, err := d.clientID(ctx, a)
		if err != nil {
			return nil, err
		}
		base += "/clients/" + id
	}
	base += "/roles/" + url.PathEscape(e.Name)
	l, err := pages[keycloakUser](ctx, a, base+"/users")
	if err != nil {
		return nil, err
	}
	add(l)
	groups, err := pages[keycloakGroup](ctx, a, base+"/groups")
	if err != nil {
		return nil, err
	}
	for _, g := range groups {
		// Members of subgroups inherit the role.
		if err := group(g.ID, true); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (d *keycloakDirectory) entriesOf(ctx context.Context, subject string) ([]Entry, bool, bool, error) {
	a, err := d.s.api(ctx, d.p)
	if err != nil {
		return nil, false, false, err
	}
	base := d.api + "/users/" + url.PathEscape(subject)
	var u keycloakUser
	if err := a.get(ctx, base, &u); err != nil {
		if apperr.CodeOf(err) == "not_found" {
			return nil, false, false, nil
		}
		return nil, false, false, err
	}
	groups, err := pages[keycloakGroup](ctx, a, base+"/groups")
	if err != nil {
		return nil, false, false, err
	}
	var out []Entry
	for _, g := range groups {
		out = append(out, Entry{Kind: KindGroup, ID: g.ID, Name: g.Name, Path: g.Path})
	}
	// The composite endpoints include roles inherited from groups and roles.
	read := func(kind, path string) error {
		var roles []keycloakRole
		if err := a.get(ctx, base+"/role-mappings/"+path+"/composite", &roles); err != nil {
			return err
		}
		for _, r := range roles {
			out = append(out, Entry{Kind: kind, ID: r.ID, Name: r.Name})
		}
		return nil
	}
	if err := read(KindRealmRole, "realm"); err != nil {
		return nil, false, false, err
	}
	id, err := d.clientID(ctx, a)
	if err == nil {
		err = read(KindClientRole, "clients/"+id)
	}
	if err != nil && !denied(err) {
		return nil, false, false, err
	}
	return out, true, u.Enabled == nil || *u.Enabled, nil
}

type entraDirectory struct {
	s *Service
	p *Provider
}

func (s *Service) entra(p *Provider) *entraDirectory { return &entraDirectory{s: s, p: p} }

// graph reads all pages of a Microsoft Graph collection.
func graph[T any](ctx context.Context, d *entraDirectory, path string) ([]T, error) {
	a, err := d.s.api(ctx, d.p)
	if err != nil {
		return nil, err
	}
	var all []T
	next := d.s.EntraGraph + path
	for next != "" {
		if !strings.HasPrefix(next, d.s.EntraGraph+"/") {
			return nil, apperr.Unavailable("provider_error")
		}
		var page struct {
			Value []T    `json:"value"`
			Next  string `json:"@odata.nextLink"`
		}
		if err := a.get(ctx, next, &page); err != nil {
			return nil, err
		}
		all, next = append(all, page.Value...), page.Next
	}
	return all, nil
}

type graphObject struct {
	Type        string `json:"@odata.type"`
	ID          string `json:"id"`
	DisplayName string `json:"displayName"`
	Mail        string `json:"mail"`
	UPN         string `json:"userPrincipalName"`
	Enabled     *bool  `json:"accountEnabled"`
}

type graphPrincipal struct {
	ID       string `json:"id"`
	AppRoles []struct {
		ID      string `json:"id"`
		Value   string `json:"value"`
		Enabled bool   `json:"isEnabled"`
	} `json:"appRoles"`
}

func (d *entraDirectory) application(ctx context.Context) (*graphPrincipal, error) {
	l, err := graph[graphPrincipal](ctx, d, "/servicePrincipals?$select=id,appRoles&$filter="+url.QueryEscape("appId eq '"+strings.ReplaceAll(d.p.ClientID, "'", "''")+"'"))
	if err != nil {
		return nil, err
	}
	if len(l) != 1 {
		return nil, apperr.Forbidden("directory_denied")
	}
	return &l[0], nil
}

func (d *entraDirectory) catalog(ctx context.Context) ([]Entry, []string, error) {
	var out []Entry
	var missing []string
	groups, err := graph[graphObject](ctx, d, "/groups?$select=id,displayName&$top=999")
	if err != nil {
		if !denied(err) {
			return nil, nil, err
		}
		missing = append(missing, KindGroup)
	}
	for _, g := range groups {
		out = append(out, Entry{Kind: KindGroup, ID: g.ID, Name: g.DisplayName})
	}
	app, err := d.application(ctx)
	if err != nil {
		if !denied(err) {
			return nil, nil, err
		}
		missing = append(missing, KindAppRole)
	} else {
		for _, r := range app.AppRoles {
			if r.Enabled && r.Value != "" {
				out = append(out, Entry{Kind: KindAppRole, ID: r.ID, Name: r.Value})
			}
		}
	}
	if len(missing) == 2 {
		return nil, missing, apperr.Forbidden("directory_denied")
	}
	return out, missing, nil
}

func (d *entraDirectory) groupsOf(ctx context.Context, oid string) ([]string, error) {
	l, err := graph[graphObject](ctx, d, "/users/"+url.PathEscape(oid)+"/transitiveMemberOf/microsoft.graph.group?$select=id&$top=999")
	ids := make([]string, 0, len(l))
	for _, g := range l {
		ids = append(ids, g.ID)
	}
	return ids, err
}

const graphUserFields = "id,displayName,mail,userPrincipalName,accountEnabled"

func (d *entraDirectory) members(ctx context.Context, e Entry, _ bool) ([]Principal, error) {
	seen := map[string]bool{}
	var out []Principal
	group := func(id string) error {
		// Transitive members correspond to the group claim of the token.
		l, err := graph[graphObject](ctx, d, "/groups/"+url.PathEscape(id)+"/transitiveMembers/microsoft.graph.user?$select="+graphUserFields+"&$top=999")
		for _, u := range l {
			if !seen[u.ID] && (u.Enabled == nil || *u.Enabled) {
				seen[u.ID] = true
				out = append(out, d.principal(u))
			}
		}
		return err
	}
	if e.Kind == KindGroup {
		err := group(e.ID)
		return out, err
	}
	app, err := d.application(ctx)
	if err != nil {
		return nil, err
	}
	assigned, err := d.assignments(ctx, app)
	if err != nil {
		return nil, err
	}
	for _, x := range assigned {
		if x.Role != e.ID {
			continue
		}
		if x.Type == "Group" {
			if err := group(x.ID); err != nil {
				return nil, err
			}
		} else if x.Type == "User" && !seen[x.ID] {
			u, err := d.user(ctx, x.ID)
			if err != nil {
				return nil, err
			}
			if u != nil && (u.Enabled == nil || *u.Enabled) {
				seen[x.ID] = true
				out = append(out, d.principal(*u))
			}
		}
	}
	return out, nil
}

func (d *entraDirectory) principal(u graphObject) Principal {
	mail := u.Mail
	if mail == "" {
		mail = u.UPN
	}
	return Principal{Subject: d.p.Tenant + "/" + u.ID, Username: u.UPN, Name: u.DisplayName, Email: mail, EmailVerified: mail != ""}
}

func (d *entraDirectory) user(ctx context.Context, id string) (*graphObject, error) {
	a, err := d.s.api(ctx, d.p)
	if err != nil {
		return nil, err
	}
	u := &graphObject{}
	err = a.get(ctx, d.s.EntraGraph+"/users/"+url.PathEscape(id)+"?$select="+graphUserFields, u)
	if apperr.CodeOf(err) == "not_found" {
		return nil, nil
	}
	return u, err
}

func (d *entraDirectory) entriesOf(ctx context.Context, subject string) ([]Entry, bool, bool, error) {
	_, oid, _ := strings.Cut(subject, "/")
	u, err := d.user(ctx, oid)
	if err != nil || u == nil {
		return nil, false, false, err
	}
	ids, err := d.groupsOf(ctx, oid)
	if err != nil {
		return nil, false, false, err
	}
	var out []Entry
	for _, id := range ids {
		out = append(out, Entry{Kind: KindGroup, ID: id, Name: id})
	}
	app, err := d.application(ctx)
	if err != nil && !denied(err) {
		return nil, false, false, err
	}
	if err == nil {
		assigned, err := d.assignments(ctx, app)
		if err != nil {
			return nil, false, false, err
		}
		for _, x := range assigned {
			for _, r := range app.AppRoles {
				if r.ID == x.Role && r.Enabled && (x.ID == oid || slices.Contains(ids, x.ID)) {
					out = append(out, Entry{Kind: KindAppRole, ID: r.ID, Name: r.Value})
				}
			}
		}
	}
	return out, true, u.Enabled == nil || *u.Enabled, nil
}

type graphAssignment struct {
	Role string `json:"appRoleId"`
	ID   string `json:"principalId"`
	Type string `json:"principalType"`
}

func (d *entraDirectory) assignments(ctx context.Context, app *graphPrincipal) ([]graphAssignment, error) {
	return graph[graphAssignment](ctx, d, "/servicePrincipals/"+app.ID+"/appRoleAssignedTo?$top=999")
}

// SyncCatalog reads groups and roles and updates the mappings.
func (s *Service) SyncCatalog(ctx context.Context) error {
	p, err := s.provider(ctx)
	if err != nil {
		return err
	}
	if p.ID == 0 || !p.Directory {
		return apperr.Conflict("directory_disabled")
	}
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	s.lastSync = time.Now()
	entries, missing, err := s.directory(p).catalog(ctx)
	if err == nil {
		err = s.storeCatalog(ctx, p, entries, missing)
	}
	// The state may have changed in the meantime.
	cur, perr := s.provider(ctx)
	if perr != nil {
		return perr
	}
	cur.state.SyncError = ""
	if err != nil {
		if cur.state.SyncError = apperr.CodeOf(err); cur.state.SyncError == "" {
			cur.state.SyncError = "internal"
		}
	} else {
		cur.state.SyncedAt, cur.state.Warnings = store.Now(), missing
	}
	return errors.Join(err, s.saveState(ctx, cur))
}

func (s *Service) storeCatalog(ctx context.Context, p *Provider, entries []Entry, missing []string) error {
	mappings, err := s.mappings(ctx, p.ID)
	if err != nil {
		return err
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		for _, kind := range profileKinds[p.Profile] {
			if slices.Contains(missing, kind) {
				continue
			}
			if _, err := tx.Exec(`DELETE FROM directory_entries WHERE provider_id = ? AND kind = ?`, p.ID, kind); err != nil {
				return err
			}
		}
		for _, e := range entries {
			if _, err := tx.Exec(`INSERT OR REPLACE INTO directory_entries (provider_id, kind, external_id, name, path) VALUES (?, ?, ?, ?, ?)`, p.ID, e.Kind, e.ID, e.Name, e.Path); err != nil {
				return err
			}
		}
		for _, m := range mappings {
			if slices.Contains(missing, m.Kind) {
				continue
			}
			id, name, status := m.ExternalID, m.Name, m.Status
			if e := lookup(entries, m); e != nil {
				id, name, status = e.ID, e.label(), "linked"
			} else if m.ExternalID != "" {
				status = "orphaned"
			}
			if _, err := tx.Exec(`UPDATE role_mappings SET external_id = ?, name = ?, status = ? WHERE id = ?`, id, name, status, m.ID); err != nil {
				return err
			}
		}
		return nil
	})
}

// Preview is an account that can be created before the first login.
type Preview struct {
	Principal
	Status string `json:"status"` // new, existing, link
	Role   string `json:"role"`
}

// memberRoles resolves the members of all mappings.
func (s *Service) memberRoles(ctx context.Context, p *Provider, only []int64) (map[string]*Preview, error) {
	mappings, err := s.mappings(ctx, p.ID)
	if err != nil {
		return nil, err
	}
	out := map[string]*Preview{}
	d := s.directory(p)
	for _, m := range mappings {
		if m.Status != "linked" || len(only) > 0 && !slices.Contains(only, m.ID) {
			continue
		}
		name := m.Name
		l, err := d.members(ctx, Entry{Kind: m.Kind, ID: m.ExternalID, Name: name}, m.Subgroups)
		if err != nil {
			return nil, err
		}
		for _, u := range l {
			if out[u.Subject] == nil {
				out[u.Subject] = &Preview{Principal: u}
			}
			out[u.Subject].Role = highest(out[u.Subject].Role, m.Role)
		}
	}
	return out, nil
}

// PreviewAccounts lists the members of the mapped groups and roles.
func (s *Service) PreviewAccounts(ctx context.Context, mappings []int64) ([]Preview, error) {
	if err := s.SyncCatalog(ctx); err != nil {
		return nil, err
	}
	p, err := s.provider(ctx)
	if err != nil {
		return nil, err
	}
	members, err := s.memberRoles(ctx, p, mappings)
	if err != nil {
		return nil, err
	}
	out := []Preview{}
	for _, m := range members {
		_, outcome, err := s.target(ctx, p, &m.Principal, m.Role)
		if err != nil {
			return nil, err
		}
		m.Status = map[string]string{"linked": "existing", "email": "link"}[outcome]
		if m.Status == "" {
			m.Status = "new"
		}
		out = append(out, *m)
	}
	slices.SortFunc(out, func(a, b Preview) int {
		return strings.Compare(strings.ToLower(a.Username), strings.ToLower(b.Username))
	})
	return out, nil
}

// CreateAccounts creates or links the selected accounts.
func (s *Service) CreateAccounts(ctx context.Context, actor store.Actor, subjects []string) (int, error) {
	p, err := s.provider(ctx)
	if err != nil {
		return 0, err
	}
	if !p.Directory {
		return 0, apperr.Conflict("directory_disabled")
	}
	members, err := s.memberRoles(ctx, p, nil)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, sub := range subjects {
		m := members[sub]
		if m == nil {
			continue
		}
		u, outcome, err := s.target(ctx, p, &m.Principal, m.Role)
		if err != nil {
			return n, err
		}
		switch outcome {
		case "linked", "ambiguous_email":
			continue
		case "email":
			if err = s.link(ctx, p, u.ID, sub); err == nil {
				err = s.updateLinked(ctx, u, &m.Principal, m.Role)
			}
		default:
			_, err = s.createLinked(ctx, actor, p, &m.Principal, m.Role)
		}
		if err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// Reconcile updates the catalog, re-evaluates linked accounts and removes
// expired orphans.
func (s *Service) Reconcile(ctx context.Context) error {
	if err := s.SyncCatalog(ctx); err != nil {
		return err
	}
	p, err := s.provider(ctx)
	if err != nil {
		return err
	}
	users, err := s.find(ctx, `WHERE i.provider_id = ?`, p.ID)
	if err != nil || len(users) == 0 {
		return err
	}
	d := s.directory(p)
	for _, u := range users {
		entries, found, enabled, err := d.entriesOf(ctx, u.subject)
		if err != nil {
			if denied(err) {
				return nil // accounts cannot be read; the session lifetime limits old roles
			}
			return err
		}
		role := ""
		if found {
			if role, _, err = s.roleFor(ctx, p, entries); err != nil {
				return err
			}
		}
		switch {
		case !found:
			err = s.markOrphaned(ctx, u.ID, "deleted")
		case role == "":
			err = s.markOrphaned(ctx, u.ID, "unmapped")
		default:
			if u.Role != role || u.OrphanedSince != "" {
				_, err = s.DB.ExecContext(ctx, `UPDATE users SET role = ?, orphaned_since = '', orphan_reason = '' WHERE id = ?`, role, u.ID)
			}
			if err == nil && !enabled {
				_, err = s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, u.ID)
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// CleanOrphans deletes accounts whose period has ended.
func (s *Service) CleanOrphans(ctx context.Context) error {
	p, err := s.provider(ctx)
	if err != nil || p.ID == 0 || !p.Active || !p.DeleteOrphans {
		return err
	}
	users, err := s.find(ctx, `WHERE i.provider_id = ? AND u.orphaned_since <> '' AND u.orphaned_since < ?`, p.ID, store.Ago(time.Duration(p.OrphanDays)*24*time.Hour))
	if err != nil {
		return err
	}
	for _, u := range users {
		if err := s.DeleteUsers(ctx, store.Actor{Username: "system"}, []int64{u.ID}, "orphaned"); err != nil {
			return err
		}
	}
	return nil
}

// Orphans lists accounts without access. The directory is read first.
func (s *Service) Orphans(ctx context.Context) ([]*User, error) {
	p, err := s.provider(ctx)
	if err != nil {
		return nil, err
	}
	if p.Directory && p.Active {
		if err := s.Reconcile(ctx); err != nil {
			return nil, err
		}
	}
	l, err := s.find(ctx, `WHERE u.orphaned_since <> '' ORDER BY u.username`)
	if l == nil {
		l = []*User{}
	}
	return l, err
}

// Run executes the periodic tasks of the identity connection.
func (s *Service) Run(ctx context.Context) {
	var lastClean time.Time
	for {
		p, err := s.provider(ctx)
		if err == nil && p.Active && p.Directory && p.AutoSync && time.Since(store.ParseTime(p.state.SyncedAt)) >= time.Duration(p.SyncMinutes)*time.Minute {
			if err := s.Reconcile(ctx); err != nil && ctx.Err() == nil {
				s.Log.Warn("directory not synchronized", "error", err.Error())
			}
			lastClean = time.Time{}
		}
		if time.Since(lastClean) > 24*time.Hour {
			lastClean = time.Now()
			if err := s.CleanOrphans(ctx); err != nil && ctx.Err() == nil {
				s.Log.Error("orphaned accounts not removed", "error", err.Error())
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}
