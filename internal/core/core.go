// Package core connects the user interface with the active DNS backend.
package core

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"unbound-dns-manager/internal/apperr"
	"unbound-dns-manager/internal/dnsmodel"
	"unbound-dns-manager/internal/dnsquery"
	"unbound-dns-manager/internal/opnsense"
	"unbound-dns-manager/internal/option"
	"unbound-dns-manager/internal/resolver"
	"unbound-dns-manager/internal/service"
	"unbound-dns-manager/internal/settings"
	"unbound-dns-manager/internal/store"
)

// Backend is implemented by every supported DNS service.
type Backend interface {
	Name() string
	Rules() dnsmodel.Rules
	Dataset(ctx context.Context) (*dnsmodel.Dataset, error)
	Commit(ctx context.Context, actor store.Actor, ops []dnsmodel.Op) error
	Options(ctx context.Context) (option.Schema, map[string]any, error)
	SetOptions(ctx context.Context, in map[string]any) error
	ServiceStatus(ctx context.Context) (service.Status, error)
	Control(ctx context.Context, action string) error
	Stats(ctx context.Context) (*service.Stats, error)
	ResetStats(ctx context.Context) error
	Logs(ctx context.Context, search, severity string, since time.Time) ([]service.LogLine, error)
	Table(ctx context.Context, name string) (service.Table, error)
	Schedule(ctx context.Context) (string, error)
	SetSchedule(ctx context.Context, at string) error
	UpdateBlocklists(ctx context.Context) error
}

type Service struct {
	DB       *store.DB
	Settings *settings.Store
	OPNsense *opnsense.Backend
	Resolver *resolver.Backend
	Log      *slog.Logger

	// changes prevents two requests from working on the same dataset.
	changes sync.Mutex
}

// Active returns the backend in use, or an error before the first activation.
func (s *Service) Active() (Backend, error) {
	switch s.Settings.Get(settings.ActiveBackend) {
	case opnsense.Name:
		return s.OPNsense, nil
	case resolver.Name:
		return s.Resolver, nil
	}
	return nil, apperr.Conflict("no_backend")
}

func (s *Service) IsActive(name string) bool { return s.Settings.Get(settings.ActiveBackend) == name }

func (s *Service) byName(name string) (Backend, error) {
	switch name {
	case opnsense.Name:
		return s.OPNsense, nil
	case resolver.Name:
		return s.Resolver, nil
	}
	return nil, apperr.NotFound("not_found")
}

// ZoneView adds counters to the stored properties of a zone.
type ZoneView struct {
	dnsmodel.Zone
	Records int `json:"records"`
	Aliases int `json:"aliases"`
}

// View is the complete DNS configuration for the user interface.
type View struct {
	Backend    string                `json:"backend"`
	Zones      []ZoneView            `json:"zones"`
	Records    []*dnsmodel.Record    `json:"records"`
	Aliases    []dnsmodel.Alias      `json:"aliases"`
	Forwards   []*dnsmodel.Forward   `json:"forwards"`
	ACLs       []*dnsmodel.ACL       `json:"acls"`
	Blocklists []*dnsmodel.Blocklist `json:"blocklists"`
	Templates  []store.Template      `json:"templates"`
	Sync       *opnsense.Status      `json:"sync,omitempty"`
	Resolver   *resolver.State       `json:"resolver,omitempty"`
	Mode       string                `json:"mode,omitempty"`
	DefaultTTL int                   `json:"defaultTtl"`
}

func values[T any](m map[string]*T, less func(a, b *T) int) []*T {
	out := make([]*T, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	slices.SortFunc(out, less)
	return out
}

func (s *Service) View(ctx context.Context) (*View, error) {
	templates, err := s.DB.Templates(ctx)
	if err != nil {
		return nil, err
	}
	v := &View{Templates: templates, Zones: []ZoneView{}, Records: []*dnsmodel.Record{}, Aliases: []dnsmodel.Alias{}, Forwards: []*dnsmodel.Forward{},
		ACLs: []*dnsmodel.ACL{}, Blocklists: []*dnsmodel.Blocklist{}, DefaultTTL: s.Settings.Int(settings.DefaultTTL)}
	b, err := s.Active()
	if err != nil {
		return v, nil // nothing is connected yet
	}
	ds, err := b.Dataset(ctx)
	if err != nil {
		return nil, err
	}
	v.Backend = b.Name()
	v.Records = values(ds.Records, func(a, z *dnsmodel.Record) int {
		return cmp.Or(cmp.Compare(a.Zone, z.Zone), cmp.Compare(a.Host, z.Host), cmp.Compare(a.Type, z.Type), cmp.Compare(a.Value, z.Value), cmp.Compare(a.ID, z.ID))
	})
	v.Aliases = ds.Aliases()
	v.Forwards = values(ds.Forwards, func(a, z *dnsmodel.Forward) int {
		return cmp.Or(cmp.Compare(a.Domain, z.Domain), cmp.Compare(a.Server, z.Server), cmp.Compare(a.ID, z.ID))
	})
	v.ACLs = values(ds.ACLs, func(a, z *dnsmodel.ACL) int { return cmp.Or(cmp.Compare(a.Name, z.Name), cmp.Compare(a.ID, z.ID)) })
	v.Blocklists = values(ds.Blocklists, func(a, z *dnsmodel.Blocklist) int {
		return cmp.Or(cmp.Compare(a.Name, z.Name), cmp.Compare(a.ID, z.ID))
	})
	for _, n := range ds.ZoneNames() {
		z := ZoneView{Zone: dnsmodel.Zone{Name: n}}
		if p := ds.Zones[n]; p != nil {
			z.Zone = *p
		}
		for _, r := range ds.Records {
			if r.Zone == n {
				z.Records++
			}
		}
		for i := range v.Aliases {
			if v.Aliases[i].Zone == n {
				z.Aliases++
			}
		}
		v.Zones = append(v.Zones, z)
	}
	if b == Backend(s.OPNsense) {
		st, err := s.OPNsense.Status(ctx)
		if err != nil {
			return nil, err
		}
		v.Sync = &st
	} else {
		st := s.Resolver.State()
		v.Resolver, v.Mode = &st, s.Resolver.Mode()
	}
	return v, nil
}

// Change applies a set of changes to the active backend.
func (s *Service) Change(ctx context.Context, actor store.Actor, ch dnsmodel.Changes) error {
	b, err := s.Active()
	if err != nil {
		return err
	}
	s.changes.Lock()
	defer s.changes.Unlock()
	ds, err := b.Dataset(ctx)
	if err != nil {
		return err
	}
	labels := describe(ds)
	ops, err := ds.Apply(ch, b.Rules())
	if err != nil {
		return err
	}
	if err := b.Commit(ctx, actor, ops); err != nil {
		return err
	}
	for _, op := range ops {
		action := map[string]string{"add": "create", "set": "update", "delete": "delete", "forget": "delete"}[op.Action]
		name, area := labels[op.Kind+"/"+op.ID], store.AreaDNS
		detail := map[string]any{"kind": op.Kind}
		if op.Object != nil {
			raw, err := json.Marshal(op.Object)
			if err != nil {
				return err
			}
			detail["after"] = json.RawMessage(raw)
			name = labelOf(op.Object)
		}
		if op.Kind == dnsmodel.KindForward || op.Kind == dnsmodel.KindACL || op.Kind == dnsmodel.KindBlocklist {
			area = store.AreaResolver
		}
		if err := s.DB.Audit(ctx, actor, area, op.Kind+"."+action, name, true, detail); err != nil {
			return err
		}
	}
	return nil
}

func labelOf(v any) string {
	switch t := v.(type) {
	case *dnsmodel.Zone:
		return t.Name
	case *dnsmodel.Record:
		return t.Name() + " " + t.Type + " " + t.Value
	case *dnsmodel.Link:
		return t.Name()
	case *dnsmodel.Forward:
		return strings.TrimSpace(t.Domain + " " + t.Server)
	case *dnsmodel.ACL:
		return t.Name
	case *dnsmodel.Blocklist:
		return t.Name
	}
	return ""
}

func describe(ds *dnsmodel.Dataset) map[string]string {
	out := map[string]string{}
	_ = store.EachObject(ds, func(kind, id string, v any) error { out[kind+"/"+id] = labelOf(v); return nil })
	return out
}

// Activation describes a change of the active backend.
type Activation struct {
	Target string `json:"target"`
	// Transfer copies the entries of the current backend: none, add, replace.
	Transfer string `json:"transfer"`
}

// ActivationResult reports the checks and the number of copied objects.
type ActivationResult struct {
	Steps  any  `json:"steps"`
	OK     bool `json:"ok"`
	Copied int  `json:"copied"`
}

// CheckBackend runs the connection test of a backend and stores the outcome.
func (s *Service) CheckBackend(ctx context.Context, name string) (*ActivationResult, error) {
	res := &ActivationResult{OK: true}
	key := settings.OPNsenseCheck
	switch name {
	case opnsense.Name:
		steps := s.OPNsense.Check(ctx)
		res.Steps = steps
		for _, st := range steps {
			res.OK = res.OK && st.OK
		}
	case resolver.Name:
		key = settings.ResolverCheck
		steps := s.Resolver.Check(ctx)
		res.Steps = steps
		for _, st := range steps {
			res.OK = res.OK && (st.OK || st.Warning)
		}
	default:
		return nil, apperr.NotFound("not_found")
	}
	raw, err := json.Marshal(map[string]any{"ok": res.OK, "at": store.Now()})
	if err != nil {
		return nil, err
	}
	return res, s.Settings.Set(ctx, map[string]string{key: string(raw)})
}

// Activate switches the backend after a successful check.
func (s *Service) Activate(ctx context.Context, actor store.Actor, a Activation) (*ActivationResult, error) {
	target, err := s.byName(a.Target)
	if err != nil {
		return nil, err
	}
	if s.IsActive(a.Target) {
		return nil, apperr.Conflict("backend_active")
	}
	if s.IsActive(opnsense.Name) {
		st, err := s.OPNsense.Status(ctx)
		if err != nil {
			return nil, err
		}
		if len(st.Queue) > 0 {
			return nil, apperr.Conflict("changes_pending").With("count", len(st.Queue))
		}
	}
	res, err := s.CheckBackend(ctx, a.Target)
	if err != nil || !res.OK {
		return res, err
	}
	if a.Target == opnsense.Name {
		if err := s.OPNsense.Refresh(ctx); err != nil {
			return nil, err
		}
	}
	if source, err := s.Active(); err == nil && a.Transfer != "" && a.Transfer != "none" {
		if res.Copied, err = s.transfer(ctx, actor, source, target, a.Transfer == "replace"); err != nil {
			return nil, err
		}
	}
	if err := s.Settings.Set(ctx, map[string]string{settings.ActiveBackend: a.Target}); err != nil {
		return nil, err
	}
	s.OPNsense.Wake()
	return res, s.DB.Audit(ctx, actor, store.AreaSettings, "backend.activate", a.Target, true, map[string]any{"transfer": a.Transfer, "copied": res.Copied})
}

// transfer copies zones, records and aliases. Forwards, access rules and
// blocklists belong to the respective service and stay where they are.
func (s *Service) transfer(ctx context.Context, actor store.Actor, from, to Backend, replace bool) (int, error) {
	s.changes.Lock()
	defer s.changes.Unlock()
	src, err := from.Dataset(ctx)
	if err != nil {
		return 0, err
	}
	dst, err := to.Dataset(ctx)
	if err != nil {
		return 0, err
	}
	copied := 0
	commit := func(ch dnsmodel.Changes) error {
		ops, err := dst.Apply(ch, to.Rules())
		if err != nil {
			return err
		}
		return to.Commit(ctx, actor, ops)
	}
	if replace {
		if names := dst.ZoneNames(); len(names) > 0 {
			for part := range slices.Chunk(names, 200) {
				if err := commit(dnsmodel.Changes{Zones: dnsmodel.ZoneChanges{Set: dnsmodel.Set[dnsmodel.Zone]{Delete: part}}}); err != nil {
					return 0, err
				}
			}
		}
	}
	var zones []dnsmodel.Zone
	for _, z := range src.Zones {
		if !slices.Contains(dst.ZoneNames(), z.Name) {
			zones = append(zones, *z)
		}
	}
	for part := range slices.Chunk(zones, dnsmodel.MaxBatch) {
		if err := commit(dnsmodel.Changes{Zones: dnsmodel.ZoneChanges{Set: dnsmodel.Set[dnsmodel.Zone]{Create: part}}}); err != nil {
			return copied, err
		}
	}
	have, names := map[string]bool{}, map[string]bool{}
	for _, r := range dst.Records {
		have[r.Name()+"|"+r.Type+"|"+r.Value] = true
	}
	for _, a := range dst.Aliases() {
		names[dnsmodel.JoinName(a.Host, a.Zone)] = true
	}
	var records []dnsmodel.Record
	for _, r := range src.Records {
		key := r.Name() + "|" + r.Type + "|" + r.Value
		if !have[key] && !names[r.Name()] {
			have[key] = true
			records = append(records, *r)
		}
	}
	for part := range slices.Chunk(records, dnsmodel.MaxBatch) {
		if err := commit(dnsmodel.Changes{Records: dnsmodel.Set[dnsmodel.Record]{Create: part}}); err != nil {
			return copied, err
		}
		copied += len(part)
	}
	owners := map[string]bool{}
	for _, r := range dst.Records {
		owners[r.Name()] = true
	}
	var aliases []dnsmodel.Alias
	for _, a := range src.Aliases() {
		name := dnsmodel.JoinName(a.Host, a.Zone)
		if a.Target != "" && len(a.Types) > 0 && !names[name] && !owners[name] {
			names[name] = true
			aliases = append(aliases, a)
		}
	}
	for part := range slices.Chunk(aliases, dnsmodel.MaxBatch) {
		if err := commit(dnsmodel.Changes{Aliases: dnsmodel.Set[dnsmodel.Alias]{Create: part}}); err != nil {
			return copied, err
		}
		copied += len(part)
	}
	return copied, nil
}

// Lookup sends a test query to the active DNS service.
func (s *Service) Lookup(ctx context.Context, name, qtype string) (*dnsquery.Result, error) {
	b, err := s.Active()
	if err != nil {
		return nil, err
	}
	if b == Backend(s.Resolver) {
		return s.Resolver.Lookup(ctx, name, qtype)
	}
	return s.OPNsense.Lookup(ctx, name, qtype)
}

// Cleanup removes data whose retention period has ended.
func (s *Service) Cleanup(ctx context.Context) error {
	s.Resolver.CleanLogs()
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		now := store.Now()
		if _, err := tx.Exec(`DELETE FROM sessions WHERE expires_at < ?`, now); err != nil {
			return err
		}
		for _, r := range []struct{ setting, query string }{
			{settings.RetainChanges, `DELETE FROM audit_events WHERE area <> 'login' AND at < ?`},
			{settings.RetainLogins, `DELETE FROM audit_events WHERE area = 'login' AND at < ?`},
			{settings.RetainStats, `DELETE FROM resolver_stats WHERE hour < ?`},
		} {
			if d := s.Settings.Retention(r.setting); d > 0 {
				if _, err := tx.Exec(r.query, store.Ago(d)); err != nil {
					return err
				}
			}
		}
		return nil
	})
}
