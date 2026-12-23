package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	product "unbound-dns-manager"
	"unbound-dns-manager/internal/apperr"
	"unbound-dns-manager/internal/auth"
	"unbound-dns-manager/internal/config"
	"unbound-dns-manager/internal/core"
	"unbound-dns-manager/internal/dnsmodel"
	"unbound-dns-manager/internal/netguard"
	"unbound-dns-manager/internal/opnsense"
	"unbound-dns-manager/internal/privacy"
	"unbound-dns-manager/internal/resolver"
	"unbound-dns-manager/internal/settings"
	"unbound-dns-manager/internal/store"
)

type idList struct {
	IDs []int64 `json:"ids"`
}

func (s *Server) routes(mux *http.ServeMux) {
	const p = "/api/v1"
	get := func(path, role string, h handler) { s.handle(mux, "GET "+p+path, role, h) }
	post := func(path, role string, h handler) { s.handle(mux, "POST "+p+path, role, h) }
	put := func(path, role string, h handler) { s.handle(mux, "PUT "+p+path, role, h) }
	viewer, editor, admin := auth.RoleViewer, auth.RoleEditor, auth.RoleAdmin

	get("/session", "", s.session)
	post("/setup", "", s.setup)
	post("/login", "", s.login)
	post("/logout", "", func(_ http.ResponseWriter, r *http.Request) (any, error) {
		target, err := s.Auth.SignOut(r.Context())
		return map[string]string{"redirect": target}, err
	})
	put("/me/language", viewer, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		in, err := decode[struct {
			Language string `json:"language"`
		}](r)
		if err == nil && !s.Texts.Has(in.Language) {
			err = apperr.Bad("invalid_language")
		}
		if err != nil {
			return nil, err
		}
		return nil, s.Auth.SetLanguage(r.Context(), currentUser(r).ID, in.Language)
	})
	put("/me/password", viewer, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		in, err := decode[struct {
			Current  string `json:"current"`
			Password string `json:"password"`
		}](r)
		if err != nil {
			return nil, err
		}
		actor := s.actor(r)
		if err := s.Auth.ChangePassword(r.Context(), actor, in.Current, in.Password); err != nil {
			return nil, err
		}
		return nil, s.Auth.RenewSessions(r.Context(), actor.UserID)
	})

	// DNS data.
	get("/state", viewer, s.state)
	post("/changes", editor, s.changes)
	post("/templates", editor, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		t, err := decode[store.Template](r)
		if err != nil {
			return nil, err
		}
		action := map[bool]string{true: "template.create", false: "template.update"}[t.ID == 0]
		if err := s.Core.DB.SaveTemplate(r.Context(), &t); err != nil {
			return nil, err
		}
		return t, s.Core.DB.Audit(r.Context(), s.actor(r), store.AreaDNS, action, t.Name, true, map[string]any{"ipv4": t.IPv4, "ipv6": t.IPv6})
	})
	post("/templates/delete", editor, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		in, err := decode[idList](r)
		if err != nil {
			return nil, err
		}
		if err := s.Core.DB.DeleteTemplates(r.Context(), in.IDs); err != nil {
			return nil, err
		}
		return nil, s.Core.DB.Audit(r.Context(), s.actor(r), store.AreaDNS, "template.delete", strconv.Itoa(len(in.IDs)), true, nil)
	})
	post("/lookup", viewer, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		in, err := decode[struct {
			Name string `json:"name"`
			Type string `json:"type"`
		}](r)
		if err != nil {
			return nil, err
		}
		return s.Core.Lookup(r.Context(), in.Name, in.Type)
	})

	// Synchronization with the firewall.
	post("/sync/refresh", viewer, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		if !s.Core.IsActive(opnsense.Name) {
			return nil, nil
		}
		return nil, s.Core.OPNsense.Refresh(r.Context())
	})
	post("/sync/retry", editor, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		in, err := decode[idList](r)
		if err != nil {
			return nil, err
		}
		return nil, s.Core.OPNsense.Retry(r.Context(), in.IDs)
	})
	post("/sync/discard", editor, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		in, err := decode[idList](r)
		if err != nil {
			return nil, err
		}
		if err := s.Core.OPNsense.Discard(r.Context(), in.IDs); err != nil {
			return nil, err
		}
		return nil, s.Core.DB.Audit(r.Context(), s.actor(r), store.AreaDNS, "sync.discard", strconv.Itoa(len(in.IDs)), true, nil)
	})
	get("/leases", viewer, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		if !s.Core.IsActive(opnsense.Name) {
			return []opnsense.Lease{}, nil
		}
		ds, err := s.Core.OPNsense.Dataset(r.Context())
		if err != nil {
			return nil, err
		}
		return s.Core.OPNsense.Leases(r.Context(), ds.ZoneNames())
	})
	post("/leases/delete", admin, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		in, err := decode[struct {
			IDs []string `json:"ids"`
		}](r)
		if err != nil {
			return nil, err
		}
		if err := s.Core.OPNsense.DeleteLeases(r.Context(), in.IDs); err != nil {
			return nil, err
		}
		return nil, s.Core.DB.Audit(r.Context(), s.actor(r), store.AreaDNS, "lease.delete", strings.Join(in.IDs, ", "), true, nil)
	})

	// Service.
	active := func(h func(b core.Backend, r *http.Request) (any, error)) handler {
		return func(_ http.ResponseWriter, r *http.Request) (any, error) {
			b, err := s.Core.Active()
			if err != nil {
				return nil, err
			}
			return h(b, r)
		}
	}
	get("/service/status", viewer, active(func(b core.Backend, r *http.Request) (any, error) { return b.ServiceStatus(r.Context()) }))
	post("/service/control", admin, active(func(b core.Backend, r *http.Request) (any, error) {
		in, err := decode[struct {
			Action string `json:"action"`
		}](r)
		if err != nil {
			return nil, err
		}
		if err := b.Control(r.Context(), in.Action); err != nil {
			return nil, err
		}
		return nil, s.Core.DB.Audit(r.Context(), s.actor(r), store.AreaResolver, "service."+in.Action, b.Name(), true, nil)
	}))
	post("/service/flush", editor, active(func(b core.Backend, r *http.Request) (any, error) {
		in, err := decode[struct {
			Name string `json:"name"`
		}](r)
		if err != nil {
			return nil, err
		}
		if in.Name != "" && b == core.Backend(s.Core.Resolver) {
			err = s.Core.Resolver.FlushName(r.Context(), in.Name)
		} else {
			err = b.Control(r.Context(), "flush")
		}
		if err != nil {
			return nil, err
		}
		return nil, s.Core.DB.Audit(r.Context(), s.actor(r), store.AreaResolver, "service.flush", in.Name, true, nil)
	}))
	get("/service/stats", viewer, active(func(b core.Backend, r *http.Request) (any, error) { return b.Stats(r.Context()) }))
	post("/service/stats/reset", admin, active(func(b core.Backend, r *http.Request) (any, error) {
		if err := b.ResetStats(r.Context()); err != nil {
			return nil, err
		}
		return nil, s.Core.DB.Audit(r.Context(), s.actor(r), store.AreaResolver, "stats.reset", b.Name(), true, nil)
	}))
	get("/service/options", admin, active(func(b core.Backend, r *http.Request) (any, error) {
		schema, values, err := b.Options(r.Context())
		return map[string]any{"schema": schema, "values": values}, err
	}))
	put("/service/options", admin, active(func(b core.Backend, r *http.Request) (any, error) {
		in, err := decode[map[string]any](r)
		if err != nil {
			return nil, err
		}
		if err := b.SetOptions(r.Context(), in); err != nil {
			return nil, err
		}
		return nil, s.Core.DB.Audit(r.Context(), s.actor(r), store.AreaResolver, "service.options", b.Name(), true, map[string]any{"after": in})
	}))
	put("/service/mode", admin, active(func(b core.Backend, r *http.Request) (any, error) {
		in, err := decode[struct {
			Mode string `json:"mode"`
		}](r)
		if err != nil {
			return nil, err
		}
		if b != core.Backend(s.Core.Resolver) {
			return nil, apperr.NotFound("not_found")
		}
		if err := s.Core.Resolver.SetMode(r.Context(), in.Mode); err != nil {
			return nil, err
		}
		return nil, s.Core.DB.Audit(r.Context(), s.actor(r), store.AreaResolver, "service.mode", in.Mode, true, nil)
	}))
	get("/service/logs", admin, active(func(b core.Backend, r *http.Request) (any, error) {
		q := r.URL.Query()
		var since time.Time
		if h, err := strconv.Atoi(q.Get("hours")); err == nil && h > 0 {
			since = time.Now().Add(-time.Duration(h) * time.Hour)
		}
		return b.Logs(r.Context(), q.Get("search"), q.Get("level"), since)
	}))
	get("/service/tables/{name}", editor, active(func(b core.Backend, r *http.Request) (any, error) { return b.Table(r.Context(), r.PathValue("name")) }))
	get("/service/queries", admin, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		if !s.Core.IsActive(opnsense.Name) {
			return []opnsense.Query{}, nil
		}
		return s.Core.OPNsense.Queries(r.Context(), r.URL.Query().Get("search"))
	})

	// Blocklists.
	get("/blocklists/settings", viewer, active(func(b core.Backend, r *http.Request) (any, error) {
		at, err := b.Schedule(r.Context())
		if err != nil {
			return nil, err
		}
		out := map[string]any{"schedule": at, "providers": []opnsense.Provider{}, "sources": []resolver.Source{}, "targets": s.Core.Settings.Get(settings.BlocklistTargets)}
		if b == core.Backend(s.Core.Resolver) {
			src, err := s.Core.Resolver.Sources(r.Context())
			if err != nil {
				return nil, err
			}
			if src != nil {
				out["sources"] = src
			}
			return out, nil
		}
		out["providers"], err = s.Core.OPNsense.Providers(r.Context())
		return out, err
	}))
	put("/blocklists/settings", admin, active(func(b core.Backend, r *http.Request) (any, error) {
		in, err := decode[struct {
			Schedule string  `json:"schedule"`
			Targets  *string `json:"targets"`
		}](r)
		if err != nil {
			return nil, err
		}
		if in.Targets != nil {
			nets, err := config.ParsePrefixes(*in.Targets)
			if err != nil {
				return nil, apperr.Bad("invalid_network").With("value", *in.Targets).On("targets")
			}
			var list []string
			for _, n := range nets {
				list = append(list, n.String())
			}
			if err := s.Core.Settings.Set(r.Context(), map[string]string{settings.BlocklistTargets: strings.Join(list, ", ")}); err != nil {
				return nil, err
			}
		}
		if err := b.SetSchedule(r.Context(), in.Schedule); err != nil {
			return nil, err
		}
		return nil, s.Core.DB.Audit(r.Context(), s.actor(r), store.AreaResolver, "blocklist.settings", in.Schedule, true, map[string]any{"after": in})
	}))
	post("/blocklists/update", admin, active(func(b core.Backend, r *http.Request) (any, error) { return nil, b.UpdateBlocklists(r.Context()) }))

	// Logs.
	get("/events", admin, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		q := r.URL.Query()
		f := store.AuditFilter{Area: q.Get("area"), Search: q.Get("search"), Limit: 100}
		if n, err := strconv.Atoi(q.Get("offset")); err == nil && n > 0 {
			f.Offset = n
		}
		if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 && n <= 5000 {
			f.Limit = n
		}
		if d, err := strconv.Atoi(q.Get("days")); err == nil && d > 0 {
			f.Since = store.Ago(time.Duration(d) * 24 * time.Hour)
		}
		events, total, err := s.Core.DB.AuditEvents(r.Context(), f)
		if events == nil {
			events = []store.AuditEvent{}
		}
		return map[string]any{"events": events, "total": total}, err
	})
	get("/logs", admin, func(http.ResponseWriter, *http.Request) (any, error) { return s.Logs.Recent(), nil })

	s.settingsRoutes(get, post, put)
	s.identityRoutes(get, post, put)
	s.userRoutes(get, post)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { s.fail(w, r, apperr.NotFound("not_found")) })
}

type registrar = func(path, role string, h handler)

func (s *Server) session(_ http.ResponseWriter, r *http.Request) (any, error) {
	ctx := r.Context()
	open, err := s.Auth.SetupRequired(ctx)
	if err != nil {
		return nil, err
	}
	u, err := s.Auth.Current(ctx)
	if err != nil {
		return nil, err
	}
	pv, err := s.Auth.ProviderView(ctx)
	if err != nil {
		return nil, err
	}
	st := s.Core.Settings
	out := map[string]any{"version": product.Version, "product": product.Name, "instance": st.Get(settings.InstanceName), "language": st.Get(settings.Language),
		"accent": st.Get(settings.AccentColor), "setupRequired": open, "user": u, "resolverAvailable": s.Core.Resolver.Available()}
	if pv.Status == "active" || pv.Status == "active_error" {
		out["provider"] = map[string]any{"name": pv.Label(), "redirect": pv.Redirect}
	}
	if u.Can(auth.RoleAdmin) {
		out["notices"] = s.notices(ctx, pv)
	}
	return out, nil
}

// notices are conditions an administrator should deal with.
func (s *Server) notices(ctx context.Context, pv *auth.ProviderView) []map[string]any {
	out := []map[string]any{}
	if pv.SecretExpires != "" && pv.Status != "none" {
		if at, err := time.Parse(time.DateOnly, pv.SecretExpires); err == nil && time.Until(at) < 30*24*time.Hour {
			out = append(out, map[string]any{"key": "secret_expires", "date": pv.SecretExpires})
		}
	}
	certs, err := s.Trust.List(ctx)
	if err == nil {
		for _, c := range certs {
			if at := store.ParseTime(c.NotAfter); !at.IsZero() && time.Until(at) < 30*24*time.Hour {
				out = append(out, map[string]any{"key": "certificate_expires", "date": at.Format(time.DateOnly), "name": c.Subject})
			}
		}
	}
	return out
}

func (s *Server) setup(_ http.ResponseWriter, r *http.Request) (any, error) {
	in, err := decode[struct {
		Username    string `json:"username"`
		DisplayName string `json:"displayName"`
		Password    string `json:"password"`
		Language    string `json:"language"`
		PublicURL   string `json:"publicUrl"`
	}](r)
	if err != nil {
		return nil, err
	}
	values := map[string]string{}
	if s.Texts.Has(in.Language) {
		values[settings.Language] = in.Language
	}
	if in.PublicURL != "" {
		if values[settings.PublicURL], err = settings.NormalizeOrigin(in.PublicURL); err != nil {
			return nil, apperr.Bad("invalid_origin").On("publicUrl")
		}
	}
	u, err := s.Auth.Setup(r.Context(), store.Actor{Username: in.Username, ClientIP: s.clientIP(r)}, &auth.User{Username: in.Username, DisplayName: in.DisplayName}, in.Password)
	if err != nil {
		return nil, err
	}
	if err := s.Core.Settings.Set(r.Context(), values); err != nil {
		return nil, err
	}
	return nil, s.Auth.SignIn(r.Context(), u)
}

func (s *Server) login(_ http.ResponseWriter, r *http.Request) (any, error) {
	in, err := decode[struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}](r)
	if err != nil {
		return nil, err
	}
	u, err := s.Auth.Login(r.Context(), in.Username, in.Password, s.clientIP(r))
	if err != nil {
		return nil, err
	}
	return nil, s.Auth.SignIn(r.Context(), u)
}

// state answers with 304 while nothing has changed, so that the interface can
// ask often.
func (s *Server) state(_ http.ResponseWriter, r *http.Request) (any, error) {
	v, err := s.Core.View(r.Context())
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	x := response{status: http.StatusOK, typ: "application/json; charset=utf-8", etag: `"` + hex.EncodeToString(sum[:12]) + `"`, body: raw}
	if r.Header.Get("If-None-Match") == x.etag {
		x.status, x.body, x.typ = http.StatusNotModified, nil, ""
	}
	return x, nil
}

func (s *Server) changes(_ http.ResponseWriter, r *http.Request) (any, error) {
	ch, err := decode[dnsmodel.Changes](r)
	if err != nil {
		return nil, err
	}
	resolverPart := len(ch.Forwards.Create)+len(ch.Forwards.Update)+len(ch.Forwards.Delete)+len(ch.ACLs.Create)+len(ch.ACLs.Update)+len(ch.ACLs.Delete)+
		len(ch.Blocklists.Create)+len(ch.Blocklists.Update)+len(ch.Blocklists.Delete) > 0
	if resolverPart && !currentUser(r).Can(auth.RoleAdmin) {
		return nil, apperr.Forbidden("not_permitted")
	}
	if err := s.Core.Change(r.Context(), s.actor(r), ch); err != nil {
		return nil, err
	}
	return s.Core.View(r.Context())
}

func (s *Server) settingsRoutes(get, post, put registrar) {
	admin := auth.RoleAdmin
	st := s.Core.Settings
	get("/settings/general", admin, func(http.ResponseWriter, *http.Request) (any, error) {
		return map[string]any{"instance": st.Get(settings.InstanceName), "language": st.Get(settings.Language), "accent": st.Get(settings.AccentColor), "publicUrl": st.Get(settings.PublicURL),
			"publicUrlEnv": st.FromEnv(settings.PublicURL), "defaultTtl": st.Int(settings.DefaultTTL), "keyGenerated": s.Box.Generated, "idleHours": st.Int(settings.SessionIdleHours), "maxHours": st.Int(settings.SessionMaxHours)}, nil
	})
	put("/settings/general", admin, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		in, err := decode[struct {
			Instance   string `json:"instance"`
			Language   string `json:"language"`
			Accent     string `json:"accent"`
			PublicURL  string `json:"publicUrl"`
			DefaultTTL int    `json:"defaultTtl"`
			IdleHours  int    `json:"idleHours"`
		}](r)
		if err != nil {
			return nil, err
		}
		in.Instance = strings.TrimSpace(in.Instance)
		switch {
		case in.Instance == "" || len([]rune(in.Instance)) > 60:
			return nil, apperr.Bad("name_required").On("instance")
		case !s.Texts.Has(in.Language):
			return nil, apperr.Bad("invalid_language").On("language")
		case in.Accent != "" && !validAccent(in.Accent):
			return nil, apperr.Bad("invalid_color").On("accent")
		case in.DefaultTTL < 0 || in.DefaultTTL > 2147483647:
			return nil, apperr.Bad("invalid_ttl").On("defaultTtl")
		case in.IdleHours < 1 || in.IdleHours > 720:
			return nil, apperr.Bad("invalid_number").With("min", 1).With("max", 720).On("idleHours")
		}
		if in.PublicURL != "" {
			if in.PublicURL, err = settings.NormalizeOrigin(in.PublicURL); err != nil {
				return nil, apperr.Bad("invalid_origin").On("publicUrl")
			}
		}
		ttl := st.Get(settings.DefaultTTL)
		if err := st.Set(r.Context(), map[string]string{settings.InstanceName: in.Instance, settings.Language: in.Language, settings.AccentColor: in.Accent, settings.PublicURL: in.PublicURL,
			settings.DefaultTTL: strconv.Itoa(in.DefaultTTL), settings.SessionIdleHours: strconv.Itoa(in.IdleHours)}); err != nil {
			return nil, err
		}
		s.sessions.Reload()
		if ttl != st.Get(settings.DefaultTTL) && s.Core.Resolver.Available() {
			s.Core.Resolver.Changed(false)
			s.Core.Resolver.Wake()
		}
		return nil, s.Core.DB.Audit(r.Context(), s.actor(r), store.AreaSettings, "settings.general", "", true, map[string]any{"after": in})
	})

	get("/settings/connection", admin, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		certs, err := s.Trust.List(r.Context())
		if err != nil {
			return nil, err
		}
		check := func(key string) any {
			raw := st.Get(key)
			if raw == "" {
				return nil
			}
			return json.RawMessage(raw)
		}
		return map[string]any{"active": st.Get(settings.ActiveBackend), "certificates": certs,
			"opnsense": map[string]any{"url": st.Get(settings.OPNsenseURL), "urlEnv": st.FromEnv(settings.OPNsenseURL), "keyStored": st.Get(settings.OPNsenseKey) != "", "keyEnv": st.FromEnv(settings.OPNsenseKey),
				"secretStored": st.Get(settings.OPNsenseSecret) != "", "secretEnv": st.FromEnv(settings.OPNsenseSecret), "timeout": st.Int(settings.OPNsenseTimeout), "private": s.Core.OPNsense.PrivateAllowed(), "configured": s.Core.OPNsense.Configured(), "check": check(settings.OPNsenseCheck)},
			"resolver": map[string]any{"available": s.Core.Resolver.Available(), "state": s.Core.Resolver.State(), "check": check(settings.ResolverCheck)}}, nil
	})
	put("/settings/connection", admin, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		in, err := decode[struct {
			URL     string `json:"url"`
			Key     string `json:"key"`
			Secret  string `json:"secret"`
			Timeout int    `json:"timeout"`
			Private bool   `json:"private"`
		}](r)
		if err != nil {
			return nil, err
		}
		if in.URL != "" {
			if in.URL, err = settings.NormalizeOrigin(in.URL); err != nil || !strings.HasPrefix(in.URL, "https://") {
				return nil, apperr.Bad("https_required").On("url")
			}
		}
		if in.Timeout < 5 || in.Timeout > 60 {
			return nil, apperr.Bad("invalid_number").With("min", 5).With("max", 60).On("timeout")
		}
		values := map[string]string{settings.OPNsenseURL: in.URL, settings.OPNsenseTimeout: strconv.Itoa(in.Timeout), settings.OPNsensePrivate: strconv.FormatBool(in.Private), settings.OPNsenseCheck: ""}
		if in.Key != "" {
			values[settings.OPNsenseKey] = strings.TrimSpace(in.Key)
		}
		if in.Secret != "" {
			values[settings.OPNsenseSecret] = strings.TrimSpace(in.Secret)
		}
		moved := !st.FromEnv(settings.OPNsenseURL) && st.Get(settings.OPNsenseURL) != "" && st.Get(settings.OPNsenseURL) != in.URL
		if moved {
			status, err := s.Core.OPNsense.Status(r.Context())
			if err != nil {
				return nil, err
			}
			if len(status.Queue) > 0 {
				return nil, apperr.Conflict("changes_pending").With("count", len(status.Queue))
			}
			if in.URL == "" && s.Core.IsActive(opnsense.Name) {
				return nil, apperr.Conflict("backend_active")
			}
		}
		if err := st.Set(r.Context(), values); err != nil {
			return nil, err
		}
		if moved {
			// The copy belongs to another firewall.
			if err := s.Core.OPNsense.Forget(r.Context()); err != nil {
				return nil, err
			}
		}
		s.Core.OPNsense.Reset()
		s.Core.OPNsense.Wake()
		return nil, s.Core.DB.Audit(r.Context(), s.actor(r), store.AreaSettings, "settings.connection", in.URL, true, map[string]any{"keyReplaced": in.Key != "", "secretReplaced": in.Secret != "", "timeout": in.Timeout, "private": in.Private})
	})
	post("/backend/check", admin, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		in, err := decode[core.Activation](r)
		if err != nil {
			return nil, err
		}
		return s.Core.CheckBackend(r.Context(), in.Target)
	})
	post("/backend/activate", admin, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		in, err := decode[core.Activation](r)
		if err != nil {
			return nil, err
		}
		return s.Core.Activate(r.Context(), s.actor(r), in)
	})

	// Certificates are read from permitted targets only.
	policy := func() netguard.Policy {
		if s.Core.OPNsense.PrivateAllowed() {
			return netguard.Policy{}.WithHost(st.Get(settings.OPNsenseURL))
		}
		return netguard.Policy{}
	}
	post("/certificates/fetch", admin, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		in, err := decode[struct {
			URL string `json:"url"`
		}](r)
		if err != nil {
			return nil, err
		}
		_, c, err := s.Trust.Fetch(r.Context(), in.URL, policy())
		return c, err
	})
	post("/certificates/confirm", admin, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		in, err := decode[struct {
			URL         string `json:"url"`
			Fingerprint string `json:"fingerprint"`
		}](r)
		if err != nil {
			return nil, err
		}
		cert, c, err := s.Trust.Fetch(r.Context(), in.URL, policy())
		if err != nil {
			return nil, err
		}
		if c.Fingerprint != in.Fingerprint {
			return nil, apperr.Conflict("certificate_changed")
		}
		if _, err := s.Trust.Add(r.Context(), cert); err != nil {
			return nil, err
		}
		return s.trustChanged(r, "certificate.add", c.Subject)
	})
	post("/certificates", admin, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		in, err := decode[struct {
			Content []byte `json:"content"`
		}](r)
		if err != nil {
			return nil, err
		}
		added, err := s.Trust.Import(r.Context(), in.Content)
		if err != nil {
			return nil, err
		}
		names := ""
		for _, c := range added {
			names = strings.TrimPrefix(names+", "+c.Subject, ", ")
		}
		return s.trustChanged(r, "certificate.add", names)
	})
	post("/certificates/delete", admin, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		in, err := decode[struct {
			Fingerprint string `json:"fingerprint"`
		}](r)
		if err != nil {
			return nil, err
		}
		if err := s.Trust.Delete(r.Context(), in.Fingerprint); err != nil {
			return nil, err
		}
		return s.trustChanged(r, "certificate.delete", in.Fingerprint)
	})

	periods := map[string]string{"changes": settings.RetainChanges, "logins": settings.RetainLogins, "stats": settings.RetainStats, "serviceLog": settings.RetainLog}
	get("/settings/retention", admin, func(http.ResponseWriter, *http.Request) (any, error) {
		out := map[string]int{"sessions": st.Int(settings.SessionMaxHours)}
		for k, v := range periods {
			out[k] = st.Int(v)
		}
		return out, nil
	})
	put("/settings/retention", admin, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		in, err := decode[map[string]int](r)
		if err != nil {
			return nil, err
		}
		values := map[string]string{}
		for k, days := range in {
			key, ok := periods[k]
			if !ok || days < 0 || days > 36500 {
				return nil, apperr.Bad("invalid_number").With("min", 1).With("max", 36500).On(k)
			}
			values[key] = strconv.Itoa(days)
		}
		if err := st.Set(r.Context(), values); err != nil {
			return nil, err
		}
		if err := s.Core.DB.Audit(r.Context(), s.actor(r), store.AreaSettings, "settings.retention", "", true, map[string]any{"after": in}); err != nil {
			return nil, err
		}
		return nil, s.Core.Cleanup(r.Context())
	})

	get("/privacy", admin, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		return s.PrivacyReport(r.Context(), s.language(r))
	})
	get("/privacy/export", admin, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		lang := s.language(r)
		rep, err := s.PrivacyReport(r.Context(), lang)
		if err != nil {
			return nil, err
		}
		name := "datenschutzbericht-unbound-dns-manager-" + time.Now().Format(time.DateOnly)
		if r.URL.Query().Get("format") == "json" {
			raw, err := rep.JSON()
			return response{status: http.StatusOK, typ: "application/json; charset=utf-8", name: name + ".json", body: raw}, err
		}
		return response{status: http.StatusOK, typ: "text/markdown; charset=utf-8", name: name + ".md", body: []byte(privacy.Markdown(rep, s.Texts, lang))}, nil
	})
}

func (s *Server) trustChanged(r *http.Request, action, name string) (any, error) {
	s.Core.OPNsense.Reset()
	s.Core.OPNsense.Wake()
	if err := s.Core.DB.Audit(r.Context(), s.actor(r), store.AreaSettings, action, name, true, nil); err != nil {
		return nil, err
	}
	return s.Trust.List(r.Context())
}

func validAccent(c string) bool {
	return slices.Contains([]string{"blue", "green", "teal", "violet", "red"}, c)
}

func (s *Server) language(r *http.Request) string {
	if l := r.URL.Query().Get("lang"); s.Texts.Has(l) {
		return l
	}
	if u := currentUser(r); u != nil && s.Texts.Has(u.Language) {
		return u.Language
	}
	return s.Core.Settings.Get(settings.Language)
}

// PrivacyReport collects the live values for the report.
func (s *Server) PrivacyReport(ctx context.Context, lang string) (*privacy.Report, error) {
	st := s.Core.Settings
	state := privacy.State{Product: product.Name, Instance: st.Get(settings.InstanceName), Version: product.Version, URL: st.Get(settings.PublicURL),
		ChangeDays: st.Int(settings.RetainChanges), LoginDays: st.Int(settings.RetainLogins), StatsDays: st.Int(settings.RetainStats), ServiceLogDays: st.Int(settings.RetainLog),
		SessionMaxHours: st.Int(settings.SessionMaxHours), SessionIdleHours: st.Int(settings.SessionIdleHours), AuthLogFile: s.Config.AuthLogFile != "",
		FirewallActive: s.Core.IsActive(opnsense.Name), ResolverAvailable: s.Core.Resolver.Available(), ResolverActive: s.Core.IsActive(resolver.Name)}
	if u, err := url.Parse(st.Get(settings.OPNsenseURL)); err == nil {
		state.FirewallHost = u.Hostname()
	}
	if state.ResolverAvailable {
		ds, err := s.Core.Resolver.Dataset(ctx)
		if err != nil {
			return nil, err
		}
		state.Recursive = s.Core.Resolver.Mode() == resolver.ModeRecursive
		for _, f := range ds.Forwards {
			if f.Enabled && (f.Domain != "" || !state.Recursive) && !slices.Contains(state.Forwards, f.Server) {
				state.Forwards = append(state.Forwards, f.Server)
			}
		}
		slices.Sort(state.Forwards)
	}
	pv, err := s.Auth.ProviderView(ctx)
	if err != nil {
		return nil, err
	}
	if u, err := url.Parse(pv.Issuer); err == nil && pv.Status != "none" && u.Host != "" {
		state.Provider, state.ProviderHost, state.ProviderProfile = pv.Label(), u.Hostname(), pv.Profile
		state.ProviderActive, state.Directory = pv.Status != "saved", pv.Directory
		state.DeleteOrphans, state.OrphanDays = pv.DeleteOrphans, pv.OrphanDays
	}
	return privacy.Build(state, s.Texts, lang), nil
}

func (s *Server) identityRoutes(get, post, put registrar) {
	admin := auth.RoleAdmin
	view := func(_ http.ResponseWriter, r *http.Request) (any, error) {
		v, err := s.Auth.ProviderView(r.Context())
		if err != nil {
			return nil, err
		}
		m, err := s.Auth.Mappings(r.Context())
		return map[string]any{"provider": v, "mappings": m}, err
	}
	get("/settings/identity", admin, view)
	put("/settings/identity", admin, func(w http.ResponseWriter, r *http.Request) (any, error) {
		in, err := decode[struct {
			Provider auth.Provider `json:"provider"`
			Secret   string        `json:"secret"`
			MaxHours int           `json:"maxSessionHours"`
		}](r)
		if err != nil {
			return nil, err
		}
		if in.MaxHours < 1 || in.MaxHours > 720 {
			return nil, apperr.Bad("invalid_number").With("min", 1).With("max", 720).On("maxSessionHours")
		}
		if err := s.Auth.SaveProvider(r.Context(), s.actor(r), in.Provider, in.Secret); err != nil {
			return nil, err
		}
		if err := s.Core.Settings.Set(r.Context(), map[string]string{settings.SessionMaxHours: strconv.Itoa(in.MaxHours)}); err != nil {
			return nil, err
		}
		s.sessions.Reload()
		return view(w, r)
	})
	post("/identity/check", admin, func(w http.ResponseWriter, r *http.Request) (any, error) {
		if _, err := s.Auth.CheckProvider(r.Context()); err != nil {
			return nil, err
		}
		return view(w, r)
	})
	post("/identity/activate", admin, func(w http.ResponseWriter, r *http.Request) (any, error) {
		in, err := decode[struct {
			Active bool `json:"active"`
		}](r)
		if err != nil {
			return nil, err
		}
		if err := s.Auth.Activate(r.Context(), s.actor(r), in.Active); err != nil {
			return nil, err
		}
		return view(w, r)
	})
	post("/identity/sync", admin, func(w http.ResponseWriter, r *http.Request) (any, error) {
		if err := s.Auth.Reconcile(r.Context()); err != nil {
			return nil, err
		}
		return view(w, r)
	})
	get("/identity/catalog", admin, func(_ http.ResponseWriter, r *http.Request) (any, error) { return s.Auth.Catalog(r.Context()) })
	get("/identity/test", admin, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		t := s.Auth.TestOutcome(r.Context())
		if t == nil {
			return nil, apperr.NotFound("not_found")
		}
		return t, nil
	})
	post("/identity/mappings", admin, func(w http.ResponseWriter, r *http.Request) (any, error) {
		m, err := decode[auth.Mapping](r)
		if err != nil {
			return nil, err
		}
		if err := s.Auth.SaveMapping(r.Context(), s.actor(r), m); err != nil {
			return nil, err
		}
		return view(w, r)
	})
	post("/identity/mappings/delete", admin, func(w http.ResponseWriter, r *http.Request) (any, error) {
		in, err := decode[idList](r)
		if err != nil {
			return nil, err
		}
		if err := s.Auth.DeleteMappings(r.Context(), s.actor(r), in.IDs); err != nil {
			return nil, err
		}
		return view(w, r)
	})
	post("/identity/preview", admin, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		in, err := decode[idList](r)
		if err != nil {
			return nil, err
		}
		return s.Auth.PreviewAccounts(r.Context(), in.IDs)
	})
	post("/identity/accounts", admin, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		in, err := decode[struct {
			Subjects []string `json:"subjects"`
		}](r)
		if err != nil {
			return nil, err
		}
		n, err := s.Auth.CreateAccounts(r.Context(), s.actor(r), in.Subjects)
		return map[string]int{"count": n}, err
	})
	get("/identity/orphans", admin, func(_ http.ResponseWriter, r *http.Request) (any, error) { return s.Auth.Orphans(r.Context()) })
}

func (s *Server) userRoutes(get, post registrar) {
	admin := auth.RoleAdmin
	get("/users", admin, func(_ http.ResponseWriter, r *http.Request) (any, error) { return s.Auth.Users(r.Context()) })
	post("/users", admin, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		in, err := decode[struct {
			ID          int64  `json:"id"`
			Username    string `json:"username"`
			DisplayName string `json:"displayName"`
			Email       string `json:"email"`
			Role        string `json:"role"`
			Emergency   bool   `json:"emergency"`
			Disabled    bool   `json:"disabled"`
			Password    string `json:"password"`
		}](r)
		if err != nil {
			return nil, err
		}
		u := &auth.User{ID: in.ID, Username: in.Username, DisplayName: in.DisplayName, Email: in.Email, Role: in.Role, Emergency: in.Emergency, Disabled: in.Disabled}
		if in.ID == 0 {
			_, err = s.Auth.CreateUser(r.Context(), s.actor(r), u, in.Password)
		} else {
			if in.ID == currentUser(r).ID && (in.Disabled || in.Role != auth.RoleAdmin) {
				return nil, apperr.Conflict("change_own_access")
			}
			err = s.Auth.UpdateUser(r.Context(), s.actor(r), u, in.Password)
			if err == nil && in.ID == currentUser(r).ID && in.Password != "" {
				err = s.Auth.RenewSessions(r.Context(), in.ID)
			}
		}
		if err != nil {
			return nil, err
		}
		return s.Auth.Users(r.Context())
	})
	post("/users/delete", admin, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		in, err := decode[idList](r)
		if err != nil {
			return nil, err
		}
		if err := s.Auth.DeleteUsers(r.Context(), s.actor(r), in.IDs, "manual"); err != nil {
			return nil, err
		}
		return s.Auth.Users(r.Context())
	})
}
