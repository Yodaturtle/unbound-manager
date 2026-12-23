// Package server provides the HTTP API and delivers the web interface.
package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"path"
	"strings"
	"time"

	product "unbound-dns-manager"
	"unbound-dns-manager/internal/apperr"
	"unbound-dns-manager/internal/auth"
	"unbound-dns-manager/internal/config"
	"unbound-dns-manager/internal/core"
	"unbound-dns-manager/internal/i18n"
	"unbound-dns-manager/internal/logbuf"
	"unbound-dns-manager/internal/secretbox"
	"unbound-dns-manager/internal/store"
	"unbound-dns-manager/internal/trust"
)

const maxBody = 8 << 20

type Server struct {
	Config   *config.Config
	Core     *core.Service
	Auth     *auth.Service
	Trust    *trust.Store
	Box      *secretbox.Box
	Texts    *i18n.Catalog
	Logs     *logbuf.Buffer
	Log      *slog.Logger
	sessions *auth.Sessions
}

type ctxKey int

const (
	userKey ctxKey = iota
	requestKey
)

type handler func(w http.ResponseWriter, r *http.Request) (any, error)

// Handler builds the complete HTTP handler.
func (s *Server) Handler() (http.Handler, error) {
	s.sessions = s.Auth.NewSessions(func(w http.ResponseWriter, r *http.Request, err error) { s.fail(w, r, err) })
	web, err := fs.Sub(product.WebDist, "web/dist")
	if err != nil {
		return nil, err
	}
	api := http.NewServeMux()
	s.routes(api)
	pages := http.NewServeMux()
	pages.Handle("/api/", api)
	s.oidcRoutes(pages)
	pages.Handle("/", s.web(web))

	csrf := http.NewCrossOriginProtection()
	csrf.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.fail(w, r, apperr.Forbidden("cross_origin")) }))
	inner := csrf.Handler(s.sessions.Middleware(s.isHTTPS, pages))

	root := http.NewServeMux()
	root.HandleFunc("GET /healthz", s.health)
	root.HandleFunc("POST /auth/oidc/backchannel-logout", s.backchannel)
	root.HandleFunc("GET /auth/oidc/frontchannel-logout", s.frontchannel)
	// Static files do not need a session.
	root.Handle("GET /assets/", s.web(web))
	root.Handle("/", inner)
	return s.protect(root), nil
}

func (s *Server) trusted(a netip.Addr) bool {
	for _, p := range s.Config.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (s *Server) peer(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	a, _ := netip.ParseAddr(host)
	return a.Unmap().WithZone("")
}

// clientIP evaluates forwarding headers only if they come from a trusted
// proxy, and stops at the first address that is not trusted.
func (s *Server) clientIP(r *http.Request) string {
	a := s.peer(r)
	if s.trusted(a) {
		hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		for i := len(hops) - 1; i >= 0; i-- {
			h, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
			if err != nil {
				break
			}
			a = h.Unmap().WithZone("")
			if !s.trusted(a) {
				break
			}
		}
	}
	return a.String()
}

func (s *Server) isHTTPS(r *http.Request) bool {
	return r.TLS != nil || s.trusted(s.peer(r)) && strings.EqualFold(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]), "https")
}

type recorder struct {
	http.ResponseWriter
	status int
}

func (w *recorder) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *recorder) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (s *Server) protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := rand.Text()[:12]
		h := w.Header()
		h.Set("X-Request-Id", id)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
		if r.URL.Path != "/auth/oidc/frontchannel-logout" {
			h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
			h.Set("X-Frame-Options", "DENY")
		}
		if s.isHTTPS(r) {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		rec := &recorder{ResponseWriter: w}
		r = r.WithContext(context.WithValue(r.Context(), requestKey, id))
		r.Body = http.MaxBytesReader(rec, r.Body, maxBody)
		start := time.Now()
		defer func() {
			if p := recover(); p != nil {
				s.Log.Error("request aborted", "request", id, "path", r.URL.Path, "error", p)
				if rec.status == 0 {
					s.fail(rec, r, errors.New("panic"))
				}
			}
			level := slog.LevelDebug
			if rec.status >= 500 {
				level = slog.LevelError
			}
			s.Log.Log(context.WithoutCancel(r.Context()), level, "request", "request", id, "method", r.Method, "path", r.URL.Path, "status", rec.status, "client", s.clientIP(r), "ms", time.Since(start).Milliseconds())
		}()
		next.ServeHTTP(rec, r)
	})
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	id, _ := r.Context().Value(requestKey).(string)
	var a *apperr.Error
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		a = &apperr.Error{Status: http.StatusRequestEntityTooLarge, Code: "request_too_large"}
	case errors.Is(err, context.Canceled):
		a = apperr.Unavailable("cancelled")
	case !errors.As(err, &a):
		s.Log.Error("request failed", "request", id, "path", r.URL.Path, "error", err.Error())
		a = &apperr.Error{Status: http.StatusInternalServerError, Code: "internal", Params: map[string]any{"id": id}}
	case a.Status >= 500:
		s.Log.Warn("request not completed", "request", id, "path", r.URL.Path, "error", err.Error())
	}
	write(w, a.Status, map[string]any{"error": a})
}

func write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// handle registers a handler. An empty role allows access without a login.
func (s *Server) handle(mux *http.ServeMux, pattern, role string, h handler) {
	mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.ContentLength != 0 {
			if t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || t != "application/json" {
				s.fail(w, r, &apperr.Error{Status: http.StatusUnsupportedMediaType, Code: "invalid_request"})
				return
			}
		}
		if role != "" {
			u, err := s.Auth.Current(r.Context())
			if err != nil {
				s.fail(w, r, err)
				return
			}
			if u == nil {
				s.fail(w, r, apperr.Unauth("login_required"))
				return
			}
			if !u.Can(role) {
				s.fail(w, r, apperr.Forbidden("not_permitted"))
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), userKey, u))
		}
		out, err := h(w, r)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if out == nil {
			out = map[string]any{"ok": true}
		}
		if raw, ok := out.(response); ok {
			raw.write(w)
			return
		}
		write(w, http.StatusOK, out)
	})
}

// response is an answer that is not wrapped as a new JSON document.
type response struct {
	status int
	typ    string
	name   string
	etag   string
	body   []byte
}

func (x response) write(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	if x.etag != "" {
		h.Set("ETag", x.etag)
		h.Set("Cache-Control", "no-cache")
	}
	if x.typ != "" {
		h.Set("Content-Type", x.typ)
	}
	if x.name != "" {
		h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": x.name}))
	}
	w.WriteHeader(x.status)
	_, _ = w.Write(x.body)
}

func decode[T any](r *http.Request) (T, error) {
	var v T
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(&v); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return v, err
		}
		return v, apperr.Bad("invalid_request").Wrap(err)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return v, apperr.Bad("invalid_request")
	}
	return v, nil
}

func currentUser(r *http.Request) *auth.User {
	u, _ := r.Context().Value(userKey).(*auth.User)
	return u
}

func (s *Server) actor(r *http.Request) store.Actor {
	a := store.Actor{ClientIP: s.clientIP(r)}
	if u := currentUser(r); u != nil {
		a.UserID, a.Username = u.ID, u.Username
	}
	return a
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	var n int
	if err := s.Core.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM settings`).Scan(&n); err != nil {
		write(w, http.StatusServiceUnavailable, map[string]string{"status": "error"})
		return
	}
	write(w, http.StatusOK, map[string]string{"status": "ok"})
}

// web delivers the built interface. Unknown paths belong to its router.
func (s *Server) web(files fs.FS) http.Handler {
	static := http.FileServerFS(files)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			s.fail(w, r, &apperr.Error{Status: http.StatusMethodNotAllowed, Code: "not_found"})
			return
		}
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if info, err := fs.Stat(files, name); name != "" && err == nil && !info.IsDir() {
			if strings.HasPrefix(name, "assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			} else {
				w.Header().Set("Cache-Control", "no-cache")
			}
			static.ServeHTTP(w, r)
			return
		}
		// Paths of the interface contain domain names, so only the type that the
		// browser expects tells pages from missing files.
		if strings.HasPrefix(name, "assets/") || !strings.Contains(r.Header.Get("Accept"), "text/html") {
			http.NotFound(w, r)
			return
		}
		page, err := fs.ReadFile(files, "index.html")
		if err != nil {
			s.fail(w, r, err)
			return
		}
		response{status: http.StatusOK, typ: "text/html; charset=utf-8", body: page}.write(w)
	})
}
