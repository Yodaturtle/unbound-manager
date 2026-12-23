package server

import (
	"net/http"
	"net/url"
	"strings"

	"unbound-dns-manager/internal/apperr"
	"unbound-dns-manager/internal/auth"
)

func (s *Server) oidcRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /auth/oidc/login", func(w http.ResponseWriter, r *http.Request) {
		test := r.URL.Query().Get("test") == "1"
		if test {
			if u, err := s.Auth.Current(r.Context()); err != nil || !u.Can(auth.RoleAdmin) {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}
		}
		target, err := s.Auth.StartLogin(r.Context(), r.URL.Query().Get("return"), test)
		if err != nil {
			s.loginError(w, r, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, target, http.StatusSeeOther) // #nosec G710 -- provider address or a checked local path
	})
	mux.HandleFunc("GET /auth/oidc/callback", func(w http.ResponseWriter, r *http.Request) {
		target, err := s.Auth.FinishLogin(r.Context(), r.URL.Query(), s.clientIP(r))
		if err != nil {
			s.loginError(w, r, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, target, http.StatusSeeOther) // #nosec G710 -- provider address or a checked local path
	})
}

func (s *Server) loginError(w http.ResponseWriter, r *http.Request, err error) {
	s.Log.Warn("login not completed", "error", err.Error())
	code := apperr.CodeOf(err)
	if code == "" {
		code = "internal"
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, "/login-error?"+url.Values{"code": {code}}.Encode(), http.StatusSeeOther)
}

func (s *Server) backchannel(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") || r.ParseForm() != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if err := s.Auth.BackchannelLogout(r.Context(), r.PostForm.Get("logout_token")); err != nil {
		s.Log.Warn("logout request refused", "error", err.Error())
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) frontchannel(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if err := s.Auth.FrontchannelLogout(r.Context(), r.URL.Query().Get("iss"), r.URL.Query().Get("sid")); err != nil {
		s.Log.Error("logout failed", "error", err.Error())
	}
	w.WriteHeader(http.StatusOK)
}
