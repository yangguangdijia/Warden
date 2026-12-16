package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/sso"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/ids"
)

const ssoStateCookie = "warden_sso_state"

// SSO returns the enterprise sign-in service (used by the scheduled sync job).
func (s *Server) SSO() *sso.Service { return s.sso }

func (s *Server) ssoRedirectURI(r *http.Request, cfg *sso.Config) string {
	if cfg.RedirectURL != "" {
		return cfg.RedirectURL
	}
	scheme := "http"
	if s.secureCookie || r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host + "/auth/sso/callback"
}

// ssoPublicRoutes are reachable without a session: status for the login page,
// the redirect to the IdP, the callback, and the SCIM placeholder.
func (s *Server) ssoPublicRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/sso/status", httpx.Handler(func(w http.ResponseWriter, r *http.Request) error {
		cfg, err := sso.LoadConfig(r.Context(), s.pool)
		if err != nil {
			return err
		}
		httpx.JSON(w, http.StatusOK, map[string]any{"enabled": cfg.Enabled, "displayName": cfg.DisplayName, "ssoOnly": cfg.SSOOnly})
		return nil
	}))
	mux.HandleFunc("GET /auth/sso/login", func(w http.ResponseWriter, r *http.Request) {
		cfg, err := sso.LoadConfig(r.Context(), s.pool)
		if err != nil {
			s.ssoFail(w, r, "server_error")
			return
		}
		target, state, err := s.sso.Begin(r.Context(), s.ssoRedirectURI(r, cfg), r.URL.Query().Get("next"))
		if err != nil {
			var le *sso.LoginError
			if errors.As(err, &le) {
				s.ssoFail(w, r, le.Code)
				return
			}
			s.ssoFail(w, r, "server_error")
			return
		}
		// Lax, not Strict: the callback is a top-level navigation from the IdP's site.
		http.SetCookie(w, &http.Cookie{Name: ssoStateCookie, Value: state, Path: "/auth/sso/", HttpOnly: true,
			SameSite: http.SameSiteLaxMode, Secure: s.secureCookie, MaxAge: 600})
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, target, http.StatusFound)
	})
	mux.HandleFunc("GET /auth/sso/callback", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: ssoStateCookie, Value: "", Path: "/auth/sso/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: s.secureCookie, MaxAge: -1})
		q := r.URL.Query()
		if q.Get("error") != "" {
			s.ssoFail(w, r, "idp_error")
			return
		}
		cookieState := ""
		if c, err := r.Cookie(ssoStateCookie); err == nil {
			cookieState = c.Value
		}
		cfg, err := sso.LoadConfig(r.Context(), s.pool)
		if err != nil {
			s.ssoFail(w, r, "server_error")
			return
		}
		res, err := s.sso.Complete(r.Context(), s.ssoRedirectURI(r, cfg), q.Get("code"), q.Get("state"), cookieState)
		if err != nil {
			var le *sso.LoginError
			if errors.As(err, &le) {
				s.ssoFail(w, r, le.Code)
				return
			}
			s.ssoFail(w, r, "server_error")
			return
		}
		token := ids.Secret(32)
		if err := pgx.BeginFunc(r.Context(), s.pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(r.Context(), `DELETE FROM user_sessions WHERE expires_at < now()`); err != nil {
				return err
			}
			_, err := tx.Exec(r.Context(), `INSERT INTO user_sessions(token_hash, user_id, expires_at) VALUES ($1,$2, now() + interval '12 hours')`, ids.SHA256(token), res.UserID)
			return err
		}); err != nil {
			s.ssoFail(w, r, "server_error")
			return
		}
		http.SetCookie(w, s.sessionCookie(token, 12*3600))
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, sso.SafeNext(res.Next), http.StatusSeeOther)
	})
	// SCIM 2.0 provisioning is reserved but not implemented in this build.
	mux.HandleFunc("/scim/v2/", func(w http.ResponseWriter, r *http.Request) {
		httpx.Fail(w, httpx.Errf(http.StatusNotImplemented, "scim_not_implemented", "SCIM 同步尚未实现，请使用登录时同步与手动同步"))
	})
}

func (s *Server) ssoFail(w http.ResponseWriter, r *http.Request, code string) {
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, "/?sso_error="+url.QueryEscape(code), http.StatusSeeOther)
}

// localLoginAllowed enforces "SSO only": local passwords then only work for
// the configured break-glass admin accounts.
func (s *Server) localLoginAllowed(r *http.Request, username string, isAdmin bool) (bool, error) {
	cfg, err := sso.LoadConfig(r.Context(), s.pool)
	if err != nil {
		return false, err
	}
	if !cfg.SSOOnly {
		return true, nil
	}
	return isAdmin && slices.Contains(cfg.BreakGlassUsers, strings.ToLower(username)), nil
}

func (s *Server) ssoAdminRoutes(api *http.ServeMux) {
	admin := func(fn func(http.ResponseWriter, *http.Request, *bots.User) error) http.Handler {
		return h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
			if !u.Has("admin") {
				return httpx.Errf(http.StatusForbidden, "forbidden", "需要管理员角色")
			}
			if r.Method != http.MethodGet && sessionFrom(r.Context()) == "" {
				return httpx.Errf(http.StatusForbidden, "session_required", "身份接入只能在登录会话中修改，API 令牌不可代操作")
			}
			return fn(w, r, u)
		})
	}
	actor := func(u *bots.User) string { return "user:" + u.Username }
	api.Handle("GET /api/admin/sso", admin(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		cfg, err := sso.LoadConfig(r.Context(), s.pool)
		if err != nil {
			return err
		}
		maps, err := sso.ListMappings(r.Context(), s.pool)
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"config": cfg, "mappings": maps, "mappableRoles": sso.MappableRoles, "callbackUrl": s.ssoRedirectURI(r, cfg)})
	}))
	api.Handle("PUT /api/admin/sso", admin(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var p sso.ConfigPatch
		if err := httpx.Decode(r, 1<<16, &p); err != nil {
			return err
		}
		var cfg *sso.Config
		if err := pgx.BeginFunc(r.Context(), s.pool, func(tx pgx.Tx) error {
			var err error
			cfg, err = sso.SaveConfig(r.Context(), tx, actor(u), p)
			return err
		}); err != nil {
			return err
		}
		s.sso.Client.Forget()
		return ok(w, map[string]any{"config": cfg})
	}))
	api.Handle("POST /api/admin/sso/test", admin(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		cfg, err := sso.LoadConfig(r.Context(), s.pool)
		if err != nil {
			return err
		}
		s.sso.Client.Forget()
		d, err := s.sso.Client.Discover(r.Context(), cfg.Issuer)
		res := map[string]any{"ok": err == nil}
		if err != nil {
			res["error"] = err.Error()
		} else {
			res["authorizationEndpoint"], res["tokenEndpoint"], res["userinfoEndpoint"] = d.AuthorizationEndpoint, d.TokenEndpoint, d.UserinfoEndpoint
		}
		_ = audit.Append(r.Context(), s.pool, audit.Entry{Actor: actor(u), Action: "sso.test", Target: "sso:config", Detail: map[string]any{"ok": err == nil}})
		return ok(w, res)
	}))
	api.Handle("POST /api/admin/sso/mappings", admin(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var m sso.Mapping
		if err := httpx.Decode(r, 1<<12, &m); err != nil {
			return err
		}
		var out *sso.Mapping
		if err := pgx.BeginFunc(r.Context(), s.pool, func(tx pgx.Tx) error {
			var err error
			out, err = sso.CreateMapping(r.Context(), tx, actor(u), m)
			return err
		}); err != nil {
			return err
		}
		return ok(w, map[string]any{"mapping": out})
	}))
	api.Handle("DELETE /api/admin/sso/mappings/{id}", admin(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		return okOr(w, pgx.BeginFunc(r.Context(), s.pool, func(tx pgx.Tx) error {
			return sso.DeleteMapping(r.Context(), tx, actor(u), r.PathValue("id"))
		}))
	}))
	api.Handle("GET /api/admin/sso/sync", admin(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		days := 0
		if v := r.URL.Query().Get("inactiveDays"); v != "" {
			if _, err := fmt.Sscan(v, &days); err != nil || days < 0 || days > 3650 {
				return httpx.Errf(http.StatusBadRequest, "bad_inactive_days", "长期未登录天数需在 0–3650 之间")
			}
		}
		list, err := sso.Candidates(r.Context(), s.pool, days)
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"candidates": list})
	}))
	api.Handle("POST /api/admin/sso/sync", admin(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var req struct {
			InactiveDays int `json:"inactiveDays"`
		}
		if err := httpx.Decode(r, 1024, &req); err != nil {
			return err
		}
		if req.InactiveDays < 0 || req.InactiveDays > 3650 {
			return httpx.Errf(http.StatusBadRequest, "bad_inactive_days", "长期未登录天数需在 0–3650 之间")
		}
		res, err := s.sso.Sync(r.Context(), u.ID, actor(u), req.InactiveDays, nil)
		if err != nil {
			return err
		}
		return ok(w, res)
	}))
	api.Handle("POST /api/admin/users/{id}/departed", admin(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var req struct {
			Departed bool `json:"departed"`
		}
		if err := httpx.Decode(r, 1024, &req); err != nil {
			return err
		}
		if req.Departed && r.PathValue("id") == u.ID {
			return httpx.Errf(http.StatusConflict, "self_disable", "不能将自己标记为离职")
		}
		return okOr(w, s.sso.SetDeparted(r.Context(), u.ID, actor(u), r.PathValue("id"), req.Departed))
	}))
}
