package api

import (
	"net/http"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/users"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// userRoutes registers self-service password change and admin account management.
// Admin writes require the admin role and an interactive session: API tokens
// cannot manage accounts.
func (s *Server) userRoutes(api *http.ServeMux) {
	svc := users.Service{Pool: s.pool}
	api.Handle("GET /api/me", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error { return ok(w, u) }))
	api.Handle("POST /api/me/password", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		session := sessionFrom(r.Context())
		if session == "" {
			return httpx.Errf(http.StatusForbidden, "session_required", "请在登录会话中修改密码")
		}
		var req struct{ CurrentPassword, NewPassword string }
		if err := httpx.Decode(r, 4096, &req); err != nil {
			return err
		}
		if err := svc.ChangeOwnPassword(r.Context(), u.ID, session, req.CurrentPassword, req.NewPassword); err != nil {
			return err
		}
		if u.MustChangePassword && u.Has("admin") && s.bootstrap != nil {
			_ = s.bootstrap.RemoveInitialPassword()
		}
		return ok(w, map[string]any{"ok": true})
	}))
	admin := func(fn func(http.ResponseWriter, *http.Request, *bots.User) error) http.Handler {
		return h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
			if !u.Has("admin") {
				return httpx.Errf(http.StatusForbidden, "forbidden", "需要管理员角色")
			}
			if r.Method != http.MethodGet && sessionFrom(r.Context()) == "" {
				return httpx.Errf(http.StatusForbidden, "session_required", "账号管理只能在登录会话中操作，API 令牌不可代操作")
			}
			return fn(w, r, u)
		})
	}
	actor := func(u *bots.User) string { return "user:" + u.Username }
	api.Handle("GET /api/admin/users", admin(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		list, err := svc.List(r.Context())
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"users": list, "roles": users.PlatformRoles})
	}))
	api.Handle("POST /api/admin/users", admin(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var spec users.Spec
		if err := httpx.Decode(r, 1<<14, &spec); err != nil {
			return err
		}
		a, temp, err := svc.Create(r.Context(), actor(u), spec)
		if err != nil {
			return err
		}
		w.Header().Set("Cache-Control", "no-store")
		httpx.JSON(w, http.StatusCreated, map[string]any{"user": a, "temporaryPassword": temp})
		return nil
	}))
	api.Handle("PATCH /api/admin/users/{id}", admin(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var spec users.Spec
		if err := httpx.Decode(r, 1<<14, &spec); err != nil {
			return err
		}
		spec.Username = ""
		a, err := svc.Update(r.Context(), u.ID, actor(u), r.PathValue("id"), spec)
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"user": a})
	}))
	for path, disabled := range map[string]bool{"disable": true, "enable": false} {
		api.Handle("POST /api/admin/users/{id}/"+path, admin(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
			if err := svc.SetDisabled(r.Context(), u.ID, actor(u), r.PathValue("id"), disabled); err != nil {
				return err
			}
			if disabled {
				s.reassignAfterDisable(r.Context())
			}
			return okOr(w, nil)
		}))
	}
	api.Handle("POST /api/admin/users/{id}/reset-password", admin(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		if r.PathValue("id") == u.ID {
			return httpx.Errf(http.StatusConflict, "self_reset", "请在个人设置中修改自己的密码")
		}
		temp, err := svc.ResetPassword(r.Context(), actor(u), r.PathValue("id"))
		if err != nil {
			return err
		}
		w.Header().Set("Cache-Control", "no-store")
		return ok(w, map[string]any{"temporaryPassword": temp})
	}))
}
