package api

import (
	"net/http"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/inbox"
	"github.com/yangguangdijia/warden/internal/httpx"
)

func (s *Server) inboxRoutes(api *http.ServeMux) {
	api.Handle("GET /api/notifications", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		list, err := inbox.List(r.Context(), s.pool, u.ID, r.URL.Query().Get("unread") == "1", limit(r, 50))
		if err != nil {
			return err
		}
		n, err := inbox.Unread(r.Context(), s.pool, u.ID)
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"notifications": list, "unread": n})
	}))
	api.Handle("POST /api/notifications/read", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var req struct {
			IDs []string `json:"ids"`
			All bool     `json:"all"`
		}
		if err := httpx.Decode(r, 1<<16, &req); err != nil {
			return err
		}
		if _, err := inbox.MarkRead(r.Context(), s.pool, u.ID, req.IDs, req.All); err != nil {
			return err
		}
		return ok(w, map[string]any{"ok": true})
	}))
}
