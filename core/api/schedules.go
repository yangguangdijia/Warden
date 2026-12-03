package api

import (
	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/schedules"
	"github.com/yangguangdijia/warden/internal/httpx"
	"net/http"
)

func (s *Server) scheduleRoutes(m *http.ServeMux) {
	svc := schedules.Service{Pool: s.pool}
	m.Handle("GET /api/schedules", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		list, err := svc.List(r.Context(), u.ID)
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"schedules": list})
	}))
	m.Handle("POST /api/schedules", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var in schedules.Input
		if err := httpx.Decode(r, 1<<16, &in); err != nil {
			return err
		}
		id, err := svc.Create(r.Context(), u.ID, in)
		if err != nil {
			return err
		}
		httpx.JSON(w, 201, map[string]string{"id": id})
		return nil
	}))
	m.Handle("POST /api/schedules/{id}/control", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var in struct{ Action string }
		if err := httpx.Decode(r, 1024, &in); err != nil {
			return err
		}
		return okOr(w, svc.Control(r.Context(), u.ID, u.Username, r.PathValue("id"), in.Action))
	}))
}
