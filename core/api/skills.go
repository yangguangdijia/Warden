package api

import (
	"net/http"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/skills"
	"github.com/yangguangdijia/warden/internal/httpx"
)

func (s *Server) skillRoutes(mux *http.ServeMux) {
	svc := skills.Service{Pool: s.pool}
	const path = "/api/bots/{bot}/skills"
	mux.Handle("GET "+path, h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		v, err := svc.Catalog(r.Context(), u, r.PathValue("bot"))
		if err != nil {
			return err
		}
		return ok(w, v)
	}))
	mux.Handle("POST "+path, h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var p skills.Proposal
		if err := httpx.Decode(r, 4096, &p); err != nil {
			return err
		}
		v, err := svc.Propose(r.Context(), u, r.PathValue("bot"), p)
		if err != nil {
			return err
		}
		httpx.JSON(w, 201, v)
		return nil
	}))
	mux.Handle("POST "+path+"/{id}/review", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var p skills.Review
		if err := httpx.Decode(r, 4096, &p); err != nil {
			return err
		}
		return okOr(w, svc.Review(r.Context(), u, r.PathValue("bot"), r.PathValue("id"), p))
	}))
	mux.Handle("POST "+path+"/{id}/rollback", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var p skills.Rollback
		if err := httpx.Decode(r, 4096, &p); err != nil {
			return err
		}
		return okOr(w, svc.Rollback(r.Context(), u, r.PathValue("bot"), r.PathValue("id"), p))
	}))
	mux.Handle("POST "+path+"/{id}/dispatch", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var p skills.Dispatch
		if err := httpx.Decode(r, 4096, &p); err != nil {
			return err
		}
		v, err := svc.Dispatch(r.Context(), u, r.PathValue("bot"), r.PathValue("id"), p)
		if err != nil {
			return err
		}
		status := http.StatusCreated
		if v.Existing {
			status = http.StatusOK
		}
		httpx.JSON(w, status, v)
		return nil
	}))
}
