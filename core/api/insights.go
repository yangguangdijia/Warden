package api

import (
	"net/http"
	"time"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/metrics"
	"github.com/yangguangdijia/warden/internal/httpx"
)

func (s *Server) insightRoutes(api *http.ServeMux) {
	api.Handle("POST /api/applications/parse", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var req struct {
			Text string `json:"text"`
		}
		if err := httpx.Decode(r, 1<<16, &req); err != nil {
			return err
		}
		res, err := s.bots.Parse(r.Context(), u, req.Text)
		if err != nil {
			return err
		}
		return ok(w, res)
	}))
	api.Handle("GET /api/metrics", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		q, err := metrics.ParseQuery(r.URL.Query(), time.Now())
		if err != nil {
			return err
		}
		rep, err := s.metrics.Get(r.Context(), u, q)
		if err != nil {
			return err
		}
		return ok(w, rep)
	}))
}
