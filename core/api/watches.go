package api

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/watch"
	"github.com/yangguangdijia/warden/internal/httpx"
)

func (s *Server) watchRoutes(mux *http.ServeMux, api *http.ServeMux) {
	api.Handle("GET /api/watches", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		list, err := s.watch.List(r.Context(), u)
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"watches": list})
	}))
	api.Handle("POST /api/watches", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var in watch.RuleInput
		if err := httpx.Decode(r, 1<<16, &in); err != nil {
			return err
		}
		rule, token, err := s.watch.Create(r.Context(), u, in)
		if err != nil {
			return err
		}
		httpx.JSON(w, http.StatusCreated, map[string]any{"watch": rule, "token": token, "hookPath": "/hooks/" + rule.ID,
			"alertmanager": map[string]any{"receiver": "warden", "webhookConfigs": []map[string]any{{"url": "/hooks/" + rule.ID,
				"httpHeaders": map[string]string{"X-Warden-Token": "<创建时返回的令牌>"}}}}})
		return nil
	}))
	api.Handle("GET /api/watches/{id}", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		rule, err := s.watch.Get(r.Context(), u, r.PathValue("id"))
		if err != nil {
			return err
		}
		signals, err := s.watch.Signals(r.Context(), u, rule.ID, limit(r, 50))
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"watch": rule, "signals": signals})
	}))
	api.Handle("POST /api/watches/{id}", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var in watch.RuleInput
		if err := httpx.Decode(r, 1<<16, &in); err != nil {
			return err
		}
		rule, err := s.watch.Update(r.Context(), u, r.PathValue("id"), in)
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"watch": rule})
	}))
	api.Handle("POST /api/watches/{id}/rotate", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		token, err := s.watch.Rotate(r.Context(), u, r.PathValue("id"))
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"token": token})
	}))
	api.Handle("GET /api/watches/{id}/signals", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		list, err := s.watch.Signals(r.Context(), u, r.PathValue("id"), limit(r, 100))
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"signals": list})
	}))
	api.Handle("GET /api/digest", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
		d, err := s.watch.Digest(r.Context(), u, hours)
		if err != nil {
			return err
		}
		return ok(w, d)
	}))
	// The hook is unauthenticated by session but authenticated by its own token, so it is
	// registered on the outer mux, outside requireUser.
	mux.HandleFunc("POST /hooks/{id}", func(w http.ResponseWriter, r *http.Request) {
		body, err := httpx.ReadBody(w, r, watch.MaxBody)
		if err != nil {
			httpx.Fail(w, err)
			return
		}
		tok := r.Header.Get("X-Warden-Token")
		if tok == "" {
			tok, _ = strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
				tok = ""
			}
		}
		res, err := s.watch.Hook(r.Context(), r.PathValue("id"), body, tok, r.RemoteAddr)
		if err != nil {
			httpx.Fail(w, err)
			return
		}
		httpx.JSON(w, http.StatusOK, res)
	})
}
