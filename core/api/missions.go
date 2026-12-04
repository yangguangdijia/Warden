// core/api/missions.go
package api

import (
	"context"
	"net/http"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/missions"
	"github.com/yangguangdijia/warden/internal/httpx"
)

func (s *Server) missionRoutes(api *http.ServeMux) {
	api.Handle("POST /api/missions", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var req missions.Request
		if err := httpx.Decode(r, 1<<16, &req); err != nil {
			return err
		}
		m, err := s.missions.Create(r.Context(), u, req, "web")
		if err != nil {
			return err
		}
		httpx.JSON(w, http.StatusCreated, map[string]any{"mission": m})
		return nil
	}))
	api.Handle("POST /api/missions/match", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var req struct {
			Input string `json:"input"`
		}
		if err := httpx.Decode(r, 1<<16, &req); err != nil {
			return err
		}
		list, err := s.missions.Match(r.Context(), u, req.Input)
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"candidates": list})
	}))
	api.Handle("GET /api/missions", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		list, err := s.rows(r.Context(), `SELECT m.id, m.title, m.status, m.source, m.created_at, m.finished_at, u.username AS requester,
			(SELECT count(*) FROM tasks t WHERE t.mission_id=m.id) AS tasks,
			(SELECT count(*) FROM tasks t WHERE t.mission_id=m.id AND t.status='completed') AS completed
			FROM missions m JOIN users u ON u.id=m.requested_by
			WHERE m.requested_by=$1::uuid OR $3 OR EXISTS (SELECT 1 FROM tasks t JOIN bots b ON b.id=t.bot_id WHERE t.mission_id=m.id AND `+visibleBot+`)
			ORDER BY m.created_at DESC LIMIT $4`, append(vis(u), limit(r, 100))...)
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"missions": list})
	}))
	api.Handle("GET /api/missions/{id}", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		d, err := s.missionDetail(r.Context(), u, r.PathValue("id"))
		if err != nil {
			return err
		}
		return ok(w, d)
	}))
	api.Handle("POST /api/missions/{id}/stop", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		ctx := r.Context()
		if visible, err := s.missions.Visible(ctx, u, r.PathValue("id")); err != nil || !visible {
			return httpx.Errf(http.StatusNotFound, "mission_not_found", "任务网络不存在")
		}
		stopped, err := s.missions.Stop(ctx, u, r.PathValue("id"))
		if err != nil {
			return err
		}
		for _, id := range stopped {
			_ = s.gw.Do(ctx, "POST", "/v1/tasks/"+id+"/finish", map[string]any{"reason": "stopped"}, nil)
		}
		return ok(w, map[string]any{"status": "stopped", "stoppedTasks": len(stopped)})
	}))
}

// missionDetail is shared by the HTTP API and MCP; invisible missions look absent.
func (s *Server) missionDetail(ctx context.Context, u *bots.User, id string) (map[string]any, error) {
	if visible, err := s.missions.Visible(ctx, u, id); err != nil || !visible {
		return nil, httpx.Errf(http.StatusNotFound, "mission_not_found", "任务网络不存在")
	}
	m, err := s.row(ctx, `SELECT m.id, m.title, m.input, m.status, m.source, m.summary, m.created_at, m.updated_at, m.finished_at, u.username AS requester
		FROM missions m JOIN users u ON u.id=m.requested_by WHERE m.id::text=$1`, id)
	if err != nil {
		return nil, err
	}
	list, err := s.rows(ctx, `SELECT t.id, t.title, t.status, t.error, t.depth, t.trust_cap, t.depends_on::text[] AS depends_on,
		t.delegated_by, t.source, t.confidence, t.result->>'conclusion' AS conclusion, t.created_at, t.finished_at, b.name AS bot, b.display_name AS bot_display
		FROM tasks t JOIN bots b ON b.id=t.bot_id WHERE t.mission_id::text=$1 ORDER BY t.created_at, t.id`, id)
	if err != nil {
		return nil, err
	}
	return map[string]any{"mission": m, "tasks": list}, nil
}
