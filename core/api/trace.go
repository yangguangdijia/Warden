package api

import (
	"net/http"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/internal/httpx"
)

func (s *Server) traceTimeline(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	if !u.Has("admin") && !u.Has("security") && !u.Has("auditor") {
		return httpx.Errf(http.StatusForbidden, "forbidden", "需要管理员、安全或审计角色")
	}
	traceID := r.URL.Query().Get("trace_id")
	if traceID == "" {
		return httpx.Errf(http.StatusBadRequest, "invalid_trace_id", "trace_id 不能为空")
	}
	entries, err := s.rows(r.Context(),
		`SELECT at, source, seq, record FROM (
            SELECT at, 'audit'::text AS source, seq,
                jsonb_build_object('actor',actor,'action',action,'target',target,'detail',detail,'prev_hash',prev_hash,'hash',hash) AS record
                FROM audit_log WHERE detail->>'trace_id'=$1
            UNION ALL
            SELECT at, 'task_event'::text AS source, seq,
                jsonb_build_object('task_id',task_id,'kind',kind,'step_idx',step_idx,'data',data) AS record
                FROM task_events WHERE data->>'trace_id'=$1
        ) timeline ORDER BY at, source, seq LIMIT $2`, traceID, limit(r, 200))
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"trace_id": traceID, "entries": entries})
}
