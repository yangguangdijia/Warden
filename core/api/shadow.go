package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/db"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/redact"
)

func (s *Server) shadowRoutes(m *http.ServeMux) {
	m.Handle("GET /api/bots/{id}/shadow", h(s.inspectShadow))
	m.Handle("POST /api/bots/{id}/shadow/observations", h(s.observeShadow))
	m.Handle("POST /api/bots/{id}/shadow/promote", h(s.promoteShadow))
}

type shadowPeriod struct {
	ID           string     `json:"id"`
	Version      int        `json:"version"`
	StartedAt    time.Time  `json:"startedAt"`
	EndsAt       time.Time  `json:"endsAt"`
	Expired      bool       `json:"expired"`
	PromotedAt   *time.Time `json:"promotedAt,omitempty"`
	Proposals    int        `json:"proposals"`
	Observations int        `json:"observations"`
	Matches      int        `json:"matches"`
	Score        *float64   `json:"score"`
	Gate         string     `json:"gate"`
}

// Fetch gate inputs in one snapshot. Expiry is computed by the DB clock and is
// informational only. A low-scoring window remains open for further evidence.
func shadowStatus(ctx context.Context, q db.Querier, bot string) (*shadowPeriod, error) {
	var p shadowPeriod
	var status string
	err := q.QueryRow(ctx, `SELECT p.id,p.version,p.started_at,p.ends_at,p.ends_at<=now(),p.promoted_at,b.status,
 count(c.id),count(o.tool_call_id),count(*) FILTER (WHERE o.matched)
 FROM shadow_periods p JOIN bots b ON b.id=p.bot_id AND b.current_version=p.version
 LEFT JOIN tool_calls c ON c.shadow_period_id=p.id LEFT JOIN shadow_observations o ON o.tool_call_id=c.id
 WHERE p.bot_id=$1 AND p.superseded_at IS NULL GROUP BY p.id,b.status`, bot).Scan(&p.ID, &p.Version, &p.StartedAt, &p.EndsAt, &p.Expired, &p.PromotedAt, &status, &p.Proposals, &p.Observations, &p.Matches)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if p.Observations > 0 {
		score := float64(p.Matches) / float64(p.Observations)
		p.Score = &score
	}
	switch {
	case p.PromotedAt != nil:
		p.Gate = "promoted"
	case status != "running":
		p.Gate = "not_running"
	case !p.Expired:
		p.Gate = "waiting_for_expiry"
	case p.Observations == 0:
		p.Gate = "needs_observations"
	case p.Proposals != p.Observations:
		p.Gate = "unreviewed_proposals"
	case 5*p.Matches < 4*p.Observations:
		p.Gate = "score_below_threshold"
	default:
		p.Gate = "eligible"
	}
	return &p, nil
}

func (s *Server) inspectShadow(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	ctx := r.Context()
	b, err := s.bots.Get(ctx, r.PathValue("id"))
	if err != nil {
		return err
	}
	if err = s.canSeeBot(ctx, u, b.ID); err != nil {
		return err
	}
	p, err := shadowStatus(ctx, s.pool, b.ID)
	if err != nil {
		return err
	}
	var calls = []map[string]any{}
	offset, err := strconv.Atoi(r.URL.Query().Get("offset"))
	if err != nil || offset < 0 {
		offset = 0
	}
	if p != nil && offset < p.Proposals {
		reviewer := (u.Has("admin") || u.Has("security")) && u.ID != b.OwnerID && p.PromotedAt == nil
		// Unreviewed first so there is always a reachable next item, even for a busy Bot.
		calls, err = s.rows(ctx, `SELECT c.id AS "toolCallId",c.task_id AS "taskId",c.tool,c.args,c.result->'plan' AS plan,c.created_at AS "proposedAt",
   u.username AS observer,o.actual_tool AS "actualTool",o.actual_args AS "actualArgs",o.evidence,o.matched,o.observed_at AS "observedAt",
   ($4::bool AND o.tool_call_id IS NULL AND v.created_by IS DISTINCT FROM $5::uuid AND t.requested_by<>$5::uuid) AS "canObserve"
   FROM tool_calls c JOIN tasks t ON t.id=c.task_id JOIN bot_versions v ON v.bot_id=t.bot_id AND v.version=t.bot_version
   LEFT JOIN shadow_observations o ON o.tool_call_id=c.id LEFT JOIN users u ON u.id=o.observer_id WHERE c.shadow_period_id=$1
   ORDER BY (o.tool_call_id IS NOT NULL),c.created_at DESC,c.id LIMIT $2 OFFSET $3`, p.ID, limit(r, 100), offset, reviewer, u.ID)
		if err != nil {
			return err
		}
	}
	return ok(w, map[string]any{"period": p, "proposals": calls, "requiredScore": 0.8})
}

// Lock in activation order and bind the client's expected period, not just the
// version number (rollback may reactivate the same version under a new period).
func lockShadow(ctx context.Context, tx pgx.Tx, ref, expected string) (bot, owner string, err error) {
	err = tx.QueryRow(ctx, `SELECT id,owner_id FROM bots WHERE id::text=$1 OR name=$1 FOR UPDATE`, ref).Scan(&bot, &owner)
	if errors.Is(err, pgx.ErrNoRows) {
		err = httpx.Errf(404, "bot_not_found", "Bot 不存在")
	}
	if err != nil {
		return
	}
	var id string
	err = tx.QueryRow(ctx, `SELECT id FROM shadow_periods WHERE bot_id=$1 AND id::text=$2 AND superseded_at IS NULL AND promoted_at IS NULL FOR UPDATE`, bot, expected).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		err = httpx.Errf(409, "shadow_changed", "影子期已变更或已放行，请刷新")
	}
	return
}

type shadowComparison struct {
	PeriodID   string         `json:"periodId"`
	ToolCallID string         `json:"toolCallId"`
	ActualTool string         `json:"actualTool"`
	ActualArgs map[string]any `json:"actualArgs"`
	Evidence   string         `json:"evidence"`
}

func (s *Server) observeShadow(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	if !u.Has("security") && !u.Has("admin") {
		return httpx.Errf(403, "forbidden", "只有独立安全人员或管理员可记录人工处置")
	}
	var req shadowComparison
	if err := httpx.Decode(r, 16384, &req); err != nil {
		return err
	}
	req.ActualTool = strings.TrimSpace(req.ActualTool)
	req.Evidence = strings.TrimSpace(req.Evidence)
	if req.PeriodID == "" || req.ToolCallID == "" || req.ActualTool == "" || len(req.ActualTool) > 128 || req.ActualArgs == nil || req.Evidence == "" || len([]rune(req.Evidence)) > 2000 {
		return httpx.Errf(400, "invalid_observation", "需要影子期、提案、实际工具、参数和处置依据（未操作时使用 none 和 {}）")
	}
	if _, hit := redact.JSON(req.ActualArgs); hit {
		return httpx.Errf(400, "sensitive_args", "实际处置参数不能包含凭据")
	}
	req.Evidence, _ = redact.String(req.Evidence)
	ctx := r.Context()
	var matched bool
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		bot, owner, err := lockShadow(ctx, tx, r.PathValue("id"), req.PeriodID)
		if err != nil {
			return err
		}
		var requester, author, proposedTool string
		var proposedArgs map[string]any
		err = tx.QueryRow(ctx, `SELECT t.requested_by,coalesce(v.created_by::text,''),c.tool,c.args,(c.tool=$4 AND c.args=$5::jsonb)
   FROM tool_calls c JOIN tasks t ON t.id=c.task_id JOIN bot_versions v ON v.bot_id=t.bot_id AND v.version=t.bot_version
   JOIN shadow_periods p ON p.id=c.shadow_period_id AND p.bot_id=v.bot_id AND p.version=v.version
   WHERE c.bot_id=$1 AND c.shadow_period_id=$2 AND c.id::text=$3 AND c.decision='propose' AND c.status='proposed' AND c.dry_run`, bot, req.PeriodID, req.ToolCallID, req.ActualTool, req.ActualArgs).Scan(&requester, &author, &proposedTool, &proposedArgs, &matched)
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.Errf(404, "proposal_not_found", "未找到该影子期的提案")
		}
		if err != nil {
			return err
		}
		if u.ID == owner || u.ID == author || u.ID == requester {
			return httpx.Errf(403, "observer_not_independent", "负责人、版本作者和任务发起人不能为本提案评分")
		}
		tag, err := tx.Exec(ctx, `INSERT INTO shadow_observations(tool_call_id,observer_id,actual_tool,actual_args,evidence,matched) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`, req.ToolCallID, u.ID, req.ActualTool, req.ActualArgs, req.Evidence, matched)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return httpx.Errf(409, "already_observed", "此提案已有独立观察记录")
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "user:" + u.Username, Action: "shadow.observe", Target: "bot:" + bot, Detail: map[string]any{"period": req.PeriodID, "toolCall": req.ToolCallID, "proposedTool": proposedTool, "proposedArgs": proposedArgs, "actualTool": req.ActualTool, "actualArgs": req.ActualArgs, "evidence": req.Evidence, "matched": matched, "rubric": "tool_and_args_exact_v1"}})
	})
	if err != nil {
		return err
	}
	httpx.JSON(w, 201, map[string]any{"matched": matched})
	return nil
}

func (s *Server) promoteShadow(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	if !u.Has("admin") {
		return httpx.Errf(403, "forbidden", "只有管理员能放行影子版本")
	}
	var req struct {
		PeriodID string `json:"periodId"`
	}
	if err := httpx.Decode(r, 1024, &req); err != nil {
		return err
	}
	ctx := r.Context()
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		bot, _, err := lockShadow(ctx, tx, r.PathValue("id"), req.PeriodID)
		if err != nil {
			return err
		}
		p, err := shadowStatus(ctx, tx, bot)
		if err != nil {
			return err
		}
		if p == nil || p.ID != req.PeriodID {
			return httpx.Errf(409, "shadow_changed", "当前版本已变更")
		}
		if p.Gate != "eligible" {
			return httpx.Errf(409, "shadow_gate", "不能放行影子期：%s", p.Gate)
		}
		if _, err = tx.Exec(ctx, `UPDATE shadow_periods SET promoted_at=now(),promoted_by=$2 WHERE id=$1`, p.ID, u.ID); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "user:" + u.Username, Action: "shadow.promote", Target: "bot:" + bot, Detail: map[string]any{"period": p.ID, "version": p.Version, "observations": p.Observations, "matches": p.Matches, "score": p.Score, "requiredScore": 0.8, "trustChanged": false}})
	})
	return okOr(w, err)
}
