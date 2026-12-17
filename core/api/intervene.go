package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/harness"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/redact"
)

// Human interventions beyond pause/resume/stop (POST /api/tasks/{id}/intervene):
//
//	supplement   needs_human → add guidance to the task notes, re-arm the failed step, continue
//	retry_step   needs_human → re-run one failed step, only within the grant's step-retry budget
//	skip_step    needs_human/paused → skip a read-only step (mutating steps are never skippable)
//	cancel_call  running → cancel an in-flight read-only tool call; a mutating call that was
//	             already sent cannot be recalled and is marked for human verification instead
//
// Every intervention re-uses the task's own ExecutionGrant: nothing here widens authorization,
// and the gateway still authorizes each call. All of them are audited.

type interveneRequest struct {
	Action   string `json:"action"`
	Text     string `json:"text"`
	Step     *int   `json:"step"`
	ToolCall string `json:"toolCall"`
}

const maxGuidanceRunes = 4000

type taskForIntervention struct {
	ID, Status, Control, Owner, Requester, Team, GrantID string
}

func (s *Server) loadForIntervention(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, id string, lock bool) (*taskForIntervention, error) {
	t := &taskForIntervention{}
	sql := `SELECT t.id::text, t.status, t.control, b.owner_id::text, t.requested_by::text, b.team, coalesce(t.grant_id::text,'') FROM tasks t JOIN bots b ON b.id=t.bot_id WHERE t.id::text=$1`
	if lock {
		sql += ` FOR UPDATE OF t`
	}
	if err := q.QueryRow(ctx, sql, id).Scan(&t.ID, &t.Status, &t.Control, &t.Owner, &t.Requester, &t.Team, &t.GrantID); err != nil {
		return nil, httpx.Errf(http.StatusNotFound, "task_not_found", "任务不存在")
	}
	return t, nil
}

// canIntervene: the requester, the Bot owner, an admin, or the lead of the Bot's team.
func canIntervene(u *bots.User, t *taskForIntervention) bool {
	return u.ID == t.Requester || u.ID == t.Owner || u.Has("admin") || u.LeadOf(t.Team)
}

// interventionsFor lists what the user may do now; used by the task detail.
func interventionsFor(status string, allowed bool) []string {
	if !allowed {
		return []string{}
	}
	switch status {
	case "needs_human":
		return []string{"supplement", "retry_step", "skip_step"}
	case "paused":
		return []string{"skip_step"}
	case "running":
		return []string{"cancel_call"}
	}
	return []string{}
}

func (s *Server) interveneTask(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	var req interveneRequest
	if err := httpx.Decode(r, 1<<14, &req); err != nil {
		return err
	}
	ctx, id := r.Context(), r.PathValue("id")
	if err := s.canSeeTask(ctx, u, id); err != nil {
		return err
	}
	t, err := s.loadForIntervention(ctx, s.pool, id, false)
	if err != nil {
		return err
	}
	if !canIntervene(u, t) {
		return httpx.Errf(http.StatusForbidden, "forbidden", "只有发起人、Bot 负责人、团队负责人或管理员能介入任务")
	}
	switch req.Action {
	case "supplement":
		return s.supplement(w, r, u, id, req)
	case "retry_step":
		return s.retryStep(w, r, u, id, req)
	case "skip_step":
		return s.skipStep(w, r, u, id, req)
	case "cancel_call":
		return s.cancelCall(w, r, u, t, req)
	}
	return httpx.Errf(http.StatusBadRequest, "bad_action", "不支持的介入操作")
}

var errChanged = httpx.Errf(http.StatusConflict, "task_action_unavailable", "任务状态已变化，不能执行此操作，请刷新后重试")

// grantOpen refuses to continue a task whose grant is gone: a consumed, revoked or expired grant
// means the plan has to be submitted and approved again.
func grantOpen(ctx context.Context, tx pgx.Tx, grantID string) (*grants.ExecutionGrant, error) {
	if grantID == "" {
		return nil, httpx.Errf(http.StatusConflict, "grant_closed", "任务没有有效的执行授权，不能继续，请重新提交方案")
	}
	g, err := (&grants.PGStore{}).Get(ctx, tx, grantID)
	if err != nil {
		return nil, httpx.Errf(http.StatusConflict, "grant_closed", "任务的执行授权不可用，不能继续，请重新提交方案")
	}
	if g.Status.IsTerminal() || !g.ExpiresAt.After(time.Now()) || g.ExecutionsUsed >= g.MaxExecutions {
		return nil, httpx.Errf(http.StatusConflict, "grant_closed", "任务的执行授权已用完或已失效，不能继续，请重新提交方案")
	}
	return g, nil
}

// retryBudget checks every mutating tool of a step against the grant's step-retry semantics
// (grants.NextStepAttempt): a tool whose last attempt is unknown or whose retries are used up
// blocks the retry. A tool that already succeeded stays closed for good and is reported too.
func retryBudget(ctx context.Context, tx pgx.Tx, g *grants.ExecutionGrant, tools []string) error {
	for _, tool := range tools {
		if grants.IsReadOnlyStepName(tool) {
			continue
		}
		rows, err := tx.Query(ctx, `SELECT attempt, result FROM execution_grant_uses WHERE grant_id=$1 AND tool=$2 AND step_kind='mutate'`, g.ID, tool)
		if err != nil {
			return err
		}
		var prior []grants.StepAttempt
		for rows.Next() {
			var a grants.StepAttempt
			var res string
			if err := rows.Scan(&a.Attempt, &res); err != nil {
				rows.Close()
				return err
			}
			a.Result = grants.StepResult(res)
			prior = append(prior, a)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if _, code, reason := grants.NextStepAttempt(tool, prior, g.MaxStepRetries); code != "" {
			return httpx.Errf(http.StatusConflict, code, "%s", reason)
		}
	}
	return nil
}

type stepRow struct {
	Idx        int
	Title      string
	Status     string
	Tools      []string
	Transcript []map[string]any
}

func stepsForUpdate(ctx context.Context, tx pgx.Tx, id string) ([]stepRow, error) {
	rows, err := tx.Query(ctx, `SELECT idx, title, status, tools, transcript FROM task_steps WHERE task_id::text=$1 ORDER BY idx FOR UPDATE`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []stepRow
	for rows.Next() {
		var st stepRow
		var tr []byte
		if err := rows.Scan(&st.Idx, &st.Title, &st.Status, &st.Tools, &tr); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(tr, &st.Transcript)
		out = append(out, st)
	}
	return out, rows.Err()
}

// rearm resets a failed step so the harness runs it again from a fresh attempt budget. Calls that
// were queued but never sent are dropped: the model re-plans them with the new context.
func rearm(ctx context.Context, tx pgx.Tx, taskID string, st stepRow, note map[string]any) error {
	tr := make([]map[string]any, 0, len(st.Transcript)+1)
	for _, e := range st.Transcript {
		switch e["kind"] {
		case "queued", "retry", "pending":
			e["kind"] = "resolved"
		}
		tr = append(tr, e)
	}
	tr = append(tr, note)
	_, err := tx.Exec(ctx, `UPDATE task_steps SET status='pending', attempts=0, verified=false, finished_at=NULL, transcript=$3 WHERE task_id::text=$1 AND idx=$2`, taskID, st.Idx, tr)
	return err
}

// continueTask hands a needs_human task back to the harness under its existing grant.
func continueTask(ctx context.Context, tx pgx.Tx, id string) error {
	tag, err := tx.Exec(ctx, `UPDATE tasks SET status='running', control='', error='', finished_at=NULL, lease_owner='', lease_until=NULL, updated_at=now() WHERE id::text=$1 AND status='needs_human'`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errChanged
	}
	_, err = tx.Exec(ctx, `INSERT INTO task_events(task_id,kind,data) VALUES ($1,'status',$2)`, id, map[string]any{"status": "running", "error": ""})
	return err
}

func humanNote(u *bots.User, text string) map[string]any {
	return map[string]any{"kind": "human", "by": u.Username, "text": text}
}

func (s *Server) supplement(w http.ResponseWriter, r *http.Request, u *bots.User, id string, req interveneRequest) error {
	text := strings.TrimSpace(req.Text)
	if text == "" {
		return httpx.Errf(http.StatusBadRequest, "text_required", "请填写补充说明")
	}
	if utf8.RuneCountInString(text) > maxGuidanceRunes {
		return httpx.Errf(http.StatusBadRequest, "text_too_long", "补充说明不能超过 %d 字", maxGuidanceRunes)
	}
	// Credentials must never reach the model: mask anything that looks like one.
	text, masked := redact.String(text)
	ctx := r.Context()
	var rearmed []int
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		t, err := s.loadForIntervention(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if t.Status != "needs_human" {
			return httpx.Errf(http.StatusConflict, "task_action_unavailable", "只有「需人工」的任务可以补充信息后继续")
		}
		g, err := grantOpen(ctx, tx, t.GrantID)
		if err != nil {
			return err
		}
		steps, err := stepsForUpdate(ctx, tx, id)
		if err != nil {
			return err
		}
		for _, st := range steps {
			if st.Status != "failed" {
				continue
			}
			if err := retryBudget(ctx, tx, g, st.Tools); err != nil {
				return err
			}
			if err := rearm(ctx, tx, id, st, humanNote(u, "补充信息后继续："+clipRunes(text, 300))); err != nil {
				return err
			}
			rearmed = append(rearmed, st.Idx)
		}
		guidance := []harness.Guidance{{Text: text, By: u.Username, At: time.Now().UTC().Format(time.RFC3339)}}
		if _, err := tx.Exec(ctx, `UPDATE tasks SET notes=jsonb_set(coalesce(notes,'{}'::jsonb), '{guidance}', coalesce(notes->'guidance','[]'::jsonb) || $2::jsonb) WHERE id::text=$1`, id, guidance); err != nil {
			return err
		}
		if err := continueTask(ctx, tx, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO task_events(task_id,kind,data) VALUES ($1,'intervention',$2)`, id, map[string]any{"action": "supplement", "by": u.Username, "steps": rearmed, "text": clipRunes(text, 500)}); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "user:" + u.Username, Action: "task.supplement", Target: "task:" + id,
			Detail: map[string]any{"text": text, "masked": masked, "rearmedSteps": rearmed, "grant": g.ID}})
	})
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"ok": true, "rearmedSteps": rearmed})
}

func (s *Server) retryStep(w http.ResponseWriter, r *http.Request, u *bots.User, id string, req interveneRequest) error {
	if req.Step == nil {
		return httpx.Errf(http.StatusBadRequest, "step_required", "请指定要重试的步骤")
	}
	ctx := r.Context()
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		t, err := s.loadForIntervention(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if t.Status != "needs_human" {
			return httpx.Errf(http.StatusConflict, "task_action_unavailable", "只有「需人工」的任务可以重试步骤")
		}
		g, err := grantOpen(ctx, tx, t.GrantID)
		if err != nil {
			return err
		}
		steps, err := stepsForUpdate(ctx, tx, id)
		if err != nil {
			return err
		}
		idx := slices.IndexFunc(steps, func(st stepRow) bool { return st.Idx == *req.Step })
		if idx < 0 {
			return httpx.Errf(http.StatusNotFound, "step_not_found", "步骤不存在")
		}
		st := steps[idx]
		if st.Status != "failed" {
			return httpx.Errf(http.StatusConflict, "step_not_failed", "只有失败的步骤可以重试")
		}
		if err := retryBudget(ctx, tx, g, st.Tools); err != nil {
			return err
		}
		if err := rearm(ctx, tx, id, st, humanNote(u, "人工要求重试本步骤")); err != nil {
			return err
		}
		if err := continueTask(ctx, tx, id); err != nil {
			return err
		}
		step := st.Idx
		if _, err := tx.Exec(ctx, `INSERT INTO task_events(task_id,kind,step_idx,data) VALUES ($1,'intervention',$2,$3)`, id, step, map[string]any{"action": "retry_step", "by": u.Username, "title": st.Title}); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "user:" + u.Username, Action: "task.step_retry", Target: "task:" + id,
			Detail: map[string]any{"step": step, "title": st.Title, "grant": g.ID, "maxStepRetries": g.MaxStepRetries}})
	})
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"ok": true})
}

func (s *Server) skipStep(w http.ResponseWriter, r *http.Request, u *bots.User, id string, req interveneRequest) error {
	if req.Step == nil {
		return httpx.Errf(http.StatusBadRequest, "step_required", "请指定要跳过的步骤")
	}
	ctx := r.Context()
	resumed := false
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		t, err := s.loadForIntervention(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if t.Status != "needs_human" && t.Status != "paused" {
			return httpx.Errf(http.StatusConflict, "task_action_unavailable", "只有「需人工」或已暂停的任务可以跳过步骤")
		}
		steps, err := stepsForUpdate(ctx, tx, id)
		if err != nil {
			return err
		}
		idx := slices.IndexFunc(steps, func(st stepRow) bool { return st.Idx == *req.Step })
		if idx < 0 {
			return httpx.Errf(http.StatusNotFound, "step_not_found", "步骤不存在")
		}
		st := steps[idx]
		if st.Status != "failed" && st.Status != "pending" {
			return httpx.Errf(http.StatusConflict, "step_not_skippable", "只有失败或未开始的步骤可以跳过")
		}
		if !readOnlyStep(st.Tools) {
			return httpx.Errf(http.StatusConflict, "mutating_step_not_skippable", "该步骤包含变更操作，不能跳过；如不再需要，请终止任务")
		}
		grantID := ""
		if t.Status == "needs_human" {
			g, err := grantOpen(ctx, tx, t.GrantID)
			if err != nil {
				return err
			}
			grantID = g.ID
		}
		tr := append(st.Transcript, humanNote(u, "人工跳过本步骤（只读）"))
		if _, err := tx.Exec(ctx, `UPDATE task_steps SET status='skipped', finished_at=now(), transcript=$3 WHERE task_id::text=$1 AND idx=$2`, id, st.Idx, tr); err != nil {
			return err
		}
		step := st.Idx
		if _, err := tx.Exec(ctx, `INSERT INTO task_events(task_id,kind,step_idx,data) VALUES ($1,'step.skipped',$2,$3)`, id, step, map[string]any{"by": u.Username, "manual": true}); err != nil {
			return err
		}
		if t.Status == "needs_human" {
			if err := continueTask(ctx, tx, id); err != nil {
				return err
			}
			resumed = true
		}
		if _, err := tx.Exec(ctx, `INSERT INTO task_events(task_id,kind,step_idx,data) VALUES ($1,'intervention',$2,$3)`, id, step, map[string]any{"action": "skip_step", "by": u.Username, "title": st.Title}); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "user:" + u.Username, Action: "task.step_skip", Target: "task:" + id,
			Detail: map[string]any{"step": step, "title": st.Title, "tools": st.Tools, "grant": grantID}})
	})
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"ok": true, "resumed": resumed})
}

// readOnlyStep is fail-closed: an empty tool list or any tool not known to be read-only makes the
// step a mutating one.
func readOnlyStep(tools []string) bool {
	if len(tools) == 0 {
		return false
	}
	for _, t := range tools {
		if !grants.IsReadOnlyStepName(t) {
			return false
		}
	}
	return true
}

func (s *Server) cancelCall(w http.ResponseWriter, r *http.Request, u *bots.User, t *taskForIntervention, req interveneRequest) error {
	ctx := r.Context()
	if t.Status != "running" {
		return httpx.Errf(http.StatusConflict, "task_action_unavailable", "只有执行中的任务可以取消工具调用")
	}
	if !grants.IsUUID(req.ToolCall) {
		return httpx.Errf(http.StatusBadRequest, "toolcall_required", "请指定要取消的工具调用")
	}
	// The call must have started under this task.
	var tool, risk string
	if err := s.pool.QueryRow(ctx, `SELECT coalesce(data->>'tool',''), coalesce(data->>'risk','') FROM task_events WHERE task_id::text=$1 AND kind='tool.start' AND data->>'toolCall'=$2 ORDER BY seq DESC LIMIT 1`, t.ID, req.ToolCall).Scan(&tool, &risk); err != nil {
		return httpx.Errf(http.StatusNotFound, "call_not_running", "该工具调用已结束或不存在")
	}
	if s.gw == nil {
		return httpx.Errf(http.StatusServiceUnavailable, "gateway_unavailable", "工具网关不可用")
	}
	var res struct {
		Cancelled bool   `json:"cancelled"`
		Tool      string `json:"tool"`
		Risk      string `json:"risk"`
		Mutating  bool   `json:"mutating"`
	}
	if err := s.gw.Do(ctx, "POST", "/v1/tasks/"+t.ID+"/calls/"+req.ToolCall+"/cancel", nil, &res); err != nil {
		var he *httpx.Error
		if errors.As(err, &he) && he.Status == http.StatusNotFound {
			return httpx.Errf(http.StatusNotFound, "call_not_running", "该工具调用已结束或不存在")
		}
		return err
	}
	if res.Tool != "" {
		tool, risk = res.Tool, res.Risk
	}
	kind, action := "tool.cancel", "task.call_cancel"
	if res.Mutating {
		kind, action = "tool.review", "task.call_review_required"
	}
	data := map[string]any{"toolCall": req.ToolCall, "tool": tool, "risk": risk, "by": u.Username}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO task_events(task_id,kind,data) VALUES ($1,$2,$3)`, t.ID, kind, data); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "user:" + u.Username, Action: action, Target: "task:" + t.ID, Detail: data})
	})
	if err != nil {
		return err
	}
	if res.Mutating {
		return ok(w, map[string]any{"ok": true, "cancelled": false, "needsReview": true,
			"message": "变更调用已发出，不能取消；已标记为需人工核对"})
	}
	return ok(w, map[string]any{"ok": true, "cancelled": true})
}

func clipRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
