package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/plans"
	"github.com/yangguangdijia/warden/core/plans/execplan"
	"github.com/yangguangdijia/warden/core/policy"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/ids"
	"github.com/yangguangdijia/warden/internal/redact"
)

// PlanInvokeRequest is a planning-phase call: a read-only tool run (Preview=false) or the
// dry-run of a mutating tool (Preview=true). It never executes a change.
type PlanInvokeRequest struct {
	RunID   string         `json:"runId"`
	Tool    string         `json:"tool"`
	Args    map[string]any `json:"args"`
	Preview bool           `json:"preview,omitempty"`
}

// planningRun is the short-lived read-only planning authorization (plan_planning_runs).
type planningRun struct {
	ID, BotID, BotName, Team, Status, Image string
	BotVersion                              int
	Live                                    bool
	ReadTools, PreviewTools                 []string
	Scope                                   charter.Scope
	Charter                                 *charter.Charter
	Owner, Requester                        subject
}

func (g *Gateway) loadPlanningRun(ctx context.Context, id string) (*planningRun, error) {
	if g.planningRunFn != nil {
		return g.planningRunFn(ctx, id)
	}
	if !grants.IsUUID(id) || g.pool == nil {
		return nil, httpx.Errf(http.StatusNotFound, "planning_not_found", "规划授权不存在")
	}
	r := &planningRun{ID: id}
	var yaml string
	var scope, ownerScopes, reqScopes []byte
	err := g.pool.QueryRow(ctx, `SELECT r.status, r.status='running' AND r.expires_at>clock_timestamp(), r.bot_id::text, r.bot_version, b.name, b.team,
		r.read_tools, r.preview_tools, r.target_scope, c.yaml, o.id::text, o.username, o.scopes, u.id::text, u.username, u.scopes, coalesce(ro.spec->'sandbox'->>'image','')
		FROM plan_planning_runs r JOIN plan_revisions rev ON rev.plan_id=r.plan_id AND rev.revision=r.revision
		JOIN bots b ON b.id=r.bot_id JOIN bot_versions v ON v.bot_id=r.bot_id AND v.version=r.bot_version JOIN charters c ON c.id=v.charter_id
		JOIN users o ON o.id=b.owner_id JOIN users u ON u.id=rev.requested_by LEFT JOIN roles ro ON ro.name=b.role
		WHERE r.id=$1`, id).Scan(&r.Status, &r.Live, &r.BotID, &r.BotVersion, &r.BotName, &r.Team, &r.ReadTools, &r.PreviewTools, &scope, &yaml,
		&r.Owner.ID, &r.Owner.Name, &ownerScopes, &r.Requester.ID, &r.Requester.Name, &reqScopes, &r.Image)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpx.Errf(http.StatusNotFound, "planning_not_found", "规划授权不存在")
	}
	if err != nil {
		return nil, err
	}
	if r.Charter, err = charter.Parse(yaml); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(scope, &r.Scope)
	_ = json.Unmarshal(ownerScopes, &r.Owner.Scopes)
	_ = json.Unmarshal(reqScopes, &r.Requester.Scopes)
	return r, nil
}

// PlanInvoke serves a planning-phase call under the planning authorization: gate, E-Stop,
// read-only (or preview-only) tool in the authorized set, target inside the planning scope.
// Every call is recorded with its run and appended to the audit chain.
func (g *Gateway) PlanInvoke(ctx context.Context, req PlanInvokeRequest) (*InvokeResult, error) {
	start := time.Now()
	run, err := g.loadPlanningRun(ctx, req.RunID)
	if err != nil {
		return nil, err
	}
	if req.Args == nil {
		req.Args = map[string]any{}
	}
	res := &InvokeResult{ToolCallID: ids.UUID(), Risk: policy.RiskRead}
	kind := "read"
	if req.Preview {
		kind = "preview"
	}
	done := func(status string) (*InvokeResult, error) {
		res.Status, res.DurationMs = status, int(time.Since(start).Milliseconds())
		g.recordPlanningCall(ctx, run, req, kind, res)
		return res, nil
	}
	deny := func(code, reason string) (*InvokeResult, error) {
		res.Decision, res.Reasons, res.Error = policy.Deny, []string{code, reason}, reason
		return done("denied")
	}
	if !run.Live {
		return deny("planning_expired", "规划授权已结束或过期")
	}
	if !g.gate.Enabled() {
		return deny("execution_disabled", "执行授权门禁默认关闭（fail-closed）")
	}
	stop, err := g.estop(ctx, &taskCtx{ID: run.ID, BotID: run.BotID, Team: run.Team})
	if err != nil {
		return nil, err
	}
	if stop != "" {
		return deny("estop_active", "急停生效: "+stop)
	}
	tool := g.tools[req.Tool]
	if tool == nil {
		return deny("unknown_tool", "未知工具 "+req.Tool)
	}
	res.Risk = tool.Risk
	if !run.Charter.ToolAllowed(tool.Name) {
		return deny("charter_denied", "工具不在 Charter 允许范围")
	}
	if req.Preview {
		if tool.Risk == policy.RiskRead || !slices.Contains(run.PreviewTools, tool.Name) {
			return deny("planning_preview_denied", "该工具不在可预演的已审查变更工具中")
		}
	} else if tool.Risk != policy.RiskRead || !slices.Contains(run.ReadTools, tool.Name) {
		return deny("planning_read_only", "规划阶段只能调用已审查的只读工具，不能执行变更")
	}
	if err := g.schemas[tool.Name].Validate(normalize(req.Args)); err != nil {
		return deny("invalid_args", "参数校验失败: "+err.Error())
	}
	args := Args(req.Args)
	target := tool.Target(args)
	if err := grants.CheckTargetScope(run.Scope, target); err != nil {
		return deny("grant_scope_denied", err.Error())
	}
	t := &taskCtx{ID: run.ID, PlanningRun: run.ID, BotID: run.BotID, BotName: run.BotName, Team: run.Team, BotVersion: run.BotVersion,
		Charter: run.Charter, Owner: run.Owner, Requester: run.Requester, ScopeCap: &run.Scope, Image: run.Image, Status: "planning"}
	env := &Env{Ctx: ctx, g: g, task: t, tool: tool, readOnly: true}
	if req.Preview {
		if tool.Plan == nil {
			res.Error = "该工具不支持预演"
			return done("unsupported")
		}
		plan, err := tool.Plan(env, args)
		if err != nil || plan == nil {
			res.Error = "预演失败"
			if err != nil {
				res.Error += ": " + err.Error()
			}
			return done("error")
		}
		res.Plan, res.Decision = plan, "preview"
		return done("ok")
	}
	out, err := tool.Run(env, args, nil)
	if err != nil {
		res.Error = err.Error()
		return done("error")
	}
	res.Result, _ = redact.JSON(out)
	res.Decision = policy.Allow
	return done("ok")
}

func (g *Gateway) recordPlanningCall(ctx context.Context, run *planningRun, req PlanInvokeRequest, kind string, res *InvokeResult) {
	if g.planningRecordFn != nil {
		g.planningRecordFn(run, req, kind, res)
		return
	}
	if g.pool == nil {
		return
	}
	args, _ := redact.JSON(req.Args)
	argMap, _ := args.(map[string]any)
	result := any(res.Result)
	if res.Plan != nil {
		result = map[string]any{"plan": res.Plan}
	}
	if err := plans.RecordPlanningCall(ctx, g.pool, run.ID, run.BotName, req.Tool, kind, res.Status, argMap, result, res.Error,
		time.Duration(res.DurationMs)*time.Millisecond); err != nil {
		slog.Error("record planning call", "run", run.ID, "err", err)
	}
}

// boundPlan loads the execution plan the task's grant was issued against (nil = legacy grant).
func (g *Gateway) boundPlan(ctx context.Context, t *taskCtx) (*execplan.Plan, error) {
	if g.boundPlanFn != nil {
		return g.boundPlanFn(ctx, t)
	}
	if g.pool == nil {
		return nil, nil
	}
	return plans.BoundPlan(ctx, g.pool, t.GrantID)
}

// planDeviation records a mutating call that matches no step of the approved plan. The task
// event lets the harness hand the task to a human and the requester add a revision.
func (g *Gateway) planDeviation(ctx context.Context, t *taskCtx, req InvokeRequest, res *InvokeResult, reasons []string) {
	if g.deviationFn != nil {
		g.deviationFn(t, req, reasons)
		return
	}
	if g.pool == nil {
		return
	}
	args, _ := redact.JSON(req.Args)
	data := map[string]any{"tool": req.Tool, "args": args, "reasons": reasons, "toolCall": res.ToolCallID}
	if _, err := g.pool.Exec(ctx, `INSERT INTO task_events(task_id, kind, step_idx, data) VALUES ($1,'plan.deviation',$2,$3)`, t.ID, req.StepIdx, data); err != nil {
		slog.Error("record plan deviation", "task", t.ID, "err", err)
	}
	_ = audit.Record(ctx, g.pool, audit.Entry{Actor: "bot:" + t.BotName, OnBehalfOf: t.Requester.Name, Action: "tool.plan_deviation",
		Target: "task:" + t.ID, Detail: data})
}

// checkPlanBinding enforces that a mutating call matches a step of the bound execution plan.
func (g *Gateway) checkPlanBinding(ctx context.Context, t *taskCtx, tool *Tool, req InvokeRequest, target policy.Target, res *InvokeResult) (bool, error) {
	if tool.Risk == policy.RiskRead || req.ProposeOnly {
		// Read calls are free within the allowlist; an explicit proposal never executes.
		return true, nil
	}
	ep, err := g.boundPlan(ctx, t)
	if err != nil || ep == nil {
		return err == nil, err
	}
	if idx, reasons := ep.Match(tool.Name, req.Args, target); idx < 0 {
		res.Decision = policy.Deny
		res.Reasons = append([]string{"plan_deviation"}, reasons...)
		res.Error = "调用偏离已批准的执行计划：" + strings.Join(reasons, "；")
		g.planDeviation(ctx, t, req, res, reasons)
		return false, nil
	}
	return true, nil
}
