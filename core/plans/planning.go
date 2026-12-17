package plans

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/inbox"
	"github.com/yangguangdijia/warden/core/plans/execplan"
	"github.com/yangguangdijia/warden/core/policy"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/db"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// Planning phase ("先规划后审批", migration 021)
//
// A revision that reaches pending_review is marked planning_required and gets planning
// attempt 1. A planner worker claims the attempt, receives a short-lived read-only planning
// authorization (Charter ∩ requested allowlist, effective target scope) and produces an
// execution plan. Until the latest attempt is ready the revision reads as "planning"
// (or "planning_failed") and cannot be approved. Once ready, the revision's reviewable digest
// becomes execplan.CombinedDigest(revision digest, attempt, plan digest), so the reviewer's expected
// digest and the issued ExecutionGrant are bound to that exact plan.

const (
	// PlanningTTL bounds the planning authorization and the planner lease.
	PlanningTTL = 10 * time.Minute
	// StatusPlanning and StatusPlanningFailed are derived plan statuses.
	StatusPlanning       = "planning"
	StatusPlanningFailed = "planning_failed"
)

// PlanningInfo is the latest planning attempt of a revision.
type PlanningInfo struct {
	Attempt    int        `json:"attempt"`
	Status     string     `json:"status"`
	Error      string     `json:"error,omitempty"`
	CreatedAt  time.Time  `json:"createdAt"`
	FinishedAt *time.Time `json:"finishedAt,omitempty"`
	PlanDigest string     `json:"planDigest,omitempty"`
}

// attachPlanning derives the planning status and reviewable digest of a revision.
func attachPlanning(ctx context.Context, query db.Querier, plan *Plan) error {
	var required bool
	var attempt *int
	var status, errMsg, planDigest, combined *string
	var created, finished *time.Time
	var raw []byte
	err := query.QueryRow(ctx, `SELECT rev.planning_required, pr.attempt, pr.status, pr.error, pr.plan, pr.plan_digest, pr.combined_digest, pr.created_at, pr.finished_at
		FROM plan_revisions rev LEFT JOIN LATERAL (SELECT * FROM plan_planning_runs r WHERE r.plan_id=rev.plan_id AND r.revision=rev.revision
			ORDER BY r.attempt DESC LIMIT 1) pr ON true WHERE rev.plan_id=$1 AND rev.revision=$2`, plan.PlanID, plan.Revision).
		Scan(&required, &attempt, &status, &errMsg, &raw, &planDigest, &combined, &created, &finished)
	if err != nil || !required {
		return err
	}
	info := &PlanningInfo{Status: "pending"}
	if attempt != nil {
		info = &PlanningInfo{Attempt: *attempt, Status: *status, Error: *errMsg, CreatedAt: *created, FinishedAt: finished}
	}
	plan.Planning = info
	if info.Status == "ready" && len(raw) > 0 {
		var ep execplan.Plan
		if err := json.Unmarshal(raw, &ep); err != nil {
			return err
		}
		plan.ExecutionPlan, info.PlanDigest = &ep, *planDigest
		plan.Digest = *combined
	}
	if plan.Status == "pending_review" && info.Status != "ready" {
		plan.Status = StatusPlanning
		if info.Status == "failed" {
			plan.Status = StatusPlanningFailed
		}
	}
	return nil
}

func insertPlanningAttempt(ctx context.Context, tx pgx.Tx, plan *Plan, actor string) (int, error) {
	var attempt int
	err := tx.QueryRow(ctx, `INSERT INTO plan_planning_runs(plan_id,revision,attempt,requested_actor)
		SELECT $1,$2,coalesce(max(attempt),0)+1,$3 FROM plan_planning_runs WHERE plan_id=$1 AND revision=$2 RETURNING attempt`,
		plan.PlanID, plan.Revision, actor).Scan(&attempt)
	return attempt, err
}

// Replan starts a new read-only planning attempt for the current revision. The assigned
// reviewer or the requester may ask for it while the revision is planning_failed or awaiting review.
func (service Service) Replan(ctx context.Context, actor *bots.User, planID string, input Expected) (*Plan, error) {
	var result *Plan
	err := db.Tx(ctx, service.Pool, func(tx pgx.Tx) error {
		plan, err := lockedPlan(ctx, tx, actor, planID)
		if err != nil {
			return err
		}
		if actor.ID != plan.Draft.ReviewerID && actor.ID != plan.RequestedBy {
			return httpx.Errf(http.StatusForbidden, "not_reviewer", "只有受派评审人或发起人可以要求重新规划")
		}
		if err := input.check(plan); err != nil {
			return err
		}
		if plan.Planning == nil || plan.Review != nil || (plan.Status != StatusPlanningFailed && plan.Status != "pending_review") {
			return httpx.Errf(http.StatusConflict, "replan_not_allowed", "当前状态不能重新规划")
		}
		attempt, err := insertPlanningAttempt(ctx, tx, plan, "user:"+actor.Username)
		if err != nil {
			return err
		}
		if result, err = readPlan(ctx, tx, actor.ID, planID, 0); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "user:" + actor.Username, Action: "plan.replan", Target: "plan:" + planID,
			Detail: map[string]any{"revision": plan.Revision, "attempt": attempt, "previousStatus": plan.Status}})
	})
	return result, err
}

// PlanningJob is a claimed planning attempt with its read-only planning authorization.
type PlanningJob struct {
	RunID, PlanID, RequestedBy, ReviewerID, BotName, Role, Prompt string
	Revision, Attempt                                             int
	Draft                                                         Draft
	Charter                                                       *charter.Charter
	Tools                                                         map[string]string // Charter ∩ allowlist -> catalog risk
	ReadTools, PreviewTools                                       []string
	Scope                                                         charter.Scope
	ExpiresAt                                                     time.Time
}

// Constraints returns the ceilings the produced plan must respect.
func (job *PlanningJob) Constraints() execplan.Constraints {
	return execplan.Constraints{Tools: job.Tools, Scope: job.Scope}
}

// ClaimPlanning expires timed-out attempts and claims the oldest pending one. catalog maps
// every gateway tool to its risk; tools missing from it are never planned. It returns nil
// when nothing is pending.
func ClaimPlanning(ctx context.Context, pool *pgxpool.Pool, worker string, catalog map[string]string) (*PlanningJob, error) {
	var stale []string
	rows, err := pool.Query(ctx, `SELECT id::text FROM plan_planning_runs WHERE status='running' AND lease_until<clock_timestamp() LIMIT 20`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		stale = append(stale, id)
	}
	rows.Close()
	for _, id := range stale {
		if err := FinishPlanning(ctx, pool, id, "", nil, "规划超时"); err != nil && !errors.Is(err, errPlanningGone) {
			return nil, err
		}
	}
	var job *PlanningJob
	err = db.Tx(ctx, pool, func(tx pgx.Tx) error {
		var j PlanningJob
		var current bool
		var yaml string
		var ownerScopes, reqScopes []byte
		err := tx.QueryRow(ctx, `SELECT r.id::text, r.plan_id::text, r.revision, r.attempt, rev.draft, rev.requested_by::text, coalesce(rev.reviewer_id::text,''),
			req.current_revision=rev.revision AND rev.expires_at>clock_timestamp() AND rev.intake_status='pending_review' AND dec.plan_id IS NULL,
			b.name, b.role, v.prompt, c.yaml, o.scopes, u.scopes
			FROM plan_planning_runs r JOIN plan_revisions rev ON rev.plan_id=r.plan_id AND rev.revision=r.revision
			JOIN plan_requests req ON req.plan_id=r.plan_id
			LEFT JOIN plan_decisions dec ON dec.plan_id=rev.plan_id AND dec.revision=rev.revision
			JOIN bots b ON b.id=rev.bot_id JOIN bot_versions v ON v.bot_id=rev.bot_id AND v.version=rev.bot_version
			JOIN charters c ON c.id=v.charter_id JOIN users o ON o.id=b.owner_id JOIN users u ON u.id=rev.requested_by
			WHERE r.status='pending' ORDER BY r.created_at LIMIT 1 FOR UPDATE OF r SKIP LOCKED`).
			Scan(&j.RunID, &j.PlanID, &j.Revision, &j.Attempt, &j.Draft, &j.RequestedBy, &j.ReviewerID, &current, &j.BotName, &j.Role, &j.Prompt, &yaml, &ownerScopes, &reqScopes)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if !current {
			return finishTx(ctx, tx, j.RunID, nil, "方案已更新、已处理或已过期，本次规划作废")
		}
		if j.Charter, err = charter.Parse(yaml); err != nil {
			return finishTx(ctx, tx, j.RunID, nil, "Charter 无法解析")
		}
		var oScope, rScope charter.Scope
		_ = json.Unmarshal(ownerScopes, &oScope)
		_ = json.Unmarshal(reqScopes, &rScope)
		j.Scope = grants.EffectiveScope(j.Charter.Spec.Scope, oScope, rScope, j.Draft.TargetScope)
		j.Tools, j.ReadTools, j.PreviewTools = map[string]string{}, []string{}, []string{}
		for _, name := range j.Draft.Steps {
			risk, known := catalog[name]
			if !known || !j.Charter.ToolAllowed(name) || slices.Contains(j.ReadTools, name) || slices.Contains(j.PreviewTools, name) {
				continue
			}
			j.Tools[name] = risk
			if risk == policy.RiskRead {
				j.ReadTools = append(j.ReadTools, name)
			} else {
				j.PreviewTools = append(j.PreviewTools, name)
			}
		}
		sort.Strings(j.ReadTools)
		sort.Strings(j.PreviewTools)
		if len(j.Tools) == 0 {
			return finishTx(ctx, tx, j.RunID, nil, "已审查工具与 Charter 没有交集，无法规划")
		}
		scopeJSON, _ := json.Marshal(j.Scope)
		if err := tx.QueryRow(ctx, `UPDATE plan_planning_runs SET status='running', bot_id=$2, bot_version=$3, read_tools=$4, preview_tools=$5, target_scope=$6,
			expires_at=clock_timestamp()+$7::interval, lease_owner=$8, lease_until=clock_timestamp()+$7::interval, started_at=clock_timestamp()
			WHERE id=$1 RETURNING expires_at`, j.RunID, j.Draft.BotID, j.Draft.BotVersion, j.ReadTools, j.PreviewTools, scopeJSON,
			fmt.Sprintf("%d seconds", int(PlanningTTL.Seconds())), worker).Scan(&j.ExpiresAt); err != nil {
			return err
		}
		if err := audit.Append(ctx, tx, audit.Entry{Actor: "system:planner", Action: "plan.planning.start", Target: "plan:" + j.PlanID,
			Detail: map[string]any{"revision": j.Revision, "attempt": j.Attempt, "run": j.RunID, "readTools": j.ReadTools, "previewTools": j.PreviewTools,
				"scope": j.Scope, "expiresAt": j.ExpiresAt}}); err != nil {
			return err
		}
		job = &j
		return nil
	})
	return job, err
}

var errPlanningGone = errors.New("planning run already finished")

// FinishPlanning records the outcome of a running attempt (ep nil => failed with errMsg).
// worker, when set, must still hold the lease.
func FinishPlanning(ctx context.Context, pool *pgxpool.Pool, runID, worker string, ep *execplan.Plan, errMsg string) error {
	return db.Tx(ctx, pool, func(tx pgx.Tx) error {
		var owner, status string
		if err := tx.QueryRow(ctx, `SELECT lease_owner, status FROM plan_planning_runs WHERE id=$1 FOR UPDATE`, runID).Scan(&owner, &status); err != nil {
			return err
		}
		if (status != "running" && status != "pending") || (worker != "" && owner != worker) {
			return errPlanningGone
		}
		return finishTx(ctx, tx, runID, ep, errMsg)
	})
}

func finishTx(ctx context.Context, tx pgx.Tx, runID string, ep *execplan.Plan, errMsg string) error {
	var planID, requester, reviewer, revDigest string
	var revision, attempt int
	if err := tx.QueryRow(ctx, `SELECT r.plan_id::text, r.revision, r.attempt, rev.requested_by::text, coalesce(rev.reviewer_id::text,''), rev.digest
		FROM plan_planning_runs r JOIN plan_revisions rev ON rev.plan_id=r.plan_id AND rev.revision=r.revision WHERE r.id=$1`, runID).
		Scan(&planID, &revision, &attempt, &requester, &reviewer, &revDigest); err != nil {
		return err
	}
	link := fmt.Sprintf("/api/v3/plans/%s?revision=%d", planID, revision)
	title := fmt.Sprintf("方案 %s · 修订 %d", planID, revision)
	detail := map[string]any{"revision": revision, "attempt": attempt, "run": runID}
	if ep != nil {
		ep.Normalize()
		planDigest, err := ep.Digest()
		if err != nil {
			return err
		}
		combined, err := execplan.CombinedDigest(revDigest, attempt, planDigest)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE plan_planning_runs SET status='ready', plan=$2, plan_digest=$3, combined_digest=$4, finished_at=clock_timestamp(), lease_owner='', lease_until=NULL WHERE id=$1`,
			runID, ep, planDigest, combined); err != nil {
			return err
		}
		detail["planDigest"], detail["digest"], detail["steps"], detail["maxRisk"] = planDigest, combined, len(ep.Steps), ep.Summary.MaxRisk
		if reviewer != "" {
			if err := inbox.Add(ctx, tx, reviewer, "plan", "执行计划已生成，待你审阅", title, link); err != nil {
				return err
			}
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "system:planner", Action: "plan.planning.ready", Target: "plan:" + planID, Detail: detail})
	}
	if errMsg == "" {
		errMsg = "规划失败"
	}
	if _, err := tx.Exec(ctx, `UPDATE plan_planning_runs SET status='failed', error=$2, finished_at=clock_timestamp(), lease_owner='', lease_until=NULL,
		bot_id=coalesce(bot_id,(SELECT bot_id FROM plan_revisions WHERE plan_id=plan_planning_runs.plan_id AND revision=plan_planning_runs.revision)),
		expires_at=coalesce(expires_at,clock_timestamp()), target_scope=coalesce(target_scope,'{}'::jsonb) WHERE id=$1`, runID, errMsg); err != nil {
		return err
	}
	detail["error"] = errMsg
	for _, to := range []string{reviewer, requester} {
		if to != "" {
			if err := inbox.Add(ctx, tx, to, "plan", "执行计划生成失败："+errMsg, title, link); err != nil {
				return err
			}
		}
	}
	return audit.Append(ctx, tx, audit.Entry{Actor: "system:planner", Action: "plan.planning.failed", Target: "plan:" + planID, Detail: detail})
}

// RecordPlanningCall appends one planning-phase read or preview call to its run and the audit chain.
func RecordPlanningCall(ctx context.Context, pool *pgxpool.Pool, runID, botName, tool, kind, status string, args map[string]any, result any, errMsg string, duration time.Duration) error {
	return db.Tx(ctx, pool, func(tx pgx.Tx) error {
		var id string
		if err := tx.QueryRow(ctx, `INSERT INTO plan_planning_calls(run_id,tool,args,kind,status,result,error,duration_ms) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id::text`,
			runID, tool, args, kind, status, map[string]any{"result": result}, errMsg, int(duration.Milliseconds())).Scan(&id); err != nil {
			return err
		}
		detail := map[string]any{"tool": tool, "kind": kind, "status": status, "call": id, "args": args}
		if errMsg != "" {
			detail["error"] = errMsg
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "bot:" + botName, Action: "plan.planning.tool", Target: "planning:" + runID, Detail: detail})
	})
}

// BoundPlan returns the execution plan an ExecutionGrant was issued against, or nil for
// grants issued without a planning phase (legacy revisions).
func BoundPlan(ctx context.Context, query db.Querier, grantID string) (*execplan.Plan, error) {
	var raw []byte
	err := query.QueryRow(ctx, `SELECT r.plan FROM execution_grants g JOIN plan_planning_runs r ON r.plan_id=g.plan_id AND r.revision=g.revision
		AND r.status='ready' AND r.combined_digest=g.digest WHERE g.id::text=$1`, grantID).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ep execplan.Plan
	if err := json.Unmarshal(raw, &ep); err != nil {
		return nil, err
	}
	return &ep, nil
}

// deviationOpen reports whether the plan's task stopped for a deviation from its execution
// plan, which lets the requester add a revision for a new review.
func deviationOpen(ctx context.Context, tx pgx.Tx, taskID string) (bool, error) {
	if taskID == "" {
		return false, nil
	}
	var open bool
	err := tx.QueryRow(ctx, `SELECT t.status='needs_human' AND EXISTS (SELECT 1 FROM task_events e WHERE e.task_id=t.id AND e.kind='plan.deviation')
		FROM tasks t WHERE t.id=$1`, taskID).Scan(&open)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return open, err
}
