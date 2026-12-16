package grants

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/db"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/ids"
)

// Authorizer validates and consumes ExecutionGrants at worker/gateway boundaries.
type Authorizer interface {
	Authorize(ctx context.Context, req AuthorizeRequest) (AuthorizeResult, error)
	CompleteTaskGrant(ctx context.Context, taskID, actor, reason string) error
	// RecordStepResult writes back the outcome of a consumed mutating step attempt.
	// Only a pending attempt can be settled; a settled outcome never changes.
	RecordStepResult(ctx context.Context, req StepResultRequest) error
}

// PGStore persists and verifies ExecutionGrants in PostgreSQL.
type PGStore struct {
	Pool *pgxpool.Pool
	Gate *Gate
}

// EStopLock is the advisory lock that orders emergency stops against tool
// authorization: an estop takes it exclusively, Authorize takes it shared, so
// no authorization can commit "not stopped" after an estop has started.
const EStopLock = 727003

// LockEStopShared takes the shared estop lock for the rest of tx.
func LockEStopShared(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared($1)`, EStopLock)
	return err
}

// LockEStopExclusive takes the exclusive estop lock for the rest of tx.
func LockEStopExclusive(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, EStopLock)
	return err
}

// ActiveEStop returns the active emergency stop reason matching global, bot, or team scope.
func ActiveEStop(ctx context.Context, q db.Querier, botID, team string) (string, error) {
	var reason string
	err := q.QueryRow(ctx, `SELECT reason FROM estops WHERE active AND (
		(scope='global') OR (scope='bot' AND target=$1) OR (scope='team' AND target=$2 AND $2<>'')) LIMIT 1`,
		botID, team).Scan(&reason)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(reason) == "" {
		reason = "已触发急停"
	}
	return reason, nil
}

// IssueTx validates and inserts an ExecutionGrant within an active approval transaction.
func (s *PGStore) IssueTx(ctx context.Context, tx pgx.Tx, team string, req IssueRequest) (*ExecutionGrant, error) {
	if !s.Gate.Enabled() {
		return nil, ExecutionDisabledError()
	}
	if stop, err := ActiveEStop(ctx, tx, req.BotID, team); err != nil {
		return nil, err
	} else if stop != "" {
		return nil, EStopBlockedError(stop)
	}
	if req.Now.IsZero() {
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&req.Now); err != nil {
			return nil, err
		}
	}
	grant, err := ValidateIssue(req)
	if err != nil {
		return nil, err
	}
	scopeJSON, err := json.Marshal(grant.TargetScope)
	if err != nil {
		return nil, err
	}
	err = tx.QueryRow(ctx, `INSERT INTO execution_grants(
		plan_id, revision, digest, bot_id, bot_version, requested_by, step_allowlist, target_scope,
		max_executions, executions_used, idempotency_key, status, issued_by_user_id, issued_by, issued_at, expires_at, max_step_retries)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,0,$10,$11,$12,$13,$14,$15,$16)
		RETURNING id::text`,
		grant.PlanID, grant.Revision, grant.Digest, grant.BotID, grant.BotVersion, grant.RequestedBy,
		grant.StepAllowlist, string(scopeJSON), grant.MaxExecutions, grant.IdempotencyKey,
		string(grant.Status), grant.IssuedByUserID, grant.IssuedBy, grant.IssuedAt, grant.ExpiresAt, grant.MaxStepRetries).Scan(&grant.ID)
	if err != nil {
		return nil, err
	}
	return grant, nil
}

// BindTaskTx binds the newly enqueued task to the ExecutionGrant and records the correlated audit entry.
func (s *PGStore) BindTaskTx(ctx context.Context, tx pgx.Tx, grant *ExecutionGrant, taskID string) error {
	if !IsUUID(taskID) {
		return httpx.Errf(http.StatusBadRequest, "invalid_task", "无效的任务标识")
	}
	// tasks.Insert may already have claimed the grant for this task (UPDATE ... RETURNING);
	// binding is idempotent for the same task and refused for any other.
	tag, err := tx.Exec(ctx, `UPDATE execution_grants SET task_id=$2 WHERE id=$1 AND (task_id IS NULL OR task_id=$2)`, grant.ID, taskID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return httpx.Errf(http.StatusConflict, "grant_already_bound", "ExecutionGrant 已绑定其他任务")
	}
	grant.TaskID = taskID
	if err := audit.Append(ctx, tx, audit.Entry{
		Actor:      grant.IssuedBy,
		ApprovedBy: grant.IssuedBy,
		Action:     "grant.issue",
		Target:     "grant:" + grant.ID,
		Detail: map[string]any{
			"planId":         grant.PlanID,
			"revision":       grant.Revision,
			"digest":         grant.Digest,
			"taskId":         taskID,
			"botId":          grant.BotID,
			"botVersion":     grant.BotVersion,
			"stepAllowlist":  grant.StepAllowlist,
			"maxExecutions":  grant.MaxExecutions,
			"maxStepRetries": grant.MaxStepRetries,
			"expiresAt":      grant.ExpiresAt.UTC().Format(time.RFC3339Nano),
		},
	}); err != nil {
		return err
	}
	var seq int64
	if err := tx.QueryRow(ctx, `SELECT seq FROM audit_log WHERE target=$1 AND action='grant.issue' ORDER BY seq DESC LIMIT 1`, "grant:"+grant.ID).Scan(&seq); err != nil {
		return fmt.Errorf("grant audit_seq lookup: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE execution_grants SET audit_seq=$2 WHERE id=$1`, grant.ID, seq); err != nil {
		return fmt.Errorf("grant audit_seq backfill: %w", err)
	}
	grant.AuditSeq = seq
	return nil
}

func scanGrant(row pgx.Row) (*ExecutionGrant, error) {
	var g ExecutionGrant
	var status string
	var taskID, revokedBy, revokeReason *string
	var scopeBytes []byte
	var auditSeq *int64
	err := row.Scan(
		&g.ID, &g.PlanID, &g.Revision, &g.Digest, &g.BotID, &g.BotVersion, &g.RequestedBy,
		&taskID, &g.StepAllowlist, &scopeBytes, &g.MaxExecutions, &g.ExecutionsUsed,
		&g.IdempotencyKey, &status, &g.IssuedByUserID, &g.IssuedBy, &g.IssuedAt,
		&g.ActivatedAt, &g.ExpiresAt, &g.ConsumedAt, &g.RevokedAt, &revokedBy, &revokeReason, &auditSeq, &g.MaxStepRetries,
	)
	if err != nil {
		return nil, err
	}
	g.Status = Status(status)
	if taskID != nil {
		g.TaskID = *taskID
	}
	if revokedBy != nil {
		g.RevokedBy = *revokedBy
	}
	if revokeReason != nil {
		g.RevokeReason = *revokeReason
	}
	if auditSeq != nil {
		g.AuditSeq = *auditSeq
	}
	if len(scopeBytes) > 0 {
		_ = json.Unmarshal(scopeBytes, &g.TargetScope)
	}
	return &g, nil
}

const selectGrantCols = `id::text, plan_id::text, revision, digest, bot_id::text, bot_version, requested_by::text,
	task_id::text, step_allowlist, target_scope, max_executions, executions_used,
	idempotency_key, status, issued_by_user_id::text, issued_by, issued_at,
	activated_at, expires_at, consumed_at, revoked_at, revoked_by, revoke_reason, audit_seq, max_step_retries`

// Get loads an ExecutionGrant by ID.
func (s *PGStore) Get(ctx context.Context, q db.Querier, grantID string) (*ExecutionGrant, error) {
	if !IsUUID(grantID) {
		return nil, httpx.Errf(http.StatusNotFound, "grant_not_found", "执行授权不存在")
	}
	g, err := scanGrant(q.QueryRow(ctx, `SELECT `+selectGrantCols+` FROM execution_grants WHERE id=$1`, grantID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpx.Errf(http.StatusNotFound, "grant_not_found", "执行授权不存在")
	}
	return g, err
}

// GetByPlanRevision loads the ExecutionGrant issued for a specific plan revision.
func (s *PGStore) GetByPlanRevision(ctx context.Context, q db.Querier, planID string, revision int) (*ExecutionGrant, error) {
	if !IsUUID(planID) || revision <= 0 {
		return nil, httpx.Errf(http.StatusNotFound, "grant_not_found", "执行授权不存在")
	}
	g, err := scanGrant(q.QueryRow(ctx, `SELECT `+selectGrantCols+` FROM execution_grants WHERE plan_id=$1 AND revision=$2`, planID, revision))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return g, err
}

// Authorize atomically verifies E-Stop, grant validity, digest consistency, allowlist, scope,
// redlines, and replay protection; when Consume is true, records the use and advances state.
func (s *PGStore) Authorize(ctx context.Context, req AuthorizeRequest) (AuthorizeResult, error) {
	if !s.Gate.Enabled() {
		return AuthorizeResult{Allowed: false, Code: "execution_disabled", Reason: "执行授权门禁默认关闭（fail-closed）"}, nil
	}
	if s.Pool == nil {
		return AuthorizeResult{Allowed: false, Code: "grant_store_unavailable", Reason: "缺少授权存储连接（fail-closed）"}, nil
	}
	var res AuthorizeResult
	err := db.Tx(ctx, s.Pool, func(tx pgx.Tx) error {
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		if req.Now.IsZero() {
			req.Now = now.UTC()
		}
		if err := LockEStopShared(ctx, tx); err != nil {
			return err
		}
		stop, err := ActiveEStop(ctx, tx, req.BotID, req.Team)
		if err != nil {
			return err
		}
		if stop != "" {
			res = Evaluate(s.Gate, nil, req, stop)
			return nil
		}
		if req.GrantID == "" && req.TaskID != "" && IsUUID(req.TaskID) {
			var gid *string
			if err := tx.QueryRow(ctx, `SELECT grant_id::text FROM tasks WHERE id=$1`, req.TaskID).Scan(&gid); err == nil && gid != nil {
				req.GrantID = *gid
			}
		}
		if !IsUUID(req.GrantID) {
			res = Evaluate(s.Gate, nil, req, "")
			return nil
		}
		grant, err := scanGrant(tx.QueryRow(ctx, `SELECT `+selectGrantCols+` FROM execution_grants WHERE id=$1 FOR UPDATE`, req.GrantID))
		if errors.Is(err, pgx.ErrNoRows) {
			res = Evaluate(s.Gate, nil, req, "")
			return nil
		}
		if err != nil {
			return err
		}
		// Verify digest against the immutable plan_revisions snapshot to detect tampering.
		var revDigest string
		if err := tx.QueryRow(ctx, `SELECT digest FROM plan_revisions WHERE plan_id=$1 AND revision=$2`, grant.PlanID, grant.Revision).Scan(&revDigest); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				res = AuthorizeResult{Allowed: false, Code: "grant_digest_mismatch", Reason: "关联的方案修订不存在", Grant: grant}
				return nil
			}
			return err
		}
		if grant.Digest != revDigest {
			// A revision reviewed with an execution plan (migration 021) is signed over the
			// combined digest of the revision and its ready plan; accept exactly that.
			var combined string
			if err := tx.QueryRow(ctx, `SELECT combined_digest FROM plan_planning_runs WHERE plan_id=$1 AND revision=$2 AND status='ready' AND combined_digest=$3`,
				grant.PlanID, grant.Revision, grant.Digest).Scan(&combined); err == nil {
				revDigest = combined
			} else if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		if req.ExpectedDigest == "" {
			req.ExpectedDigest = revDigest
		} else if req.ExpectedDigest != revDigest {
			res = AuthorizeResult{Allowed: false, Code: "grant_digest_mismatch", Reason: "期望摘要与方案修订记录不一致", Grant: grant}
			return nil
		}

		res = Evaluate(s.Gate, grant, req, "")
		if !res.Allowed {
			if res.Code == "grant_expired" && !grant.Status.IsTerminal() {
				_, _ = tx.Exec(ctx, `UPDATE execution_grants SET status='expired' WHERE id=$1 AND status IN ('issued','active')`, grant.ID)
				grant.Status = StatusExpired
			}
			return nil
		}

		if req.Consume && IsReadOnly(req.Tool) {
			// Read-only steps may repeat within the TTL; each use is recorded for audit and
			// replay of the same invocation is still blocked, but maxExecutions is not spent.
			invocation := req.InvocationID
			if invocation == "" {
				invocation = "auto:" + ids.UUID()
			}
			tag, err := tx.Exec(ctx, `INSERT INTO execution_grant_uses(grant_id, invocation_id, task_id, tool, step_kind) VALUES ($1,$2,$3,$4,'read') ON CONFLICT DO NOTHING`,
				grant.ID, invocation, grant.TaskID, req.Tool.Name)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				res = AuthorizeResult{Allowed: false, Code: "grant_replay", Reason: fmt.Sprintf("检测到重复消费调用 %s，已阻断重放", invocation), Grant: grant}
				return nil
			}
			if grant.Status == StatusIssued {
				t := req.Now.UTC()
				if _, err := tx.Exec(ctx, `UPDATE execution_grants SET status='active', activated_at=coalesce(activated_at, $2) WHERE id=$1 AND status='issued'`, grant.ID, t); err != nil {
					return err
				}
				grant.Status = StatusActive
				grant.ActivatedAt = &t
			}
			res.Grant = grant
		} else if req.Consume {
			// Mutating steps: one first run plus at most MaxStepRetries retries, and a retry only
			// after the previous attempt was explicitly recorded as failed.
			rows, err := tx.Query(ctx, `SELECT attempt, result FROM execution_grant_uses WHERE grant_id=$1 AND tool=$2 AND step_kind='mutate'`,
				grant.ID, req.Tool.Name)
			if err != nil {
				return err
			}
			var prior []StepAttempt
			for rows.Next() {
				var a StepAttempt
				var r string
				if err := rows.Scan(&a.Attempt, &r); err != nil {
					rows.Close()
					return err
				}
				a.Result = StepResult(r)
				prior = append(prior, a)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			attempt, code, reason := NextStepAttempt(req.Tool.Name, prior, grant.MaxStepRetries)
			if code != "" {
				res = AuthorizeResult{Allowed: false, Code: code, Reason: reason, Grant: grant}
				return nil
			}
			invocation := req.InvocationID
			if invocation == "" {
				invocation = "auto:" + ids.UUID()
			}
			tag, err := tx.Exec(ctx, `INSERT INTO execution_grant_uses(grant_id, invocation_id, task_id, tool, step_kind, attempt, result) VALUES ($1,$2,$3,$4,'mutate',$5,'pending') ON CONFLICT DO NOTHING`,
				grant.ID, invocation, grant.TaskID, req.Tool.Name, attempt)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				res = AuthorizeResult{Allowed: false, Code: "grant_replay", Reason: fmt.Sprintf("检测到重复消费调用 %s，已阻断重放", invocation), Grant: grant}
				return nil
			}
			if attempt > 1 {
				if err := audit.Append(ctx, tx, audit.Entry{
					Actor:  "bot:" + req.BotID,
					Action: "grant.step_retry",
					Target: "grant:" + grant.ID,
					Detail: map[string]any{"taskId": grant.TaskID, "tool": req.Tool.Name, "attempt": attempt,
						"maxStepRetries": grant.MaxStepRetries, "invocationId": invocation},
				}); err != nil {
					return err
				}
			}
			res.Attempt = attempt
			res.InvocationID = invocation
			grant.ExecutionsUsed++
			nextStatus := StatusActive
			var activatedAt *time.Time = grant.ActivatedAt
			if activatedAt == nil {
				t := req.Now.UTC()
				activatedAt = &t
			}
			var consumedAt *time.Time
			if grant.ExecutionsUsed >= grant.MaxExecutions {
				nextStatus = StatusConsumed
				t := req.Now.UTC()
				consumedAt = &t
			}
			if _, err := tx.Exec(ctx, `UPDATE execution_grants SET status=$2, executions_used=$3, activated_at=coalesce(activated_at, $4), consumed_at=coalesce(consumed_at, $5) WHERE id=$1`,
				grant.ID, string(nextStatus), grant.ExecutionsUsed, activatedAt, consumedAt); err != nil {
				return err
			}
			grant.Status = nextStatus
			grant.ActivatedAt = activatedAt
			grant.ConsumedAt = consumedAt
			res.Grant = grant
		} else if grant.Status == StatusIssued {
			t := req.Now.UTC()
			if _, err := tx.Exec(ctx, `UPDATE execution_grants SET status='active', activated_at=coalesce(activated_at, $2) WHERE id=$1 AND status='issued'`, grant.ID, t); err != nil {
				return err
			}
			grant.Status = StatusActive
			grant.ActivatedAt = &t
			res.Grant = grant
		}
		return nil
	})
	return res, err
}

// RecordStepResult settles a pending mutating attempt with its reported outcome.
func (s *PGStore) RecordStepResult(ctx context.Context, req StepResultRequest) error {
	if !req.Result.Valid() {
		return httpx.Errf(http.StatusBadRequest, "invalid_step_result", "无效的步骤执行结果 %q", req.Result)
	}
	if s.Pool == nil {
		return errors.New("grant store unavailable")
	}
	if !IsUUID(req.GrantID) || strings.TrimSpace(req.InvocationID) == "" {
		return httpx.Errf(http.StatusBadRequest, "invalid_step_result", "回报步骤结果缺少授权或调用标识")
	}
	return db.Tx(ctx, s.Pool, func(tx pgx.Tx) error {
		var tool, cur string
		var attempt int
		err := tx.QueryRow(ctx, `SELECT tool, attempt, result FROM execution_grant_uses WHERE grant_id=$1 AND invocation_id=$2 AND step_kind='mutate' FOR UPDATE`,
			req.GrantID, req.InvocationID).Scan(&tool, &attempt, &cur)
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.Errf(http.StatusNotFound, "grant_use_not_found", "未找到对应的变更步骤执行记录")
		}
		if err != nil {
			return err
		}
		if StepResult(cur) == req.Result {
			return nil
		}
		if StepResult(cur) != StepPending {
			return httpx.Errf(http.StatusConflict, "step_result_settled", "变更步骤 %s 第 %d 次执行结果已记录为 %s，不可更改", tool, attempt, cur)
		}
		if _, err := tx.Exec(ctx, `UPDATE execution_grant_uses SET result=$3, result_at=clock_timestamp() WHERE grant_id=$1 AND invocation_id=$2`,
			req.GrantID, req.InvocationID, string(req.Result)); err != nil {
			return err
		}
		if attempt > 1 || req.Result != StepSucceeded {
			actor := req.Actor
			if actor == "" {
				actor = "system"
			}
			return audit.Append(ctx, tx, audit.Entry{Actor: actor, Action: "grant.step_result", Target: "grant:" + req.GrantID,
				Detail: map[string]any{"tool": tool, "attempt": attempt, "result": string(req.Result), "invocationId": req.InvocationID, "detail": req.Detail}})
		}
		return nil
	})
}

// CompleteTaskGrant marks a task's ExecutionGrant consumed when the task finishes so it cannot be replayed.
func (s *PGStore) CompleteTaskGrant(ctx context.Context, taskID, actor, reason string) error {
	if s.Pool == nil || !IsUUID(taskID) {
		return nil
	}
	return db.Tx(ctx, s.Pool, func(tx pgx.Tx) error {
		var id, status string
		err := tx.QueryRow(ctx, `SELECT id::text, status FROM execution_grants WHERE task_id=$1 FOR UPDATE`, taskID).Scan(&id, &status)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if Status(status).IsTerminal() {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE execution_grants SET status='consumed', consumed_at=now() WHERE id=$1`, id); err != nil {
			return err
		}
		if actor == "" {
			actor = "system:harness"
		}
		return audit.Append(ctx, tx, audit.Entry{
			Actor:  actor,
			Action: "grant.consume",
			Target: "grant:" + id,
			Detail: map[string]any{"taskId": taskID, "reason": reason},
		})
	})
}

// Revoke revokes a grant immediately, stops its bound task if running, and records an audit entry.
func (s *PGStore) Revoke(ctx context.Context, req RevokeRequest) (*ExecutionGrant, error) {
	if !IsUUID(req.GrantID) {
		return nil, httpx.Errf(http.StatusNotFound, "grant_not_found", "执行授权不存在")
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if req.Reason == "" {
		return nil, httpx.Errf(http.StatusBadRequest, "invalid_reason", "撤销执行授权必须填写原因")
	}
	var grant *ExecutionGrant
	err := db.Tx(ctx, s.Pool, func(tx pgx.Tx) error {
		var err error
		grant, err = scanGrant(tx.QueryRow(ctx, `SELECT `+selectGrantCols+` FROM execution_grants WHERE id=$1 FOR UPDATE`, req.GrantID))
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.Errf(http.StatusNotFound, "grant_not_found", "执行授权不存在")
		}
		if err != nil {
			return err
		}
		if grant.Status == StatusRevoked {
			return nil
		}
		if !CanTransition(grant.Status, StatusRevoked) {
			return httpx.Errf(http.StatusConflict, "grant_terminal", "执行授权已处于终态 %s，不能撤销", grant.Status)
		}
		now := req.Now.UTC()
		if now.IsZero() {
			if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
				return err
			}
			now = now.UTC()
		}
		if _, err := tx.Exec(ctx, `UPDATE execution_grants SET status='revoked', revoked_at=$2, revoked_by=$3, revoke_reason=$4 WHERE id=$1`,
			grant.ID, now, req.Actor, req.Reason); err != nil {
			return err
		}
		grant.Status = StatusRevoked
		grant.RevokedAt = &now
		grant.RevokedBy = req.Actor
		grant.RevokeReason = req.Reason
		if grant.TaskID != "" {
			_, err = tx.Exec(ctx, `UPDATE tasks SET control='stop',
				status=CASE WHEN status IN ('blocked','queued','waiting_approval','paused') THEN 'stopped' ELSE status END,
				error=CASE WHEN status IN ('blocked','queued','waiting_approval','paused') THEN $2 ELSE error END,
				finished_at=CASE WHEN status IN ('blocked','queued','waiting_approval','paused') THEN now() ELSE finished_at END,
				lease_until=CASE WHEN status IN ('blocked','queued','waiting_approval','paused') THEN NULL ELSE lease_until END,
				updated_at=now() WHERE id=$1`, grant.TaskID, "执行授权已撤销："+req.Reason)
			if err != nil {
				return err
			}
		}
		return audit.Append(ctx, tx, audit.Entry{
			Actor:  req.Actor,
			Action: "grant.revoke",
			Target: "grant:" + grant.ID,
			Detail: map[string]any{"planId": grant.PlanID, "revision": grant.Revision, "taskId": grant.TaskID, "reason": req.Reason},
		})
	})
	return grant, err
}

// RevokeByEStopTx revokes all active/issued grants affected by an E-Stop scope within tx.
func RevokeByEStopTx(ctx context.Context, tx pgx.Tx, scope, target, actor, reason string) ([]string, error) {
	rows, err := tx.Query(ctx, `UPDATE execution_grants g SET status='revoked', revoked_at=now(), revoked_by=$3, revoke_reason=$4
		FROM bots b WHERE b.id=g.bot_id AND g.status IN ('issued','active')
		AND ($1='global' OR ($1='bot' AND b.id::text=$2) OR ($1='team' AND $2<>'' AND b.team=$2))
		RETURNING g.id::text`, scope, target, actor, "急停联动撤销："+reason)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// RevokeByRequesterTx revokes every live grant requested by a user, used when
// the account is disabled so its approved work cannot keep executing.
func RevokeByRequesterTx(ctx context.Context, tx pgx.Tx, userID, actor, reason string) ([]string, error) {
	rows, err := tx.Query(ctx, `UPDATE execution_grants SET status='revoked', revoked_at=now(), revoked_by=$2, revoke_reason=$3
		WHERE requested_by=$1 AND status IN ('issued','active') RETURNING id::text`, userID, actor, reason)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}
