package plans

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/inbox"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/db"
	"github.com/yangguangdijia/warden/internal/httpx"
)

type Service struct{ Pool *pgxpool.Pool }

func notFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.Errf(404, "plan_not_found", "方案不存在或无权访问")
	}
	return err
}

func botDraft(ctx context.Context, tx pgx.Tx, userID, botRef string) (Draft, string, error) {
	var draft Draft
	var team string
	var active bool
	err := tx.QueryRow(ctx, `SELECT b.id, b.name, ver.version, c.digest,
		CASE WHEN owner.id<>viewer.id AND NOT owner.disabled AND b.team<>'' AND owner.team=b.team THEN owner.id::text ELSE '' END, b.team,
		b.status='running' AND (b.expires_at IS NULL OR b.expires_at>clock_timestamp()) AND ver.status='active'
		FROM bots b JOIN users owner ON owner.id=b.owner_id
		JOIN bot_versions ver ON ver.bot_id=b.id AND ver.version=b.current_version JOIN charters c ON c.id=ver.charter_id
		JOIN users viewer ON viewer.id=$1 AND NOT viewer.disabled
		WHERE (b.id::text=$2 OR b.name=$2) AND ((b.team='' AND b.owner_id=viewer.id) OR (b.team<>'' AND b.team=viewer.team))
		FOR SHARE OF b,ver,owner,viewer`, userID, botRef).
		Scan(&draft.BotID, &draft.Bot, &draft.BotVersion, &draft.CharterDigest, &draft.ReviewerID, &team, &active)
	if errors.Is(err, pgx.ErrNoRows) {
		return Draft{}, "", httpx.Errf(404, "bot_not_found", "Bot 不存在或无权访问")
	}
	if err == nil && !active {
		err = httpx.Errf(409, "bot_unavailable", "Bot 或当前版本不可用")
	}
	return draft, team, err
}

func readPlan(ctx context.Context, query db.Querier, actorID, planID string, revision int) (*Plan, error) {
	if !planIDFormat.MatchString(planID) {
		return nil, notFound(pgx.ErrNoRows)
	}
	var plan Plan
	err := query.QueryRow(ctx, `SELECT req.id, req.plan_id, req.requested_by, rev.revision, rev.digest, rev.expires_at, rev.draft,
		CASE WHEN dec.decision='reject' THEN 'rejected' WHEN dec.decision='return' THEN 'changes_requested'
		WHEN rev.expires_at<=clock_timestamp() THEN 'expired' ELSE rev.intake_status END,
		CASE WHEN dec.decision IS NOT NULL THEN jsonb_build_object('decision',dec.decision,'reason',dec.reason,'by',dec.reviewer_id,'at',dec.decided_at) END
		FROM plan_requests req JOIN bots b ON b.id=req.bot_id AND b.team=req.team
		JOIN users viewer ON viewer.id=$1 AND NOT viewer.disabled
		JOIN plan_revisions rev ON rev.plan_id=req.plan_id AND rev.revision=COALESCE(NULLIF($3::int,0),req.current_revision)
		LEFT JOIN plan_decisions dec ON dec.plan_id=rev.plan_id AND dec.revision=rev.revision
		WHERE req.plan_id=$2 AND ((viewer.id=req.requested_by AND ((b.team='' AND b.owner_id=viewer.id) OR (b.team<>'' AND b.team=viewer.team)))
		OR (viewer.id=rev.reviewer_id AND viewer.id=b.owner_id AND b.team<>'' AND b.team=viewer.team))`, actorID, planID, revision).
		Scan(&plan.RequestID, &plan.PlanID, &plan.RequestedBy, &plan.Revision, &plan.Digest, &plan.ExpiresAt, &plan.Draft, &plan.Status, &plan.Review)
	if err != nil {
		return nil, notFound(err)
	}
	return &plan, nil
}

func (service Service) Get(ctx context.Context, actor *bots.User, planID string, revision int) (*Plan, error) {
	return readPlan(ctx, service.Pool, actor.ID, planID, revision)
}

func lockedPlan(ctx context.Context, tx pgx.Tx, actor *bots.User, planID string) (*Plan, error) {
	if !planIDFormat.MatchString(planID) {
		return nil, notFound(pgx.ErrNoRows)
	}
	var id string
	err := tx.QueryRow(ctx, `SELECT req.id FROM plan_requests req JOIN bots b ON b.id=req.bot_id AND b.team=req.team
		JOIN users viewer ON viewer.id=$1 AND NOT viewer.disabled
		WHERE req.plan_id=$2 AND ((b.team<>'' AND b.team=viewer.team AND (b.owner_id=viewer.id OR req.requested_by=viewer.id))
		OR (b.team='' AND b.owner_id=viewer.id AND req.requested_by=viewer.id))
		FOR UPDATE OF req FOR SHARE OF b,viewer`, actor.ID, planID).Scan(&id)
	if err != nil {
		return nil, notFound(err)
	}
	return readPlan(ctx, tx, actor.ID, planID, 0)
}

func record(ctx context.Context, tx pgx.Tx, actor *bots.User, action, recipient, message string, plan *Plan) error {
	if recipient != "" {
		link := fmt.Sprintf("/api/v3/plans/%s?revision=%d", plan.PlanID, plan.Revision)
		if err := inbox.Add(ctx, tx, recipient, "plan", message, fmt.Sprintf("方案 %s · 修订 %d", plan.PlanID, plan.Revision), link); err != nil {
			return err
		}
	}
	return audit.Append(ctx, tx, audit.Entry{Actor: "user:" + actor.Username, Action: action, Target: "plan:" + plan.PlanID,
		Detail: map[string]any{"requestId": plan.RequestID, "revision": plan.Revision, "digest": plan.Digest, "status": plan.Status}})
}

func addRevision(ctx context.Context, tx pgx.Tx, actor *bots.User, plan *Plan, draft Draft, details Details) error {
	draft.Details = details
	draft.Questions = draft.questions()
	draft.Steps = []string{}
	plan.Status = "pending_review"
	message := "有新的待审需求方案"
	if len(draft.Questions) != 0 {
		plan.Status, draft.ReviewerID = "needs_clarification", ""
	} else if draft.ReviewerID == "" {
		plan.Status = "awaiting_reviewer"
	}
	plan.Draft = draft
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()+interval '24 hours'`).Scan(&plan.ExpiresAt); err != nil {
		return err
	}
	plan.ExpiresAt = plan.ExpiresAt.UTC()
	digest, err := digestOf(plan.RequestID, plan.PlanID, plan.RequestedBy, plan.Revision, plan.ExpiresAt, draft)
	if err != nil {
		return err
	}
	plan.Digest = digest
	if _, err = tx.Exec(ctx, `INSERT INTO plan_revisions(plan_id,revision,bot_id,bot_version,requested_by,reviewer_id,intake_status,draft,digest,expires_at)
		VALUES ($1,$2,$3,$4,$5,NULLIF($6::text,'')::uuid,$7,$8,$9,$10)`, plan.PlanID, plan.Revision, draft.BotID, draft.BotVersion, plan.RequestedBy,
		draft.ReviewerID, plan.Status, draft, digest, plan.ExpiresAt); err != nil {
		return err
	}
	return record(ctx, tx, actor, "plan.revision.create", draft.ReviewerID, message, plan)
}

func (service Service) Submit(ctx context.Context, actor *bots.User, input Submission) (*Plan, error) {
	if err := input.Details.normalize(); err != nil {
		return nil, err
	}
	if err := checkKey(input.IdempotencyKey); err != nil {
		return nil, err
	}
	plan := &Plan{RequestedBy: actor.ID, Revision: 1}
	err := db.Tx(ctx, service.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1),hashtext($2))`, actor.ID, input.IdempotencyKey); err != nil {
			return err
		}
		botRef := strings.TrimSpace(input.Bot)
		var previous, planID string
		err := tx.QueryRow(ctx, `SELECT submission_digest,plan_id FROM plan_requests WHERE requested_by=$1 AND idempotency_key=$2`,
			actor.ID, input.IdempotencyKey).Scan(&previous, &planID)
		if err == nil {
			original, err := readPlan(ctx, tx, actor.ID, planID, 1)
			if err != nil {
				return err
			}
			signature, err := digestOf(original.Draft.BotID, input.Details)
			if err != nil {
				return err
			}
			if previous != signature || (botRef != original.Draft.BotID && botRef != original.Draft.Bot) {
				return httpx.Errf(409, "key_conflict", "幂等键已用于不同需求")
			}
			plan = original
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		draft, team, err := botDraft(ctx, tx, actor.ID, botRef)
		if err != nil {
			return err
		}
		signature, err := digestOf(draft.BotID, input.Details)
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO plan_requests(requested_by,bot_id,team,current_revision,idempotency_key,submission_digest)
			VALUES ($1,$2,$3,1,$4,$5) RETURNING id,plan_id`,
			actor.ID, draft.BotID, team, input.IdempotencyKey, signature).Scan(&plan.RequestID, &plan.PlanID); err != nil {
			return err
		}
		return addRevision(ctx, tx, actor, plan, draft, input.Details)
	})
	return plan, err
}

func (service Service) Revise(ctx context.Context, actor *bots.User, planID string, input Revision) (*Plan, error) {
	if err := input.Details.normalize(); err != nil {
		return nil, err
	}
	var plan *Plan
	err := db.Tx(ctx, service.Pool, func(tx pgx.Tx) error {
		current, err := lockedPlan(ctx, tx, actor, planID)
		if err != nil {
			return err
		}
		if current.RequestedBy != actor.ID {
			return httpx.Errf(403, "not_requester", "只有发起人可以修订需求")
		}
		if err := input.Expected.check(current); err != nil {
			return err
		}
		if current.Status == "rejected" {
			return httpx.Errf(409, "plan_closed", "已拒绝的需求不能重新开启")
		}
		draft, _, err := botDraft(ctx, tx, actor.ID, current.Draft.BotID)
		if err != nil {
			return err
		}
		plan = &Plan{RequestID: current.RequestID, PlanID: current.PlanID, RequestedBy: actor.ID, Revision: current.Revision + 1}
		if _, err := tx.Exec(ctx, `UPDATE plan_requests SET current_revision=$2 WHERE plan_id=$1`, planID, plan.Revision); err != nil {
			return err
		}
		return addRevision(ctx, tx, actor, plan, draft, input.Details)
	})
	return plan, err
}

func (service Service) Decide(ctx context.Context, actor *bots.User, planID string, input Decision) (*Plan, error) {
	if err := checkKey(input.IdempotencyKey); err != nil {
		return nil, err
	}
	input.Reason = strings.TrimSpace(input.Reason)
	switch input.Decision {
	case "return", "reject":
		if input.Reason == "" || utf8.RuneCountInString(input.Reason) > 1000 || strings.ContainsRune(input.Reason, 0) {
			return nil, httpx.Errf(400, "invalid_reason", "请填写 1–1000 字的处理原因")
		}
	case "approve":
	default:
		return nil, httpx.Errf(400, "invalid_decision", "决策须为 return、reject 或 approve")
	}
	var result *Plan
	err := db.Tx(ctx, service.Pool, func(tx pgx.Tx) error {
		plan, err := lockedPlan(ctx, tx, actor, planID)
		if err != nil {
			return err
		}
		if actor.ID == plan.RequestedBy || actor.ID != plan.Draft.ReviewerID {
			return httpx.Errf(403, "not_reviewer", "只有指派且当前有权的 Bot 负责人能处理方案")
		}
		if err := input.Expected.check(plan); err != nil {
			return err
		}
		var currentOwner string
		if err := tx.QueryRow(ctx, `SELECT owner_id FROM bots WHERE id=$1`, plan.Draft.BotID).Scan(&currentOwner); err != nil {
			return err
		}
		if actor.ID != currentOwner {
			return httpx.Errf(403, "not_reviewer", "Bot 负责人已变更")
		}
		var decision, reason string
		var revision int
		err = tx.QueryRow(ctx, `SELECT revision,decision,reason FROM plan_decisions WHERE plan_id=$1 AND reviewer_id=$2 AND idempotency_key=$3`,
			planID, actor.ID, input.IdempotencyKey).Scan(&revision, &decision, &reason)
		if err == nil {
			if revision != input.Revision || decision != input.Decision || reason != input.Reason {
				return httpx.Errf(409, "key_conflict", "幂等键已用于不同决策")
			}
			result = plan
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if plan.Review != nil || plan.Status == "expired" {
			return httpx.Errf(409, "plan_closed", "本版本已处理或已过期")
		}
		if input.Decision == "approve" {
			return httpx.Errf(409, "execution_grant_unavailable", "此预览不签发逐步骤执行授权，未批准、未派工")
		}
		if _, err := tx.Exec(ctx, `INSERT INTO plan_decisions(plan_id,revision,reviewer_id,idempotency_key,decision,reason)
			VALUES ($1,$2,$3,$4,$5,$6)`, planID, plan.Revision, actor.ID, input.IdempotencyKey, input.Decision, input.Reason); err != nil {
			return err
		}
		result, err = readPlan(ctx, tx, actor.ID, planID, 0)
		if err != nil {
			return err
		}
		return record(ctx, tx, actor, "plan."+input.Decision, plan.RequestedBy, "你的需求方案已有处理结果", result)
	})
	return result, err
}
