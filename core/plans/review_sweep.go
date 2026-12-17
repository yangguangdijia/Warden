package plans

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/core/inbox"
	"github.com/yangguangdijia/warden/core/notify"
	"github.com/yangguangdijia/warden/internal/audit"
)

func planLink(plan *Plan) string {
	return fmt.Sprintf("/api/v3/plans/%s?revision=%d", plan.PlanID, plan.Revision)
}

// notifyReviewers writes the in-app notice and external notifications for each reviewer and for anyone
// currently standing in for them as delegate. dedup makes repeated calls for the same event a no-op
// on external channels.
func notifyReviewers(ctx context.Context, tx pgx.Tx, plan *Plan, userIDs []string, typ, message, dedup string) error {
	if len(userIDs) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT id::text FROM (
		SELECT u.id FROM users u WHERE u.id::text=ANY($1) AND NOT u.disabled
		UNION SELECT d.delegate_id FROM review_delegations d JOIN users u ON u.id=d.delegate_id AND NOT u.disabled
		WHERE d.user_id::text=ANY($1) AND d.revoked_at IS NULL AND clock_timestamp()>=d.starts_at AND clock_timestamp()<d.ends_at) x
		WHERE id<>$2::uuid`, userIDs, plan.RequestedBy)
	if err != nil {
		return err
	}
	var recipients []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		recipients = append(recipients, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	body := fmt.Sprintf("方案 %s · 修订 %d", plan.PlanID, plan.Revision)
	for _, id := range recipients {
		if err := inbox.Add(ctx, tx, id, "plan", message, body, planLink(plan)); err != nil {
			return err
		}
		if err := notify.Enqueue(ctx, tx, id, typ, fmt.Sprintf("plan:%s:%d:%s", plan.PlanID, plan.Revision, dedup),
			notify.Message{Title: message, Body: body, Link: "#/console"}); err != nil {
			return err
		}
	}
	return nil
}

// ReviewSweeper reassigns plans whose reviewers left, reminds reviewers of plans pending longer than the
// policy's remind threshold and escalates the ones pending past the escalation threshold. Each step marks
// its progress on plan_review_meta in the same transaction, so overlapping or repeated sweeps never
// remind or escalate twice. It runs on the existing scheduler tick.
type ReviewSweeper struct {
	Pool *pgxpool.Pool
	// Now overrides the clock in tests (database clock_timestamp() is used when zero).
	Now func() time.Time
}

type sweepRow struct {
	plan           Plan
	botID, team    string
	createdAt, exp time.Time
}

func (s ReviewSweeper) now(ctx context.Context, tx pgx.Tx) (time.Time, error) {
	if s.Now != nil {
		return s.Now(), nil
	}
	var t time.Time
	err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&t)
	return t, err
}

// Sweep runs one pass and returns how many plans changed.
func (s ReviewSweeper) Sweep(ctx context.Context) (int, error) {
	changed := 0
	for _, step := range []func(context.Context) (bool, error){s.reassignOne, s.remindOne, s.escalateOne} {
		for range 50 {
			did, err := step(ctx)
			if err != nil {
				return changed, err
			}
			if !did {
				break
			}
			changed++
		}
	}
	return changed, nil
}

const pendingRevisions = `FROM plan_requests req JOIN plan_revisions rev ON rev.plan_id=req.plan_id AND rev.revision=req.current_revision
	JOIN plan_review_meta m ON m.plan_id=rev.plan_id AND m.revision=rev.revision
	JOIN bots b ON b.id=req.bot_id
	LEFT JOIN plan_decisions dec ON dec.plan_id=rev.plan_id AND dec.revision=rev.revision
	WHERE rev.intake_status='pending_review' AND rev.expires_at>$1 AND dec.decision IS NULL`

func activeReviewers(ctx context.Context, tx pgx.Tx, plan *Plan) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT a.reviewer_id::text FROM plan_review_assignments a JOIN users u ON u.id=a.reviewer_id AND NOT u.disabled
		WHERE a.plan_id=$1 AND a.revision=$2 AND a.revoked_at IS NULL`, plan.PlanID, plan.Revision)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// reassignOne handles a plan whose assigned regular reviewers are all disabled (left or suspended):
// those assignments are revoked and the plan goes to the team lead / approval group / admin.
func (s ReviewSweeper) reassignOne(ctx context.Context) (bool, error) {
	did := false
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		now, err := s.now(ctx, tx)
		if err != nil {
			return err
		}
		var r sweepRow
		var required int
		err = tx.QueryRow(ctx, `SELECT req.plan_id::text, rev.revision, req.requested_by::text, req.bot_id::text, m.required_approvals `+pendingRevisions+`
			AND EXISTS (SELECT 1 FROM plan_review_assignments a JOIN users u ON u.id=a.reviewer_id
				WHERE a.plan_id=rev.plan_id AND a.revision=rev.revision AND a.revoked_at IS NULL AND u.disabled)
			ORDER BY rev.created_at LIMIT 1 FOR UPDATE OF req SKIP LOCKED`, now).
			Scan(&r.plan.PlanID, &r.plan.Revision, &r.plan.RequestedBy, &r.botID, &required)
		if err == pgx.ErrNoRows {
			return nil
		}
		if err != nil {
			return err
		}
		did = true
		var revoked []string
		rows, err := tx.Query(ctx, `UPDATE plan_review_assignments a SET revoked_at=clock_timestamp(), revoke_reason='reviewer_disabled'
			FROM users u WHERE u.id=a.reviewer_id AND u.disabled AND a.plan_id=$1 AND a.revision=$2 AND a.revoked_at IS NULL RETURNING a.reviewer_id::text`,
			r.plan.PlanID, r.plan.Revision)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			_ = rows.Scan(&id)
			revoked = append(revoked, id)
		}
		rows.Close()
		facts, err := loadBotFacts(ctx, tx, r.botID, r.plan.RequestedBy)
		if err != nil {
			return err
		}
		policy, err := LoadReviewPolicy(ctx, tx, r.botID)
		if err != nil {
			return err
		}
		current, err := activeReviewers(ctx, tx, &r.plan)
		if err != nil {
			return err
		}
		var added []string
		for _, source := range []string{SourceLead, SourceGroup, SourceAdmin} {
			if len(current)+len(added) >= required {
				break
			}
			people, err := tier(ctx, tx, source, facts, policy.GroupID, r.plan.RequestedBy)
			if err != nil {
				return err
			}
			for _, c := range people {
				tag, err := tx.Exec(ctx, `INSERT INTO plan_review_assignments(plan_id,revision,reviewer_id,source) VALUES ($1,$2,$3,'reassigned')
					ON CONFLICT (plan_id,revision,reviewer_id) DO UPDATE SET revoked_at=NULL, source='reassigned', assigned_at=clock_timestamp()
					WHERE plan_review_assignments.revoked_at IS NOT NULL`, r.plan.PlanID, r.plan.Revision, c.ID)
				if err != nil {
					return err
				}
				if tag.RowsAffected() > 0 {
					added = append(added, c.ID)
				}
			}
		}
		if err := audit.Append(ctx, tx, audit.Entry{Actor: "system:reviewers", Action: "plan.reviewer.reassign", Target: "plan:" + r.plan.PlanID,
			Detail: map[string]any{"revision": r.plan.Revision, "revoked": revoked, "added": added}}); err != nil {
			return err
		}
		return notifyReviewers(ctx, tx, &r.plan, added, notify.TypeReviewPending, "原评审人已不可用，待审方案已转交给你", "reassigned")
	})
	return did, err
}

// remindOne reminds the reviewers of one plan pending longer than remind_after_hours.
func (s ReviewSweeper) remindOne(ctx context.Context) (bool, error) {
	did := false
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		now, err := s.now(ctx, tx)
		if err != nil {
			return err
		}
		var plan Plan
		err = tx.QueryRow(ctx, `SELECT req.plan_id::text, rev.revision, req.requested_by::text `+pendingRevisions+`
			AND m.reminded_at IS NULL AND rev.created_at+make_interval(hours=>m.remind_after_hours)<=$1
			ORDER BY rev.created_at LIMIT 1 FOR UPDATE OF m SKIP LOCKED`, now).Scan(&plan.PlanID, &plan.Revision, &plan.RequestedBy)
		if err == pgx.ErrNoRows {
			return nil
		}
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE plan_review_meta SET reminded_at=$3 WHERE plan_id=$1 AND revision=$2 AND reminded_at IS NULL`, plan.PlanID, plan.Revision, now)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		did = true
		reviewers, err := activeReviewers(ctx, tx, &plan)
		if err != nil {
			return err
		}
		if err := audit.Append(ctx, tx, audit.Entry{Actor: "system:reviewers", Action: "plan.review.remind", Target: "plan:" + plan.PlanID,
			Detail: map[string]any{"revision": plan.Revision, "reviewers": reviewers}}); err != nil {
			return err
		}
		return notifyReviewers(ctx, tx, &plan, reviewers, notify.TypeReviewDueSoon, "待审方案等待较久，请尽快处理", "remind")
	})
	return did, err
}

// escalateOne adds the team lead (or admins when the team has none) to one plan pending longer than
// escalate_after_hours, or within an hour of expiring, whichever comes first.
func (s ReviewSweeper) escalateOne(ctx context.Context) (bool, error) {
	did := false
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		now, err := s.now(ctx, tx)
		if err != nil {
			return err
		}
		var plan Plan
		var botID string
		err = tx.QueryRow(ctx, `SELECT req.plan_id::text, rev.revision, req.requested_by::text, req.bot_id::text `+pendingRevisions+`
			AND m.escalated_at IS NULL AND LEAST(rev.created_at+make_interval(hours=>m.escalate_after_hours), rev.expires_at-interval '1 hour')<=$1
			ORDER BY rev.created_at LIMIT 1 FOR UPDATE OF m SKIP LOCKED`, now).Scan(&plan.PlanID, &plan.Revision, &plan.RequestedBy, &botID)
		if err == pgx.ErrNoRows {
			return nil
		}
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE plan_review_meta SET escalated_at=$3 WHERE plan_id=$1 AND revision=$2 AND escalated_at IS NULL`, plan.PlanID, plan.Revision, now)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		did = true
		facts, err := loadBotFacts(ctx, tx, botID, plan.RequestedBy)
		if err != nil {
			return err
		}
		targets, err := tier(ctx, tx, SourceLead, facts, "", plan.RequestedBy)
		if err != nil {
			return err
		}
		if len(targets) == 0 {
			if targets, err = tier(ctx, tx, SourceAdmin, facts, "", plan.RequestedBy); err != nil {
				return err
			}
		}
		var added []string
		for _, c := range targets {
			tag, err := tx.Exec(ctx, `INSERT INTO plan_review_assignments(plan_id,revision,reviewer_id,source) VALUES ($1,$2,$3,'escalated')
				ON CONFLICT (plan_id,revision,reviewer_id) DO UPDATE SET revoked_at=NULL, source='escalated' WHERE plan_review_assignments.revoked_at IS NOT NULL`,
				plan.PlanID, plan.Revision, c.ID)
			if err != nil {
				return err
			}
			if tag.RowsAffected() > 0 {
				added = append(added, c.ID)
			}
		}
		existing, err := activeReviewers(ctx, tx, &plan)
		if err != nil {
			return err
		}
		if err := audit.Append(ctx, tx, audit.Entry{Actor: "system:reviewers", Action: "plan.review.escalate", Target: "plan:" + plan.PlanID,
			Detail: map[string]any{"revision": plan.Revision, "added": added}}); err != nil {
			return err
		}
		return notifyReviewers(ctx, tx, &plan, existing, notify.TypeReviewEscalated, "待审方案超时未处理，已升级", "escalate")
	})
	return did, err
}
