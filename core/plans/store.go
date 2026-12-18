package plans

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/inbox"
	"github.com/yangguangdijia/warden/core/notify"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/db"
	"github.com/yangguangdijia/warden/internal/httpx"
)

type Service struct {
	Pool *pgxpool.Pool
	Gate *grants.Gate
}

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
		CASE WHEN owner.id<>viewer.id AND NOT owner.disabled AND b.team<>'' AND EXISTS (SELECT 1 FROM user_teams ut WHERE ut.user_id=owner.id AND ut.team=b.team) THEN owner.id::text ELSE '' END, b.team,
		b.status='running' AND (b.expires_at IS NULL OR b.expires_at>clock_timestamp()) AND ver.status='active'
		FROM bots b JOIN users owner ON owner.id=b.owner_id
		JOIN bot_versions ver ON ver.bot_id=b.id AND ver.version=b.current_version JOIN charters c ON c.id=ver.charter_id
		JOIN users viewer ON viewer.id=$1 AND NOT viewer.disabled
		WHERE (b.id::text=$2 OR b.name=$2) AND ((b.team='' AND b.owner_id=viewer.id) OR (b.team<>'' AND EXISTS (SELECT 1 FROM user_teams ut WHERE ut.user_id=viewer.id AND ut.team=b.team)))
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

// planActionable: the viewer is the requester (own plans) or a reviewer whose assignment is still valid
// (see validAssignment), or an active delegate of one.
const planActionable = `((viewer.id=req.requested_by AND ((b.team='' AND b.owner_id=viewer.id) OR (b.team<>'' AND EXISTS (SELECT 1 FROM user_teams ut WHERE ut.user_id=viewer.id AND ut.team=b.team))))
		OR (viewer.id=rev.reviewer_id AND viewer.id=b.owner_id AND b.team<>'' AND EXISTS (SELECT 1 FROM user_teams ut WHERE ut.user_id=viewer.id AND ut.team=b.team))
		OR EXISTS (SELECT 1 FROM plan_review_assignments a JOIN users u ON u.id=a.reviewer_id WHERE a.plan_id=rev.plan_id AND a.revision=rev.revision
			AND ` + validAssignment + `
			AND (a.reviewer_id=viewer.id OR EXISTS (SELECT 1 FROM review_delegations d WHERE d.user_id=a.reviewer_id AND d.delegate_id=viewer.id
				AND d.revoked_at IS NULL AND clock_timestamp()>=d.starts_at AND clock_timestamp()<d.ends_at))))`

// planVisibility adds the read-only ledger roles: admin, security and auditor see every plan.
const planVisibility = `(` + planActionable + ` OR viewer.roles && ARRAY['admin','security','auditor']::text[])`

func readPlan(ctx context.Context, query db.Querier, actorID, planID string, revision int) (*Plan, error) {
	if !planIDFormat.MatchString(planID) {
		return nil, notFound(pgx.ErrNoRows)
	}
	var plan Plan
	err := query.QueryRow(ctx, `SELECT req.id, req.plan_id, req.requested_by, rev.revision, rev.digest, rev.expires_at, rev.draft,
		CASE WHEN dec.decision='approve' THEN 'approved' WHEN dec.decision='reject' THEN 'rejected' WHEN dec.decision='return' THEN 'changes_requested'
		WHEN rev.expires_at<=clock_timestamp() THEN 'expired' ELSE rev.intake_status END,
		CASE WHEN dec.decision IS NOT NULL THEN jsonb_build_object('decision',dec.decision,'reason',dec.reason,'by',dec.reviewer_id,'at',dec.decided_at) END
		FROM plan_requests req JOIN bots b ON b.id=req.bot_id AND b.team=req.team
		JOIN users viewer ON viewer.id=$1 AND NOT viewer.disabled
		JOIN plan_revisions rev ON rev.plan_id=req.plan_id AND rev.revision=COALESCE(NULLIF($3::int,0),req.current_revision)
		LEFT JOIN plan_decisions dec ON dec.plan_id=rev.plan_id AND dec.revision=rev.revision
		WHERE req.plan_id=$2 AND `+planVisibility, actorID, planID, revision).
		Scan(&plan.RequestID, &plan.PlanID, &plan.RequestedBy, &plan.Revision, &plan.Digest, &plan.ExpiresAt, &plan.Draft, &plan.Status, &plan.Review)
	if err != nil {
		return nil, notFound(err)
	}
	if err := attachPlanning(ctx, query, &plan); err != nil {
		return nil, err
	}
	if plan.ReviewState, err = loadReviewState(ctx, query, actorID, &plan); err != nil {
		return nil, err
	}
	if plan.Status == "approved" {
		if grant, gerr := (&grants.PGStore{}).GetByPlanRevision(ctx, query, plan.PlanID, plan.Revision); gerr == nil && grant != nil {
			plan.Grant = grant
			plan.TaskID = grant.TaskID
		}
	}
	return &plan, nil
}

func (service Service) Get(ctx context.Context, actor *bots.User, planID string, revision int) (*Plan, error) {
	return readPlan(ctx, service.Pool, actor.ID, planID, revision)
}

// ListPending returns at most limit current, unexpired, undecided review plans.
func (service Service) ListPending(ctx context.Context, actor *bots.User, limit int) ([]Plan, bool, error) {
	return service.listPending(ctx, actor, limit, false)
}

// ListReviewInbox limits the queue to decisions the viewer can still make.
// Filter before LIMIT: a requester's own plans and votes already cast must not
// displace reviews further down the queue. Decide still rechecks under lock.
func (service Service) ListReviewInbox(ctx context.Context, actor *bots.User, limit int) ([]Plan, bool, error) {
	return service.listPending(ctx, actor, limit, true)
}

// Use the latest attempt's digest, as in attachPlanning: a replan invalidates
// earlier votes even when the revision number does not change.
const inboxJoins = `LEFT JOIN plan_review_meta meta ON meta.plan_id=rev.plan_id AND meta.revision=rev.revision
		LEFT JOIN LATERAL (SELECT r.status, r.combined_digest FROM plan_planning_runs r
			WHERE r.plan_id=rev.plan_id AND r.revision=rev.revision ORDER BY r.attempt DESC LIMIT 1) run ON rev.planning_required`

const inboxScope = `viewer.id<>req.requested_by AND (NOT rev.planning_required OR run.status='ready') AND (
		(meta.plan_id IS NULL AND viewer.id=rev.reviewer_id AND viewer.id=b.owner_id AND b.team<>''
			AND EXISTS (SELECT 1 FROM user_teams ut WHERE ut.user_id=viewer.id AND ut.team=b.team))
		OR (meta.plan_id IS NOT NULL AND EXISTS (
			SELECT 1 FROM plan_review_assignments a JOIN users u ON u.id=a.reviewer_id
			WHERE a.plan_id=rev.plan_id AND a.revision=rev.revision AND ` + validAssignment + `
			AND (a.reviewer_id=viewer.id OR (a.reviewer_id<>req.requested_by AND EXISTS (
				SELECT 1 FROM review_delegations d JOIN users me ON me.id=d.delegate_id
				WHERE d.user_id=a.reviewer_id AND d.delegate_id=viewer.id AND ` + validDelegate + `)))
			AND NOT EXISTS (SELECT 1 FROM plan_approvals v WHERE v.plan_id=rev.plan_id AND v.revision=rev.revision
				AND v.digest=COALESCE(run.combined_digest,rev.digest)
				AND (v.reviewer_id IN (viewer.id,a.reviewer_id) OR v.on_behalf_of IN (viewer.id,a.reviewer_id)))
		)))`

func (service Service) listPending(ctx context.Context, actor *bots.User, limit int, inbox bool) ([]Plan, bool, error) {
	if limit < 1 || limit > 100 {
		return nil, false, httpx.Errf(400, "invalid_limit", "limit 须为 1 至 100 的整数")
	}
	joins, scope := "", planActionable
	if inbox {
		joins, scope = inboxJoins, inboxScope
	}
	rows, err := service.Pool.Query(ctx, `SELECT req.id, req.plan_id, req.requested_by, rev.revision, rev.digest, rev.expires_at, rev.draft
		FROM plan_requests req JOIN bots b ON b.id=req.bot_id AND b.team=req.team
		JOIN users viewer ON viewer.id=$1 AND NOT viewer.disabled
		JOIN plan_revisions rev ON rev.plan_id=req.plan_id AND rev.revision=req.current_revision
		LEFT JOIN plan_decisions dec ON dec.plan_id=rev.plan_id AND dec.revision=rev.revision
		`+joins+`
		WHERE rev.intake_status='pending_review' AND rev.expires_at>clock_timestamp() AND dec.decision IS NULL AND `+scope+`
		ORDER BY `+PriorityOrderSQL+`, req.due_at ASC NULLS LAST, rev.created_at DESC, req.plan_id DESC LIMIT $2`, actor.ID, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	result := make([]Plan, 0, limit)
	for rows.Next() {
		var plan Plan
		if err := rows.Scan(&plan.RequestID, &plan.PlanID, &plan.RequestedBy, &plan.Revision, &plan.Digest, &plan.ExpiresAt, &plan.Draft); err != nil {
			return nil, false, err
		}
		plan.Status = "pending_review"
		result = append(result, plan)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	rows.Close()
	for i := range result {
		if err := attachPlanning(ctx, service.Pool, &result[i]); err != nil {
			return nil, false, err
		}
	}
	more := len(result) > limit
	if more {
		result = result[:limit]
	}
	return result, more, nil
}

func lockedPlan(ctx context.Context, tx pgx.Tx, actor *bots.User, planID string) (*Plan, error) {
	if !planIDFormat.MatchString(planID) {
		return nil, notFound(pgx.ErrNoRows)
	}
	var id string
	err := tx.QueryRow(ctx, `SELECT req.id FROM plan_requests req JOIN bots b ON b.id=req.bot_id AND b.team=req.team
		JOIN users viewer ON viewer.id=$1 AND NOT viewer.disabled
		JOIN plan_revisions rev ON rev.plan_id=req.plan_id AND rev.revision=req.current_revision
		WHERE req.plan_id=$2 AND `+planActionable+`
		FOR UPDATE OF req FOR SHARE OF b,viewer`, actor.ID, planID).Scan(&id)
	if err != nil {
		return nil, notFound(err)
	}
	return readPlan(ctx, tx, actor.ID, planID, 0)
}

func record(ctx context.Context, tx pgx.Tx, actor *bots.User, action, recipient, message string, plan *Plan) error {
	return recordAs(ctx, tx, actor, "", action, recipient, message, plan)
}

// recordAs writes the notice and audit entry; onBehalfOf names the reviewer a delegate acted for ("代 X 审批").
func recordAs(ctx context.Context, tx pgx.Tx, actor *bots.User, onBehalfOf, action, recipient, message string, plan *Plan) error {
	if recipient != "" {
		link := fmt.Sprintf("/api/v3/plans/%s?revision=%d", plan.PlanID, plan.Revision)
		if err := inbox.Add(ctx, tx, recipient, "plan", message, fmt.Sprintf("方案 %s · 修订 %d", plan.PlanID, plan.Revision), link); err != nil {
			return err
		}
	}
	detail := map[string]any{"requestId": plan.RequestID, "revision": plan.Revision, "digest": plan.Digest, "status": plan.Status}
	if d := plan.Draft; d.Priority != "" || d.DueAt != nil || len(d.Links) > 0 || len(d.Attachments) > 0 || d.Source != nil {
		if d.Priority != "" {
			detail["priority"] = d.Priority
		}
		if d.DueAt != nil {
			detail["dueAt"] = d.DueAt.UTC().Format(time.RFC3339)
		}
		if len(d.Links) > 0 {
			detail["links"] = d.Links
		}
		if len(d.Attachments) > 0 {
			files := make([]map[string]any, 0, len(d.Attachments))
			for _, a := range d.Attachments {
				files = append(files, map[string]any{"name": a.Name, "sha256": a.SHA256, "size": a.Size, "mime": a.Mime})
			}
			detail["attachments"] = files
		}
		if d.Source != nil {
			detail["source"] = d.Source
		}
	}
	if plan.Grant != nil {
		detail["grantId"] = plan.Grant.ID
	}
	if plan.TaskID != "" {
		detail["taskId"] = plan.TaskID
	}
	entry := audit.Entry{Actor: "user:" + actor.Username, Action: action, Target: "plan:" + plan.PlanID, Detail: detail}
	if onBehalfOf != "" {
		entry.OnBehalfOf = "user:" + onBehalfOf
		detail["onBehalfOf"] = onBehalfOf
		detail["note"] = "代 " + onBehalfOf + " 审批"
	}
	if plan.ReviewState != nil && len(plan.ReviewState.Approvals) > 0 {
		detail["approvals"] = len(plan.ReviewState.Approvals)
		detail["requiredApprovals"] = plan.ReviewState.Required
	}
	return audit.Append(ctx, tx, entry)
}

func addRevision(ctx context.Context, tx pgx.Tx, actor *bots.User, plan *Plan, draft Draft, details Details) error {
	stored, err := storeAttachments(ctx, tx, plan.PlanID, actor.ID, details.Attachments)
	if err != nil {
		return err
	}
	details.Attachments = stored
	draft.Details = details
	draft.Questions = draft.questions()
	if draft.Steps == nil {
		draft.Steps = []string{}
	}
	plan.Status = "pending_review"
	var resolution Resolution
	if len(draft.Questions) != 0 {
		plan.Status, draft.ReviewerID = "needs_clarification", ""
	} else {
		var err error
		resolution, err = ResolveReviewers(ctx, tx, draft.BotID, plan.RequestedBy, draft.Steps, details, draft.TargetScope)
		if err != nil {
			return err
		}
		draft.ReviewerID = ""
		if resolution.Ready() {
			draft.ReviewerID = resolution.Reviewers[0].ID
		} else {
			plan.Status = "awaiting_reviewer"
		}
	}
	plan.Draft = draft
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()+interval '24 hours'`).Scan(&plan.ExpiresAt); err != nil {
		return err
	}
	plan.ExpiresAt = plan.ExpiresAt.UTC()
	digest, err := revisionDigest(plan, draft)
	if err != nil {
		return err
	}
	plan.Digest = digest
	if _, err := tx.Exec(ctx, `UPDATE plan_requests SET priority=COALESCE(NULLIF($2,''),'normal'), due_at=$3 WHERE plan_id=$1`,
		plan.PlanID, draft.Priority, draft.DueAt); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO plan_revisions(plan_id,revision,bot_id,bot_version,requested_by,reviewer_id,intake_status,draft,digest,expires_at,planning_required)
		VALUES ($1,$2,$3,$4,$5,NULLIF($6::text,'')::uuid,$7,$8,$9,$10,$7='pending_review' AND $11)`, plan.PlanID, plan.Revision, draft.BotID, draft.BotVersion, plan.RequestedBy,
		draft.ReviewerID, plan.Status, draft, digest, plan.ExpiresAt, len(draft.Steps) > 0); err != nil {
		return err
	}
	if plan.Status != "needs_clarification" {
		if err := writeAssignments(ctx, tx, plan, resolution); err != nil {
			return err
		}
	}
	message := "有新的待审需求方案"
	// 没有已审查工具步骤的方案无从规划（也不能被批准，只能退回或澄清），不进入规划阶段。
	if plan.Status == "pending_review" && len(draft.Steps) > 0 {
		// 先规划后审批：评审前先跑一次只读规划。
		if _, err := insertPlanningAttempt(ctx, tx, plan, "user:"+actor.Username); err != nil {
			return err
		}
		message = "有新的需求方案，执行计划生成后可审阅"
		plan.Status, plan.Planning = StatusPlanning, &PlanningInfo{Attempt: 1, Status: "pending"}
	}
	if err := record(ctx, tx, actor, "plan.revision.create", "", "", plan); err != nil {
		return err
	}
	if plan.Status != "pending_review" && plan.Status != StatusPlanning {
		return nil
	}
	recipients := []string{}
	for _, list := range [][]Candidate{resolution.Reviewers, resolution.Security} {
		for _, c := range list {
			recipients = append(recipients, c.ID)
		}
	}
	if resolution.Fallback == SourceAdmin {
		message += "（团队内无可用评审人，已转给管理员）"
	}
	return notifyReviewers(ctx, tx, plan, recipients, notify.TypeReviewPending, message, "pending")
}

func (service Service) Submit(ctx context.Context, actor *bots.User, input Submission) (*Plan, error) {
	var plan *Plan
	err := db.Tx(ctx, service.Pool, func(tx pgx.Tx) error {
		var err error
		plan, err = SubmitTx(ctx, tx, actor, input)
		return err
	})
	return plan, err
}

// SubmitTx submits a requirement inside the caller's transaction (used by schedules and
// watches so generating the requirement and advancing the rule commit together).
func SubmitTx(ctx context.Context, tx pgx.Tx, actor *bots.User, input Submission) (*Plan, error) {
	if err := input.Details.normalize(); err != nil {
		return nil, err
	}
	if err := checkKey(input.IdempotencyKey); err != nil {
		return nil, err
	}
	input.DraftID = strings.TrimSpace(input.DraftID)
	if input.DraftID != "" && !planIDFormat.MatchString(input.DraftID) {
		return nil, httpx.Errf(400, "invalid_draft", "需求草稿无效")
	}
	plan := &Plan{RequestedBy: actor.ID, Revision: 1}
	err := func() error {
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
			same, err := submissionMatches(previous, original.Draft.BotID, input.Details.forDigest(), input.Steps, input.TargetScope)
			if err != nil {
				return err
			}
			if !same || (botRef != original.Draft.BotID && botRef != original.Draft.Bot) {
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
		signature, err := submissionDigest(draft.BotID, input.Details.forDigest(), input.Steps, input.TargetScope)
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO plan_requests(requested_by,bot_id,team,current_revision,idempotency_key,submission_digest)
			VALUES ($1,$2,$3,1,$4,$5) RETURNING id,plan_id`,
			actor.ID, draft.BotID, team, input.IdempotencyKey, signature).Scan(&plan.RequestID, &plan.PlanID); err != nil {
			return err
		}
		source := input.Source
		if input.DraftID != "" {
			var fromDraft Source
			err := tx.QueryRow(ctx, `UPDATE request_drafts SET consumed_at=clock_timestamp(), plan_id=$3
				WHERE id=$1 AND user_id=$2 AND consumed_at IS NULL AND expires_at>clock_timestamp() RETURNING source`,
				input.DraftID, actor.ID, plan.PlanID).Scan(&fromDraft)
			if errors.Is(err, pgx.ErrNoRows) {
				return httpx.Errf(409, "draft_unavailable", "需求草稿已提交、已过期或不属于你")
			}
			if err != nil {
				return err
			}
			if fromDraft.Kind != "" {
				source = &fromDraft
			}
		}
		if source != nil {
			if _, err := tx.Exec(ctx, `UPDATE plan_requests SET source=$2 WHERE plan_id=$1`, plan.PlanID, source); err != nil {
				return err
			}
		}
		draft.Steps, draft.TargetScope, draft.Source, draft.IntentInput = input.Steps, input.TargetScope, source, input.IntentInput
		return addRevision(ctx, tx, actor, plan, draft, input.Details)
	}()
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
		deviation := false
		if current.Status == "approved" {
			if deviation, err = deviationOpen(ctx, tx, current.TaskID); err != nil {
				return err
			}
		}
		if current.Status == "rejected" || (current.Status == "approved" && !deviation) {
			return httpx.Errf(409, "plan_closed", "已终结的需求不能重新开启")
		}
		draft, _, err := botDraft(ctx, tx, actor.ID, current.Draft.BotID)
		if err != nil {
			return err
		}
		plan = &Plan{RequestID: current.RequestID, PlanID: current.PlanID, RequestedBy: actor.ID, Revision: current.Revision + 1}
		if _, err := tx.Exec(ctx, `UPDATE plan_requests SET current_revision=$2 WHERE plan_id=$1`, planID, plan.Revision); err != nil {
			return err
		}
		draft.Steps, draft.TargetScope = input.Steps, input.TargetScope
		draft.Source, draft.IntentInput = current.Draft.Source, current.Draft.IntentInput
		return addRevision(ctx, tx, actor, plan, draft, input.Details)
	})
	return plan, err
}

type pgApprovalTx struct {
	tx       pgx.Tx
	grants   *grants.PGStore
	actor    *bots.User
	onBehalf string // username of the reviewer the actor stands in for
}

func (p *pgApprovalTx) LoadForApproval(ctx context.Context, actor *bots.User, planID string) (*ApprovalContext, error) {
	plan, err := lockedPlan(ctx, p.tx, actor, planID)
	if err != nil {
		return nil, err
	}
	var currentOwner, team, yaml string
	var currentVersion int
	var botRunning bool
	var ownerScopes, reqScopes []byte
	var now time.Time
	err = p.tx.QueryRow(ctx, `SELECT b.owner_id::text, b.team, b.current_version,
		b.status='running' AND (b.expires_at IS NULL OR b.expires_at>clock_timestamp()) AND ver.status='active',
		c.yaml, o.scopes, r.scopes, clock_timestamp()
		FROM bots b
		JOIN bot_versions ver ON ver.bot_id=b.id AND ver.version=b.current_version
		JOIN charters c ON c.id=ver.charter_id
		JOIN users o ON o.id=b.owner_id
		JOIN users r ON r.id=$2
		WHERE b.id=$1`, plan.Draft.BotID, plan.RequestedBy).
		Scan(&currentOwner, &team, &currentVersion, &botRunning, &yaml, &ownerScopes, &reqScopes, &now)
	if err != nil {
		return nil, err
	}
	parsedCharter, err := charter.Parse(yaml)
	if err != nil {
		return nil, err
	}
	var oScope, rScope charter.Scope
	_ = json.Unmarshal(ownerScopes, &oScope)
	_ = json.Unmarshal(reqScopes, &rScope)
	stop, err := grants.ActiveEStop(ctx, p.tx, plan.Draft.BotID, team)
	if err != nil {
		return nil, err
	}
	var el *Eligibility
	var hasMeta bool
	if err := p.tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM plan_review_meta WHERE plan_id=$1 AND revision=$2)`, plan.PlanID, plan.Revision).Scan(&hasMeta); err != nil {
		return nil, err
	}
	if hasMeta {
		if el, err = eligibilityFor(ctx, p.tx, actor.ID, plan, plan.Draft.BotID); err != nil {
			return nil, err
		}
		p.onBehalf = el.OnBehalfName
	}
	return &ApprovalContext{
		Eligibility:    el,
		Plan:           plan,
		BotTeam:        team,
		BotRunning:     botRunning,
		BotOwnerID:     currentOwner,
		CurrentVersion: currentVersion,
		Charter:        parsedCharter,
		OwnerScope:     oScope,
		RequesterScope: rScope,
		ActiveEStop:    stop,
		Now:            now.UTC(),
	}, nil
}

func (p *pgApprovalTx) FindDecisionByKey(ctx context.Context, planID, reviewerID, key string) (*Plan, DecisionRecord, bool, error) {
	rec := DecisionRecord{PlanID: planID, ReviewerID: reviewerID, Key: key}
	err := p.tx.QueryRow(ctx, `SELECT revision,decision,reason,grant_options_digest FROM plan_decisions WHERE plan_id=$1 AND reviewer_id=$2 AND idempotency_key=$3`,
		planID, reviewerID, key).Scan(&rec.Revision, &rec.Decision, &rec.Reason, &rec.OptionsDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, DecisionRecord{}, false, nil
	}
	if err != nil {
		return nil, DecisionRecord{}, false, err
	}
	existing, err := readPlan(ctx, p.tx, p.actor.ID, planID, rec.Revision)
	if err != nil {
		return nil, DecisionRecord{}, false, err
	}
	return existing, rec, true, nil
}

func (p *pgApprovalTx) RecordDecision(ctx context.Context, rec DecisionRecord) error {
	_, err := p.tx.Exec(ctx, `INSERT INTO plan_decisions(plan_id,revision,reviewer_id,idempotency_key,decision,reason,grant_options_digest,on_behalf_of)
		VALUES ($1,$2,$3,$4,$5,$6,$7,NULLIF($8::text,'')::uuid)`, rec.PlanID, rec.Revision, rec.ReviewerID, rec.Key, rec.Decision, rec.Reason, rec.OptionsDigest, rec.OnBehalfOf)
	return err
}

func (p *pgApprovalTx) FindVoteByKey(ctx context.Context, planID, reviewerID, key string) (int, string, bool, error) {
	var revision int
	var reason string
	err := p.tx.QueryRow(ctx, `SELECT revision, reason FROM plan_approvals WHERE plan_id=$1 AND reviewer_id=$2 AND idempotency_key=$3`,
		planID, reviewerID, key).Scan(&revision, &reason)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, "", false, nil
	}
	return revision, reason, err == nil, err
}

func (p *pgApprovalTx) RecordVote(ctx context.Context, plan *Plan, actor *bots.User, el *Eligibility, key, reason string) error {
	if _, err := p.tx.Exec(ctx, `INSERT INTO plan_approvals(plan_id,revision,reviewer_id,on_behalf_of,as_security,idempotency_key,reason,digest)
		VALUES ($1,$2,$3,NULLIF($4::text,'')::uuid,$5,$6,$7,$8)`, plan.PlanID, plan.Revision, actor.ID, el.OnBehalfOf, el.AsSecurity, key, reason, plan.Digest); err != nil {
		return err
	}
	others, err := activeReviewers(ctx, p.tx, plan)
	if err != nil {
		return err
	}
	pending := others[:0]
	for _, id := range others {
		if id == actor.ID || id == el.OnBehalfOf || slices.ContainsFunc(el.Votes, func(v Vote) bool { return v.ReviewerID == id || v.OnBehalfOf == id }) {
			continue
		}
		pending = append(pending, id)
	}
	return notifyReviewers(ctx, p.tx, plan, pending, notify.TypeReviewPending, "方案已有评审人批准，还需要你的批准", fmt.Sprintf("vote:%s", actor.ID))
}

func (p *pgApprovalTx) IssueGrant(ctx context.Context, team string, req grants.IssueRequest) (*grants.ExecutionGrant, error) {
	return p.grants.IssueTx(ctx, p.tx, team, req)
}

func (p *pgApprovalTx) EnqueueTask(ctx context.Context, plan *Plan, grant *grants.ExecutionGrant, actor *bots.User) (string, error) {
	scope := grant.TargetScope
	input, intent, err := composeTaskInput(ctx, p.tx, plan)
	if err != nil {
		return "", err
	}
	return tasks.Insert(ctx, p.tx, tasks.Spec{
		BotID:       plan.Draft.BotID,
		BotVersion:  plan.Draft.BotVersion,
		RequestedBy: plan.RequestedBy,
		Source:      "plan",
		Title:       tasks.Clip(Redact(plan.Draft.Input), 60),
		Input:       input,
		IntentInput: &intent,
		GrantID:     grant.ID,
		ScopeCap:    &scope,
		Actor:       "user:" + actor.Username,
	})
}

func (p *pgApprovalTx) BindGrantTask(ctx context.Context, grant *grants.ExecutionGrant, taskID string) error {
	return p.grants.BindTaskTx(ctx, p.tx, grant, taskID)
}

func (p *pgApprovalTx) RecordAuditAndNotice(ctx context.Context, actor *bots.User, action, recipient, message string, plan *Plan) error {
	return recordAs(ctx, p.tx, actor, p.onBehalf, action, recipient, message, plan)
}

func (p *pgApprovalTx) ReloadPlan(ctx context.Context, actor *bots.User, planID string) (*Plan, error) {
	return readPlan(ctx, p.tx, actor.ID, planID, 0)
}

func (service Service) Decide(ctx context.Context, actor *bots.User, planID string, input Decision) (*Plan, error) {
	coord := ApproveCoordinator{
		Gate: service.Gate,
		Run: func(ctx context.Context, fn func(tx ApprovalTx) error) error {
			return db.Tx(ctx, service.Pool, func(tx pgx.Tx) error {
				return fn(&pgApprovalTx{
					tx:     tx,
					grants: &grants.PGStore{Pool: service.Pool, Gate: service.Gate},
					actor:  actor,
				})
			})
		},
	}
	return coord.Decide(ctx, actor, planID, input)
}
