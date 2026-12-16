package plans

import (
	"context"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// ApprovalContext supplies the locked plan, bot charter, scopes, and live E-Stop state inside a transaction.
type ApprovalContext struct {
	Plan           *Plan
	BotTeam        string
	BotRunning     bool
	BotOwnerID     string
	CurrentVersion int
	Charter        *charter.Charter
	OwnerScope     charter.Scope
	RequesterScope charter.Scope
	ActiveEStop    string
	Now            time.Time
}

// ApprovalTx abstracts the atomic transaction steps for Approve -> IssueGrant -> Enqueue -> Bind -> Audit/Notify.
// Any error returned by any step rolls back the entire transaction.
type ApprovalTx interface {
	LoadForApproval(ctx context.Context, actor *bots.User, planID string) (*ApprovalContext, error)
	FindDecisionByKey(ctx context.Context, planID, reviewerID, key string) (*Plan, DecisionRecord, bool, error)
	RecordDecision(ctx context.Context, rec DecisionRecord) error
	IssueGrant(ctx context.Context, team string, req grants.IssueRequest) (*grants.ExecutionGrant, error)
	EnqueueTask(ctx context.Context, plan *Plan, grant *grants.ExecutionGrant, actor *bots.User) (string, error)
	BindGrantTask(ctx context.Context, grant *grants.ExecutionGrant, taskID string) error
	RecordAuditAndNotice(ctx context.Context, actor *bots.User, action, recipient, message string, plan *Plan) error
	ReloadPlan(ctx context.Context, actor *bots.User, planID string) (*Plan, error)
}

// TxRunner runs fn inside an atomic transaction, rolling back if fn returns an error.
type TxRunner func(ctx context.Context, fn func(tx ApprovalTx) error) error

// ApproveCoordinator executes the P0 atomic Decision / Approve -> Grant -> Enqueue workflow
// against any ACID ApprovalTx implementation (PostgreSQL or in-memory test double).
type ApproveCoordinator struct {
	Gate *grants.Gate
	Run  TxRunner
}

// Decide executes return, reject, or atomic approve -> ExecutionGrant -> task enqueue.
func (c ApproveCoordinator) Decide(ctx context.Context, actor *bots.User, planID string, input Decision) (*Plan, error) {
	if err := checkKey(input.IdempotencyKey); err != nil {
		return nil, err
	}
	input.Reason = strings.TrimSpace(input.Reason)
	switch input.Decision {
	case "return", "reject":
		if input.Reason == "" || utf8.RuneCountInString(input.Reason) > 1000 || strings.ContainsRune(input.Reason, 0) {
			return nil, httpx.Errf(http.StatusBadRequest, "invalid_reason", "请填写 1–1000 字的处理原因")
		}
	case "approve":
		if utf8.RuneCountInString(input.Reason) > 1000 || strings.ContainsRune(input.Reason, 0) {
			return nil, httpx.Errf(http.StatusBadRequest, "invalid_reason", "处理原因不能超过 1000 字且不能含空字符")
		}
	default:
		return nil, httpx.Errf(http.StatusBadRequest, "invalid_decision", "决策须为 return、reject 或 approve")
	}

	optionsDigest, err := GrantOptionsDigest(input.Grant)
	if err != nil {
		return nil, err
	}
	var result *Plan
	err = c.Run(ctx, func(tx ApprovalTx) error {
		ac, err := tx.LoadForApproval(ctx, actor, planID)
		if err != nil {
			return err
		}
		plan := ac.Plan
		if actor.ID == plan.RequestedBy || actor.ID != plan.Draft.ReviewerID {
			return httpx.Errf(http.StatusForbidden, "not_reviewer", "只有指派且当前有权的 Bot 负责人能处理方案")
		}
		if err := input.Expected.check(plan); err != nil {
			return err
		}
		if actor.ID != ac.BotOwnerID {
			return httpx.Errf(http.StatusForbidden, "not_reviewer", "Bot 负责人已变更")
		}
		existing, prev, found, err := tx.FindDecisionByKey(ctx, planID, actor.ID, input.IdempotencyKey)
		if err != nil {
			return err
		}
		if found {
			if prev.Revision != input.Revision || prev.Decision != input.Decision || prev.Reason != input.Reason {
				return httpx.Errf(http.StatusConflict, "key_conflict", "幂等键已用于不同决策")
			}
			if prev.OptionsDigest != nil {
				if *prev.OptionsDigest != optionsDigest {
					return grants.ReplayMismatchError()
				}
			} else if !legacyReplayMatches(existing, input.Grant) {
				return grants.ReplayMismatchError()
			}
			result = existing
			return nil
		}
		record := DecisionRecord{PlanID: planID, Revision: plan.Revision, ReviewerID: actor.ID, Key: input.IdempotencyKey,
			Decision: input.Decision, Reason: input.Reason, OptionsDigest: &optionsDigest}
		// A revision whose read-only planning failed can still be returned or rejected.
		planningFailedClose := plan.Status == StatusPlanningFailed && input.Decision != "approve"
		if plan.Review != nil || (plan.Status != "pending_review" && !planningFailedClose) {
			return httpx.Errf(http.StatusConflict, "plan_closed", "本版本已处理、未待审或已过期")
		}
		if input.Decision == "approve" {
			if !c.Gate.Enabled() {
				return grants.ExecutionDisabledError()
			}
			if !ac.BotRunning || ac.CurrentVersion != plan.Draft.BotVersion ||
				(ac.Charter != nil && plan.Draft.CharterDigest != "" && ac.Charter.Digest() != plan.Draft.CharterDigest) {
				return httpx.Errf(http.StatusConflict, "bot_unavailable", "Bot 状态、版本或 Charter 已变更，请重新提交修订方案")
			}
			if strings.TrimSpace(ac.ActiveEStop) != "" {
				return grants.EStopBlockedError(ac.ActiveEStop)
			}
			issueReq, err := buildIssueRequest(plan, actor, input, ac)
			if err != nil {
				return err
			}
			issueReq.OptionsDigest = optionsDigest
			if err := tx.RecordDecision(ctx, record); err != nil {
				return err
			}
			grant, err := tx.IssueGrant(ctx, ac.BotTeam, issueReq)
			if err != nil {
				return err
			}
			taskID, err := tx.EnqueueTask(ctx, plan, grant, actor)
			if err != nil {
				return err
			}
			if err := tx.BindGrantTask(ctx, grant, taskID); err != nil {
				return err
			}
			result, err = tx.ReloadPlan(ctx, actor, planID)
			if err != nil {
				return err
			}
			result.Grant = grant
			result.TaskID = taskID
			return tx.RecordAuditAndNotice(ctx, actor, "plan.approve", plan.RequestedBy, "你的需求方案已批准并签发执行授权", result)
		}

		if err := tx.RecordDecision(ctx, record); err != nil {
			return err
		}
		result, err = tx.ReloadPlan(ctx, actor, planID)
		if err != nil {
			return err
		}
		return tx.RecordAuditAndNotice(ctx, actor, "plan."+input.Decision, plan.RequestedBy, "你的需求方案已有处理结果", result)
	})
	return result, err
}

func buildIssueRequest(plan *Plan, actor *bots.User, input Decision, ac *ApprovalContext) (grants.IssueRequest, error) {
	allowlist := plan.Draft.Steps
	if len(allowlist) == 0 {
		return grants.IssueRequest{}, httpx.Errf(http.StatusBadRequest, "invalid_grant_allowlist", "方案必须包含已审查的工具步骤")
	}
	for _, step := range allowlist {
		if step != strings.TrimSpace(step) || strings.ContainsAny(step, "*?[]") {
			return grants.IssueRequest{}, httpx.Errf(http.StatusBadRequest, "invalid_grant_allowlist", "已审查步骤必须是精确工具名称")
		}
	}
	scope := charter.Scope{}
	if plan.Draft.TargetScope != nil {
		scope = *plan.Draft.TargetScope
		for _, values := range [][]string{scope.Clusters, scope.Namespaces, scope.Repos, scope.Metrics} {
			for _, value := range values {
				if value == "" || value != strings.TrimSpace(value) || strings.ContainsAny(value, "*?[]") {
					return grants.IssueRequest{}, httpx.Errf(http.StatusBadRequest, "invalid_reviewed_scope", "已审查范围必须使用精确目标")
				}
			}
		}
	}
	targetScope := &scope
	var ttl time.Duration
	maxExec := 0
	var maxRetries *int
	if input.Grant != nil {
		if len(input.Grant.StepAllowlist) > 0 {
			for _, requested := range input.Grant.StepAllowlist {
				found := false
				for _, reviewed := range plan.Draft.Steps {
					if requested == reviewed {
						found = true
						break
					}
				}
				if !found {
					return grants.IssueRequest{}, httpx.Errf(http.StatusBadRequest, "unreviewed_grant_step", "授权工具不在已审查步骤中")
				}
			}
			allowlist = input.Grant.StepAllowlist
		}
		if input.Grant.TargetScope != nil {
			scope = charter.Intersect(scope, *input.Grant.TargetScope)
		}
		if input.Grant.TTLSeconds > 0 {
			ttl = time.Duration(input.Grant.TTLSeconds) * time.Second
		}
		maxExec = input.Grant.MaxExecutions
		maxRetries = input.Grant.MaxStepRetries
	}
	return grants.IssueRequest{
		PlanID:         plan.PlanID,
		Revision:       plan.Revision,
		Digest:         plan.Digest,
		BotID:          plan.Draft.BotID,
		BotVersion:     plan.Draft.BotVersion,
		RequestedBy:    plan.RequestedBy,
		IssuedByUserID: actor.ID,
		IssuedBy:       "user:" + actor.Username,
		IdempotencyKey: input.IdempotencyKey,
		StepAllowlist:  allowlist,
		TargetScope:    targetScope,
		Charter:        ac.Charter,
		OwnerScope:     ac.OwnerScope,
		RequesterScope: ac.RequesterScope,
		MaxExecutions:  maxExec,
		MaxStepRetries: maxRetries,
		TTL:            ttl,
		PlanExpiresAt:  plan.ExpiresAt,
		Now:            ac.Now,
	}, nil
}
