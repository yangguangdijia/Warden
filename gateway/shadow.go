package gateway

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/yangguangdijia/warden/core/policy"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/redact"
)

// The gateway, not the caller, owns this ceiling. In particular a supplied
// approval is neither considered nor consumed. Delegation cannot launder a write.
func shadowDecision(t *taskCtx, tool *Tool, d policy.Decision) policy.Decision {
	if d.Decision == policy.Deny || (tool.Risk == policy.RiskRead && tool.Name != "bot.delegate") {
		return d
	}
	if t.CurrentVersion != t.BotVersion {
		d.Decision, d.ApproverRoles = policy.Deny, nil
		d.Reasons = append(d.Reasons, "旧版本任务不能变更或委派")
	} else if t.ShadowPeriod != nil {
		d.Decision, d.ApproverRoles = policy.Propose, nil
		d.Reasons = append(d.Reasons, "影子期：只出方案，不执行或委派")
	}
	return d
}

// Make the proposed action and its audit reference durable together. Promotion
// locks this same period, so a decision made during a concurrent promotion must
// be retried rather than adding an unreviewed proposal to a closed period.
func (g *Gateway) recordShadow(ctx context.Context, t *taskCtx, req InvokeRequest, res *InvokeResult) error {
	return pgx.BeginFunc(ctx, g.pool, func(tx pgx.Tx) error {
		var id string
		if err := tx.QueryRow(ctx, `SELECT id FROM shadow_periods WHERE id=$1 AND promoted_at IS NULL AND superseded_at IS NULL FOR SHARE`, *t.ShadowPeriod).Scan(&id); err != nil {
			return err
		}
		args, _ := redact.JSON(req.Args)
		plan, _ := redact.JSON(res.Plan)
		if _, err := tx.Exec(ctx, `INSERT INTO tool_calls(id,task_id,step_idx,bot_id,tool,args,risk,decision,status,dry_run,result,duration_ms,shadow_period_id) VALUES($1,$2,$3,$4,$5,$6,$7,'propose','proposed',true,$8,$9,$10)`, res.ToolCallID, t.ID, req.StepIdx, t.BotID, req.Tool, args, res.Risk, map[string]any{"plan": plan}, res.DurationMs, id); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "bot:" + t.BotName, OnBehalfOf: t.Requester.Name, Action: "shadow.propose", Target: "bot:" + t.BotID, Detail: map[string]any{"period": id, "version": t.BotVersion, "task": t.ID, "toolCall": res.ToolCallID, "tool": req.Tool, "args": args, "plan": plan}})
	})
}
