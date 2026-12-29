package bots

import (
	"context"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/policy"
	"github.com/yangguangdijia/warden/core/releasegate"
	"github.com/yangguangdijia/warden/internal/audit"
)

func requireVersionRelease(ctx context.Context, tx pgx.Tx, scope string, version int, previous, next *charter.Charter, prompt, actor string) error {
	v := strconv.Itoa(version)
	charterSubject, err := releasegate.Bind(releasegate.Charter, scope, v, next)
	if err != nil {
		return err
	}
	if (previous != nil && !policy.PreservesRestrictions(previous.Spec.Tools.Deny, next.Spec.Tools.Deny)) ||
		policy.RequestsRedline(next.Spec.Tools.Allow, next.Spec.Tools.Deny, policy.RiskRead) ||
		policy.RequestsRedline(next.Spec.Tools.AutoApprove, next.Spec.Tools.Deny, policy.RiskChange) {
		return &releasegate.Blocked{Decision: releasegate.Decision{Subject: charterSubject, Code: "redline_downgrade"}}
	}
	promptSubject, err := releasegate.Bind(releasegate.Prompt, scope, v, prompt)
	if err != nil {
		return err
	}
	decisions, err := releasegate.RequireAll(time.Now(), charterSubject, promptSubject)
	if err != nil {
		return err
	}
	return audit.Append(ctx, tx, audit.Entry{Actor: actor, Action: "bot.version.release", Target: scope,
		Detail: map[string]any{"version": version, "releaseEvidence": decisions}})
}
