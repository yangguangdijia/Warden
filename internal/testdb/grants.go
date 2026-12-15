package testdb

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/internal/ids"
)

// Grant creates an approved plan and an unbound grant in tx. BindGrant must be
// called after inserting the task, in the same transaction.
func Grant(t testing.TB, tx pgx.Tx, bot, requester string, allow []string, scope charter.Scope) *grants.ExecutionGrant {
	t.Helper()
	return GrantMax(t, tx, bot, requester, allow, scope, grants.MaxGrantExecutions)
}

// GrantMax is Grant with an explicit maxExecutions; 0 lets issuance derive the default.
func GrantMax(t testing.TB, tx pgx.Tx, bot, requester string, allow []string, scope charter.Scope, maxExec int) *grants.ExecutionGrant {
	t.Helper()
	ctx := context.Background()
	key := ids.UUID()
	var reviewer, plan string
	if err := tx.QueryRow(ctx, `INSERT INTO users(username, display_name, team, roles, scopes) VALUES ($1,$1,'sre','{}','{}') RETURNING id`, "reviewer-"+key).Scan(&reviewer); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, `INSERT INTO plan_requests(requested_by,bot_id,team,current_revision,idempotency_key,submission_digest) VALUES ($1,$2,'sre',1,$3,'fixture') RETURNING plan_id`, requester, bot, key).Scan(&plan); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO plan_revisions(plan_id,revision,bot_id,bot_version,requested_by,reviewer_id,intake_status,draft,digest,expires_at) VALUES ($1,1,$2,1,$3,$4,'pending_review','{}','fixture',now()+interval '1 hour')`, plan, bot, requester, reviewer); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO plan_decisions(plan_id,revision,reviewer_id,idempotency_key,decision,reason) VALUES ($1,1,$2,$3,'approve','fixture')`, plan, reviewer, key); err != nil {
		t.Fatal(err)
	}
	store := &grants.PGStore{Gate: grants.NewGate(true)}
	g, err := store.IssueTx(ctx, tx, "sre", grants.IssueRequest{PlanID: plan, Revision: 1, Digest: "fixture", BotID: bot, BotVersion: 1, RequestedBy: requester, IssuedByUserID: reviewer, IssuedBy: "user:reviewer", IdempotencyKey: key, StepAllowlist: allow, TargetScope: &scope, MaxExecutions: maxExec, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// BindGrant binds an inserted task to its grant within the issuing transaction.
func BindGrant(t testing.TB, tx pgx.Tx, grant *grants.ExecutionGrant, taskID string) {
	t.Helper()
	if err := (&grants.PGStore{Gate: grants.NewGate(true)}).BindTaskTx(context.Background(), tx, grant, taskID); err != nil {
		t.Fatal(err)
	}
}
