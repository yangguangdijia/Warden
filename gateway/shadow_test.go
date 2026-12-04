package gateway

import (
	"context"
	"testing"
)

func TestShadowCannotConsumeApprovedWrite(t *testing.T) {
	e := newP1(t, 4)
	ctx := context.Background()
	task := e.task(t, nil)
	approval := e.approve(t, task, "fake.change", "order-api", []string{"owner"})
	var period string
	if err := e.pool.QueryRow(ctx, `INSERT INTO shadow_periods(bot_id,version) VALUES ($1,1) RETURNING id`, e.bot).Scan(&period); err != nil {
		t.Fatal(err)
	}
	res := e.invoke(t, task, "fake.change", "order-api", approval, false)
	if res.Status != "proposed" || e.st.count() != 0 || e.approvalStatus(t, approval) != "approved" {
		t.Fatalf("executed or consumed approval: %+v", res)
	}
	var logged bool
	if err := e.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tool_calls c JOIN audit_log l ON l.detail->>'toolCall'=c.id::text WHERE c.id=$1 AND c.shadow_period_id=$2 AND c.dry_run AND l.action='shadow.propose')`, res.ToolCallID, period).Scan(&logged); err != nil || !logged {
		t.Fatalf("missing evidence: %v", err)
	}
}
