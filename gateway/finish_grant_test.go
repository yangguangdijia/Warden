package gateway

import (
	"context"
	"testing"
)

// needs_human only pauses a task for a person (补充信息后继续 / 单步重试): Finish releases its
// locks and sandboxes but must not consume the grant. A real terminal state consumes it.
func TestFinishNeedsHumanKeepsGrant(t *testing.T) {
	e := newP1(t, 2)
	ctx := context.Background()
	id := e.task(t, nil)
	status := func() string {
		t.Helper()
		var s string
		if err := e.pool.QueryRow(ctx, `SELECT status FROM execution_grants WHERE task_id=$1`, id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	before := status()
	if before == "consumed" {
		t.Fatalf("fresh grant already consumed")
	}
	if _, err := e.pool.Exec(ctx, `INSERT INTO resource_locks(resource, task_id, holder, expires_at) VALUES ('nh', $1, 'h', now() + interval '1 hour')`, id); err != nil {
		t.Fatal(err)
	}
	if err := e.g.Finish(ctx, id, "needs_human"); err != nil {
		t.Fatal(err)
	}
	var locks, consumes int
	if err := e.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM resource_locks WHERE task_id=$1),
		(SELECT count(*) FROM audit_log WHERE action='grant.consume')`, id).Scan(&locks, &consumes); err != nil {
		t.Fatal(err)
	}
	if locks != 0 || consumes != 0 || status() != before {
		t.Fatalf("needs_human: locks=%d consumes=%d grant=%s (was %s)", locks, consumes, status(), before)
	}
	if err := e.g.Finish(ctx, id, "completed"); err != nil {
		t.Fatal(err)
	}
	if got := status(); got != "consumed" {
		t.Fatalf("completed must consume the grant, got %s", got)
	}
}
