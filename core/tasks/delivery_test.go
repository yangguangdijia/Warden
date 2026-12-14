package tasks_test

import (
	"context"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/testdb"
)

func TestDeliveryConcurrentAndRollback(t *testing.T) {
	pool := testdb.Open(t)
	ctx := httpx.WithTraceID(context.Background(), "origin-123")
	scope := charter.Scope{Clusters: []string{"lab"}}
	user := testdb.User(t, pool, "alice", "sre", nil, scope)
	bot := testdb.Bot(t, pool, testdb.BotSpec{Name: "order-sre", Role: "k8s-troubleshooter", OwnerID: user, Trust: 2, Charter: testdb.NewCharter("order-sre", "alice", "k8s-troubleshooter", scope, []string{"k8s.read.*"})})
	var id string
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var err error
		grant := testdb.Grant(t, tx, bot, user, []string{"k8s.read.pods"}, scope)
		id, err = tasks.Insert(ctx, tx, tasks.Spec{BotID: bot, RequestedBy: user, Source: "chat", Input: "test", GrantID: grant.ID})
		if err != nil {
			return err
		}
		testdb.BindGrant(t, tx, grant, id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE tasks SET status='completed' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	rollback, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tasks.Delivery(context.Background(), rollback, id, "completed"); err != nil {
		t.Fatal(err)
	}
	if err := rollback.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- pgx.BeginFunc(context.Background(), pool, func(tx pgx.Tx) error { _, err := tasks.Delivery(context.Background(), tx, id, "completed"); return err })
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	var events, audits int
	var receipts int
	// The rolled-back attempt left no outbox row; concurrent deliveries leave exactly one.
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM task_receipts WHERE task_id=$1 AND terminal_status='completed' AND state='pending'`, id).Scan(&receipts); err != nil || receipts != 1 {
		t.Fatalf("task receipts=%d err=%v", receipts, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM task_events WHERE task_id=$1 AND kind='run.delivery' AND data->>'trace_id'='origin-123'`, id).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE target=$1 AND action='run.delivery' AND detail->>'trace_id'='origin-123'`, "task:"+id).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if events != 1 || audits != 1 {
		t.Fatalf("events=%d audits=%d", events, audits)
	}
	v, err := audit.Verify(ctx, pool)
	if err != nil || !v.OK {
		t.Fatalf("audit verify: %+v %v", v, err)
	}
}
