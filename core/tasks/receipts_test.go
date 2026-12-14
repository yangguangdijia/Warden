package tasks_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/testdb"
)

// terminalTask creates a task, moves it to status and commits its delivery receipt.
func terminalTask(t *testing.T, pool *pgxpool.Pool, name, status string) (string, string) {
	t.Helper()
	ctx := httpx.WithTraceID(context.Background(), "trace-"+name)
	scope := charter.Scope{Clusters: []string{"lab"}}
	user := testdb.User(t, pool, name, "sre", nil, scope)
	bot := testdb.Bot(t, pool, testdb.BotSpec{Name: name + "-bot", Role: "k8s-troubleshooter", OwnerID: user, Trust: 2, Charter: testdb.NewCharter(name+"-bot", name, "k8s-troubleshooter", scope, []string{"k8s.read.*"})})
	var id string
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		grant := testdb.Grant(t, tx, bot, user, []string{"k8s.read.pods"}, scope)
		var err error
		id, err = tasks.Insert(ctx, tx, tasks.Spec{BotID: bot, RequestedBy: user, Source: "chat", Title: "Check pods", Input: "SECRET-INPUT do not leak", GrantID: grant.ID})
		if err != nil {
			return err
		}
		testdb.BindGrant(t, tx, grant, id)
		if _, err := tx.Exec(ctx, `UPDATE tasks SET status=$2 WHERE id=$1`, id, status); err != nil {
			return err
		}
		_, err = tasks.Delivery(ctx, tx, id, status)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return id, user
}

func TestReceiptOutboxWrittenAtomicallyAndDeliveredOnce(t *testing.T) {
	pool := testdb.Open(t)
	ctx := context.Background()
	id, user := terminalTask(t, pool, "rcpt", "completed")
	var state, trace string
	if err := pool.QueryRow(ctx, `SELECT state, trace_id FROM task_receipts WHERE task_id=$1`, id).Scan(&state, &trace); err != nil || state != "pending" || trace != "trace-rcpt" {
		t.Fatalf("receipt row state=%q trace=%q err=%v", state, trace, err)
	}
	// Concurrent deliverers (multi-instance) must fan the receipt out exactly once.
	d := tasks.ReceiptDeliverer{Pool: pool, Sinks: []tasks.DeliverySink{tasks.NotificationSink{}}}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := d.DeliverOne(ctx); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if claimed, err := d.DeliverOne(ctx); claimed || err != nil {
		t.Fatalf("second pass claimed=%v err=%v", claimed, err)
	}
	var n int
	var title, body, link string
	if err := pool.QueryRow(ctx, `SELECT count(*), max(title), max(body), max(link) FROM notifications WHERE user_id=$1 AND kind='task'`, user).Scan(&n, &title, &body, &link); err != nil {
		t.Fatal(err)
	}
	if n != 1 || title != "任务已完成：Check pods" || body != "" || link != "#/admin/tasks/"+id {
		t.Fatalf("notifications n=%d title=%q body=%q link=%q", n, title, body, link)
	}
	if err := pool.QueryRow(ctx, `SELECT state FROM task_receipts WHERE task_id=$1`, id).Scan(&state); err != nil || state != "delivered" {
		t.Fatalf("receipt state=%q err=%v", state, err)
	}
}

type failingSink struct{ calls int }

func (f *failingSink) Deliver(context.Context, pgx.Tx, tasks.Receipt) error {
	f.calls++
	return errors.New("downstream unavailable with secret detail")
}

func TestReceiptRetryBackoffIsAtomicAndParks(t *testing.T) {
	pool := testdb.Open(t)
	ctx := context.Background()
	id, user := terminalTask(t, pool, "retry", "stopped")
	fail := &failingSink{}
	d := tasks.ReceiptDeliverer{Pool: pool, Sinks: []tasks.DeliverySink{tasks.NotificationSink{}, fail}, MaxAttempts: 2, Backoff: func(int) time.Duration { return time.Hour }}
	if claimed, err := d.DeliverOne(ctx); !claimed || err == nil {
		t.Fatalf("first attempt claimed=%v err=%v", claimed, err)
	}
	var attempts int
	var state, lastErr string
	var future bool
	if err := pool.QueryRow(ctx, `SELECT attempts, state, last_error, next_attempt_at>clock_timestamp()+interval '50 minutes' FROM task_receipts WHERE task_id=$1`, id).Scan(&attempts, &state, &lastErr, &future); err != nil {
		t.Fatal(err)
	}
	if attempts != 1 || state != "pending" || lastErr != "sink_error" || !future {
		t.Fatalf("after failure attempts=%d state=%q err=%q future=%v", attempts, state, lastErr, future)
	}
	var notes int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM notifications WHERE user_id=$1`, user).Scan(&notes); err != nil || notes != 0 {
		t.Fatalf("partial fan-out committed: notes=%d err=%v", notes, err)
	}
	// Not due yet: backoff is honoured.
	if claimed, _ := d.DeliverOne(ctx); claimed {
		t.Fatal("receipt retried before its backoff elapsed")
	}
	if _, err := pool.Exec(ctx, `UPDATE task_receipts SET next_attempt_at=clock_timestamp() WHERE task_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DeliverOne(ctx); !errors.Is(err, tasks.ErrReceiptParked) {
		t.Fatalf("second attempt err=%v, want parked", err)
	}
	if err := pool.QueryRow(ctx, `SELECT state FROM task_receipts WHERE task_id=$1`, id).Scan(&state); err != nil || state != "failed" {
		t.Fatalf("state=%q err=%v", state, err)
	}
	if claimed, _ := d.DeliverOne(ctx); claimed || fail.calls != 2 {
		t.Fatalf("parked receipt reprocessed: claimed=%v calls=%d", claimed, fail.calls)
	}
}

func TestNeedsHumanReceiptSkipsDuplicateNotification(t *testing.T) {
	pool := testdb.Open(t)
	ctx := context.Background()
	_, user := terminalTask(t, pool, "nh", "needs_human")
	d := tasks.ReceiptDeliverer{Pool: pool, Sinks: []tasks.DeliverySink{tasks.NotificationSink{}}}
	if claimed, err := d.DeliverOne(ctx); !claimed || err != nil {
		t.Fatalf("claimed=%v err=%v", claimed, err)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM notifications WHERE user_id=$1`, user).Scan(&n); err != nil || n != 0 {
		t.Fatalf("needs_human notifications from sink=%d err=%v", n, err)
	}
}
