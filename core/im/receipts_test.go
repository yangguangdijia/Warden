package im

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/internal/testdb"
)

// fakeReceiptAdapter stands in for Feishu; no real provider is contacted.
type fakeReceiptAdapter struct {
	calls int
	chat  string
	card  json.RawMessage
	err   error
}

func (f *fakeReceiptAdapter) SendCard(ctx context.Context, chat string, card json.RawMessage, _ string) (string, error) {
	f.calls++
	f.chat, f.card = chat, card
	if _, ok := ctx.Deadline(); !ok {
		return "", errors.New("missing deadline")
	}
	if f.err != nil {
		return "", f.err
	}
	return "om_receipt", nil
}

type receiptFixture struct {
	pool               *pgxpool.Pool
	store              Store
	task, user         string
	tenant, chat, open string
	deliverer          tasks.ReceiptDeliverer
}

func newReceiptFixture(t *testing.T, approve bool) receiptFixture {
	t.Helper()
	pool := testdb.Open(t)
	ctx := context.Background()
	scope := charter.Scope{Clusters: []string{"lab"}}
	user := testdb.User(t, pool, "rcpt-user", "sre", nil, scope)
	bot := testdb.Bot(t, pool, testdb.BotSpec{Name: "rcpt-bot", Role: "k8s-troubleshooter", OwnerID: user, Trust: 2, Charter: testdb.NewCharter("rcpt-bot", "rcpt-user", "k8s-troubleshooter", scope, []string{"k8s.read.*"})})
	f := receiptFixture{pool: pool, store: Store{pool}, user: user, tenant: "tenant", chat: "oc_chat", open: "ou_open"}
	if err := f.store.Bind(ctx, f.tenant, f.open, user); err != nil {
		t.Fatal(err)
	}
	if approve {
		if err := f.store.ApproveDestination(ctx, f.tenant, f.chat, f.open, user); err != nil {
			t.Fatal(err)
		}
	}
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		grant := testdb.Grant(t, tx, bot, user, []string{"k8s.read.pods"}, scope)
		var err error
		f.task, err = tasks.Insert(ctx, tx, tasks.Spec{BotID: bot, RequestedBy: user, Source: "chat", Title: "Check pods", Input: "SECRET-INPUT goal=prod token=abc", GrantID: grant.ID})
		if err != nil {
			return err
		}
		testdb.BindGrant(t, tx, grant, f.task)
		if _, err := tx.Exec(ctx, `UPDATE tasks SET status='failed', error='SECRET-ERROR' WHERE id=$1`, f.task); err != nil {
			return err
		}
		_, err = tasks.Delivery(ctx, tx, f.task, "failed")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	f.deliverer = tasks.ReceiptDeliverer{Pool: pool, Sinks: []tasks.DeliverySink{tasks.NotificationSink{}, ReceiptSink{Tenant: f.tenant, Origin: "https://warden.example", Enabled: true}}}
	return f
}

func (f receiptFixture) intake(a IMAdapter) Intake {
	return Intake{Store: f.store, Adapter: a, Origin: "https://warden.example", Tenant: f.tenant, SendTimeout: 2 * time.Second, Enabled: true}
}

func (f receiptFixture) outboxState(t *testing.T) (int, string) {
	t.Helper()
	var n int
	var state string
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*), coalesce(max(o.state),'') FROM im_outbox o JOIN im_task_receipts r ON r.outbox_id=o.id WHERE r.task_id=$1`, f.task).Scan(&n, &state); err != nil {
		t.Fatal(err)
	}
	return n, state
}

func TestReceiptCardQueuedAndSentOnce(t *testing.T) {
	f := newReceiptFixture(t, true)
	ctx := context.Background()
	if claimed, err := f.deliverer.DeliverOne(ctx); !claimed || err != nil {
		t.Fatalf("deliver claimed=%v err=%v", claimed, err)
	}
	if n, state := f.outboxState(t); n != 1 || state != "pending" {
		t.Fatalf("outbox n=%d state=%q", n, state)
	}
	adapter := &fakeReceiptAdapter{}
	in := f.intake(adapter)
	// The plan-review dispatcher must not pick up receipt cards.
	if claimed, err := in.DispatchOne(ctx); claimed || err != nil {
		t.Fatalf("plan dispatcher claimed receipt: %v %v", claimed, err)
	}
	if claimed, err := in.DispatchReceiptOne(ctx); !claimed || err != nil {
		t.Fatalf("dispatch claimed=%v err=%v", claimed, err)
	}
	if claimed, err := in.DispatchReceiptOne(ctx); claimed || err != nil || adapter.calls != 1 {
		t.Fatalf("resent: claimed=%v err=%v calls=%d", claimed, err, adapter.calls)
	}
	if n, state := f.outboxState(t); n != 1 || state != "sent" {
		t.Fatalf("outbox n=%d state=%q", n, state)
	}
	card := string(adapter.card)
	if adapter.chat != f.chat || !strings.Contains(card, "任务失败") || !strings.Contains(card, "Check pods") || !strings.Contains(card, `"url": "https://warden.example/#/admin/tasks/`+f.task+`"`) {
		t.Fatalf("unexpected card to %s: %s", adapter.chat, card)
	}
	for _, leak := range []string{"SECRET", "token", "goal", "trace"} {
		if strings.Contains(card, leak) {
			t.Fatalf("card leaks %q: %s", leak, card)
		}
	}
	var notes int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM notifications WHERE user_id=$1 AND kind='task' AND link=$2`, f.user, "#/admin/tasks/"+f.task).Scan(&notes); err != nil || notes != 1 {
		t.Fatalf("in-app notifications=%d err=%v", notes, err)
	}
}

func TestReceiptSkipsUnapprovedOrDisabledIM(t *testing.T) {
	for _, tc := range []struct {
		name    string
		approve bool
		enabled bool
	}{{"no approved destination", false, true}, {"IM disabled", true, false}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newReceiptFixture(t, tc.approve)
			f.deliverer.Sinks[1] = ReceiptSink{Tenant: f.tenant, Origin: "https://warden.example", Enabled: tc.enabled}
			if claimed, err := f.deliverer.DeliverOne(context.Background()); !claimed || err != nil {
				t.Fatalf("deliver claimed=%v err=%v", claimed, err)
			}
			if n, _ := f.outboxState(t); n != 0 {
				t.Fatalf("queued %d IM receipts", n)
			}
		})
	}
}

func TestReceiptWithdrawnWhenDestinationRevokedBeforeSend(t *testing.T) {
	f := newReceiptFixture(t, true)
	ctx := context.Background()
	if _, err := f.deliverer.DeliverOne(ctx); err != nil {
		t.Fatal(err)
	}
	if err := f.store.RevokeDestination(ctx, f.tenant, f.chat, f.open); err != nil {
		t.Fatal(err)
	}
	adapter := &fakeReceiptAdapter{}
	if claimed, err := f.intake(adapter).DispatchReceiptOne(ctx); !claimed || err != nil {
		t.Fatalf("dispatch claimed=%v err=%v", claimed, err)
	}
	if n, state := f.outboxState(t); adapter.calls != 0 || n != 1 || state != "withdrawn" {
		t.Fatalf("calls=%d n=%d state=%q", adapter.calls, n, state)
	}
}

func TestReceiptUncertainSendIsNotRetried(t *testing.T) {
	f := newReceiptFixture(t, true)
	ctx := context.Background()
	if _, err := f.deliverer.DeliverOne(ctx); err != nil {
		t.Fatal(err)
	}
	adapter := &fakeReceiptAdapter{err: errors.New("timeout after write")}
	in := f.intake(adapter)
	if claimed, err := in.DispatchReceiptOne(ctx); !claimed || err == nil {
		t.Fatalf("dispatch claimed=%v err=%v", claimed, err)
	}
	if claimed, err := in.DispatchReceiptOne(ctx); claimed || err != nil {
		t.Fatalf("uncertain message reclaimed: %v %v", claimed, err)
	}
	if n, state := f.outboxState(t); adapter.calls != 1 || n != 1 || state != "uncertain" {
		t.Fatalf("calls=%d n=%d state=%q", adapter.calls, n, state)
	}
}
