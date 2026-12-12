package im_test

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/im"
	"github.com/yangguangdijia/warden/core/plans"
	"github.com/yangguangdijia/warden/internal/testdb"
)

type notificationAdapter struct {
	calls int
	chat  string
	card  json.RawMessage
}

func (a *notificationAdapter) SendCard(ctx context.Context, chat string, card json.RawMessage, key string) (string, error) {
	if _, ok := ctx.Deadline(); !ok || key == "" {
		return "", fmt.Errorf("missing send deadline or idempotency key")
	}
	a.calls++
	a.chat = chat
	a.card = append(json.RawMessage(nil), card...)
	return "synthetic-message", nil
}

func TestRealPlanNotificationIntake(t *testing.T) {
	ctx := context.Background()
	pool := testdb.Open(t)
	scope := charter.Scope{}
	reviewer := testdb.User(t, pool, "reviewer", "team", nil, scope)
	requester := testdb.User(t, pool, "requester", "team", nil, scope)
	bot := testdb.Bot(t, pool, testdb.BotSpec{Name: "im-plan-test", Role: "k8s-troubleshooter", OwnerID: reviewer, Team: "team", Charter: testdb.NewCharter("im-plan-test", "reviewer", "k8s-troubleshooter", scope, []string{"k8s.read.*"})})
	service := plans.Service{Pool: pool}
	submission := plans.Submission{Bot: bot, IdempotencyKey: "synthetic-plan", Details: plans.Details{Input: "synthetic private input", Target: "lab", Environment: "test"}}
	actor := &bots.User{ID: requester, Username: "requester", Team: "team"}
	plan, err := service.Submit(ctx, actor, submission)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Status != "pending_review" || plan.Draft.ReviewerID != reviewer {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	link := fmt.Sprintf("/api/v3/plans/%s?revision=%d", plan.PlanID, plan.Revision)
	var notices int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM notifications WHERE user_id=$1 AND kind='plan' AND link=$2`, reviewer, link).Scan(&notices); err != nil || notices != 1 {
		t.Fatalf("service notifications = %d, err = %v", notices, err)
	}
	store := im.Store{Pool: pool}
	const tenant, openID, chat = "synthetic-tenant", "synthetic-open", "synthetic-chat"
	if err := store.Bind(ctx, tenant, openID, reviewer); err != nil {
		t.Fatal(err)
	}
	adapter := &notificationAdapter{}
	intake := im.Intake{Store: store, Enabled: true, Tenant: tenant, Origin: "https://warden.example", Adapter: adapter, SendTimeout: time.Second}
	poll := func(want bool) {
		t.Helper()
		got, err := intake.PollOne(ctx)
		if err != nil || got != want {
			t.Fatalf("poll = %v, %v; want %v", got, err, want)
		}
	}
	poll(false)
	if ok, err := intake.DispatchOne(ctx); ok || err != nil || adapter.calls != 0 {
		t.Fatalf("unapproved dispatch = %v, %v; calls = %d", ok, err, adapter.calls)
	}
	if err := store.ApproveDestination(ctx, tenant, chat, openID, reviewer); err != nil {
		t.Fatal(err)
	}
	poll(true)
	poll(false)
	repeated, err := service.Submit(ctx, actor, submission)
	if err != nil || repeated.PlanID != plan.PlanID {
		t.Fatalf("duplicate submit = %+v, %v", repeated, err)
	}
	poll(false)
	if ok, err := intake.DispatchOne(ctx); !ok || err != nil || adapter.calls != 1 || adapter.chat != chat {
		t.Fatalf("dispatch = %v, %v; adapter = %+v", ok, err, adapter)
	}
	var card struct {
		Elements []struct {
			Actions []struct {
				URL string `json:"url"`
			} `json:"actions"`
		} `json:"elements"`
	}
	if err := json.Unmarshal(adapter.card, &card); err != nil {
		t.Fatal(err)
	}
	wantURL := fmt.Sprintf("https://warden.example/#/plans/%s?revision=%d", plan.PlanID, plan.Revision)
	if len(card.Elements) != 2 || len(card.Elements[1].Actions) != 1 || card.Elements[1].Actions[0].URL != wantURL {
		t.Fatalf("unexpected card: %s; want URL %q", adapter.card, wantURL)
	}
	if ok, err := intake.DispatchOne(ctx); ok || err != nil || adapter.calls != 1 {
		t.Fatalf("duplicate dispatch = %v, %v; calls = %d", ok, err, adapter.calls)
	}
	var decisions, intakes int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM plan_decisions WHERE plan_id=$1), (SELECT count(*) FROM im_notification_intake WHERE plan_id=$1)`, plan.PlanID).Scan(&decisions, &intakes); err != nil || decisions != 0 || intakes != 1 {
		t.Fatalf("decisions = %d, intakes = %d, err = %v", decisions, intakes, err)
	}
}
