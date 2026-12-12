package im

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

type intakeAdapter struct {
	calls   int
	payload json.RawMessage
}

func (a *intakeAdapter) SendCard(ctx context.Context, chat string, card json.RawMessage, key string) (string, error) {
	a.calls++
	a.payload = card
	if _, ok := ctx.Deadline(); !ok {
		return "", fmt.Errorf("missing deadline")
	}
	return "provider-id", nil
}
func TestIntakeDisabled(t *testing.T) {
	i := Intake{}
	if ok, err := i.PollOne(context.Background()); ok || err != nil {
		t.Fatalf("poll: %v %v", ok, err)
	}
	if ok, err := i.DispatchOne(context.Background()); ok || err != nil {
		t.Fatalf("dispatch: %v %v", ok, err)
	}
}
func TestIntakeNotificationTenantAndRevocation(t *testing.T) {
	s, a := fixture(t)
	ctx := context.Background()
	adapter := &intakeAdapter{}
	i := Intake{Store: s, Enabled: true, Tenant: a.Tenant, Origin: "https://example.com", Adapter: adapter, SendTimeout: time.Second}
	if err := s.ApproveDestination(ctx, a.Tenant, a.ChatID, a.OpenID, a.UserID); err != nil {
		t.Fatal(err)
	}
	poll := func(want bool) {
		t.Helper()
		ok, err := i.PollOne(ctx)
		if err != nil || ok != want {
			t.Fatalf("poll = %v, %v; want %v", ok, err, want)
		}
	}
	poll(false)
	wrongLink := "/api/v3/plans/" + a.PlanID + "?revision=2"
	if _, err := s.Pool.Exec(ctx, `INSERT INTO notifications(user_id,kind,title,body,link) VALUES($1,'plan','private title','private body',$2)`, a.UserID, wrongLink); err != nil {
		t.Fatal(err)
	}
	poll(false)
	link := fmt.Sprintf("/api/v3/plans/%s?revision=%d", a.PlanID, a.Revision)
	if _, err := s.Pool.Exec(ctx, `INSERT INTO notifications(user_id,kind,title,body,link) VALUES($1,'plan','private title','private body',$2),($1,'plan','duplicate','duplicate body',$2)`, a.UserID, link); err != nil {
		t.Fatal(err)
	}
	other := i
	other.Tenant = "wrong-tenant"
	if ok, err := other.PollOne(ctx); err != nil || ok {
		t.Fatalf("wrong tenant poll: %v %v", ok, err)
	}
	poll(true)
	poll(false)
	if ok, err := other.DispatchOne(ctx); err != nil || ok {
		t.Fatalf("wrong tenant dispatch: %v %v", ok, err)
	}
	if err := s.RevokeDestination(ctx, a.Tenant, a.ChatID, a.OpenID); err != nil {
		t.Fatal(err)
	}
	if ok, err := i.DispatchOne(ctx); err != nil || !ok || adapter.calls != 0 {
		t.Fatalf("revoked dispatch: %v %v calls=%d", ok, err, adapter.calls)
	}
	poll(false)
	if err := s.ApproveDestination(ctx, a.Tenant, a.ChatID, a.OpenID, a.UserID); err != nil {
		t.Fatal(err)
	}
	poll(true)
	if ok, err := i.DispatchOne(ctx); err != nil || !ok || adapter.calls != 1 {
		t.Fatalf("approved dispatch: %v %v calls=%d", ok, err, adapter.calls)
	}
	if strings.Contains(string(adapter.payload), "private") || strings.Contains(string(adapter.payload), "duplicate") {
		t.Fatal("notification content leaked")
	}
	wantURL := fmt.Sprintf("https://example.com/#/plans/%s?revision=%d", a.PlanID, a.Revision)
	if !strings.Contains(string(adapter.payload), wantURL) {
		t.Fatal("exact revision link missing")
	}
	var decisions int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM plan_decisions WHERE plan_id=$1`, a.PlanID).Scan(&decisions); err != nil || decisions != 0 {
		t.Fatalf("unexpected decisions: %d %v", decisions, err)
	}
}
