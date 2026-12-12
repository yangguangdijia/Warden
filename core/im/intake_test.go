package im

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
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

func TestDispatchRejectsChangedAuthorization(t *testing.T) {
	cases := []struct{ name, sql string }{
		{"decision", `INSERT INTO plan_decisions(plan_id,revision,reviewer_id,idempotency_key,decision,reason) VALUES($1,1,$2,'decision','reject','test')`},
		{"reviewer disabled", `UPDATE users SET disabled=true WHERE id=$2 AND $1::uuid IS NOT NULL`},
		{"requester disabled", `UPDATE users SET disabled=true WHERE id=(SELECT requested_by FROM plan_requests WHERE plan_id=$1) AND $2::uuid IS NOT NULL`},
		{"bot team", `UPDATE bots SET team='other' WHERE id=(SELECT bot_id FROM plan_requests WHERE plan_id=$1) AND $2::uuid IS NOT NULL`},
		{"bot stopped", `UPDATE bots SET status='stopped' WHERE id=(SELECT bot_id FROM plan_requests WHERE plan_id=$1) AND $2::uuid IS NOT NULL`},
		{"bot expired", `UPDATE bots SET expires_at=clock_timestamp()-interval '1 second' WHERE id=(SELECT bot_id FROM plan_requests WHERE plan_id=$1) AND $2::uuid IS NOT NULL`},
		{"binding revoked", `UPDATE im_bindings SET revoked_at=clock_timestamp() WHERE user_id=$2 AND $1::uuid IS NOT NULL`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, a := fixture(t)
			ctx := context.Background()
			adapter := &intakeAdapter{}
			i := Intake{Store: s, Enabled: true, Tenant: a.Tenant, Origin: "https://example.com", Adapter: adapter, SendTimeout: time.Second}
			if err := s.ApproveDestination(ctx, a.Tenant, a.ChatID, a.OpenID, a.UserID); err != nil {
				t.Fatal(err)
			}
			link := fmt.Sprintf("/api/v3/plans/%s?revision=%d", a.PlanID, a.Revision)
			if _, err := s.Pool.Exec(ctx, `INSERT INTO notifications(user_id,kind,title,body,link) VALUES($1,'plan','title','body',$2)`, a.UserID, link); err != nil {
				t.Fatal(err)
			}
			if ok, err := i.PollOne(ctx); err != nil || !ok {
				t.Fatalf("poll: %v %v", ok, err)
			}
			if _, err := s.Pool.Exec(ctx, tc.sql, a.PlanID, a.UserID); err != nil {
				t.Fatal(err)
			}
			if ok, err := i.DispatchOne(ctx); err != nil || !ok || adapter.calls != 0 {
				t.Fatalf("dispatch: %v %v calls=%d", ok, err, adapter.calls)
			}
		})
	}
}

type blockingIntakeAdapter struct{}

func (blockingIntakeAdapter) SendCard(ctx context.Context, _ string, _ json.RawMessage, _ string) (string, error) {
	<-ctx.Done()
	return "", ctx.Err()
}

func TestDispatchSingleConnectionAndBoundedSend(t *testing.T) {
	s, a := fixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cfg := s.Pool.Config()
	cfg.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	s.Pool = pool
	i := Intake{Store: s, Enabled: true, Tenant: a.Tenant, Origin: "https://example.com", Adapter: blockingIntakeAdapter{}, SendTimeout: 50 * time.Millisecond}
	if err := s.ApproveDestination(ctx, a.Tenant, a.ChatID, a.OpenID, a.UserID); err != nil {
		t.Fatal(err)
	}
	link := fmt.Sprintf("/api/v3/plans/%s?revision=%d", a.PlanID, a.Revision)
	if _, err := pool.Exec(ctx, `INSERT INTO notifications(user_id,kind,title,body,link) VALUES($1,'plan','title','body',$2)`, a.UserID, link); err != nil {
		t.Fatal(err)
	}
	if ok, err := i.PollOne(ctx); err != nil || !ok {
		t.Fatalf("poll: %v %v", ok, err)
	}
	if ok, err := i.DispatchOne(ctx); !ok || err != context.DeadlineExceeded || ctx.Err() != nil {
		t.Fatalf("dispatch: %v %v outer=%v", ok, err, ctx.Err())
	}
	var state string
	if err := pool.QueryRow(ctx, `SELECT state FROM im_outbox WHERE id=(SELECT outbox_id FROM im_notification_intake WHERE plan_id=$1)`, a.PlanID).Scan(&state); err != nil || state != "uncertain" {
		t.Fatalf("state: %s %v", state, err)
	}
}

func TestDispatchWaitsForPlanDecision(t *testing.T) {
	s, a := fixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	adapter := &intakeAdapter{}
	i := Intake{Store: s, Enabled: true, Tenant: a.Tenant, Origin: "https://example.com", Adapter: adapter, SendTimeout: time.Second}
	if err := s.ApproveDestination(ctx, a.Tenant, a.ChatID, a.OpenID, a.UserID); err != nil {
		t.Fatal(err)
	}
	link := fmt.Sprintf("/api/v3/plans/%s?revision=%d", a.PlanID, a.Revision)
	if _, err := s.Pool.Exec(ctx, `INSERT INTO notifications(user_id,kind,title,body,link) VALUES($1,'plan','title','body',$2)`, a.UserID, link); err != nil {
		t.Fatal(err)
	}
	if ok, err := i.PollOne(ctx); err != nil || !ok {
		t.Fatalf("poll: %v %v", ok, err)
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	var pid int32
	if err := tx.QueryRow(ctx, `SELECT pg_backend_pid() FROM plan_requests WHERE plan_id=$1 FOR UPDATE`, a.PlanID).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	type result struct {
		ok  bool
		err error
	}
	done := make(chan result, 1)
	go func() { ok, err := i.DispatchOne(ctx); done <- result{ok, err} }()
	// Observe the actual PostgreSQL lock wait rather than relying on scheduler timing.
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked bool
		if err := s.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)) AND query LIKE '%FOR SHARE OF p%')`, pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case r := <-done:
			t.Fatalf("dispatch finished before lock wait: %+v", r)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO plan_decisions(plan_id,revision,reviewer_id,idempotency_key,decision,reason) VALUES($1,1,$2,'locked-decision','reject','test')`, a.PlanID, a.UserID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if !r.ok || r.err != nil || adapter.calls != 0 {
			t.Fatalf("dispatch: %v %v calls=%d", r.ok, r.err, adapter.calls)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestDispatchRejectsExcessiveSendTimeout(t *testing.T) {
	s, a := fixture(t)
	i := Intake{Store: s, Enabled: true, Tenant: a.Tenant, Adapter: &intakeAdapter{}, SendTimeout: 10*time.Second + time.Nanosecond}
	if ok, err := i.DispatchOne(context.Background()); ok || err != ErrInvalid {
		t.Fatalf("dispatch: %v %v", ok, err)
	}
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
