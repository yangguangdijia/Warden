package im

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/internal/testdb"
)

func fixture(t *testing.T) (Store, Action) {
	t.Helper()
	pool := testdb.Open(t)
	ctx := context.Background()
	scope := charter.Scope{}
	reviewer := testdb.User(t, pool, "reviewer", "team", nil, scope)
	requester := testdb.User(t, pool, "requester", "team", nil, scope)
	bot := testdb.Bot(t, pool, testdb.BotSpec{Name: "im-test", Role: "k8s-troubleshooter", OwnerID: reviewer, Team: "team", Charter: testdb.NewCharter("im-test", "reviewer", "k8s-troubleshooter", scope, []string{"k8s.read.*"})})
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	var plan string
	err = tx.QueryRow(ctx, `INSERT INTO plan_requests(requested_by,bot_id,team,current_revision,idempotency_key,submission_digest) VALUES ($1,$2,'team',1,'key','digest') RETURNING plan_id::text`, requester, bot).Scan(&plan)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO plan_revisions(plan_id,revision,bot_id,bot_version,requested_by,reviewer_id,intake_status,draft,digest,expires_at) VALUES ($1,1,$2,1,$3,$4,'pending_review','{}','digest',clock_timestamp()+interval '1 hour')`, plan, bot, requester, reviewer)
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	a := Action{Tenant: "tenant", OpenID: "open", ChatID: "chat", MessageID: "message", UserID: reviewer, PlanID: plan, Revision: 1, Action: "open_web", ExpiresAt: time.Now().Add(5 * time.Minute)}
	s := Store{pool}
	if err = s.Bind(ctx, a.Tenant, a.OpenID, a.UserID); err != nil {
		t.Fatal(err)
	}
	id, err := s.Prepare(ctx, a.Tenant, "nonce-card", a.ChatID)
	if err != nil {
		t.Fatal(err)
	}
	a.OutboxID = id
	return s, a
}
func issue(t *testing.T, s Store, a Action) string {
	t.Helper()
	secret, err := s.IssueNonce(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	return secret
}
func unavailable(t *testing.T, s Store, secret string, a Action) {
	t.Helper()
	if _, err := s.ConsumeNonce(context.Background(), secret, a); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected unavailable: %v", err)
	}
}
func confirm(t *testing.T, s Store, a Action) {
	t.Helper()
	ctx := context.Background()
	if err := s.SetPayload(ctx, a.OutboxID, []byte(`{"card":true}`)); err != nil {
		t.Fatal(err)
	}
	m, err := s.Claim(ctx)
	if err != nil || m == nil || m.ID != a.OutboxID {
		t.Fatalf("claim: %+v %v", m, err)
	}
	if err = s.MarkSent(ctx, a.OutboxID, a.MessageID); err != nil {
		t.Fatal(err)
	}
}
func TestNonceConcurrencyAndIdentity(t *testing.T) {
	s, a := fixture(t)
	ctx := context.Background()
	secret := issue(t, s, a)
	confirm(t, s, a)
	for _, mutate := range []func(*Action){func(x *Action) { x.ChatID = "wrong" }, func(x *Action) { x.MessageID = "wrong" }, func(x *Action) { x.Tenant = "wrong" }, func(x *Action) { x.OpenID = "wrong" }} {
		bad := a
		mutate(&bad)
		unavailable(t, s, secret, bad)
	}
	var count atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			path, err := s.ConsumeNonce(ctx, secret, a)
			if err == nil {
				if path != fmt.Sprintf("/#/plans/%s?revision=1", a.PlanID) {
					t.Errorf("route: %s", path)
				}
				count.Add(1)
			} else if !errors.Is(err, ErrUnavailable) {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if count.Load() != 1 {
		t.Fatalf("successes: %d", count.Load())
	}
	unavailable(t, s, secret, a)
}
func TestNonceEligibilityAndExpiry(t *testing.T) {
	s, a := fixture(t)
	ctx := context.Background()
	bad := a
	bad.ExpiresAt = time.Now().Add(16 * time.Minute)
	if _, err := s.IssueNonce(ctx, bad); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("long expiry: %v", err)
	}
	bad = a
	bad.ExpiresAt = time.Now().Add(-time.Minute)
	if _, err := s.IssueNonce(ctx, bad); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expired issuance: %v", err)
	}
	bad = a
	bad.UserID = testdb.User(t, s.Pool, "other", "team", nil, charter.Scope{})
	if err := s.Bind(ctx, "tenant", "other", bad.UserID); err != nil {
		t.Fatal(err)
	}
	bad.OpenID = "other"
	if _, err := s.IssueNonce(ctx, bad); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("wrong reviewer: %v", err)
	}
	secret := issue(t, s, a)
	confirm(t, s, a)
	if _, err := s.Pool.Exec(ctx, `UPDATE im_nonces SET expires_at=clock_timestamp()-interval '1 second'`); err != nil {
		t.Fatal(err)
	}
	unavailable(t, s, secret, a)
	// Revision history is immutable, so create another current revision with a short lifetime.
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, `INSERT INTO plan_revisions(plan_id,revision,bot_id,bot_version,requested_by,reviewer_id,intake_status,draft,digest,expires_at) SELECT plan_id,2,bot_id,bot_version,requested_by,reviewer_id,intake_status,draft,digest,clock_timestamp()+interval '1 minute' FROM plan_revisions WHERE plan_id=$1 AND revision=1`, a.PlanID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `UPDATE plan_requests SET current_revision=2 WHERE plan_id=$1`, a.PlanID); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	a.Revision = 2
	a.OutboxID, err = s.Prepare(ctx, a.Tenant, "second-card", a.ChatID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.IssueNonce(ctx, a); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("exceeds revision: %v", err)
	}
	a.ExpiresAt = time.Now().Add(30 * time.Second)
	secret = issue(t, s, a)
	confirm(t, s, a)
	if _, err = s.Pool.Exec(ctx, `INSERT INTO plan_decisions(plan_id,revision,reviewer_id,idempotency_key,decision,reason) VALUES ($1,2,$2,'decision','reject','test')`, a.PlanID, a.UserID); err != nil {
		t.Fatal(err)
	}
	unavailable(t, s, secret, a)
	a.OutboxID, err = s.Prepare(ctx, a.Tenant, "decided-card", a.ChatID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.IssueNonce(ctx, a); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("decided issuance: %v", err)
	}
}
func TestNonceRevokeDisabledStale(t *testing.T) {
	s, a := fixture(t)
	ctx := context.Background()
	secret := issue(t, s, a)
	confirm(t, s, a)
	if err := s.RevokeBinding(ctx, a.Tenant, a.OpenID); err != nil {
		t.Fatal(err)
	}
	unavailable(t, s, secret, a)
	if err := s.Bind(ctx, a.Tenant, a.OpenID, a.UserID); err != nil {
		t.Fatal(err)
	}
	unavailable(t, s, secret, a)
	var err error
	a.OutboxID, err = s.Prepare(ctx, a.Tenant, "after-rebind", a.ChatID)
	if err != nil {
		t.Fatal(err)
	}
	secret = issue(t, s, a)
	confirm(t, s, a)
	if _, err := s.Pool.Exec(ctx, `UPDATE users SET disabled=true WHERE id=$1`, a.UserID); err != nil {
		t.Fatal(err)
	}
	unavailable(t, s, secret, a)
	if _, err := s.Pool.Exec(ctx, `UPDATE users SET disabled=false WHERE id=$1`, a.UserID); err != nil {
		t.Fatal(err)
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, `INSERT INTO plan_revisions(plan_id,revision,bot_id,bot_version,requested_by,reviewer_id,intake_status,draft,digest,expires_at) SELECT plan_id,2,bot_id,bot_version,requested_by,reviewer_id,intake_status,draft,digest,expires_at FROM plan_revisions WHERE plan_id=$1 AND revision=1`, a.PlanID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `UPDATE plan_requests SET current_revision=2 WHERE plan_id=$1`, a.PlanID); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	unavailable(t, s, secret, a)
}
func TestOutboxAndInbound(t *testing.T) {
	s, _ := fixture(t)
	ctx := context.Background()
	ok, err := s.RecordInbound(ctx, "tenant", "event")
	if !ok || err != nil {
		t.Fatal(ok, err)
	}
	ok, err = s.RecordInbound(ctx, "tenant", "event")
	if ok || err != nil {
		t.Fatal(ok, err)
	}
	id, err := s.Enqueue(ctx, "tenant", "key", "chat", []byte(`{"x":1}`))
	if err != nil {
		t.Fatal(err)
	}
	again, err := s.Enqueue(ctx, "tenant", "key", "chat", []byte(`{"x":1}`))
	if err != nil || id != again {
		t.Fatal(again, err)
	}
	if _, err = s.Enqueue(ctx, "tenant", "key", "other", []byte(`{"x":1}`)); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	var count atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m, e := s.Claim(ctx)
			if e != nil {
				t.Error(e)
			}
			if m != nil {
				count.Add(1)
			}
		}()
	}
	wg.Wait()
	if count.Load() != 1 {
		t.Fatal(count.Load())
	}
	m, err := s.Claim(ctx)
	if err != nil || m != nil {
		t.Fatal(m, err)
	}
	if err = s.MarkSent(ctx, id, "provider-message"); err != nil {
		t.Fatal(err)
	}
}

func TestNonceSendLifecycle(t *testing.T) {
	s, a := fixture(t)
	ctx := context.Background()
	first := issue(t, s, a)
	second := issue(t, s, a)
	unavailable(t, s, first, a)
	if m, err := s.Claim(ctx); err != nil || m != nil {
		t.Fatalf("draft claim: %+v %v", m, err)
	}
	if err := s.SetPayload(ctx, a.OutboxID, []byte(`{"card":"contains nonce"}`)); err != nil {
		t.Fatal(err)
	}
	m, err := s.Claim(ctx)
	if err != nil || m == nil || m.ID != a.OutboxID {
		t.Fatalf("claim: %+v %v", m, err)
	}
	unavailable(t, s, first, a)
	if m, err = s.Claim(ctx); err != nil || m != nil {
		t.Fatalf("uncertain retried: %+v %v", m, err)
	}
	if err = s.MarkSent(ctx, a.OutboxID, a.MessageID); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{first, second} {
		if _, err = s.ConsumeNonce(ctx, secret, a); err != nil {
			t.Fatalf("confirmed: %v", err)
		}
	}
}
