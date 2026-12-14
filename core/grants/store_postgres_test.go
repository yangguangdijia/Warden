package grants_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/policy"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/testdb"
)

type pgGrantFixture struct {
	pool      *pgxpool.Pool
	bot       string
	requester string
	grant     *grants.ExecutionGrant
	taskID    string
}

func newPGGrantFixture(t *testing.T, allow []string) *pgGrantFixture {
	t.Helper()
	pool := testdb.Open(t)
	scope := charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"demo"}}
	owner := testdb.User(t, pool, "owner", "orders", nil, scope)
	requester := testdb.User(t, pool, "requester", "orders", nil, scope)
	bot := testdb.Bot(t, pool, testdb.BotSpec{Name: "grant-bot", Role: "k8s-troubleshooter", OwnerID: owner, Team: "orders",
		Charter: testdb.NewCharter("grant-bot", "owner", "k8s-troubleshooter", scope, []string{"k8s.read.*", "k8s.restart"})})
	f := &pgGrantFixture{pool: pool, bot: bot, requester: requester}
	ctx := context.Background()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	f.grant = testdb.Grant(t, tx, bot, requester, allow, scope)
	// tasks.Insert claims the grant in one UPDATE ... RETURNING before inserting the task.
	f.taskID, err = tasks.Insert(ctx, tx, tasks.Spec{BotID: bot, BotVersion: 1, RequestedBy: requester, Source: "plan", Input: "check pods", GrantID: f.grant.ID, Actor: "user:owner"})
	if err != nil {
		t.Fatalf("insert task: %v", err)
	}
	var claimed string
	if err := tx.QueryRow(ctx, `SELECT task_id::text FROM execution_grants WHERE id=$1`, f.grant.ID).Scan(&claimed); err != nil || claimed != f.taskID {
		t.Fatalf("grant not claimed by insert: %q %v", claimed, err)
	}
	// A second task can never claim the same grant.
	sp, err := tx.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tasks.Insert(ctx, sp, tasks.Spec{BotID: bot, BotVersion: 1, RequestedBy: requester, Source: "plan", Input: "again", GrantID: f.grant.ID, Actor: "user:owner"})
	var he *httpx.Error
	if !errors.As(err, &he) || he.Code != "execution_grant_required" {
		t.Fatalf("second claim: expected execution_grant_required, got %v", err)
	}
	_ = sp.Rollback(ctx)
	// BindTaskTx is idempotent for the claiming task and backfills audit_seq.
	testdb.BindGrant(t, tx, f.grant, f.taskID)
	var seq *int64
	if err := tx.QueryRow(ctx, `SELECT audit_seq FROM execution_grants WHERE id=$1`, f.grant.ID).Scan(&seq); err != nil || seq == nil || *seq == 0 || f.grant.AuditSeq != *seq {
		t.Fatalf("audit_seq not backfilled: %v %v", seq, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit (deferred FK): %v", err)
	}
	return f
}

func (f *pgGrantFixture) req(tool policy.Tool, invocation string) grants.AuthorizeRequest {
	return grants.AuthorizeRequest{GrantID: f.grant.ID, TaskID: f.taskID, BotID: f.bot, BotVersion: 1, RequestedBy: f.requester, Team: "orders",
		Tool: tool, Target: policy.Target{Cluster: "lab", Namespace: "demo"}, InvocationID: invocation, Consume: true}
}

func TestPGBindTaskRejectsOtherTask(t *testing.T) {
	f := newPGGrantFixture(t, []string{"k8s.read.pods"})
	ctx := context.Background()
	err := pgx.BeginFunc(ctx, f.pool, func(tx pgx.Tx) error {
		other, err := tasks.Insert(ctx, tx, tasks.Spec{BotID: f.bot, BotVersion: 1, RequestedBy: f.requester, Source: "plan", Input: "x", GrantID: f.grant.ID})
		if err == nil {
			t.Fatalf("bound grant must not be claimable, got task %s", other)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	err = pgx.BeginFunc(ctx, f.pool, func(tx pgx.Tx) error {
		return (&grants.PGStore{Gate: grants.NewGate(true)}).BindTaskTx(ctx, tx, f.grant, "00000000-0000-4000-8000-000000000001")
	})
	var he *httpx.Error
	if !errors.As(err, &he) || he.Code != "grant_already_bound" {
		t.Fatalf("expected grant_already_bound, got %v", err)
	}
}

func TestPGMutatingStepConsumedOnceReadOnlyFree(t *testing.T) {
	f := newPGGrantFixture(t, []string{"k8s.read.pods", "k8s.restart"})
	ctx := context.Background()
	store := &grants.PGStore{Pool: f.pool, Gate: grants.NewGate(true)}
	read := policy.Tool{Name: "k8s.read.pods", Risk: policy.RiskRead}
	change := policy.Tool{Name: "k8s.restart", Risk: policy.RiskChange}
	for i, inv := range []string{"r1", "r2", "r3"} {
		res, err := store.Authorize(ctx, f.req(read, inv))
		if err != nil || !res.Allowed || res.Grant.ExecutionsUsed != 0 || res.Grant.Status != grants.StatusActive {
			t.Fatalf("read %d: %+v %v", i, res, err)
		}
	}
	res, err := store.Authorize(ctx, f.req(change, "c1"))
	if err != nil || !res.Allowed || res.Grant.ExecutionsUsed != 1 {
		t.Fatalf("first mutate: %+v %v", res, err)
	}
	res, err = store.Authorize(ctx, f.req(change, "c2"))
	if err != nil || res.Allowed || res.Code != "grant_step_consumed" {
		t.Fatalf("second mutate: %+v %v", res, err)
	}
	unknown := change
	unknown.Risk = ""
	if res, err = store.Authorize(ctx, f.req(unknown, "c3")); err != nil || res.Allowed || res.Code != "grant_step_consumed" {
		t.Fatalf("empty risk must be treated as mutating: %+v %v", res, err)
	}
	if res, err = store.Authorize(ctx, f.req(read, "r1")); err != nil || res.Allowed || res.Code != "grant_replay" {
		t.Fatalf("read invocation replay: %+v %v", res, err)
	}
	var reads, mutates, used int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE step_kind='read'), count(*) FILTER (WHERE step_kind='mutate'),
		(SELECT executions_used FROM execution_grants WHERE id=$1) FROM execution_grant_uses WHERE grant_id=$1`, f.grant.ID).Scan(&reads, &mutates, &used); err != nil {
		t.Fatal(err)
	}
	if reads != 3 || mutates != 1 || used != 1 {
		t.Fatalf("uses read/mutate/used = %d/%d/%d", reads, mutates, used)
	}
	// The partial unique index backs the rule even for writes that bypass Authorize.
	if _, err := f.pool.Exec(ctx, `INSERT INTO execution_grant_uses(grant_id,invocation_id,task_id,tool,step_kind) VALUES ($1,'raw',$2,'k8s.restart','mutate')`, f.grant.ID, f.taskID); err == nil {
		t.Fatal("unique index must reject a second mutate use of the same step")
	}
}

func TestPGConsumeRequiresCompleteRequest(t *testing.T) {
	f := newPGGrantFixture(t, []string{"k8s.read.pods"})
	store := &grants.PGStore{Pool: f.pool, Gate: grants.NewGate(true)}
	req := f.req(policy.Tool{Name: "k8s.read.pods", Risk: policy.RiskRead}, "i1")
	req.RequestedBy = ""
	res, err := store.Authorize(context.Background(), req)
	if err != nil || res.Allowed || res.Code != "grant_request_incomplete" {
		t.Fatalf("expected grant_request_incomplete, got %+v %v", res, err)
	}
	var uses int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM execution_grant_uses WHERE grant_id=$1`, f.grant.ID).Scan(&uses); err != nil || uses != 0 {
		t.Fatalf("incomplete request must not record a use: %d %v", uses, err)
	}
}
