package grants_test

import (
	"context"
	"errors"
	"strings"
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
	return newPGGrantFixtureMax(t, allow, grants.MaxGrantExecutions)
}

func newPGGrantFixtureMax(t *testing.T, allow []string, maxExec int) *pgGrantFixture {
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
	f.grant = testdb.GrantMax(t, tx, bot, requester, allow, scope, maxExec)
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
	if err != nil || res.Allowed || res.Code != "grant_step_outcome_unknown" {
		t.Fatalf("second mutate: %+v %v", res, err)
	}
	unknown := change
	unknown.Risk = ""
	if res, err = store.Authorize(ctx, f.req(unknown, "c3")); err != nil || res.Allowed || res.Code != "grant_step_outcome_unknown" {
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

func TestPGMutatingStepRetry(t *testing.T) {
	f := newPGGrantFixture(t, []string{"k8s.read.pods", "k8s.restart"})
	ctx := context.Background()
	store := &grants.PGStore{Pool: f.pool, Gate: grants.NewGate(true)}
	change := policy.Tool{Name: "k8s.restart", Risk: policy.RiskChange}
	settle := func(inv string, r grants.StepResult) {
		t.Helper()
		if err := store.RecordStepResult(ctx, grants.StepResultRequest{GrantID: f.grant.ID, InvocationID: inv, Result: r, Actor: "bot:grant-bot"}); err != nil {
			t.Fatalf("record %s=%s: %v", inv, r, err)
		}
	}
	if f.grant.MaxStepRetries != grants.DefaultMaxStepRetries {
		t.Fatalf("default retries: %d", f.grant.MaxStepRetries)
	}
	res, err := store.Authorize(ctx, f.req(change, "c1"))
	if err != nil || !res.Allowed || res.Attempt != 1 || res.InvocationID != "c1" {
		t.Fatalf("attempt 1: %+v %v", res, err)
	}
	// Outcome not reported yet (pending) and then reported unknown: no retry.
	if res, err = store.Authorize(ctx, f.req(change, "c2")); err != nil || res.Allowed || res.Code != "grant_step_outcome_unknown" {
		t.Fatalf("pending must block retry: %+v %v", res, err)
	}
	settle("c1", grants.StepFailed)
	if res, err = store.Authorize(ctx, f.req(change, "c3")); err != nil || !res.Allowed || res.Attempt != 2 || res.Grant.ExecutionsUsed != 2 {
		t.Fatalf("retry after failure: %+v %v", res, err)
	}
	settle("c3", grants.StepUnknown)
	if res, err = store.Authorize(ctx, f.req(change, "c4")); err != nil || res.Allowed || res.Code != "grant_step_outcome_unknown" {
		t.Fatalf("unknown must block retry: %+v %v", res, err)
	}
	// A settled outcome is final, also at the database level.
	var he *httpx.Error
	if err := store.RecordStepResult(ctx, grants.StepResultRequest{GrantID: f.grant.ID, InvocationID: "c3", Result: grants.StepFailed}); !errors.As(err, &he) || he.Code != "step_result_settled" {
		t.Fatalf("expected step_result_settled, got %v", err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE execution_grant_uses SET result='failed' WHERE grant_id=$1 AND invocation_id='c3'`, f.grant.ID); err == nil {
		t.Fatal("trigger must keep a settled outcome final")
	}
	var seq int64
	var detail []byte
	if err := f.pool.QueryRow(ctx, `SELECT seq, detail FROM audit_log WHERE action='grant.step_retry' AND target=$1 ORDER BY seq DESC LIMIT 1`, "grant:"+f.grant.ID).Scan(&seq, &detail); err != nil {
		t.Fatalf("retry audit: %v", err)
	}
	if !strings.Contains(string(detail), `"attempt": 2`) && !strings.Contains(string(detail), `"attempt":2`) {
		t.Fatalf("retry audit must carry the attempt number: %s", detail)
	}
}

func TestPGStepRetryExhaustedSucceededAndEStop(t *testing.T) {
	ctx := context.Background()
	change := policy.Tool{Name: "k8s.restart", Risk: policy.RiskChange}
	newF := func() (*pgGrantFixture, *grants.PGStore, func(string, grants.StepResult)) {
		f := newPGGrantFixture(t, []string{"k8s.restart"})
		store := &grants.PGStore{Pool: f.pool, Gate: grants.NewGate(true)}
		return f, store, func(inv string, r grants.StepResult) {
			t.Helper()
			if err := store.RecordStepResult(ctx, grants.StepResultRequest{GrantID: f.grant.ID, InvocationID: inv, Result: r}); err != nil {
				t.Fatalf("record %s: %v", inv, err)
			}
		}
	}
	// 1 first run + 2 retries, all failed: the fourth attempt is refused.
	f, store, settle := newF()
	for i, inv := range []string{"x1", "x2", "x3"} {
		res, err := store.Authorize(ctx, f.req(change, inv))
		if err != nil || !res.Allowed || res.Attempt != i+1 {
			t.Fatalf("attempt %d: %+v %v", i+1, res, err)
		}
		settle(inv, grants.StepFailed)
	}
	if res, err := store.Authorize(ctx, f.req(change, "x4")); err != nil || res.Allowed || res.Code != "grant_step_retries_exhausted" {
		t.Fatalf("exhausted: %+v %v", res, err)
	}
	// The (grant, step, attempt) unique index backs the rule for raw writes.
	if _, err := f.pool.Exec(ctx, `INSERT INTO execution_grant_uses(grant_id,invocation_id,task_id,tool,step_kind,attempt) VALUES ($1,'raw',$2,'k8s.restart','mutate',2)`, f.grant.ID, f.taskID); err == nil {
		t.Fatal("unique index must reject a duplicate attempt number")
	}

	// Success closes the step for good.
	f, store, settle = newF()
	if res, err := store.Authorize(ctx, f.req(change, "s1")); err != nil || !res.Allowed {
		t.Fatalf("s1: %+v %v", res, err)
	}
	settle("s1", grants.StepSucceeded)
	if res, err := store.Authorize(ctx, f.req(change, "s2")); err != nil || res.Allowed || res.Code != "grant_step_consumed" {
		t.Fatalf("after success: %+v %v", res, err)
	}

	// An emergency stop blocks a retry that would otherwise be allowed.
	f, store, settle = newF()
	if res, err := store.Authorize(ctx, f.req(change, "e1")); err != nil || !res.Allowed {
		t.Fatalf("e1: %+v %v", res, err)
	}
	settle("e1", grants.StepFailed)
	if _, err := f.pool.Exec(ctx, `INSERT INTO estops(scope, target, reason, active, actor) VALUES ('team','orders','drill',true,'test')`); err != nil {
		t.Fatalf("estop: %v", err)
	}
	if res, err := store.Authorize(ctx, f.req(change, "e2")); err != nil || res.Allowed || res.Code != "estop_active" {
		t.Fatalf("estop must block retry: %+v %v", res, err)
	}
}

// A grant issued without an explicit maxExecutions must leave room for the default retry budget.
func TestPGDefaultGrantAllowsRetry(t *testing.T) {
	f := newPGGrantFixtureMax(t, []string{"k8s.read.pods", "k8s.restart"}, 0)
	ctx := context.Background()
	if want := 1 + (1 + grants.DefaultMaxStepRetries); f.grant.MaxExecutions != want {
		t.Fatalf("derived maxExecutions=%d want %d", f.grant.MaxExecutions, want)
	}
	store := &grants.PGStore{Pool: f.pool, Gate: grants.NewGate(true)}
	change := policy.Tool{Name: "k8s.restart", Risk: policy.RiskChange}
	for i, inv := range []string{"r1", "r2", "r3"} {
		res, err := store.Authorize(ctx, f.req(change, inv))
		if err != nil || !res.Allowed || res.Attempt != i+1 {
			t.Fatalf("attempt %d under default grant: %+v %v", i+1, res, err)
		}
		result := grants.StepFailed
		if i == 2 {
			result = grants.StepSucceeded
		}
		if err := store.RecordStepResult(ctx, grants.StepResultRequest{GrantID: f.grant.ID, InvocationID: inv, Result: result, Actor: "bot:grant-bot"}); err != nil {
			t.Fatal(err)
		}
	}
	if res, err := store.Authorize(ctx, f.req(change, "r4")); err != nil || res.Allowed || res.Code != "grant_step_consumed" {
		t.Fatalf("after success: %+v %v", res, err)
	}
}
