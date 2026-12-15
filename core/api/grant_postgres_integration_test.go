package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yangguangdijia/warden/core/api"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/modelgw"
	"github.com/yangguangdijia/warden/core/plans"
	"github.com/yangguangdijia/warden/core/policy"
)

func grantPGFixture(t *testing.T) (*planFixture, *http.Client, *http.Client) {
	t.Helper()
	url := os.Getenv("WARDEN_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("WARDEN_TEST_DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	err = pool.Ping(ctx)
	pool.Close()
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	f := newPlanFixture(t)
	f.server.Close()
	f.core = api.New(f.pool, modelgw.New(f.pool, nil), nil, nil, false).WithExecutionGate(grants.NewGate(true))
	f.server = httptest.NewServer(f.core.Handler())
	t.Cleanup(f.server.Close)
	return f, f.login(t, "owner"), f.login(t, "requester")
}

func grantPGSubmit(t *testing.T, f *planFixture, requester *http.Client, key string) plans.Plan {
	t.Helper()
	return f.check(t, requester, "POST", "/api/v3/requests", plans.Submission{Bot: "plan-demo", Details: plans.Details{Input: "check pods", Target: "lab/demo", Environment: "test"}, Steps: []string{"k8s.read.pods"}, TargetScope: &charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"demo"}}, IdempotencyKey: key}, 201, "")
}

func grantPGDecision(p plans.Plan, key string) plans.Decision {
	return plans.Decision{Expected: plans.Expected{Revision: p.Revision, Digest: p.Digest}, Decision: "approve", IdempotencyKey: key, Grant: &plans.GrantOptions{StepAllowlist: []string{"k8s.read.pods"}, MaxExecutions: 3}}
}

func grantPGApprove(t *testing.T, f *planFixture, owner *http.Client, p plans.Plan) plans.Plan {
	t.Helper()
	approved := f.check(t, owner, "POST", "/api/v3/plans/"+p.PlanID+"/decisions", grantPGDecision(p, "approve"), 200, "")
	if approved.Grant == nil || approved.TaskID == "" || approved.Grant.TaskID != approved.TaskID {
		t.Fatalf("missing grant/task binding: %+v", approved)
	}
	return approved
}

func TestGrantPostgresReviewedBinding(t *testing.T) {
	f, owner, requester := grantPGFixture(t)
	p := grantPGSubmit(t, f, requester, "reviewed-binding")
	if len(p.Draft.Steps) != 1 || p.Draft.Steps[0] != "k8s.read.pods" || p.Draft.TargetScope == nil {
		t.Fatalf("reviewed draft missing: %+v", p.Draft)
	}
	path := "/api/v3/plans/" + p.PlanID + "/decisions"
	bad := grantPGDecision(p, "bad-step")
	bad.Grant.StepAllowlist = []string{"k8s.read.deployments"}
	f.check(t, owner, "POST", path, bad, 400, "unreviewed_grant_step")
	bad.Grant.StepAllowlist = []string{"k8s.read.*"}
	f.check(t, owner, "POST", path, bad, 400, "unreviewed_grant_step")
	approved := grantPGApprove(t, f, owner, p)
	if len(approved.Grant.TargetScope.Clusters) != 1 || approved.Grant.TargetScope.Clusters[0] != "lab" || len(approved.Grant.TargetScope.Namespaces) != 1 || approved.Grant.TargetScope.Namespaces[0] != "demo" {
		t.Fatalf("unexpected scope: %+v", approved.Grant.TargetScope)
	}
}

func TestGrantPostgresApprovalRollbackAndReplay(t *testing.T) {
	f, owner, requester := grantPGFixture(t)
	p := grantPGSubmit(t, f, requester, "approval")
	ctx := t.Context()
	if _, err := f.pool.Exec(ctx, `ALTER TABLE notifications ADD CONSTRAINT grant_test_no_notice CHECK (kind <> 'plan') NOT VALID`); err != nil {
		t.Fatal(err)
	}
	path := "/api/v3/plans/" + p.PlanID + "/decisions"
	f.check(t, owner, "POST", path, grantPGDecision(p, "approve"), 500, "internal")
	var decisions, gs, tasks, audits int
	err := f.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM plan_decisions), (SELECT count(*) FROM execution_grants), (SELECT count(*) FROM tasks), (SELECT count(*) FROM audit_log WHERE action IN ('grant.issue','plan.approve'))`).Scan(&decisions, &gs, &tasks, &audits)
	if err != nil || decisions+gs+tasks+audits != 0 {
		t.Fatalf("rollback decision/grant/task/audit=%d/%d/%d/%d: %v", decisions, gs, tasks, audits, err)
	}
	if _, err = f.pool.Exec(ctx, `ALTER TABLE notifications DROP CONSTRAINT grant_test_no_notice`); err != nil {
		t.Fatal(err)
	}
	approved := grantPGApprove(t, f, owner, p)
	again := f.check(t, owner, "POST", path, grantPGDecision(p, "approve"), 200, "")
	if again.Grant == nil || again.Grant.ID != approved.Grant.ID || again.TaskID != approved.TaskID {
		t.Fatalf("approval replay changed identity: %+v", again)
	}
	var taskGrant, grantTask string
	err = f.pool.QueryRow(ctx, `SELECT t.grant_id::text,g.task_id::text FROM tasks t JOIN execution_grants g ON g.id=t.grant_id WHERE t.id=$1`, approved.TaskID).Scan(&taskGrant, &grantTask)
	if err != nil || taskGrant != approved.Grant.ID || grantTask != approved.TaskID {
		t.Fatalf("binding %s/%s: %v", taskGrant, grantTask, err)
	}
}

func TestGrantPostgresTriggerAndReplayKey(t *testing.T) {
	f, owner, requester := grantPGFixture(t)
	p := grantPGApprove(t, f, owner, grantPGSubmit(t, f, requester, "trigger"))
	ctx := t.Context()
	for _, stmt := range []string{`UPDATE execution_grants SET digest='tampered' WHERE id=$1`, `DELETE FROM execution_grants WHERE id=$1`, `UPDATE execution_grants SET task_id=NULL WHERE id=$1`} {
		tx, err := f.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, stmt, p.Grant.ID)
		if err == nil {
			t.Errorf("trigger accepted %s", stmt)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
	store := grants.PGStore{Pool: f.pool, Gate: grants.NewGate(true)}
	req := grants.AuthorizeRequest{GrantID: p.Grant.ID, TaskID: p.TaskID, BotID: p.Draft.BotID, BotVersion: 1, RequestedBy: p.RequestedBy, Team: "orders", Tool: policy.Tool{Name: "k8s.read.pods", Risk: policy.RiskRead}, Target: policy.Target{Cluster: "lab", Namespace: "demo"}, InvocationID: "once", Consume: true}
	result, err := store.Authorize(ctx, req)
	if err != nil || !result.Allowed {
		t.Fatalf("first use: %+v %v", result, err)
	}
	result, err = store.Authorize(ctx, req)
	if err != nil || result.Allowed || result.Code != "grant_replay" {
		t.Fatalf("replay: %+v %v", result, err)
	}
	// Read-only uses are recorded (step_kind='read') but never spend maxExecutions.
	var count, used int
	err = f.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM execution_grant_uses WHERE grant_id=$1 AND step_kind='read'), executions_used FROM execution_grants WHERE id=$1`, p.Grant.ID).Scan(&count, &used)
	if err != nil || count != 1 || used != 0 {
		t.Fatalf("uses/counter %d/%d: %v", count, used, err)
	}
	_, err = f.pool.Exec(ctx, `INSERT INTO execution_grant_uses(grant_id,invocation_id,task_id,tool) VALUES ($1,'once',$2,'k8s.read.pods')`, p.Grant.ID, p.TaskID)
	var pgerr *pgconn.PgError
	if !errors.As(err, &pgerr) || pgerr.Code != "23505" {
		t.Fatalf("expected primary key violation, got %v", err)
	}
}

func TestGrantPostgresHTTPRevokeAndEStop(t *testing.T) {
	t.Run("revoke", func(t *testing.T) {
		f, owner, requester := grantPGFixture(t)
		p := grantPGApprove(t, f, owner, grantPGSubmit(t, f, requester, "revoke"))
		path := "/api/v3/grants/" + p.Grant.ID
		f.check(t, requester, "GET", path, nil, 200, "")
		f.check(t, requester, "POST", path+"/revoke", map[string]string{"reason": "test"}, 403, "forbidden")
		f.check(t, owner, "POST", path+"/revoke", map[string]string{"reason": "test"}, 200, "")
		var status, control, taskStatus string
		err := f.pool.QueryRow(t.Context(), `SELECT g.status,t.control,t.status FROM execution_grants g JOIN tasks t ON t.id=g.task_id WHERE g.id=$1`, p.Grant.ID).Scan(&status, &control, &taskStatus)
		if err != nil || status != "revoked" || control != "stop" || taskStatus != "stopped" {
			t.Fatalf("grant/task=%s/%s/%s: %v", status, control, taskStatus, err)
		}
	})
	t.Run("estop", func(t *testing.T) {
		f, owner, requester := grantPGFixture(t)
		p := grantPGApprove(t, f, owner, grantPGSubmit(t, f, requester, "estop"))
		f.check(t, owner, "POST", "/api/estop", map[string]any{"scope": "team", "target": "orders", "active": true, "reason": "incident"}, 200, "")
		var status, control string
		var detail []byte
		err := f.pool.QueryRow(t.Context(), `SELECT g.status,t.control,a.detail FROM execution_grants g JOIN tasks t ON t.id=g.task_id JOIN audit_log a ON a.action='estop.activate' WHERE g.id=$1`, p.Grant.ID).Scan(&status, &control, &detail)
		if err != nil || status != "revoked" || control != "stop" {
			t.Fatalf("E-Stop grant/task=%s/%s: %v", status, control, err)
		}
		var entry struct {
			RevokedGrants []string `json:"revokedGrants"`
		}
		if err := json.Unmarshal(detail, &entry); err != nil || len(entry.RevokedGrants) != 1 || entry.RevokedGrants[0] != p.Grant.ID {
			t.Fatalf("E-Stop audit %s: %v", detail, err)
		}
	})
}

func TestGrantPostgresReplayOptionsMismatch(t *testing.T) {
	f, owner, requester := grantPGFixture(t)
	p := grantPGSubmit(t, f, requester, "replay-options")
	path := "/api/v3/plans/" + p.PlanID + "/decisions"
	approved := grantPGApprove(t, f, owner, p)
	same := grantPGDecision(p, "approve")
	same.Grant.StepAllowlist = []string{"k8s.read.pods", "k8s.read.pods"}
	again := f.check(t, owner, "POST", path, same, 200, "")
	if again.Grant == nil || again.Grant.ID != approved.Grant.ID {
		t.Fatalf("equivalent replay changed identity: %+v", again)
	}
	changed := grantPGDecision(p, "approve")
	changed.Grant.MaxExecutions = 5
	f.check(t, owner, "POST", path, changed, 409, "grant_replay_mismatch")
	changed = grantPGDecision(p, "approve")
	changed.Grant.TTLSeconds = 120
	f.check(t, owner, "POST", path, changed, 409, "grant_replay_mismatch")
	changed = grantPGDecision(p, "approve")
	changed.Grant.TargetScope = &charter.Scope{Namespaces: []string{"demo"}}
	f.check(t, owner, "POST", path, changed, 409, "grant_replay_mismatch")
	var digest *string
	var grantsN int
	if err := f.pool.QueryRow(t.Context(), `SELECT grant_options_digest, (SELECT count(*) FROM execution_grants WHERE plan_id=$1) FROM plan_decisions WHERE plan_id=$1`, p.PlanID).Scan(&digest, &grantsN); err != nil || digest == nil || len(*digest) != 64 || grantsN != 1 {
		t.Fatalf("decision options digest %v grants=%d: %v", digest, grantsN, err)
	}
}

// The derived maxExecutions default is not part of the options digest, so an idempotent
// replay with default options (nil, empty, or a non-positive TTL) still matches the stored decision.
func TestGrantPostgresDefaultMaxExecutionsReplay(t *testing.T) {
	f, owner, requester := grantPGFixture(t)
	p := grantPGSubmit(t, f, requester, "default-max")
	path := "/api/v3/plans/" + p.PlanID + "/decisions"
	first := grantPGDecision(p, "approve")
	first.Grant = nil
	approved := f.check(t, owner, "POST", path, first, 200, "")
	if approved.Grant == nil || approved.Grant.MaxExecutions != 1 {
		t.Fatalf("derived default for one read-only step: %+v", approved.Grant)
	}
	for _, opts := range []*plans.GrantOptions{nil, {}, {TTLSeconds: -1}} {
		replay := grantPGDecision(p, "approve")
		replay.Grant = opts
		again := f.check(t, owner, "POST", path, replay, 200, "")
		if again.Grant == nil || again.Grant.ID != approved.Grant.ID {
			t.Fatalf("default replay %+v changed identity: %+v", opts, again.Grant)
		}
	}
	explicit := grantPGDecision(p, "approve")
	explicit.Grant = &plans.GrantOptions{MaxExecutions: 2}
	f.check(t, owner, "POST", path, explicit, 409, "grant_replay_mismatch")
}
