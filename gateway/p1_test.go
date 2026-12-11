// gateway/p1_test.go
package gateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/policy"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/testdb"
)

type fakeRuns struct {
	mu      sync.Mutex
	runs    int
	release chan struct{}
}

func (f *fakeRuns) count() int { f.mu.Lock(); defer f.mu.Unlock(); return f.runs }

func fakeChange(name string, st *fakeRuns, rollback string, escalate func(Args, *Plan) []string) *Tool {
	return &Tool{Name: name, Risk: policy.RiskChange, IntentAction: "k8s.restart", Description: "test change",
		Schema: `{"type":"object","additionalProperties":false,"required":["cluster","namespace","deployment"],"properties":{` + k8sTarget + `,
			"deployment":{"type":"string","pattern":"^[a-z0-9.-]{1,253}$"}}}`,
		Target:   k8sTgt,
		Resource: deploymentResource,
		Plan: func(e *Env, a Args) (*Plan, error) {
			return &Plan{Summary: "fake " + a.S("deployment"), Impact: "none", Rollback: rollback, Precondition: map[string]any{"rv": "1"}}, nil
		},
		Escalate: escalate,
		Run: func(e *Env, a Args, p *Plan) (any, error) {
			st.mu.Lock()
			st.runs++
			ch := st.release
			st.mu.Unlock()
			if ch != nil {
				<-ch
			}
			return map[string]any{"ok": true}, nil
		},
		Verify: func(*Env, Args, *Plan, any) error { return nil },
	}
}

type p1env struct {
	pool       *pgxpool.Pool
	g          *Gateway
	owner, bot string
	st         *fakeRuns
}

func newP1(t *testing.T, trust int) *p1env {
	pool := testdb.Open(t)
	scope := charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}}
	owner := testdb.User(t, pool, "alice", "sre", nil, scope)
	c := testdb.NewCharter("order-sre", "alice", "k8s-troubleshooter", scope, []string{"fake.*", "k8s.read.*"})
	bot := testdb.Bot(t, pool, testdb.BotSpec{Name: "order-sre", Role: "k8s-troubleshooter", OwnerID: owner, Trust: trust, Charter: c})
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(broker.Close)
	g, err := New(pool, Config{Gate: grants.NewGate(true), Broker: httpx.NewClient(broker.URL, "t", 5*time.Second), LockWait: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	st := &fakeRuns{}
	for _, tool := range []*Tool{
		fakeChange("fake.change", st, "undo", nil),
		fakeChange("fake.norollback", st, "", nil),
		fakeChange("fake.drain", st, "undo", func(Args, *Plan) []string { return []string{"副本数缩到 0 会中断服务（2 → 0）"} }),
	} {
		if err := g.Register(tool); err != nil {
			t.Fatal(err)
		}
	}
	return &p1env{pool: pool, g: g, owner: owner, bot: bot, st: st}
}

func (e *p1env) task(t *testing.T, mod func(*tasks.Spec)) string {
	ctx := context.Background()
	s := tasks.Spec{BotID: e.bot, RequestedBy: e.owner, Source: "test", Input: "请重启 order-api"}
	if mod != nil {
		mod(&s)
	}
	var id string
	if err := pgx.BeginFunc(ctx, e.pool, func(tx pgx.Tx) error {
		var err error
		grant := testdb.Grant(t, tx, e.bot, e.owner, []string{"fake.change", "fake.norollback", "fake.drain"}, charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}})
		s.GrantID = grant.ID
		id, err = tasks.Insert(ctx, tx, s)
		if err == nil {
			testdb.BindGrant(t, tx, grant, id)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(ctx, `UPDATE tasks SET status='running' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	return id
}

func (e *p1env) invoke(t *testing.T, task, tool, deployment, approval string, proposeOnly bool) *InvokeResult {
	t.Helper()
	res, err := e.g.Invoke(context.Background(), InvokeRequest{TaskID: task, Tool: tool, ApprovalID: approval, ProposeOnly: proposeOnly,
		Args: map[string]any{"cluster": "lab", "namespace": "order", "deployment": deployment}})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// async invokes from a goroutine; it never calls t.Fatal (only the test goroutine may).
func (e *p1env) async(task, tool, deployment string) <-chan *InvokeResult {
	ch := make(chan *InvokeResult, 1)
	go func() {
		res, err := e.g.Invoke(context.Background(), InvokeRequest{TaskID: task, Tool: tool,
			Args: map[string]any{"cluster": "lab", "namespace": "order", "deployment": deployment}})
		if err != nil {
			res = &InvokeResult{Status: "invoke error", Error: err.Error()}
		}
		ch <- res
	}()
	return ch
}

func (e *p1env) approve(t *testing.T, task, tool, deployment string, required []string) string {
	t.Helper()
	digest := Digest(task, e.bot, 1, tool, map[string]any{"cluster": "lab", "namespace": "order", "deployment": deployment}, map[string]any{"rv": "1"})
	var id string
	var votes []map[string]string
	for _, role := range required {
		votes = append(votes, map[string]string{"user": "test-" + role, "role": role, "decision": "approve"})
	}
	if err := e.pool.QueryRow(context.Background(), `INSERT INTO approvals(kind, target_id, bot_id, task_id, title, summary, digest, required, decisions, status, requested_by, expires_at)
		VALUES ('tool', gen_random_uuid(), $1, $2, 'test', '{}', $3, $4,$5, 'approved', 'bot:order-sre', now() + interval '1 hour') RETURNING id`,
		e.bot, task, digest, required, votes).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func (e *p1env) approvalStatus(t *testing.T, id string) string {
	var s string
	if err := e.pool.QueryRow(context.Background(), `SELECT status FROM approvals WHERE id=$1`, id).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestScaleEscalations(t *testing.T) {
	if e := scaleEscalations(2, 0); len(e) != 1 || !strings.Contains(e[0], "缩到 0") {
		t.Fatalf("2→0: %v", e)
	}
	if e := scaleEscalations(2, 4); len(e) != 1 || !strings.Contains(e[0], "50%") {
		t.Fatalf("2→4: %v", e)
	}
	for _, c := range [][2]int{{2, 3}, {4, 6}, {0, 2}, {3, 2}} {
		if e := scaleEscalations(c[0], c[1]); e != nil {
			t.Errorf("%d→%d must not escalate: %v", c[0], c[1], e)
		}
	}
}

func TestProposeOnlyNeverExecutes(t *testing.T) {
	e := newP1(t, 4)
	task := e.task(t, nil)
	res := e.invoke(t, task, "fake.change", "order-api", "", true)
	if res.Status != "proposed" || res.Plan == nil || e.st.count() != 0 || !strings.Contains(strings.Join(res.Reasons, ";"), "只出方案") {
		t.Fatalf("propose-only: %+v runs=%d", res, e.st.count())
	}
	if res = e.invoke(t, task, "fake.change", "order-api", "", false); res.Status != "ok" || e.st.count() != 1 {
		t.Fatalf("L4 execute: %+v", res)
	}
}

func TestEscalationNeedsOwnerAndSecurity(t *testing.T) {
	e := newP1(t, 4)
	task := e.task(t, nil)
	for _, tool := range []string{"fake.drain", "fake.norollback"} {
		res := e.invoke(t, task, tool, "order-api", "", false)
		if tool == "fake.norollback" {
			if res.Status != "denied" || e.approvalStatus(t, res.ApprovalID) != "rejected" {
				t.Fatalf("missing rollback: %+v", res)
			}
			var recorded bool
			err := e.pool.QueryRow(context.Background(), `SELECT a.summary->'critic' = l.detail->'critic' AND a.summary->'critic'->>'decision'='deny' AND a.summary->'critic'->'reasons' ? 'invalid rollback' FROM approvals a JOIN audit_log l ON l.target='approval:'||a.id::text AND l.action='approval.request' WHERE a.id=$1`, res.ApprovalID).Scan(&recorded)
			if err != nil || !recorded {
				t.Fatalf("critic evidence: recorded=%v err=%v", recorded, err)
			}
			continue
		}
		if res.Status != "approval_required" || res.Risk != policy.RiskHigh {
			t.Fatalf("%s: %+v", tool, res)
		}
		var required []string
		_ = e.pool.QueryRow(context.Background(), `SELECT required FROM approvals WHERE id=$1`, res.ApprovalID).Scan(&required)
		if strings.Join(required, ",") != "owner,security" {
			t.Fatalf("%s approvers: %v", tool, required)
		}
	}
	if e.st.count() != 0 {
		t.Fatal("escalated change must not run without approval")
	}
}

func TestApprovalMustCoverRequiredRoles(t *testing.T) {
	e := newP1(t, 4)
	task := e.task(t, nil)
	low := e.approve(t, task, "fake.drain", "order-api", []string{"owner"})
	res := e.invoke(t, task, "fake.drain", "order-api", low, false)
	if res.Status != "denied" || !strings.Contains(res.Error, "审批级别不足") || e.approvalStatus(t, low) != "stale" || e.st.count() != 0 {
		t.Fatalf("owner-only approval for high risk: %+v status=%s", res, e.approvalStatus(t, low))
	}
	full := e.approve(t, task, "fake.drain", "order-api", []string{"owner", "security"})
	if res = e.invoke(t, task, "fake.drain", "order-api", full, false); res.Status != "ok" || e.approvalStatus(t, full) != "consumed" {
		t.Fatalf("full approval: %+v", res)
	}
}

func TestResourceLockSerialisesChanges(t *testing.T) {
	e := newP1(t, 4)
	a, b, c := e.task(t, nil), e.task(t, nil), e.task(t, nil)
	e.st.release = make(chan struct{})
	done := e.async(a, "fake.change", "order-api")
	deadline := time.Now().Add(5 * time.Second)
	for e.st.count() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if res := e.invoke(t, b, "fake.change", "order-api", "", false); res.Status != "busy" || !strings.Contains(res.Error, "资源") {
		t.Fatalf("second change on the same deployment: %+v", res)
	}
	other := e.async(c, "fake.change", "order-worker")
	close(e.st.release)
	if res := <-done; res.Status != "ok" {
		t.Fatalf("first change: %+v", res)
	}
	if res := <-other; res.Status != "ok" {
		t.Fatalf("different deployment must not be blocked: %+v", res)
	}
	var locks int
	_ = e.pool.QueryRow(context.Background(), `SELECT count(*) FROM resource_locks`).Scan(&locks)
	if locks != 0 {
		t.Fatalf("locks not released: %d", locks)
	}
	e.st.release = nil
	if res := e.invoke(t, b, "fake.change", "order-api", "", false); res.Status != "ok" {
		t.Fatalf("retry after release: %+v", res)
	}
}

func TestBusyDoesNotConsumeApproval(t *testing.T) {
	e := newP1(t, 2)
	task := e.task(t, nil)
	holder := e.task(t, nil)
	ctx := context.Background()
	if _, err := e.pool.Exec(ctx, `INSERT INTO resource_locks(resource, task_id, holder, expires_at)
		VALUES ('k8s/lab/order/deployment/order-api', $1, 'other-call', now() + interval '10 minutes')`, holder); err != nil {
		t.Fatal(err)
	}
	ap := e.approve(t, task, "fake.change", "order-api", []string{"owner"})
	res := e.invoke(t, task, "fake.change", "order-api", ap, false)
	if res.Status != "busy" || e.approvalStatus(t, ap) != "approved" || e.st.count() != 0 {
		t.Fatalf("busy: %+v approval=%s", res, e.approvalStatus(t, ap))
	}
	if _, err := e.pool.Exec(ctx, `UPDATE resource_locks SET expires_at = now() - interval '1 second'`); err != nil {
		t.Fatal(err)
	}
	if res = e.invoke(t, task, "fake.change", "order-api", ap, false); res.Status != "ok" || e.approvalStatus(t, ap) != "consumed" {
		t.Fatalf("expired lock must be taken over: %+v", res)
	}
}

func TestTaskCeilingsAndFinish(t *testing.T) {
	e := newP1(t, 4)
	one := 1
	capped := e.task(t, func(s *tasks.Spec) { s.TrustCap = &one })
	if res := e.invoke(t, capped, "fake.change", "order-api", "", false); res.Status != "proposed" {
		t.Fatalf("trust cap 1: %+v", res)
	}
	payment := charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"payment"}}
	scoped := e.task(t, func(s *tasks.Spec) { s.ScopeCap = &payment })
	if res := e.invoke(t, scoped, "fake.change", "order-api", "", false); res.Status != "denied" || !strings.Contains(res.Error, "委派链") {
		t.Fatalf("scope cap: %+v", res)
	}
	ctx := context.Background()
	if _, err := e.pool.Exec(ctx, `INSERT INTO resource_locks(resource, task_id, holder, expires_at) VALUES ('x', $1, 'h', now() + interval '1 hour')`, capped); err != nil {
		t.Fatal(err)
	}
	if err := e.g.Finish(ctx, capped, "completed"); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = e.pool.QueryRow(ctx, `SELECT count(*) FROM resource_locks WHERE task_id=$1`, capped).Scan(&n)
	if n != 0 {
		t.Fatal("Finish must release the task's locks")
	}
}
