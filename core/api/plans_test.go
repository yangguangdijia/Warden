package api_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"

	"github.com/yangguangdijia/warden/core/api"
	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/modelgw"
	"github.com/yangguangdijia/warden/core/plans"
	"github.com/yangguangdijia/warden/core/plans/execplan"
	"github.com/yangguangdijia/warden/core/policy"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/ids"
	"github.com/yangguangdijia/warden/internal/testdb"
)

type planFixture struct {
	pool        *pgxpool.Pool
	core        *api.Server
	server      *httptest.Server
	targetCalls atomic.Int64
}

func newPlanFixture(test *testing.T) *planFixture {
	test.Helper()
	fixture := &planFixture{pool: testdb.Open(test)}
	target := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		fixture.targetCalls.Add(1)
		http.Error(response, "unexpected gateway call", http.StatusServiceUnavailable)
	}))
	test.Cleanup(target.Close)
	fixture.core = api.New(fixture.pool, modelgw.New(fixture.pool, nil), httpx.NewClient(target.URL, "synthetic", time.Second), nil, false)
	fixture.server = httptest.NewServer(fixture.core.Handler())
	test.Cleanup(fixture.server.Close)
	scope := charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"demo"}}
	owner := testdb.User(test, fixture.pool, "owner", "orders", nil, scope)
	testdb.User(test, fixture.pool, "requester", "orders", nil, scope)
	testdb.User(test, fixture.pool, "teammate", "orders", nil, scope)
	testdb.User(test, fixture.pool, "admin", "other", []string{"admin"}, scope)
	testdb.User(test, fixture.pool, "stranger", "other", nil, scope)
	hash, err := bcrypt.GenerateFromPassword([]byte("synthetic-test-only"), bcrypt.MinCost)
	if err != nil {
		test.Fatal(err)
	}
	if _, err := fixture.pool.Exec(test.Context(), `UPDATE users SET password_hash=$1`, string(hash)); err != nil {
		test.Fatal(err)
	}
	testdb.Bot(test, fixture.pool, testdb.BotSpec{Name: "plan-demo", Role: "k8s-troubleshooter", OwnerID: owner, Team: "orders",
		Charter: testdb.NewCharter("plan-demo", "owner", "k8s-troubleshooter", scope, []string{"k8s.read.*"})})
	return fixture
}

type planResponse struct {
	plans.Plan
	Error *httpx.Error `json:"error"`
}

func (fixture *planFixture) call(client *http.Client, method, path, token string, body any) (int, planResponse, error) {
	var result planResponse
	var payload bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&payload).Encode(body); err != nil {
			return 0, result, err
		}
	}
	request, err := http.NewRequest(method, fixture.server.URL+path, &payload)
	if err != nil {
		return 0, result, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", fixture.server.URL) // browsers send Origin on every write
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, result, err
	}
	defer response.Body.Close()
	err = json.NewDecoder(response.Body).Decode(&result)
	return response.StatusCode, result, err
}

func (fixture *planFixture) check(test *testing.T, client *http.Client, method, path string, body any, status int, code string) plans.Plan {
	test.Helper()
	actual, result, err := fixture.call(client, method, path, "", body)
	if err != nil || actual != status || (code != "" && (result.Error == nil || result.Error.Code != code)) {
		test.Fatalf("%s %s: HTTP %d, error %+v (%v); want %d %s", method, path, actual, result.Error, err, status, code)
	}
	if method == "POST" && actual < 300 && result.Plan.Status == plans.StatusPlanning && result.Plan.PlanID != "" {
		// 先规划后审批：提交/修订后同步跑完只读规划，再按评审视角重新读取。
		fixture.finishPlanning(test)
		return fixture.check(test, client, "GET", "/api/v3/plans/"+result.Plan.PlanID, nil, 200, "")
	}
	return result.Plan
}

// testCatalog is the gateway tool catalog the synchronous test planner sees.
var testCatalog = map[string]string{"k8s.read.pods": policy.RiskRead, "k8s.read.deployments": policy.RiskRead,
	"k8s.restart.deployment": policy.RiskChange, "k8s.scale.deployment": policy.RiskChange}

// finishPlanning claims every pending planning attempt and finishes it with a simple plan:
// one step per planned tool, no fixed parameters, any argument variable.
func (fixture *planFixture) finishPlanning(test *testing.T) {
	test.Helper()
	for {
		job, err := plans.ClaimPlanning(test.Context(), fixture.pool, "test-planner", testCatalog)
		if err != nil {
			test.Fatal(err)
		}
		if job == nil {
			var pending int
			if err := fixture.pool.QueryRow(test.Context(), `SELECT count(*) FROM plan_planning_runs WHERE status='pending'`).Scan(&pending); err != nil {
				test.Fatal(err)
			}
			if pending == 0 {
				return
			}
			continue
		}
		ep := simplePlan(job)
		if err := ep.Validate(job.Constraints()); err != nil {
			test.Fatal(err)
		}
		if err := plans.FinishPlanning(test.Context(), fixture.pool, job.RunID, "test-planner", ep, ""); err != nil {
			test.Fatal(err)
		}
	}
}

func simplePlan(job *plans.PlanningJob) *execplan.Plan {
	ep := &execplan.Plan{Version: execplan.Version, Source: "playbook"}
	for _, name := range append(append([]string{}, job.ReadTools...), job.PreviewTools...) {
		ep.Steps = append(ep.Steps, execplan.Step{Title: "执行 " + name, Tool: name, Fixed: map[string]any{},
			Variable: []string{"namespace", "name", "cluster", "selector", "replicas"}, Effect: "按需求执行", Rollback: "无需回滚", Verification: "检查结果"})
	}
	return ep
}

func (fixture *planFixture) login(test *testing.T, username string) *http.Client {
	test.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		test.Fatal(err)
	}
	client := &http.Client{Jar: jar}
	fixture.check(test, client, "POST", "/api/login", map[string]string{"username": username, "password": "synthetic-test-only"}, 200, "")
	return client
}

func (fixture *planFixture) assertNoExecution(test *testing.T) {
	test.Helper()
	var effects int
	if err := fixture.pool.QueryRow(test.Context(), `SELECT (SELECT count(*) FROM tasks)+(SELECT count(*) FROM task_steps)+
		(SELECT count(*) FROM approvals)+(SELECT count(*) FROM tool_calls)+(SELECT count(*) FROM credential_leases)+
		(SELECT count(*) FROM sandboxes)+(SELECT count(*) FROM usage_ledger)`).Scan(&effects); err != nil {
		test.Fatal(err)
	}
	if effects != 0 || fixture.targetCalls.Load() != 0 {
		test.Fatalf("execution side effects: %d rows, %d gateway calls", effects, fixture.targetCalls.Load())
	}
}

func TestV3PendingPlanList(test *testing.T) {
	f := newPlanFixture(test)
	owner, requester := f.login(test, "owner"), f.login(test, "requester")
	teammate, admin := f.login(test, "teammate"), f.login(test, "admin")
	input := plans.Submission{Bot: "plan-demo", Details: plans.Details{Input: "list test", Target: "target", Environment: "test"}, IdempotencyKey: "list-one"}
	first := f.check(test, requester, "POST", "/api/v3/requests", input, 201, "")
	input.IdempotencyKey = "list-two"
	second := f.check(test, requester, "POST", "/api/v3/requests", input, 201, "")
	list := func(client *http.Client, path string) ([]plans.Plan, bool) {
		test.Helper()
		response, err := client.Get(f.server.URL + path)
		if err != nil {
			test.Fatal(err)
		}
		defer response.Body.Close()
		var body struct {
			Plans     []plans.Plan `json:"plans"`
			Truncated bool         `json:"truncated"`
		}
		if response.StatusCode != 200 {
			test.Fatalf("list status: %d", response.StatusCode)
		}
		if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
			test.Fatal(err)
		}
		return body.Plans, body.Truncated
	}
	f.check(test, http.DefaultClient, "GET", "/api/v3/plans", nil, 401, "unauthenticated")
	f.check(test, owner, "GET", "/api/v3/plans?limit=101", nil, 400, "invalid_limit")
	for _, client := range []*http.Client{owner, requester} {
		items, more := list(client, "/api/v3/plans?limit=1")
		if len(items) != 1 || !more {
			test.Fatalf("bounded list: %+v more=%v", items, more)
		}
		items, more = list(client, "/api/v3/plans")
		if len(items) != 2 || more {
			test.Fatalf("visible list: %+v more=%v", items, more)
		}
	}
	for _, client := range []*http.Client{teammate, admin} {
		items, _ := list(client, "/api/v3/plans")
		if len(items) != 0 {
			test.Fatalf("unauthorized list: %+v", items)
		}
	}
	f.check(test, owner, "POST", "/api/v3/plans/"+first.PlanID+"/decisions", plans.Decision{Expected: plans.Expected{Revision: first.Revision, Digest: first.Digest}, Decision: "reject", Reason: "done", IdempotencyKey: "list-reject"}, 200, "")
	items, _ := list(requester, "/api/v3/plans")
	if len(items) != 1 || items[0].PlanID != second.PlanID {
		test.Fatalf("decided plan leaked: %+v", items)
	}
	if _, err := f.pool.Exec(test.Context(), `UPDATE bots SET owner_id=(SELECT id FROM users WHERE username='teammate') WHERE name='plan-demo'`); err != nil {
		test.Fatal(err)
	}
	for _, client := range []*http.Client{owner, teammate} {
		f.check(test, client, "GET", "/api/v3/plans/"+second.PlanID, nil, 404, "plan_not_found")
		items, _ := list(client, "/api/v3/plans")
		if len(items) != 0 {
			test.Fatalf("ownership change leaked: %+v", items)
		}
	}
}

func TestV3PlanReviewFlow(test *testing.T) {
	fixture := newPlanFixture(test)
	owner, requester := fixture.login(test, "owner"), fixture.login(test, "requester")
	teammate, outsider := fixture.login(test, "teammate"), fixture.login(test, "stranger")
	input := plans.Submission{Bot: "plan-demo", Details: plans.Details{Input: "核实订单汇总", Target: "一组汇总", Environment: "本地"}, Steps: []string{"k8s.read.pods"}, IdempotencyKey: "request-1"}
	fixture.check(test, http.DefaultClient, "POST", "/api/v3/requests", input, 401, "unauthenticated")
	fixture.check(test, outsider, "POST", "/api/v3/requests", input, 404, "bot_not_found")
	first := fixture.check(test, requester, "POST", "/api/v3/requests", input, 201, "")
	path := "/api/v3/plans/" + first.PlanID
	if first.Status != "pending_review" || len(first.Draft.Questions) != 0 || len(first.Draft.Steps) != 1 || first.Draft.Steps[0] != "k8s.read.pods" ||
		first.RequestID == "" || first.PlanID == "" || first.Revision != 1 || len(first.Digest) != 64 || first.Draft.BotVersion != 1 {
		test.Fatalf("initial draft: %+v", first)
	}
	dedup := fixture.check(test, requester, "POST", "/api/v3/requests", input, 201, "")
	if dedup.RequestID != first.RequestID || dedup.Digest != first.Digest {
		test.Fatalf("duplicate intake changed identity: %+v", dedup)
	}
	modified := input
	modified.Input = "不同需求"
	fixture.check(test, requester, "POST", "/api/v3/requests", modified, 409, "key_conflict")
	modified = input
	modified.Steps = []string{"k8s.read.deployments"}
	fixture.check(test, requester, "POST", "/api/v3/requests", modified, 409, "key_conflict")
	fixture.check(test, owner, "GET", path, nil, 200, "")
	fixture.check(test, teammate, "GET", path, nil, 404, "plan_not_found")
	fixture.check(test, outsider, "GET", path+"?revision=1", nil, 404, "plan_not_found")
	fixture.check(test, requester, "GET", path+"?revision=0", nil, 400, "invalid_revision")
	fixture.assertNoExecution(test)

	expected := plans.Expected{Revision: 1, Digest: first.Digest}
	decision := plans.Decision{Expected: expected, Decision: "return", Reason: "请指定环境和目标", IdempotencyKey: "clarify-1"}
	fixture.check(test, requester, "POST", path+"/decisions", decision, 403, "not_reviewer")
	fixture.check(test, outsider, "POST", path+"/decisions", decision, 404, "plan_not_found")
	fixture.check(test, owner, "POST", path+"/decisions", map[string]any{"decision": "reject", "reviewerId": first.Draft.ReviewerID}, 400, "bad_request")
	token, err := api.CreateToken(test.Context(), fixture.core, "owner", "synthetic", 1)
	if err != nil {
		test.Fatal(err)
	}
	status, denied, err := fixture.call(owner, "POST", path+"/decisions", token, decision)
	if err != nil || status != 403 || denied.Error == nil || denied.Error.Code != "human_session_required" {
		test.Fatalf("bearer plus valid cookie must not vote: %d %+v %v", status, denied, err)
	}
	const duplicates = 8
	var group sync.WaitGroup
	errors := make(chan error, duplicates)
	for range duplicates {
		group.Go(func() {
			code, result, err := fixture.call(owner, "POST", path+"/decisions", "", decision)
			if err != nil || code != 200 || result.Status != "changes_requested" || result.Review == nil || result.Review.Reason != decision.Reason {
				errors <- fmt.Errorf("duplicate decision: %d %+v %v", code, result, err)
			}
		})
	}
	group.Wait()
	close(errors)
	for failure := range errors {
		test.Error(failure)
	}
	changed := decision
	changed.Reason = "不同原因"
	fixture.check(test, owner, "POST", path+"/decisions", changed, 409, "key_conflict")
	fixture.assertNoExecution(test)

	revision := plans.Revision{Expected: expected, Details: plans.Details{Input: input.Input, Target: "订单汇总", Environment: "隔离演练"}, Steps: []string{"k8s.read.deployments"}}
	fixture.check(test, owner, "POST", path+"/revisions", revision, 403, "not_requester")
	second := fixture.check(test, requester, "POST", path+"/revisions", revision, 201, "")
	if second.Status != "pending_review" || second.Revision != 2 || second.Digest == first.Digest || second.Draft.Target != revision.Target ||
		second.PlanID != first.PlanID || second.RequestID != first.RequestID || len(second.Draft.Questions) != 0 || len(second.Draft.Steps) != 1 || second.Draft.Steps[0] != "k8s.read.deployments" {
		test.Fatalf("revised draft: %+v", second)
	}
	fixture.check(test, requester, "POST", path+"/revisions", revision, 409, "stale_plan")
	fixture.check(test, owner, "POST", path+"/decisions", decision, 409, "stale_plan")
	prior := fixture.check(test, requester, "GET", path+"?revision=1", nil, 200, "")
	if prior.Digest != first.Digest || prior.Draft.Target != input.Target || prior.Status != "changes_requested" || prior.Review == nil || prior.Review.By != first.Draft.ReviewerID {
		test.Fatalf("original submission or review changed: %+v", prior)
	}
	var firstLink string
	if err := fixture.pool.QueryRow(test.Context(), `SELECT link FROM notifications WHERE user_id=$1 AND kind='plan' ORDER BY created_at LIMIT 1`,
		first.Draft.ReviewerID).Scan(&firstLink); err != nil {
		test.Fatal(err)
	}
	fromNotification := fixture.check(test, owner, "GET", firstLink, nil, 200, "")
	if fromNotification.Revision != 1 || fromNotification.Digest != first.Digest {
		test.Fatalf("old notification opened another revision: %s => %d", firstLink, fromNotification.Revision)
	}
	decision.Expected = plans.Expected{Revision: 2, Digest: second.Digest}
	decision.Decision, decision.Reason, decision.IdempotencyKey = "approve", "", "approve-2"
	fixture.check(test, owner, "POST", path+"/decisions", decision, 409, "execution_grant_unavailable")
	stillPending := fixture.check(test, requester, "GET", path, nil, 200, "")
	if stillPending.Review != nil || stillPending.Status != "pending_review" {
		test.Fatalf("failed grant left a decision: %+v", stillPending)
	}
	fixture.assertNoExecution(test)
	decision.Decision, decision.Reason, decision.IdempotencyKey = "reject", "不再需要处理", "reject-2"
	final := fixture.check(test, owner, "POST", path+"/decisions", decision, 200, "")
	if final.Status != "rejected" || final.Review == nil || final.Review.By != first.Draft.ReviewerID {
		test.Fatalf("rejected plan: %+v", final)
	}
	revision.Expected = decision.Expected
	fixture.check(test, requester, "POST", path+"/revisions", revision, 409, "plan_closed")
	var requests, revisions, decisions, notes, entries, leaks int
	if err := fixture.pool.QueryRow(test.Context(), `SELECT (SELECT count(*) FROM plan_requests),(SELECT count(*) FROM plan_revisions),
		(SELECT count(*) FROM plan_decisions),(SELECT count(*) FROM notifications WHERE kind='plan'),
		(SELECT count(*) FROM audit_log WHERE target=$1),(SELECT count(*) FROM audit_log WHERE detail::text LIKE '%订单汇总%')`, "plan:"+first.PlanID).
		Scan(&requests, &revisions, &decisions, &notes, &entries, &leaks); err != nil ||
		// 每个修订另有「规划开始/规划就绪」两条审计和一条「执行计划已生成」站内通知。
		requests != 1 || revisions != 2 || decisions != 2 || notes != 6 || entries != 8 || leaks != 0 {
		test.Fatalf("persisted request/revisions/decisions/notifications/audits/leaks: %d/%d/%d/%d/%d/%d, %v", requests, revisions, decisions, notes, entries, leaks, err)
	}
	verified, err := audit.Verify(test.Context(), fixture.pool)
	if err != nil || !verified.OK {
		test.Fatalf("audit chain: %+v %v", verified, err)
	}
	fixture.assertNoExecution(test)
}

func TestV3PlanRollbackAndRevocation(test *testing.T) {
	fixture := newPlanFixture(test)
	owner, requester := fixture.login(test, "owner"), fixture.login(test, "requester")
	input := plans.Submission{Bot: "plan-demo", Details: plans.Details{Input: "演练核对", Target: "汇总", Environment: "测试"}, IdempotencyKey: "atomic-1"}
	exec := func(statement string, args ...any) {
		test.Helper()
		if _, err := fixture.pool.Exec(test.Context(), statement, args...); err != nil {
			test.Fatal(err)
		}
	}
	blockInbox := `ALTER TABLE notifications ADD CONSTRAINT no_new_plan_notes CHECK (kind<>'plan') NOT VALID`
	openInbox := `ALTER TABLE notifications DROP CONSTRAINT no_new_plan_notes`
	exec(blockInbox)
	fixture.check(test, requester, "POST", "/api/v3/requests", input, 500, "internal")
	var count int
	if err := fixture.pool.QueryRow(test.Context(), `SELECT (SELECT count(*) FROM plan_requests)+(SELECT count(*) FROM plan_revisions)+(SELECT count(*) FROM audit_log WHERE action LIKE 'plan.%')`).Scan(&count); err != nil || count != 0 {
		test.Fatalf("failed request did not roll back: %d %v", count, err)
	}
	exec(openInbox)
	plan := fixture.check(test, requester, "POST", "/api/v3/requests", input, 201, "")
	path := "/api/v3/plans/" + plan.PlanID
	decision := plans.Decision{Expected: plans.Expected{Revision: 1, Digest: plan.Digest}, Decision: "reject", Reason: "停止", IdempotencyKey: "atomic-decision"}
	exec(blockInbox)
	fixture.check(test, owner, "POST", path+"/decisions", decision, 500, "internal")
	stillPending := fixture.check(test, requester, "GET", path, nil, 200, "")
	if stillPending.Review != nil || stillPending.Status != "pending_review" {
		test.Fatalf("failed decision was persisted: %+v", stillPending)
	}
	exec(openInbox)
	exec(`UPDATE users SET team='elsewhere' WHERE username='requester'`)
	fixture.check(test, requester, "GET", path, nil, 404, "plan_not_found")
	exec(`UPDATE bots SET owner_id=(SELECT id FROM users WHERE username='teammate') WHERE name='plan-demo'`)
	fixture.check(test, owner, "POST", path+"/decisions", decision, 404, "plan_not_found")
	fixture.check(test, fixture.login(test, "teammate"), "GET", path, nil, 404, "plan_not_found")
	if _, err := fixture.pool.Exec(test.Context(), `UPDATE plan_revisions SET digest='changed'`); err == nil {
		test.Fatal("stored revision was mutable")
	}
	fixture.assertNoExecution(test)
}

func TestV3PlanExpiryAndRestart(test *testing.T) {
	fixture := newPlanFixture(test)
	owner, requester := fixture.login(test, "owner"), fixture.login(test, "requester")
	input := plans.Submission{Bot: "plan-demo", Details: plans.Details{Input: "核对", Target: "订单", Environment: "测试"}, IdempotencyKey: "live"}
	live := fixture.check(test, requester, "POST", "/api/v3/requests", input, 201, "")
	var planID, requestID, digest string
	past := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Hour)
	err := pgx.BeginFunc(test.Context(), fixture.pool, func(tx pgx.Tx) error {
		if err := tx.QueryRow(test.Context(), `INSERT INTO plan_requests(requested_by,bot_id,team,current_revision,idempotency_key,submission_digest)
			SELECT requested_by,bot_id,team,1,'expired',submission_digest FROM plan_requests WHERE id=$1 RETURNING id,plan_id`, live.RequestID).
			Scan(&requestID, &planID); err != nil {
			return err
		}
		data, err := json.Marshal([]any{requestID, planID, live.RequestedBy, 1, past, live.Draft})
		if err != nil {
			return err
		}
		digest = ids.SHA256(string(data))
		_, err = tx.Exec(test.Context(), `INSERT INTO plan_revisions(plan_id,revision,bot_id,bot_version,requested_by,reviewer_id,intake_status,draft,digest,expires_at,created_at)
			SELECT $1,1,bot_id,bot_version,requested_by,reviewer_id,intake_status,draft,$2,$3,$3::timestamptz-interval '24 hours'
			FROM plan_revisions WHERE plan_id=$4 AND revision=1`, planID, digest, past, live.PlanID)
		return err
	})
	if err != nil {
		test.Fatal(err)
	}
	fixture.server.Close()
	fixture.server = httptest.NewServer(api.New(fixture.pool, modelgw.New(fixture.pool, nil), nil, nil, false).Handler())
	test.Cleanup(fixture.server.Close)
	path := "/api/v3/plans/" + planID
	expired := fixture.check(test, requester, "GET", path, nil, 200, "")
	if expired.Status != "expired" || expired.Review != nil || expired.Digest != digest {
		test.Fatalf("expired snapshot after restart: %+v", expired)
	}
	for _, action := range []string{"return", "reject", "approve"} {
		fixture.check(test, owner, "POST", path+"/decisions", plans.Decision{Expected: plans.Expected{Revision: 1, Digest: digest},
			Decision: action, Reason: "已到期", IdempotencyKey: action}, 409, "plan_closed")
	}
	next := fixture.check(test, requester, "POST", path+"/revisions", plans.Revision{Details: input.Details, Expected: plans.Expected{Revision: 1, Digest: digest}}, 201, "")
	if next.Status != "pending_review" || next.Revision != 2 || next.Digest == digest {
		test.Fatalf("new revision needs its own review: %+v", next)
	}
	fixture.assertNoExecution(test)
}

func TestV3PlanUnassignedReviewers(test *testing.T) {
	fixture := newPlanFixture(test)
	owner, requester := fixture.login(test, "owner"), fixture.login(test, "requester")
	outsider := fixture.login(test, "stranger")
	var adminID string
	if err := fixture.pool.QueryRow(test.Context(), `SELECT id::text FROM users WHERE username='admin'`).Scan(&adminID); err != nil {
		test.Fatal(err)
	}
	makeInput := func(key, target, environment string) plans.Submission {
		return plans.Submission{Bot: "plan-demo", Details: plans.Details{Input: "合成值班摘要", Target: target, Environment: environment}, IdempotencyKey: key}
	}
	refuse := func(client *http.Client, plan plans.Plan) {
		test.Helper()
		path := "/api/v3/plans/" + plan.PlanID
		fixture.check(test, client, "GET", path, nil, 200, "")
		for _, decision := range []string{"reject", "return", "approve"} {
			fixture.check(test, client, "POST", path+"/decisions", plans.Decision{Expected: plans.Expected{Revision: 1, Digest: plan.Digest},
				Decision: decision, Reason: "本人代批不生效", IdempotencyKey: decision}, 403, "not_reviewer")
		}
	}
	// 团队内无人可审（Bot 负责人自己发起，或负责人不在 Bot 所属团队）：转给管理员并通知。
	toAdmin := func(client *http.Client, plan plans.Plan) {
		test.Helper()
		plan = fixture.check(test, client, "GET", "/api/v3/plans/"+plan.PlanID, nil, 200, "")
		if plan.Status != "pending_review" || plan.Draft.ReviewerID != adminID || plan.ReviewState == nil || plan.ReviewState.Fallback != plans.SourceAdmin {
			test.Errorf("expected admin fallback, got %s, reviewer %q, %+v", plan.Status, plan.Draft.ReviewerID, plan.ReviewState)
		}
		refuse(client, plan)
		var notes int
		if err := fixture.pool.QueryRow(test.Context(), `SELECT count(*) FROM notifications WHERE link=$1 AND user_id=$2`,
			"/api/v3/plans/"+plan.PlanID+"?revision=1", adminID).Scan(&notes); err != nil || notes != 1 {
			test.Errorf("admin notice: %d %v", notes, err)
		}
	}
	assertHeld := func(client *http.Client, plan plans.Plan, status string) {
		test.Helper()
		if plan.Status != status || plan.Draft.ReviewerID != "" {
			test.Errorf("expected unassigned %s, got %s, reviewer %q", status, plan.Status, plan.Draft.ReviewerID)
		}
		refuse(client, plan)
		var notes, reviewers, audits int
		if err := fixture.pool.QueryRow(test.Context(), `SELECT (SELECT count(*) FROM notifications WHERE link=$1),
			(SELECT count(reviewer_id) FROM plan_revisions WHERE plan_id=$2),(SELECT count(*) FROM audit_log WHERE target=$3)`,
			"/api/v3/plans/"+plan.PlanID+"?revision=1", plan.PlanID, "plan:"+plan.PlanID).Scan(&notes, &reviewers, &audits); err != nil || notes != 0 || reviewers != 0 || audits != 1 {
			test.Errorf("unassigned notes/reviewers/audits: %d/%d/%d, %v", notes, reviewers, audits, err)
		}
	}
	ownPlan := fixture.check(test, owner, "POST", "/api/v3/requests", makeInput("self", "示例", "测试"), 201, "")
	toAdmin(owner, ownPlan)
	ambiguous := fixture.check(test, requester, "POST", "/api/v3/requests", makeInput("unclear", "", ""), 201, "")
	assertHeld(requester, ambiguous, "needs_clarification")
	if len(ambiguous.Draft.Questions) != 2 {
		test.Errorf("missing clarification questions: %+v", ambiguous.Draft)
	}
	fixture.check(test, owner, "GET", "/api/v3/plans/"+ambiguous.PlanID, nil, 404, "plan_not_found")
	revision := plans.Revision{Expected: plans.Expected{Revision: 1, Digest: ambiguous.Digest}, Details: makeInput("", "示例", "本地").Details}
	resolved := fixture.check(test, requester, "POST", "/api/v3/plans/"+ambiguous.PlanID+"/revisions", revision, 201, "")
	if resolved.Status != "pending_review" || resolved.Draft.ReviewerID == "" || resolved.Review != nil {
		test.Fatalf("clarification must start a new non-executing review: %+v", resolved)
	}
	if _, err := fixture.pool.Exec(test.Context(), `UPDATE bots SET owner_id=(SELECT id FROM users WHERE username='admin') WHERE name='plan-demo'`); err != nil {
		test.Fatal(err)
	}
	crossTeam := fixture.check(test, requester, "POST", "/api/v3/requests", makeInput("cross", "示例", "本地"), 201, "")
	toAdmin(requester, crossTeam)
	unfinished := fixture.check(test, requester, "POST", "/api/v3/requests", makeInput("cross-unknown", "", "本地"), 201, "")
	assertHeld(requester, unfinished, "needs_clarification")
	// 连管理员也没有：停在待指派，不通知任何人。
	if _, err := fixture.pool.Exec(test.Context(), `UPDATE users SET disabled=true WHERE username='admin'`); err != nil {
		test.Fatal(err)
	}
	nobody := fixture.check(test, requester, "POST", "/api/v3/requests", makeInput("nobody", "示例", "本地"), 201, "")
	assertHeld(requester, nobody, "awaiting_reviewer")
	for _, plan := range []plans.Plan{crossTeam, unfinished, resolved, nobody} {
		fixture.check(test, outsider, "GET", "/api/v3/plans/"+plan.PlanID, nil, 404, "plan_not_found")
	}
	fixture.assertNoExecution(test)
}

func TestV3PlanIntakeReplayAfterBotChange(test *testing.T) {
	fixture := newPlanFixture(test)
	requester := fixture.login(test, "requester")
	input := plans.Submission{Bot: "plan-demo", Details: plans.Details{Input: "重投同一需求", Target: "摘要", Environment: "合成"}, IdempotencyKey: "first"}
	const duplicates = 5
	var group sync.WaitGroup
	responses := make(chan planResponse, duplicates)
	for range duplicates {
		group.Go(func() {
			status, response, err := fixture.call(requester, "POST", "/api/v3/requests", "", input)
			if err != nil || status != 201 {
				test.Errorf("concurrent intake: %d %+v %v", status, response.Error, err)
			}
			responses <- response
		})
	}
	group.Wait()
	close(responses)
	var first plans.Plan
	for response := range responses {
		if first.PlanID == "" {
			first = response.Plan
		} else if response.PlanID != first.PlanID || response.Digest != first.Digest {
			test.Fatalf("same submission was not deduplicated")
		}
	}
	for _, modification := range []string{`UPDATE bots SET status='paused'`, `UPDATE bots SET status='running', expires_at=now()-interval '1 hour'`} {
		if _, err := fixture.pool.Exec(test.Context(), modification); err != nil {
			test.Fatal(err)
		}
		replayed := fixture.check(test, requester, "POST", "/api/v3/requests", input, 201, "")
		if replayed.PlanID != first.PlanID || replayed.Digest != first.Digest {
			test.Fatalf("replay lost original plan: %+v", replayed)
		}
		newRequest := input
		newRequest.IdempotencyKey = "new"
		fixture.check(test, requester, "POST", "/api/v3/requests", newRequest, 409, "bot_unavailable")
		conflict := input
		conflict.Target = "另一个目标"
		fixture.check(test, requester, "POST", "/api/v3/requests", conflict, 409, "key_conflict")
		conflict = input
		conflict.Bot = "another-bot"
		fixture.check(test, requester, "POST", "/api/v3/requests", conflict, 409, "key_conflict")
	}
	if _, err := fixture.pool.Exec(test.Context(), `UPDATE users SET team='other' WHERE username='requester'`); err != nil {
		test.Fatal(err)
	}
	fixture.check(test, requester, "POST", "/api/v3/requests", input, 404, "plan_not_found")
	var count int
	if err := fixture.pool.QueryRow(test.Context(), `SELECT (SELECT count(*) FROM plan_requests)+(SELECT count(*) FROM plan_revisions)+
		(SELECT count(*) FROM notifications)+(SELECT count(*) FROM audit_log WHERE action='plan.revision.create')`).Scan(&count); err != nil || count != 4 {
		test.Fatalf("expected one request, revision, notice and audit entry: %d %v", count, err)
	}
	fixture.assertNoExecution(test)
}

func TestV3PlanPlanningGateAndReplan(test *testing.T) {
	f := newPlanFixture(test)
	owner, requester, teammate := f.login(test, "owner"), f.login(test, "requester"), f.login(test, "teammate")
	input := plans.Submission{Bot: "plan-demo", Details: plans.Details{Input: "核对 pods", Target: "demo", Environment: "测试"}, Steps: []string{"k8s.read.pods"}, IdempotencyKey: "replan-1"}
	status, raw, err := f.call(requester, "POST", "/api/v3/requests", "", input)
	if err != nil || status != 201 || raw.Status != plans.StatusPlanning || raw.Planning == nil || raw.Planning.Attempt != 1 {
		test.Fatalf("submission should start planning: %d %+v %v", status, raw.Plan, err)
	}
	path := "/api/v3/plans/" + raw.PlanID
	approve := func(p plans.Plan, key string) (int, planResponse) {
		test.Helper()
		code, body, err := f.call(owner, "POST", path+"/decisions", "", plans.Decision{Expected: plans.Expected{Revision: p.Revision, Digest: p.Digest}, Decision: "approve", IdempotencyKey: key})
		if err != nil {
			test.Fatal(err)
		}
		return code, body
	}
	if code, _ := approve(raw.Plan, "too-early"); code < 400 {
		test.Fatalf("approval before the execution plan is ready: %d", code)
	}
	// 规划失败：方案显示 planning_failed，仍不能批准；受派评审人或发起人可以要求重新规划。
	job, err := plans.ClaimPlanning(test.Context(), f.pool, "test-planner", testCatalog)
	if err != nil || job == nil || job.PlanID != raw.PlanID || len(job.PreviewTools) != 0 || len(job.ReadTools) != 1 {
		test.Fatalf("claim: %+v %v", job, err)
	}
	if err := plans.FinishPlanning(test.Context(), f.pool, job.RunID, "test-planner", nil, "模型超时"); err != nil {
		test.Fatal(err)
	}
	failed := f.check(test, requester, "GET", path, nil, 200, "")
	if failed.Status != plans.StatusPlanningFailed || failed.Planning.Error != "模型超时" || failed.ExecutionPlan != nil {
		test.Fatalf("failed planning: %+v", failed)
	}
	if code, _ := approve(failed, "after-failure"); code < 400 {
		test.Fatalf("approval after failed planning: %d", code)
	}
	expected := plans.Expected{Revision: failed.Revision, Digest: failed.Digest}
	f.check(test, teammate, "POST", path+"/replan", expected, 404, "plan_not_found")
	f.check(test, requester, "POST", path+"/replan", plans.Expected{Revision: failed.Revision, Digest: "00"}, 409, "")
	replanned := f.check(test, requester, "POST", path+"/replan", expected, 200, "")
	if replanned.Status != "pending_review" || replanned.Planning.Attempt != 2 || replanned.ExecutionPlan == nil {
		test.Fatalf("replan (finished synchronously by the fixture): %+v", replanned)
	}
	if replanned.Digest == failed.Digest || replanned.Planning.PlanDigest == "" {
		test.Fatalf("reviewable digest must bind the execution plan: %s vs %s", replanned.Digest, failed.Digest)
	}
	// 评审人对已就绪计划再要求重规划：旧摘要作废，必须按新计划审批。
	again := f.check(test, owner, "POST", path+"/replan", plans.Expected{Revision: replanned.Revision, Digest: replanned.Digest}, 200, "")
	if again.Planning.Attempt != 3 || again.Status != "pending_review" {
		test.Fatalf("second replan: %+v", again)
	}
	f.check(test, owner, "POST", path+"/decisions", plans.Decision{Expected: plans.Expected{Revision: replanned.Revision, Digest: replanned.Digest},
		Decision: "approve", IdempotencyKey: "stale-plan"}, 409, "stale_plan")
	// 本夹具的执行授权门禁关闭：摘要校验通过后才会被门禁拦下，说明新摘要已被接受。
	f.check(test, owner, "POST", path+"/decisions", plans.Decision{Expected: plans.Expected{Revision: again.Revision, Digest: again.Digest},
		Decision: "approve", IdempotencyKey: "gate-closed"}, 409, "execution_grant_unavailable")
	var ownerUser bots.User
	if err := f.pool.QueryRow(test.Context(), `SELECT id::text, username, team FROM users WHERE username='owner'`).Scan(&ownerUser.ID, &ownerUser.Username, &ownerUser.Team); err != nil {
		test.Fatal(err)
	}
	service := plans.Service{Pool: f.pool, Gate: grants.NewGate(true)}
	approved, err := service.Decide(test.Context(), &ownerUser, raw.PlanID, plans.Decision{Expected: plans.Expected{Revision: again.Revision, Digest: again.Digest},
		Decision: "approve", IdempotencyKey: "final"})
	if err != nil || approved.Status != "approved" || approved.Grant == nil || approved.Grant.Digest != again.Digest {
		test.Fatalf("grant must carry the plan-bound digest: %+v %v", approved, err)
	}
	bound, err := plans.BoundPlan(test.Context(), f.pool, approved.Grant.ID)
	if err != nil || bound == nil || len(bound.Steps) == 0 {
		test.Fatalf("grant must resolve to its execution plan: %+v %v", bound, err)
	}
	var replans int
	if err := f.pool.QueryRow(test.Context(), `SELECT count(*) FROM audit_log WHERE action='plan.replan' AND target=$1`, "plan:"+raw.PlanID).Scan(&replans); err != nil || replans != 2 {
		test.Fatalf("replan audit: %d %v", replans, err)
	}
	verified, err := audit.Verify(test.Context(), f.pool)
	if err != nil || !verified.OK {
		test.Fatalf("audit chain: %+v %v", verified, err)
	}
}
