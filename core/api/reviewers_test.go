package api_test

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/plans"
	"github.com/yangguangdijia/warden/internal/testdb"
)

// reviewUser loads a fixture account as the acting user for direct service calls.
func (fixture *planFixture) reviewUser(test *testing.T, username string) *bots.User {
	test.Helper()
	u := &bots.User{}
	if err := fixture.pool.QueryRow(test.Context(), `SELECT id::text, username, team, roles FROM users WHERE username=$1`, username).
		Scan(&u.ID, &u.Username, &u.Team, &u.Roles); err != nil {
		test.Fatal(err)
	}
	return u
}

func (fixture *planFixture) exec(test *testing.T, sql string, args ...any) {
	test.Helper()
	if _, err := fixture.pool.Exec(test.Context(), sql, args...); err != nil {
		test.Fatal(err)
	}
}

func (fixture *planFixture) count(test *testing.T, sql string, args ...any) int {
	test.Helper()
	var n int
	if err := fixture.pool.QueryRow(test.Context(), sql, args...).Scan(&n); err != nil {
		test.Fatal(err)
	}
	return n
}

func reviewScope() charter.Scope {
	return charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"demo"}}
}

func TestReviewInbox(test *testing.T) {
	f := newPlanFixture(test)
	testdb.User(test, f.pool, "lead", "orders", []string{"lead"}, reviewScope())
	testdb.User(test, f.pool, "deputy", "orders", []string{"admin"}, reviewScope())
	f.exec(test, `UPDATE users SET password_hash=(SELECT password_hash FROM users WHERE username='owner') WHERE username IN ('lead','deputy')`)
	f.exec(test, `INSERT INTO bot_review_policies(bot_id,reviewer_source,required_approvals) SELECT id,'owner',2 FROM bots WHERE name='plan-demo'`)
	f.exec(test, `INSERT INTO review_delegations(user_id,delegate_id,starts_at,ends_at)
		SELECT o.id,d.id,now()-interval '1 minute',now()+interval '1 hour' FROM users o, users d
		WHERE o.username='owner' AND d.username IN ('deputy','teammate')`)
	owner, lead, deputy := f.login(test, "owner"), f.login(test, "lead"), f.login(test, "deputy")
	requester, teammate := f.login(test, "requester"), f.login(test, "teammate")
	f.check(test, owner, "GET", "/api/v3/plans?inbox=true&inbox=false", nil, 400, "invalid_inbox")
	check := func(client *http.Client, want string, more bool) {
		test.Helper()
		resp, err := client.Get(f.server.URL + "/api/v3/plans?limit=1&inbox=true")
		if err != nil {
			test.Fatal(err)
		}
		defer resp.Body.Close()
		var body struct {
			Plans     []plans.Plan `json:"plans"`
			Truncated bool         `json:"truncated"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || resp.StatusCode != 200 {
			test.Fatalf("inbox HTTP %d: %v", resp.StatusCode, err)
		}
		if body.Truncated != more || (want == "" && len(body.Plans) != 0) ||
			(want != "" && (len(body.Plans) != 1 || body.Plans[0].PlanID != want || body.Plans[0].Status != "pending_review")) {
			test.Fatalf("want plan %q truncated=%v, got %+v", want, more, body)
		}
	}
	older := f.submitPlanning(test, "inbox-older")
	check(owner, "", false) // Planning has not yet finished.
	f.finishPlanning(test)
	for _, client := range []*http.Client{owner, lead, deputy} {
		check(client, older.PlanID, false)
	}
	check(requester, "", false)
	check(teammate, "", false) // Delegation alone does not establish standing.
	newer := f.submitPlanning(test, "inbox-newer")
	f.finishPlanning(test)
	check(owner, newer.PlanID, true)
	vote := f.decideAs(test, f.reviewUser(test, "deputy"), newer.PlanID, "delegate-vote")
	// A vote on behalf of the owner removes the plan for both, before LIMIT.
	check(owner, older.PlanID, false)
	check(deputy, older.PlanID, false)
	check(lead, newer.PlanID, true)
	f.check(test, requester, "POST", "/api/v3/plans/"+newer.PlanID+"/replan",
		plans.Expected{Revision: vote.Revision, Digest: vote.Digest}, 200, "")
	check(owner, newer.PlanID, true)
	f.decideAs(test, f.reviewUser(test, "lead"), newer.PlanID, "lead-vote")
	check(lead, older.PlanID, false)
	check(owner, newer.PlanID, true)
	f.decideAs(test, f.reviewUser(test, "owner"), newer.PlanID, "owner-vote")
	check(owner, older.PlanID, false)
	f.exec(test, `UPDATE review_delegations SET revoked_at=now() WHERE delegate_id=(SELECT id FROM users WHERE username='deputy')`)
	check(deputy, "", false)
}

func TestReviewFourEyesAndVoteIdempotency(test *testing.T) {
	f := newPlanFixture(test)
	testdb.User(test, f.pool, "lead", "orders", []string{"lead"}, reviewScope())
	f.exec(test, `UPDATE users SET password_hash=(SELECT password_hash FROM users WHERE username='owner') WHERE username='lead'`)
	f.exec(test, `INSERT INTO bot_review_policies(bot_id,reviewer_source,required_approvals) SELECT id,'owner',2 FROM bots WHERE name='plan-demo'`)
	requester := f.login(test, "requester")
	submitted := f.check(test, requester, "POST", "/api/v3/requests", plans.Submission{Bot: "plan-demo",
		Details: plans.Details{Input: "核对 pods", Target: "demo", Environment: "测试"}, Steps: []string{"k8s.read.pods"}, IdempotencyKey: "four-eyes"}, 201, "")
	submitted = f.check(test, requester, "GET", "/api/v3/plans/"+submitted.PlanID, nil, 200, "")
	if submitted.ReviewState == nil || submitted.ReviewState.Required != 2 || len(submitted.ReviewState.Reviewers) != 2 {
		test.Fatalf("two reviewers expected (owner, then lead): %+v", submitted.ReviewState)
	}
	service := plans.Service{Pool: f.pool, Gate: grants.NewGate(true)}
	owner, lead, req := f.reviewUser(test, "owner"), f.reviewUser(test, "lead"), f.reviewUser(test, "requester")
	decide := func(actor *bots.User, key string) (*plans.Plan, error) {
		latest, err := service.Get(test.Context(), actor, submitted.PlanID, 0)
		if err != nil {
			return nil, err
		}
		return service.Decide(test.Context(), actor, submitted.PlanID, plans.Decision{Expected: plans.Expected{Revision: latest.Revision, Digest: latest.Digest},
			Decision: "approve", IdempotencyKey: key})
	}
	first, err := decide(owner, "owner-1")
	if err != nil || first.Status != "pending_review" || first.Grant != nil || len(first.ReviewState.Approvals) != 1 {
		test.Fatalf("first approval must only record a vote: %+v %v", first, err)
	}
	// 同一评审人同一修订只计一次：重放同一幂等键、或换键再批，都不增加票数也不签发授权。
	for _, key := range []string{"owner-1", "owner-2"} {
		again, err := decide(owner, key)
		if err != nil || again.Status != "pending_review" || len(again.ReviewState.Approvals) != 1 {
			test.Fatalf("repeat approval %s: %+v %v", key, again, err)
		}
	}
	if _, err := decide(req, "self"); err == nil {
		test.Fatal("the requester approved their own plan")
	}
	if n := f.count(test, `SELECT count(*) FROM execution_grants WHERE plan_id=$1`, submitted.PlanID); n != 0 {
		test.Fatalf("grant issued before the second approval: %d", n)
	}
	final, err := decide(lead, "lead-1")
	if err != nil || final.Status != "approved" || final.Grant == nil || len(final.ReviewState.Approvals) != 2 {
		test.Fatalf("second distinct approval must approve: %+v %v", final, err)
	}
	replay, err := decide(lead, "lead-1")
	if err != nil || replay.Status != "approved" || f.count(test, `SELECT count(*) FROM execution_grants WHERE plan_id=$1`, submitted.PlanID) != 1 {
		test.Fatalf("replay of the deciding vote: %+v %v", replay, err)
	}
	if n := f.count(test, `SELECT count(*) FROM plan_approvals WHERE plan_id=$1`, submitted.PlanID); n != 2 {
		test.Fatalf("votes recorded: %d", n)
	}
}

func TestReviewHighRiskNeedsFourEyesAndAdminFallback(test *testing.T) {
	f := newPlanFixture(test)
	var botID, requesterID string
	if err := f.pool.QueryRow(test.Context(), `SELECT b.id::text, u.id::text FROM bots b, users u WHERE b.name='plan-demo' AND u.username='requester'`).
		Scan(&botID, &requesterID); err != nil {
		test.Fatal(err)
	}
	scope := reviewScope()
	read, err := plans.ResolveReviewers(test.Context(), f.pool, botID, requesterID, []string{"k8s.read.pods"}, plans.Details{Environment: "生产"}, &scope)
	if err != nil || read.HighRisk || read.Policy.RequiredApprovals != 1 {
		test.Fatalf("read-only plan in production is not high risk: %+v %v", read, err)
	}
	change, err := plans.ResolveReviewers(test.Context(), f.pool, botID, requesterID, []string{"k8s.restart"}, plans.Details{Environment: "测试"}, &scope)
	if err != nil || change.HighRisk || change.Policy.RequiredApprovals != 1 {
		test.Fatalf("change outside production: %+v %v", change, err)
	}
	prod, err := plans.ResolveReviewers(test.Context(), f.pool, botID, requesterID, []string{"k8s.restart"}, plans.Details{Environment: "生产"}, &scope)
	if err != nil || !prod.HighRisk || prod.Policy.RequiredApprovals != 2 || len(prod.Reviewers) != 2 || prod.Reviewers[1].Source != plans.SourceAdmin {
		test.Fatalf("production change needs two approvals, filled from admins: %+v %v", prod, err)
	}
	plans.SetHighRiskTools([]string{"db.drop"})
	defer plans.SetHighRiskTools(nil)
	tool, err := plans.ResolveReviewers(test.Context(), f.pool, botID, requesterID, []string{"db.drop"}, plans.Details{Environment: "测试"}, &scope)
	if err != nil || !tool.HighRisk || tool.Policy.RequiredApprovals != 2 {
		test.Fatalf("high-risk tool: %+v %v", tool, err)
	}
	// 高风险需要安全复核但没有安全人员：由管理员承担。
	f.exec(test, `INSERT INTO bot_review_policies(bot_id,reviewer_source,required_approvals,high_risk_security) VALUES ($1,'owner',1,true)`, botID)
	sec, err := plans.ResolveReviewers(test.Context(), f.pool, botID, requesterID, []string{"k8s.restart"}, plans.Details{Environment: "prod"}, &scope)
	if err != nil || !sec.SecurityRequired || len(sec.Security) != 1 || sec.Security[0].Source != plans.SourceSecurity || !sec.Ready() {
		test.Fatalf("security review falls back to admins: %+v %v", sec, err)
	}
}

func TestReviewDelegationQualification(test *testing.T) {
	f := newPlanFixture(test)
	scope := reviewScope()
	testdb.User(test, f.pool, "lead", "orders", []string{"lead"}, scope)
	otherOwner := testdb.User(test, f.pool, "botowner", "orders", nil, scope)
	testdb.Bot(test, f.pool, testdb.BotSpec{Name: "other-demo", Role: "k8s-troubleshooter", OwnerID: otherOwner, Team: "orders",
		Charter: testdb.NewCharter("other-demo", "botowner", "k8s-troubleshooter", scope, []string{"k8s.read.*"})})
	f.exec(test, `UPDATE users SET roles=ARRAY['lead'] WHERE username='requester'`)
	ownerClient := f.login(test, "owner")
	// 不具备评审资格的同事不能被设为代理人。
	code, _, err := f.call(ownerClient, "POST", "/api/me/delegations", "", map[string]any{"delegateId": f.reviewUser(test, "teammate").ID,
		"startsAt": time.Now().Add(-time.Minute), "endsAt": time.Now().Add(time.Hour)})
	if err != nil || code != http.StatusBadRequest {
		test.Fatalf("unqualified delegate accepted: %d %v", code, err)
	}
	owner := f.reviewUser(test, "owner")
	for _, name := range []string{"botowner", "requester", "lead"} {
		f.exec(test, `INSERT INTO review_delegations(user_id,delegate_id,starts_at,ends_at) VALUES ($1,$2,now()-interval '1 minute',now()+interval '1 hour')`,
			owner.ID, f.reviewUser(test, name).ID)
	}
	submitted := f.check(test, f.login(test, "requester"), "POST", "/api/v3/requests", plans.Submission{Bot: "plan-demo",
		Details: plans.Details{Input: "核对 pods", Target: "demo", Environment: "测试"}, Steps: []string{"k8s.read.pods"}, IdempotencyKey: "delegate"}, 201, "")
	service := plans.Service{Pool: f.pool, Gate: grants.NewGate(true)}
	decide := func(actor *bots.User, key string) (*plans.Plan, error) {
		latest, err := service.Get(test.Context(), owner, submitted.PlanID, 0)
		if err != nil {
			return nil, err
		}
		return service.Decide(test.Context(), actor, submitted.PlanID, plans.Decision{Expected: plans.Expected{Revision: latest.Revision, Digest: latest.Digest},
			Decision: "approve", IdempotencyKey: key})
	}
	// 另一个 Bot 的负责人对本方案没有评审资格；发起人本人即使是代理人也不能批准。
	if _, err := decide(f.reviewUser(test, "botowner"), "other-owner"); err == nil {
		test.Fatal("delegate without standing for this Bot approved")
	}
	if _, err := decide(f.reviewUser(test, "requester"), "self"); err == nil {
		test.Fatal("requester approved through a delegation")
	}
	approved, err := decide(f.reviewUser(test, "lead"), "lead")
	if err != nil || approved.Status != "approved" || len(approved.ReviewState.Approvals) != 1 || approved.ReviewState.Approvals[0].OnBehalfOf != owner.ID {
		test.Fatalf("qualified delegate: %+v %v", approved, err)
	}
}

func TestReviewSweepIsIdempotent(test *testing.T) {
	f := newPlanFixture(test)
	f.exec(test, `INSERT INTO bot_review_policies(bot_id,reviewer_source,required_approvals,remind_after_hours,escalate_after_hours)
		SELECT id,'owner',1,2,48 FROM bots WHERE name='plan-demo'`)
	testdb.User(test, f.pool, "lead", "orders", []string{"lead"}, reviewScope())
	submitted := f.check(test, f.login(test, "requester"), "POST", "/api/v3/requests", plans.Submission{Bot: "plan-demo",
		Details: plans.Details{Input: "核对 pods", Target: "demo", Environment: "测试"}, Steps: []string{"k8s.read.pods"}, IdempotencyKey: "sweep"}, 201, "")
	target := "plan:" + submitted.PlanID
	sweep := func(after time.Duration) {
		test.Helper()
		if _, err := (plans.ReviewSweeper{Pool: f.pool, Now: func() time.Time { return time.Now().Add(after) }}).Sweep(test.Context()); err != nil {
			test.Fatal(err)
		}
	}
	sweep(time.Hour)
	if n := f.count(test, `SELECT count(*) FROM audit_log WHERE target=$1 AND action IN ('plan.review.remind','plan.review.escalate')`, target); n != 0 {
		test.Fatalf("swept too early: %d", n)
	}
	for range 2 {
		sweep(3 * time.Hour)
	}
	if n := f.count(test, `SELECT count(*) FROM audit_log WHERE target=$1 AND action='plan.review.remind'`, target); n != 1 {
		test.Fatalf("reminders: %d", n)
	}
	// 升级时间取 min(策略的 48 小时, 过期前 1 小时)：方案 24 小时过期，第 23 小时之后升级，且只升级一次。
	sweep(22 * time.Hour)
	if n := f.count(test, `SELECT count(*) FROM audit_log WHERE target=$1 AND action='plan.review.escalate'`, target); n != 0 {
		test.Fatalf("escalated before min(M, expiry-1h): %d", n)
	}
	for range 2 {
		sweep(23*time.Hour + 10*time.Minute)
	}
	if n := f.count(test, `SELECT count(*) FROM audit_log WHERE target=$1 AND action='plan.review.escalate'`, target); n != 1 {
		test.Fatalf("escalations: %d", n)
	}
	if n := f.count(test, `SELECT count(*) FROM plan_review_assignments a JOIN users u ON u.id=a.reviewer_id
		WHERE a.plan_id=$1 AND u.username='lead' AND a.source='escalated'`, submitted.PlanID); n != 1 {
		test.Fatalf("lead not added on escalation: %d", n)
	}
	link := "/api/v3/plans/" + submitted.PlanID + "?revision=1"
	if n := f.count(test, `SELECT count(*) FROM notifications n JOIN users u ON u.id=n.user_id WHERE n.link=$1 AND u.username='owner'`, link); n != 4 {
		test.Fatalf("owner notices (new, plan ready, remind, escalate): %d", n)
	}
}
