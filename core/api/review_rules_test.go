package api_test

import (
	"testing"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/plans"
	"github.com/yangguangdijia/warden/core/policy"
	"github.com/yangguangdijia/warden/core/users"
	"github.com/yangguangdijia/warden/internal/testdb"
)

const planReadyTitle = "执行计划已生成，待你审阅"

// submitPlanning submits a requirement and returns it while its planning attempt is still pending.
func (fixture *planFixture) submitPlanning(test *testing.T, key string) plans.Plan {
	test.Helper()
	status, raw, err := fixture.call(fixture.login(test, "requester"), "POST", "/api/v3/requests", "", plans.Submission{Bot: "plan-demo",
		Details: plans.Details{Input: "核对 pods", Target: "demo", Environment: "测试"}, Steps: []string{"k8s.read.pods"}, IdempotencyKey: key})
	if err != nil || status != 201 || raw.Status != plans.StatusPlanning {
		test.Fatalf("submit: %d %+v %v", status, raw.Plan, err)
	}
	return raw.Plan
}

// finishPlanningWith claims the next pending attempt with the given tool catalog and completes it.
func (fixture *planFixture) finishPlanningWith(test *testing.T, catalog map[string]string) {
	test.Helper()
	job, err := plans.ClaimPlanning(test.Context(), fixture.pool, "test-planner", catalog)
	if err != nil || job == nil {
		test.Fatalf("claim: %+v %v", job, err)
	}
	ep := simplePlan(job)
	if err := ep.Validate(job.Constraints()); err != nil {
		test.Fatal(err)
	}
	if err := plans.FinishPlanning(test.Context(), fixture.pool, job.RunID, "test-planner", ep, ""); err != nil {
		test.Fatal(err)
	}
}

func (fixture *planFixture) decideAs(test *testing.T, actor *bots.User, planID, key string) *plans.Plan {
	test.Helper()
	service := plans.Service{Pool: fixture.pool, Gate: grants.NewGate(true)}
	latest, err := service.Get(test.Context(), actor, planID, 0)
	if err != nil {
		test.Fatal(err)
	}
	out, err := service.Decide(test.Context(), actor, planID, plans.Decision{Expected: plans.Expected{Revision: latest.Revision, Digest: latest.Digest},
		Decision: "approve", IdempotencyKey: key})
	if err != nil {
		test.Fatalf("decide %s: %v", actor.Username, err)
	}
	return out
}

// 计划就绪通知送达全部评审人及其在期代理人，发起人不收。
func TestPlanReadyNotifiesEveryReviewerAndDelegate(test *testing.T) {
	f := newPlanFixture(test)
	scope := reviewScope()
	testdb.User(test, f.pool, "lead", "orders", []string{"lead"}, scope)
	testdb.User(test, f.pool, "deputy", "orders", []string{"lead"}, scope)
	f.exec(test, `INSERT INTO bot_review_policies(bot_id,reviewer_source,required_approvals) SELECT id,'owner',2 FROM bots WHERE name='plan-demo'`)
	f.exec(test, `INSERT INTO review_delegations(user_id,delegate_id,starts_at,ends_at)
		SELECT o.id, d.id, now()-interval '1 minute', now()+interval '1 hour' FROM users o, users d WHERE o.username='lead' AND d.username='deputy'`)
	submitted := f.submitPlanning(test, "ready-notify")
	countReady := func(username string) int {
		return f.count(test, `SELECT count(*) FROM notifications n JOIN users u ON u.id=n.user_id WHERE u.username=$1 AND n.title=$2 AND n.link LIKE '%'||$3||'%'`,
			username, planReadyTitle, submitted.PlanID)
	}
	if n := countReady("owner"); n != 0 {
		test.Fatalf("plan-ready notice sent before planning finished: %d", n)
	}
	f.finishPlanning(test)
	for _, name := range []string{"owner", "lead", "deputy"} {
		if n := countReady(name); n != 1 {
			test.Fatalf("%s got %d plan-ready notices, want 1", name, n)
		}
	}
	for _, name := range []string{"requester", "teammate", "stranger"} {
		if n := countReady(name); n != 0 {
			test.Fatalf("%s must not get the plan-ready notice: %d", name, n)
		}
	}
}

// 规划就绪后计划含高风险步骤：一人评审的方案升级为需二人批准。
func TestPlanReadyHighRiskRaisesToFourEyes(test *testing.T) {
	f := newPlanFixture(test)
	testdb.User(test, f.pool, "lead", "orders", []string{"lead"}, reviewScope())
	submitted := f.submitPlanning(test, "ready-high-risk")
	before := f.check(test, f.login(test, "owner"), "GET", "/api/v3/plans/"+submitted.PlanID, nil, 200, "")
	if before.ReviewState == nil || before.ReviewState.Required != 1 || before.ReviewState.HighRisk {
		test.Fatalf("read-only request starts with one reviewer: %+v", before.ReviewState)
	}
	// 目录把该工具标为高风险：计划步骤风险以目录为准。
	f.finishPlanningWith(test, map[string]string{"k8s.read.pods": policy.RiskHigh})
	after := f.check(test, f.login(test, "owner"), "GET", "/api/v3/plans/"+submitted.PlanID, nil, 200, "")
	if after.Status != "pending_review" || after.ReviewState == nil || !after.ReviewState.HighRisk || after.ReviewState.Required != 2 || len(after.ReviewState.Reviewers) < 2 {
		test.Fatalf("high-risk plan must need two approvals: %s %+v", after.Status, after.ReviewState)
	}
	first := f.decideAs(test, f.reviewUser(test, "owner"), submitted.PlanID, "owner")
	if first.Status != "pending_review" || first.Grant != nil || len(first.ReviewState.Approvals) != 1 {
		test.Fatalf("one approval must not approve a high-risk plan: %+v", first)
	}
	if n := f.count(test, `SELECT count(*) FROM execution_grants WHERE plan_id=$1`, submitted.PlanID); n != 0 {
		test.Fatalf("grant issued after a single approval: %d", n)
	}
}

// 重新规划后，旧计划上的投票作废，必须按新计划重新集齐票数。
func TestReplanVoidsEarlierVotes(test *testing.T) {
	f := newPlanFixture(test)
	testdb.User(test, f.pool, "lead", "orders", []string{"lead"}, reviewScope())
	f.exec(test, `INSERT INTO bot_review_policies(bot_id,reviewer_source,required_approvals) SELECT id,'owner',2 FROM bots WHERE name='plan-demo'`)
	submitted := f.submitPlanning(test, "replan-votes")
	f.finishPlanning(test)
	owner, lead := f.reviewUser(test, "owner"), f.reviewUser(test, "lead")
	voted := f.decideAs(test, owner, submitted.PlanID, "owner-old")
	if voted.Status != "pending_review" || len(voted.ReviewState.Approvals) != 1 {
		test.Fatalf("first vote: %+v", voted)
	}
	path := "/api/v3/plans/" + submitted.PlanID
	replanned := f.check(test, f.login(test, "requester"), "POST", path+"/replan", plans.Expected{Revision: voted.Revision, Digest: voted.Digest}, 200, "")
	if replanned.Planning == nil || replanned.Planning.Attempt != 2 || replanned.Digest == voted.Digest {
		test.Fatalf("replan: %+v", replanned)
	}
	if replanned.ReviewState == nil || len(replanned.ReviewState.Approvals) != 0 {
		test.Fatalf("votes on the old plan must not count after replanning: %+v", replanned.ReviewState)
	}
	afterLead := f.decideAs(test, lead, submitted.PlanID, "lead-new")
	if afterLead.Status != "pending_review" || afterLead.Grant != nil || len(afterLead.ReviewState.Approvals) != 1 {
		test.Fatalf("old vote plus one new vote must not approve: %+v", afterLead)
	}
	final := f.decideAs(test, owner, submitted.PlanID, "owner-new")
	if final.Status != "approved" || final.Grant == nil || final.Grant.Digest != replanned.Digest || len(final.ReviewState.Approvals) != 2 {
		test.Fatalf("two votes on the new plan approve it: %+v", final)
	}
}

// 用户被移出主团队时，主团队改为剩余团队之一（按名称第一个），没有剩余团队则清空，并写审计。
func TestRemovedFromPrimaryTeamReassigns(test *testing.T) {
	f := newPlanFixture(test)
	id := testdb.User(test, f.pool, "mover", "pay", nil, reviewScope())
	service := users.Service{Pool: f.pool}
	teams := []users.Membership{{Team: "sre"}, {Team: "ops"}}
	if _, err := service.Update(test.Context(), "", "user:admin", id, users.Spec{Teams: &teams}); err != nil {
		test.Fatal(err)
	}
	primary := func() string {
		var team string
		if err := f.pool.QueryRow(test.Context(), `SELECT team FROM users WHERE id=$1`, id).Scan(&team); err != nil {
			test.Fatal(err)
		}
		return team
	}
	if got := primary(); got != "ops" {
		test.Fatalf("primary team after leaving pay: %q, want ops", got)
	}
	none := []users.Membership{}
	if _, err := service.Update(test.Context(), "", "user:admin", id, users.Spec{Teams: &none}); err != nil {
		test.Fatal(err)
	}
	if got := primary(); got != "" {
		test.Fatalf("primary team with no teams left: %q", got)
	}
	if n := f.count(test, `SELECT count(*) FROM audit_log WHERE action='user.primary_team.reassign' AND target=$1`, "user:"+id); n != 2 {
		test.Fatalf("primary team reassign audits: %d, want 2", n)
	}
}
