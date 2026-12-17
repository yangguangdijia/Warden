package schedules_test

import (
	"context"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/plans"
	"github.com/yangguangdijia/warden/core/schedules"
	"github.com/yangguangdijia/warden/internal/testdb"
	"testing"
)

func TestDispatchGuards(t *testing.T) {
	ctx := context.Background()
	pool := testdb.Open(t)
	svc := schedules.Service{Pool: pool}
	scope := charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}}
	owner := testdb.User(t, pool, "alice", "ops", nil, scope)
	user := testdb.User(t, pool, "bob", "ops", nil, scope)
	testdb.Bot(t, pool, testdb.BotSpec{Name: "test-sre", Team: "ops", OwnerID: owner, Role: "k8s-troubleshooter", Trust: 3, Charter: testdb.NewCharter("test-sre", "alice", "k8s-troubleshooter", scope, []string{"k8s.read.*"})})
	id, err := svc.Create(ctx, user, schedules.Input{Bot: "test-sre", Minutes: 5, Instruction: "检查订单服务"})
	if err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	due := func() { exec(`UPDATE schedules SET next_at=now()-interval '1 day' WHERE id=$1`, id) }
	due()
	done := make(chan error, 4)
	for range 4 {
		go func() { done <- svc.Tick(ctx) }()
	}
	for range 4 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	// C4: a due schedule generates exactly one requirement (concurrent ticks coalesce) on
	// behalf of the rule creator and never enqueues a task directly.
	list, err := svc.List(ctx, user)
	if err != nil || len(list) != 1 || list[0].LastTask != "" || list[0].LastPlan == "" || !list[0].Enabled || list[0].Reason == "" {
		t.Fatalf("request generation: %+v %v", list, err)
	}
	var audits, requests, notes int
	var requester, kind, status string
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM audit_log WHERE action='schedule.request.create' AND target=$1),
		(SELECT count(*) FROM plan_requests), (SELECT count(*) FROM notifications WHERE user_id=$2 AND kind='plan')`, "schedule:"+id, user).Scan(&audits, &requests, &notes); err != nil || audits != 1 || requests != 1 || notes != 1 {
		t.Fatalf("audits=%d requests=%d notes=%d %v", audits, requests, notes, err)
	}
	if err := pool.QueryRow(ctx, `SELECT req.requested_by::text, req.source->>'kind', rev.intake_status FROM plan_requests req
		JOIN plan_revisions rev ON rev.plan_id=req.plan_id WHERE req.plan_id=$1`, list[0].LastPlan).Scan(&requester, &kind, &status); err != nil ||
		requester != user || kind != "schedule" || status != "needs_clarification" {
		t.Fatalf("request: %s %s %s %v", requester, kind, status, err)
	}
	// The next slot creates a new requirement (distinct idempotency key per slot).
	due()
	if err := svc.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM plan_requests`).Scan(&requests); err != nil || requests != 2 {
		t.Fatalf("second slot: %d %v", requests, err)
	}
	exec(`UPDATE users SET team='elsewhere' WHERE id=$1`, user)
	due()
	if err := svc.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	list, err = svc.List(ctx, user)
	if err != nil || len(list) != 1 || list[0].Enabled || list[0].Reason == "" {
		t.Fatalf("not suspended: %+v %v", list, err)
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM tasks`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("expected no dispatch; got %d: %v", count, err)
	}
}

// A schedule with preset tools and targets generates a requirement that goes straight to
// review; partial presets and tools outside the Bot's Charter are rejected when saved.
func TestPresetGoesToReview(t *testing.T) {
	ctx := context.Background()
	pool := testdb.Open(t)
	svc := schedules.Service{Pool: pool}
	scope := charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}}
	owner := testdb.User(t, pool, "alice", "ops", nil, scope)
	user := testdb.User(t, pool, "bob", "ops", nil, scope)
	testdb.Bot(t, pool, testdb.BotSpec{Name: "test-sre", Team: "ops", OwnerID: owner, Role: "k8s-troubleshooter", Trust: 3, Charter: testdb.NewCharter("test-sre", "alice", "k8s-troubleshooter", scope, []string{"k8s.read.*"})})
	for name, preset := range map[string]*plans.Preset{
		"no tools":    {TargetScope: &scope, Environment: "测试"},
		"no scope":    {Steps: []string{"k8s.read.pods"}, Environment: "测试"},
		"no env":      {Steps: []string{"k8s.read.pods"}, TargetScope: &scope},
		"wildcard":    {Steps: []string{"k8s.read.*"}, TargetScope: &scope, Environment: "测试"},
		"not allowed": {Steps: []string{"k8s.restart"}, TargetScope: &scope, Environment: "测试"},
	} {
		if _, err := svc.Create(ctx, user, schedules.Input{Bot: "test-sre", Minutes: 5, Instruction: "检查订单服务", Preset: preset}); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	// An empty preset is the same as none.
	plain, err := svc.Create(ctx, user, schedules.Input{Bot: "test-sre", Minutes: 5, Instruction: "检查库存服务", Preset: &plans.Preset{}})
	if err != nil {
		t.Fatal(err)
	}
	id, err := svc.Create(ctx, user, schedules.Input{Bot: "test-sre", Minutes: 5, Instruction: "检查订单服务",
		Preset: &plans.Preset{Steps: []string{" k8s.read.pods ", "k8s.read.pods", "k8s.read.logs"}, TargetScope: &charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}}, Environment: "测试"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE schedules SET next_at=now()-interval '1 minute'`); err != nil {
		t.Fatal(err)
	}
	if err := svc.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	list, err := svc.List(ctx, user)
	if err != nil || len(list) != 2 {
		t.Fatalf("list: %+v %v", list, err)
	}
	byID := map[string]schedules.Rule{}
	for _, r := range list {
		byID[r.ID] = r
	}
	got, other := byID[id], byID[plain]
	if got.Preset == nil || len(got.Preset.Steps) != 2 || got.Preset.Environment != "测试" || other.Preset != nil || got.LastPlan == "" || other.LastPlan == "" || got.Reason == other.Reason {
		t.Fatalf("rules: %+v / %+v", got, other)
	}
	status := func(plan string) (string, string, string, string) {
		var s, steps, target, env string
		if err := pool.QueryRow(ctx, `SELECT rev.intake_status, rev.draft->>'steps', rev.draft->>'target', rev.draft->>'environment' FROM plan_revisions rev WHERE rev.plan_id=$1`, plan).Scan(&s, &steps, &target, &env); err != nil {
			t.Fatal(err)
		}
		return s, steps, target, env
	}
	if s, steps, target, env := status(got.LastPlan); s != "pending_review" || steps != `["k8s.read.pods", "k8s.read.logs"]` || target != "lab / order" || env != "测试" {
		t.Fatalf("preset request: %s %s %q %q", s, steps, target, env)
	}
	if s, _, _, _ := status(other.LastPlan); s != "needs_clarification" {
		t.Fatalf("plain request: %s", s)
	}
	var reviewerNotes, tasks int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM notifications WHERE user_id=$1 AND kind='plan'), (SELECT count(*) FROM tasks)`, owner).Scan(&reviewerNotes, &tasks); err != nil || reviewerNotes != 1 || tasks != 0 {
		t.Fatalf("reviewer notes=%d tasks=%d %v", reviewerNotes, tasks, err)
	}
}
