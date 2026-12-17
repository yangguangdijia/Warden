// core/watch/watch_test.go
package watch_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/plans"
	"github.com/yangguangdijia/warden/core/watch"
	"github.com/yangguangdijia/warden/internal/testdb"
)

type env struct {
	pool    *pgxpool.Pool
	svc     *watch.Service
	owner   *bots.User
	ownerID string
	botID   string
	watchID string
	token   string
}

func newEnv(t *testing.T, in watch.RuleInput) *env {
	pool := testdb.Open(t)
	ctx := context.Background()
	scope := charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}}
	uid := testdb.User(t, pool, "alice", "sre", nil, scope)
	bot := testdb.Bot(t, pool, testdb.BotSpec{Name: "order-sre", Role: "k8s-troubleshooter", OwnerID: uid, Team: "sre", Trust: 2,
		Charter: testdb.NewCharter("order-sre", "alice", "k8s-troubleshooter", scope, []string{"k8s.read.*", "k8s.restart"})})
	svc := &watch.Service{Pool: pool}
	u := &bots.User{ID: uid, Username: "alice", Team: "sre", Scopes: scope}
	if in.Bot == "" {
		in.Bot = "order-sre"
	}
	if in.Name == "" {
		in.Name = "order-alerts"
	}
	rule, token, err := svc.Create(ctx, u, in)
	if err != nil {
		t.Fatal(err)
	}
	return &env{pool: pool, svc: svc, owner: u, ownerID: uid, botID: bot, watchID: rule.ID, token: token}
}

func (e *env) hook(t *testing.T, body any) *watch.HookResult {
	t.Helper()
	raw, _ := json.Marshal(body)
	res, err := e.svc.Hook(context.Background(), e.watchID, raw, e.token, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func alert(fp, severity, ns, name, status string) map[string]any {
	starts := "2026-12-02T10:00:00Z"
	if status == "resolved" {
		starts = "2026-12-02T10:10:00Z"
	}
	return map[string]any{"fingerprint": fp, "startsAt": starts, "status": status,
		"labels":      map[string]string{"alertname": name, "severity": severity, "namespace": ns},
		"annotations": map[string]string{"summary": name + " 告警", "description": "Pod 一直重启"}}
}

func TestTokenAndRuleValidation(t *testing.T) {
	e := newEnv(t, watch.RuleInput{Source: "alertmanager", Action: "task", Template: "处理告警：{{alertname}}（命名空间 {{namespace}}）"})
	if !strings.HasPrefix(e.token, "wdh_") || len(e.token) < 30 {
		t.Fatalf("token: %q", e.token)
	}
	for _, tok := range []string{"", "wdh_wrong", e.token[:len(e.token)-1]} {
		if _, err := e.svc.Hook(context.Background(), e.watchID, []byte(`{"alerts":[]}`), tok, ""); err == nil {
			t.Fatalf("token %q must be rejected", tok)
		}
	}
	for name, in := range map[string]watch.RuleInput{
		"bad name":   {Name: "Bad Name", Bot: "order-sre", Source: "webhook", Action: "ignore"},
		"bad source": {Name: "x-1", Bot: "order-sre", Source: "email", Action: "ignore"},
		"bad action": {Name: "x-1", Bot: "order-sre", Source: "webhook", Action: "page"},
		"long tpl":   {Name: "x-1", Bot: "order-sre", Source: "webhook", Action: "task", Template: strings.Repeat("字", 2001)},
		"bad level":  {Name: "x-1", Bot: "order-sre", Source: "webhook", Action: "ignore", MaxLevel: intp(5)},
		"bad dedup":  {Name: "x-1", Bot: "order-sre", Source: "webhook", Action: "ignore", DedupSeconds: 10},
		"bad rate":   {Name: "x-1", Bot: "order-sre", Source: "webhook", Action: "ignore", MaxPerHour: 61},
		"invisible":  {Name: "x-1", Bot: "ghost-bot", Source: "webhook", Action: "ignore"},
	} {
		if _, _, err := e.svc.Create(context.Background(), e.owner, in); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func intp(n int) *int { return &n }

// C4: a "task" rule no longer only writes a blocked audit; it generates a requirement on
// behalf of the rule creator that goes through normal review. Still no task without a grant.
func TestTaskRuleGeneratesRequestAndIsIdempotent(t *testing.T) {
	e := newEnv(t, watch.RuleInput{Source: "alertmanager", Action: "task", Template: "处理告警 {{alertname}}", Match: watch.Match{MinSeverity: "warning"}})
	body := map[string]any{"alerts": []any{alert("fp-1", "critical", "order", "OrderApiDown", "firing"), alert("fp-2", "info", "order", "Noise", "firing")}}
	res := e.hook(t, body)
	if res.Received != 2 || len(res.Outcomes) != 2 || res.Outcomes[0].Status != "requested" || res.Outcomes[0].TaskID != "" || res.Outcomes[0].PlanID == "" || res.Outcomes[1].Status != "ignored" {
		t.Fatalf("hook: %+v", res)
	}
	again := e.hook(t, map[string]any{"alerts": []any{alert("fp-1", "critical", "order", "OrderApiDown", "firing")}})
	if len(again.Outcomes) != 1 || !again.Outcomes[0].Duplicate || again.Outcomes[0].Status != "requested" || again.Outcomes[0].PlanID != res.Outcomes[0].PlanID {
		t.Fatalf("replay: %+v", again)
	}
	var occurrences, taskCount, plansCount, auditCount int
	var requester, source, input, intent string
	if err := e.pool.QueryRow(context.Background(), `SELECT occurrences,(SELECT count(*) FROM tasks),(SELECT count(*) FROM plan_requests),
		(SELECT count(*) FROM audit_log WHERE action='signal.request.create')
		FROM signals WHERE id=$1`, res.Outcomes[0].SignalID).Scan(&occurrences, &taskCount, &plansCount, &auditCount); err != nil || occurrences != 2 || taskCount != 0 || plansCount != 1 || auditCount != 1 {
		t.Fatalf("signal: occurrences=%d tasks=%d plans=%d audits=%d err=%v", occurrences, taskCount, plansCount, auditCount, err)
	}
	if err := e.pool.QueryRow(context.Background(), `SELECT req.requested_by::text, req.source->>'kind', rev.draft->>'input', rev.draft->>'intentInput'
		FROM plan_requests req JOIN plan_revisions rev ON rev.plan_id=req.plan_id WHERE req.plan_id=$1`, res.Outcomes[0].PlanID).Scan(&requester, &source, &input, &intent); err != nil {
		t.Fatal(err)
	}
	if requester != e.ownerID || source != "watch" || !strings.Contains(input, "OrderApiDown") || strings.Contains(intent, "OrderApiDown") || intent != "处理告警" {
		t.Fatalf("request: requester=%s source=%s input=%q intent=%q", requester, source, input, intent)
	}
}

func TestNotifyDedupAndDigest(t *testing.T) {
	e := newEnv(t, watch.RuleInput{Source: "alertmanager", Action: "notify"})
	first := e.hook(t, map[string]any{"alerts": []any{alert("fp-1", "critical", "order", "OrderApiDown", "firing")}})
	if first.Outcomes[0].Status != "notified" {
		t.Fatalf("notify: %+v", first)
	}
	secondAlert := alert("fp-1", "critical", "order", "OrderApiDown", "firing")
	secondAlert["startsAt"] = "2026-12-02T11:00:00Z"
	second := e.hook(t, map[string]any{"alerts": []any{secondAlert}})
	if second.Outcomes[0].Status != "deduplicated" || second.Outcomes[0].TaskID != "" {
		t.Fatalf("dedup: %+v", second)
	}
	d, err := e.svc.Digest(context.Background(), e.owner, 24)
	if err != nil || d.Unread != 1 {
		t.Fatalf("digest: %+v %v", d, err)
	}
}

func TestResolvedAndNotify(t *testing.T) {
	e := newEnv(t, watch.RuleInput{Source: "alertmanager", Action: "notify"})
	res := e.hook(t, map[string]any{"alerts": []any{
		alert("fp-9", "critical", "order", "OrderApiDown", "firing"),
		alert("fp-9", "critical", "order", "OrderApiDown", "resolved"),
	}})
	if res.Outcomes[0].Status != "notified" || res.Outcomes[1].Status != "resolved" {
		t.Fatalf("notify/resolve: %+v", res)
	}
	var n int
	_ = e.pool.QueryRow(context.Background(), `SELECT count(*) FROM notifications WHERE user_id=$1 AND kind='signal'`, e.ownerID).Scan(&n)
	if n != 1 {
		t.Fatalf("notify notification: %d", n)
	}
}

func TestRequestRateLimit(t *testing.T) {
	e := newEnv(t, watch.RuleInput{Source: "webhook", Action: "ignore"})
	body := []byte(`{"id":"x","title":"x"}`)
	for i := 0; i < 60; i++ {
		if _, err := e.svc.Hook(context.Background(), e.watchID, body, e.token, ""); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	if _, err := e.svc.Hook(context.Background(), e.watchID, body, e.token, ""); err == nil || !strings.Contains(err.Error(), "频繁") {
		t.Fatalf("61st request must be 429: %v", err)
	}
}

func TestDisabledRuleRejects(t *testing.T) {
	e := newEnv(t, watch.RuleInput{Source: "webhook", Action: "ignore"})
	off := false
	if _, err := e.svc.Update(context.Background(), e.owner, e.watchID, watch.RuleInput{Bot: "order-sre", Source: "webhook", Action: "ignore", Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Hook(context.Background(), e.watchID, []byte(`{"id":"x"}`), e.token, ""); err == nil {
		t.Fatal("disabled rule must reject like a wrong token")
	}
}

// A task rule with preset tools and targets generates requirements that go straight to review;
// the preset belongs to the rule owner and is kept only for action=task.
func TestTaskRulePresetGoesToReview(t *testing.T) {
	scope := charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}}
	preset := &plans.Preset{Steps: []string{"k8s.read.pods"}, TargetScope: &scope, Environment: "测试", Target: "order-api"}
	e := newEnv(t, watch.RuleInput{Source: "alertmanager", Action: "task", Template: "处理告警 {{alertname}}", Preset: preset})
	ctx := context.Background()
	rule, err := e.svc.Get(ctx, e.owner, e.watchID)
	if err != nil || rule.Preset == nil || rule.Preset.Target != "order-api" {
		t.Fatalf("rule: %+v %v", rule, err)
	}
	res := e.hook(t, map[string]any{"alerts": []any{alert("fp-1", "critical", "order", "OrderApiDown", "firing")}})
	if len(res.Outcomes) != 1 || res.Outcomes[0].Status != "requested" || res.Outcomes[0].PlanID == "" {
		t.Fatalf("hook: %+v", res)
	}
	var status, steps, target, env string
	var tasks int
	if err := e.pool.QueryRow(ctx, `SELECT rev.intake_status, rev.draft->>'steps', rev.draft->>'target', rev.draft->>'environment', (SELECT count(*) FROM tasks)
		FROM plan_revisions rev WHERE rev.plan_id=$1`, res.Outcomes[0].PlanID).Scan(&status, &steps, &target, &env, &tasks); err != nil {
		t.Fatal(err)
	}
	// The owner is also the Bot owner here, so the requirement waits for a reviewer to be assigned
	// rather than for the owner to fill in tools and targets.
	if status == "needs_clarification" || steps != `["k8s.read.pods"]` || target != "order-api" || env != "测试" || tasks != 0 {
		t.Fatalf("request: status=%s steps=%s target=%q env=%q tasks=%d", status, steps, target, env, tasks)
	}
	// Tools outside the Charter are rejected; a non-task rule drops the preset.
	bad := watch.RuleInput{Name: "bad-preset", Bot: "order-sre", Source: "webhook", Action: "task", Template: "x",
		Preset: &plans.Preset{Steps: []string{"k8s.delete"}, TargetScope: &scope, Environment: "测试"}}
	if _, _, err := e.svc.Create(ctx, e.owner, bad); err == nil {
		t.Fatal("tool outside charter accepted")
	}
	notify, _, err := e.svc.Create(ctx, e.owner, watch.RuleInput{Name: "notify-only", Bot: "order-sre", Source: "webhook", Action: "notify", Preset: preset})
	if err != nil || notify.Preset != nil {
		t.Fatalf("notify rule: %+v %v", notify, err)
	}
	// Updating without a preset clears it.
	updated, err := e.svc.Update(ctx, e.owner, e.watchID, watch.RuleInput{Bot: "order-sre", Source: "alertmanager", Action: "task", Template: "处理告警 {{alertname}}"})
	if err != nil || updated.Preset != nil {
		t.Fatalf("update: %+v %v", updated, err)
	}
}
