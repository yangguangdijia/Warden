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

func TestTaskDispatchBlockedAndIdempotent(t *testing.T) {
	e := newEnv(t, watch.RuleInput{Source: "alertmanager", Action: "task", Match: watch.Match{MinSeverity: "warning"}})
	body := map[string]any{"alerts": []any{alert("fp-1", "critical", "order", "OrderApiDown", "firing"), alert("fp-2", "info", "order", "Noise", "firing")}}
	res := e.hook(t, body)
	if res.Received != 2 || len(res.Outcomes) != 2 || res.Outcomes[0].Status != "blocked" || res.Outcomes[0].TaskID != "" || res.Outcomes[1].Status != "ignored" {
		t.Fatalf("hook: %+v", res)
	}
	again := e.hook(t, map[string]any{"alerts": []any{alert("fp-1", "critical", "order", "OrderApiDown", "firing")}})
	if len(again.Outcomes) != 1 || !again.Outcomes[0].Duplicate || again.Outcomes[0].Status != "blocked" || again.Outcomes[0].TaskID != "" {
		t.Fatalf("replay: %+v", again)
	}
	var occurrences, taskCount, auditCount int
	if err := e.pool.QueryRow(context.Background(), `SELECT occurrences,(SELECT count(*) FROM tasks),(SELECT count(*) FROM audit_log WHERE action='signal.dispatch.blocked' AND detail->>'code'='direct_dispatch_blocked') FROM signals WHERE id=$1`, res.Outcomes[0].SignalID).Scan(&occurrences, &taskCount, &auditCount); err != nil || occurrences != 2 || taskCount != 0 || auditCount != 1 {
		t.Fatalf("blocked signal: occurrences=%d tasks=%d audits=%d err=%v", occurrences, taskCount, auditCount, err)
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
