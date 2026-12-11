// core/metrics/metrics_test.go
package metrics_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/metrics"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/internal/testdb"
)

type menv struct {
	pool     *pgxpool.Pool
	svc      *metrics.Service
	alice    *bots.User
	aliceID  string
	botID    string
	from, to time.Time
}

func newMetricsEnv(t *testing.T) *menv {
	pool := testdb.Open(t)
	ctx := context.Background()
	scope := charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}}
	uid := testdb.User(t, pool, "alice", "sre", nil, scope)
	bot := testdb.Bot(t, pool, testdb.BotSpec{Name: "order-sre", Role: "k8s-troubleshooter", OwnerID: uid, Team: "sre", Trust: 2,
		Charter: testdb.NewCharter("order-sre", "alice", "k8s-troubleshooter", scope, []string{"k8s.read.*"})})
	from := time.Now().Add(-24 * time.Hour).Truncate(time.Second)
	to := from.Add(2 * time.Hour)
	mk := func(created time.Time, status string, finished *time.Time, source string) string {
		var id string
		if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			var err error
			grant := testdb.Grant(t, tx, bot, uid, []string{"k8s.read.pods"}, scope)
			id, err = tasks.Insert(ctx, tx, tasks.Spec{GrantID: grant.ID, BotID: bot, RequestedBy: uid, Source: source, Input: "x"})
			if err == nil {
				testdb.BindGrant(t, tx, grant, id)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `UPDATE tasks SET status=$2, created_at=$3, finished_at=$4 WHERE id=$1`, id, status, created, finished); err != nil {
			t.Fatal(err)
		}
		return id
	}
	inside := from.Add(10 * time.Minute)
	auto := mk(inside, "completed", ptr(inside.Add(30*time.Minute)), "chat")
	approved := mk(inside, "completed", ptr(inside.Add(60*time.Minute)), "chat")
	mk(inside, "needs_human", ptr(inside.Add(5*time.Minute)), "chat")
	mk(to.Add(48*time.Hour), "completed", ptr(to.Add(49*time.Hour)), "chat") // out of range
	// approved 任务有一个已决定的工具审批。
	if _, err := pool.Exec(ctx, `INSERT INTO approvals(kind,target_id,bot_id,task_id,title,summary,digest,required,status,requested_by,decisions,created_at,decided_at)
		VALUES ('tool',gen_random_uuid(),$1,$2,'t','{}','d','{owner}','approved','bot',  '[{"decision":"approve"}]',$3,$3)`, bot, approved, inside); err != nil {
		t.Fatal(err)
	}
	// 工具调用：成功 2、失败 1、回滚 1、拒绝 1。
	for _, c := range []struct{ status, risk string }{{"ok", "change"}, {"ok", "change"}, {"error", "change"}, {"compensated", "high"}, {"denied", "change"}} {
		if _, err := pool.Exec(ctx, `INSERT INTO tool_calls(task_id,step_idx,bot_id,tool,args,risk,decision,status,created_at)
			VALUES ($1,0,$2,'k8s.restart','{}',$3,'allow',$4,$5)`, auto, bot, c.risk, c.status, inside); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO usage_ledger(bot_id,task_id,kind,cost_cny,sandbox_seconds,at) VALUES ($1,$2,'model',1.5,0,$3),($1,$2,'sandbox',0,120,$3)`, bot, auto, inside); err != nil {
		t.Fatal(err)
	}
	return &menv{pool: pool, svc: &metrics.Service{Pool: pool}, aliceID: uid, botID: bot, from: from, to: to,
		alice: &bots.User{ID: uid, Username: "alice", Team: "sre", Scopes: scope}}
}

func ptr[T any](v T) *T { return &v }

func TestMetricsTotalsAndByBot(t *testing.T) {
	e := newMetricsEnv(t)
	r, err := e.svc.Get(context.Background(), e.alice, metrics.Query{From: e.from, To: e.to})
	if err != nil {
		t.Fatal(err)
	}
	if r.Completed != 2 || r.NeedsHuman != 1 || r.AutoCompleted != 1 || r.AutoRate == nil || *r.AutoRate != 0.5 {
		t.Fatalf("counts: %+v", r)
	}
	if r.AvgMinutes == nil || *r.AvgMinutes != 45 {
		t.Fatalf("avgMinutes: %v", r.AvgMinutes)
	}
	if r.Interventions != 2 { // 1 个工具审批决定 + 1 个 needs_human（被拒绝的工具调用不算人工干预）
		t.Fatalf("interventions: %d", r.Interventions)
	}
	if r.ChangeOK != 2 || r.ChangeFailed != 1 || r.ChangeCompensated != 1 || r.Blocked != 1 ||
		r.ChangeSuccessRate == nil || *r.ChangeSuccessRate != 0.5 || r.RollbackRate == nil || *r.RollbackRate != 0.25 {
		t.Fatalf("change: %+v", r)
	}
	if r.SavedHours == nil || *r.SavedHours != 1 { // 2 × 30 分钟
		t.Fatalf("savedHours: %v", r.SavedHours)
	}
	if r.ModelCostCNY != 1.5 || r.SandboxHours != 2.0/60 {
		t.Fatalf("usage: %v %v", r.ModelCostCNY, r.SandboxHours)
	}
	if len(r.ByBot) != 1 || r.ByBot[0].Bot != "order-sre" || r.ByBot[0].Completed != 2 {
		t.Fatalf("byBot: %+v", r.ByBot)
	}
	if r.Empty {
		t.Fatal("report with data must not be empty")
	}
	empty, err := e.svc.Get(context.Background(), e.alice, metrics.Query{From: e.to.Add(72 * time.Hour), To: e.to.Add(96 * time.Hour)})
	if err != nil || !empty.Empty || empty.AutoRate != nil || empty.ChangeSuccessRate != nil || empty.AvgMinutes != nil {
		t.Fatalf("empty report must use null rates: %+v %v", empty, err)
	}
}

func TestMetricsVisibility(t *testing.T) {
	e := newMetricsEnv(t)
	bob := &bots.User{ID: testdb.User(t, e.pool, "bob", "other", nil, charter.Scope{}), Username: "bob", Team: "other"}
	r, err := e.svc.Get(context.Background(), bob, metrics.Query{From: e.from, To: e.to})
	if err != nil || !r.Empty || len(r.ByBot) != 0 {
		t.Fatalf("other team sees nothing: %+v %v", r, err)
	}
	if _, err := e.svc.Get(context.Background(), e.alice, metrics.Query{From: e.from, To: e.to, Bot: "ghost"}); err != nil {
		t.Fatalf("a Bot filter outside visibility is empty, not an error: %v", err)
	}
}
