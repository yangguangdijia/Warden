package tasks_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/testdb"
)

func TestSafeValueAndParams(t *testing.T) {
	for v, ok := range map[string]bool{"order": true, "org/repo": true, "v1.2:3_x-y": true, "": false,
		"rm -rf /": false, "请重启": false, strings.Repeat("a", 64): false} {
		if tasks.SafeValue(v) != ok {
			t.Errorf("SafeValue(%q) != %v", v, ok)
		}
	}
	got := tasks.SanitizeParams(map[string]any{"namespace": "order", "pr": float64(12), "deployment": "x; rm -rf /",
		"command": "restart", "repo": "org/repo"})
	if got["namespace"] != "order" || got["pr"] != "12" || got["repo"] != "org/repo" || got["deployment"] != "" || got["command"] != "" {
		t.Fatalf("SanitizeParams: %v", got)
	}
	if tasks.SanitizeParams(map[string]any{"command": "x"}) != nil {
		t.Fatal("no surviving keys must return nil")
	}
	if tasks.Clip("一二三四", 2) != "一二…" || tasks.Clip("ab", 5) != "ab" {
		t.Fatal("Clip")
	}
}

func setup(t *testing.T) (pgx.Tx, string, string, func()) {
	pool := testdb.Open(t)
	scope := charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}}
	user := testdb.User(t, pool, "alice", "sre", nil, scope)
	bot := testdb.Bot(t, pool, testdb.BotSpec{Name: "order-sre", Role: "k8s-troubleshooter", OwnerID: user, Trust: 2,
		Charter: testdb.NewCharter("order-sre", "alice", "k8s-troubleshooter", scope, []string{"k8s.read.*"})})
	tx, err := pool.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	return tx, bot, user, func() {
		if err := tx.Commit(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestInsertQueuedAndAudited(t *testing.T) {
	tx, bot, user, done := setup(t)
	ctx := context.Background()
	grant := testdb.Grant(t, tx, bot, user, []string{"k8s.read.pods"}, charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}})
	id, err := tasks.Insert(ctx, tx, tasks.Spec{GrantID: grant.ID, BotID: bot, RequestedBy: user, Source: "chat", Input: "  " + strings.Repeat("查", 70) + "  "})
	if err != nil {
		t.Fatal(err)
	}
	testdb.BindGrant(t, tx, grant, id)
	var status, title string
	var version, depth int
	if err := tx.QueryRow(ctx, `SELECT status, title, bot_version, depth FROM tasks WHERE id=$1`, id).Scan(&status, &title, &version, &depth); err != nil {
		t.Fatal(err)
	}
	if status != "queued" || version != 1 || depth != 0 || []rune(title)[60] != '…' {
		t.Fatalf("status=%s version=%d depth=%d title=%q", status, version, depth, title)
	}
	var audits, events int
	_ = tx.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action='task.create' AND target=$1 AND actor='user:alice'`, "task:"+id).Scan(&audits)
	_ = tx.QueryRow(ctx, `SELECT count(*) FROM task_events WHERE task_id=$1 AND kind='created'`, id).Scan(&events)
	if audits != 1 || events != 1 {
		t.Fatalf("audit=%d events=%d", audits, events)
	}
	done()
}

func TestInsertBlockedCapsAndRefs(t *testing.T) {
	tx, bot, user, done := setup(t)
	ctx := context.Background()
	scope := charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}}
	upGrant := testdb.Grant(t, tx, bot, user, []string{"k8s.read.pods"}, scope)
	up, err := tasks.Insert(ctx, tx, tasks.Spec{GrantID: upGrant.ID, BotID: bot, RequestedBy: user, Source: "mission", Input: "上游"})
	if err != nil {
		t.Fatal(err)
	}
	testdb.BindGrant(t, tx, upGrant, up)
	grant := testdb.Grant(t, tx, bot, user, []string{"k8s.read.pods"}, scope)
	trust := 1
	capScope := charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}}
	id, err := tasks.Insert(ctx, tx, tasks.Spec{GrantID: grant.ID, BotID: bot, RequestedBy: user, Source: "delegation", Input: "下游",
		DependsOn: []string{up}, Depth: 1, TrustCap: &trust, ScopeCap: &capScope, Actor: "bot:order-sre",
		Context: []tasks.Ref{{Kind: "delegation", Source: "task:" + up, Bot: "order-sre",
			Text:   "password=supersecret123 " + strings.Repeat("长", 2100),
			Params: map[string]string{"namespace": "order", "deployment": "x; rm -rf /", "command": "restart"}}}})
	if err != nil {
		t.Fatal(err)
	}
	testdb.BindGrant(t, tx, grant, id)
	var status string
	var deps []string
	var depth int
	var trustCap *int
	var refs []tasks.Ref
	var stored charter.Scope
	if err := tx.QueryRow(ctx, `SELECT status, depends_on::text[], depth, trust_cap, context, scope_cap FROM tasks WHERE id=$1`, id).
		Scan(&status, &deps, &depth, &trustCap, &refs, &stored); err != nil {
		t.Fatal(err)
	}
	if status != "blocked" || len(deps) != 1 || deps[0] != up || depth != 1 || trustCap == nil || *trustCap != 1 {
		t.Fatalf("status=%s deps=%v depth=%d cap=%v", status, deps, depth, trustCap)
	}
	if len(stored.Namespaces) != 1 || stored.Namespaces[0] != "order" {
		t.Fatalf("scope cap %+v", stored)
	}
	r := refs[0]
	if strings.Contains(r.Text, "supersecret123") || len([]rune(r.Text)) > tasks.MaxRefText+20 {
		t.Fatalf("reference not redacted/clipped: %d chars", len([]rune(r.Text)))
	}
	if r.Params["namespace"] != "order" || r.Params["deployment"] != "" || r.Params["command"] != "" {
		t.Fatalf("params not sanitised: %v", r.Params)
	}
	var actor, behalf string
	_ = tx.QueryRow(ctx, `SELECT actor, on_behalf_of FROM audit_log WHERE target=$1`, "task:"+id).Scan(&actor, &behalf)
	if actor != "bot:order-sre" || behalf != "alice" {
		t.Fatalf("audit actor=%s behalf=%s", actor, behalf)
	}
	done()
}

func TestInsertRejectsBadInput(t *testing.T) {
	tx, bot, user, done := setup(t)
	defer done()
	grant := testdb.Grant(t, tx, bot, user, []string{"k8s.read.pods"}, charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}})
	for _, in := range []string{"   ", strings.Repeat("x", tasks.MaxInput+1)} {
		_, err := tasks.Insert(context.Background(), tx, tasks.Spec{GrantID: grant.ID, BotID: bot, RequestedBy: user, Source: "chat", Input: in})
		var he *httpx.Error
		if !errors.As(err, &he) || he.Code != "bad_input" {
			t.Fatalf("input len %d: err=%v", len(in), err)
		}
	}
}
