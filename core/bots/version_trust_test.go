package bots

import (
	"context"
	"testing"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/internal/testdb"
)

func TestVersionBoundReviewAndTrust(t *testing.T) {
	ctx := context.Background()
	pool := testdb.Open(t)
	s := Service{Pool: pool}
	scope := charter.Scope{Namespaces: []string{"order"}}
	owner := User{Username: "owner", Scopes: scope}
	owner.ID = testdb.User(t, pool, owner.Username, "", nil, scope)
	admin := User{Username: "admin", Roles: []string{"admin"}}
	admin.ID = testdb.User(t, pool, admin.Username, "", admin.Roles, scope)
	c := testdb.NewCharter("order-sre", owner.Username, "k8s-troubleshooter", scope, []string{"k8s.read.*"})
	bot := testdb.Bot(t, pool, testdb.BotSpec{Name: c.Metadata.Name, Role: c.Spec.Role, OwnerID: owner.ID, Trust: 3, Charter: c})
	c.Spec.Autonomy.Level = "L1"
	_, first, err := s.ProposeCharter(ctx, &owner, bot, c.YAML(), "首次调整")
	if err != nil {
		t.Fatal(err)
	}
	c.Spec.Autonomy.MaxLevel = "L1"
	_, second, err := s.ProposeCharter(ctx, &owner, bot, c.YAML(), "更严格版本")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Decide(ctx, &admin, first, "approve", ""); err != nil {
		t.Fatal(err)
	}
	read := func(version, trust int) {
		t.Helper()
		b, err := s.Get(ctx, bot)
		if err != nil || b.Version != version || b.Trust != trust {
			t.Fatalf("want v%d/L%d; got %+v err=%v", version, trust, b, err)
		}
	}
	read(2, 2)
	if _, err = pool.Exec(ctx, `INSERT INTO eval_runs(suite_id,bot_id,version,score,results) SELECT id,$1,2,1,'{"kind":"offline_replay"}' FROM eval_suites WHERE role='k8s-troubleshooter' AND name='default'`, bot); err != nil {
		t.Fatal(err)
	}
	if err = s.SetTrust(ctx, &admin, bot, 3, "缺少证据"); err == nil {
		t.Fatal("新版本不应继承旧版本成绩")
	}
	if _, err = pool.Exec(ctx, `INSERT INTO eval_runs(suite_id,bot_id,version,score,results) SELECT id,$1,2,0.9,'[]' FROM eval_suites WHERE role='k8s-troubleshooter' AND name='default'`, bot); err != nil {
		t.Fatal(err)
	}
	if err = s.SetTrust(ctx, &admin, bot, 3, "当前版本评测通过"); err != nil {
		t.Fatal(err)
	}
	read(2, 3)
	if _, err = s.Decide(ctx, &admin, second, "approve", ""); err != nil {
		t.Fatal(err)
	}
	read(3, 1)
	if err = s.Rollback(ctx, &admin, bot, 1); err != nil {
		t.Fatal(err)
	}
	read(1, 1)
}
