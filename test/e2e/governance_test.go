//go:build e2e

package e2e

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yangguangdijia/warden/core/api"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/modelgw"
	"github.com/yangguangdijia/warden/core/policy"
	"github.com/yangguangdijia/warden/gateway"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/ids"
	"github.com/yangguangdijia/warden/internal/testdb"
	"github.com/yangguangdijia/warden/web"
)

func TestLocalGovernanceConsole(t *testing.T) {
	python := os.Getenv("WARDEN_BROWSER_PYTHON")
	if python == "" {
		t.Skip("设置 WARDEN_BROWSER_PYTHON，使用已安装 Playwright 的 Python")
	}
	pool := testdb.Open(t)
	ctx := t.Context()
	finished := make(chan string, 1)
	gatewayEndpoint := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != "POST" || !strings.HasSuffix(request.URL.Path, "/finish") {
			http.NotFound(writer, request)
			return
		}
		select {
		case finished <- request.URL.Path:
			writer.WriteHeader(http.StatusNoContent)
		default:
			writer.WriteHeader(http.StatusConflict)
		}
	}))
	t.Cleanup(gatewayEndpoint.Close)
	server := api.New(pool, modelgw.New(pool, nil), httpx.NewClient(gatewayEndpoint.URL, "", 2*time.Second), web.FS(), false)
	endpoint := httptest.NewServer(server.Handler())
	t.Cleanup(endpoint.Close)

	password := ids.Secret(24)
	scope := charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}}
	users := map[string]string{}
	for _, account := range []struct {
		name  string
		roles []string
	}{{"qa-owner", []string{}}, {"qa-viewer", []string{}}, {"qa-security", []string{"security"}}, {"qa-admin", []string{"admin"}}} {
		if err := api.CreateUser(ctx, server, account.name, account.name, password, "qa", account.roles,
			map[string][]string{"clusters": scope.Clusters, "namespaces": scope.Namespaces}); err != nil {
			t.Fatal(err)
		}
		var id string
		if err := pool.QueryRow(ctx, `SELECT id FROM users WHERE username=$1`, account.name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		users[account.name] = id
	}
	makeBot := func(name string) string {
		return testdb.Bot(t, pool, testdb.BotSpec{Name: name, Role: "k8s-troubleshooter", OwnerID: users["qa-owner"], Team: "qa", Trust: 2,
			Charter: testdb.NewCharter(name, "qa-owner", "k8s-troubleshooter", scope, []string{"preview.change"})})
	}
	shadow := makeBot("shadow-qa")
	legacy := makeBot("critic-qa")
	if _, err := pool.Exec(ctx, `INSERT INTO shadow_periods(bot_id,version,started_at,ends_at)
		VALUES ($1,1,now()-interval '8 days',now()-interval '1 day')`, shadow); err != nil {
		t.Fatal(err)
	}

	gw, err := gateway.New(pool, gateway.Config{Gate: grants.NewGate(true)})
	if err != nil {
		t.Fatal(err)
	}
	unexpectedRun := false
	if err := gw.Register(&gateway.Tool{
		Name: "preview.change", Risk: policy.RiskChange, IntentAction: "k8s.restart",
		Schema: `{"type":"object","required":["cluster","namespace","deployment"],"properties":{"cluster":{"type":"string"},"namespace":{"type":"string"},"deployment":{"type":"string"}}}`,
		Target: func(args gateway.Args) policy.Target {
			return policy.Target{Cluster: args.S("cluster"), Namespace: args.S("namespace")}
		},
		Plan: func(_ *gateway.Env, args gateway.Args) (*gateway.Plan, error) {
			name := args.S("deployment")
			rollback := "恢复上一个版本"
			if name == "critic-blocked" {
				rollback = ""
			}
			return &gateway.Plan{Summary: "模拟处置 " + name, Impact: "一个测试副本", Rollback: rollback}, nil
		},
		Run: func(*gateway.Env, gateway.Args, *gateway.Plan) (any, error) {
			unexpectedRun = true
			return nil, errors.New("test tool must not execute")
		},
		Verify: func(*gateway.Env, gateway.Args, *gateway.Plan, any) error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	invoke := func(bot, user, deployment, expected string) {
		t.Helper()
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		grant := testdb.Grant(t, tx, bot, users[user], []string{"preview.change"}, scope)
		var task string
		if err := tx.QueryRow(ctx, `INSERT INTO tasks(bot_id,bot_version,requested_by,source,title,input,status,grant_id)
			VALUES ($1,1,$2,'test',$3,'请重启 order-api','running',$4) RETURNING id`, bot, users[user], deployment, grant.ID).Scan(&task); err != nil {
			t.Fatal(err)
		}
		testdb.BindGrant(t, tx, grant, task)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		result, err := gw.Invoke(ctx, gateway.InvokeRequest{TaskID: task, Tool: "preview.change",
			Args: map[string]any{"cluster": "lab", "namespace": "order", "deployment": deployment}})
		if err != nil || result.Status != expected {
			t.Fatalf("%s: wanted %s, got %+v (%v)", deployment, expected, result, err)
		}
		if expected == "approval_required" {
			if _, err := pool.Exec(ctx, `UPDATE tasks SET status='waiting_approval' WHERE id=$1`, task); err != nil {
				t.Fatal(err)
			}
		}
	}
	invoke(shadow, "qa-owner", "owner-task", "proposed")
	invoke(shadow, "qa-security", "security-task", "proposed")
	invoke(legacy, "qa-owner", "critic-blocked", "denied")
	invoke(legacy, "qa-owner", "critic-annotated", "approval_required")
	// Console fixtures: two recorded attempts of one mutating step under the
	// task's grant, and a warm-pool container quarantined before any claim.
	if _, err := pool.Exec(ctx, `INSERT INTO execution_grant_uses(grant_id,invocation_id,task_id,tool,step_kind,attempt,result)
		SELECT t.grant_id, x.inv, t.id, 'preview.change', 'mutate', x.attempt, x.result FROM tasks t,
		(VALUES ('qa-inv-1', 1, 'failed'), ('qa-inv-2', 2, 'succeeded')) AS x(inv, attempt, result) WHERE t.title='critic-annotated'`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO sandbox_containers(container_uid,engine_id,owner_daemon_id,volume_name,image,state,quarantine_reason,quarantined_at)
		VALUES ('c-warm-qa','engine-qa','sandboxd-qa','wv-warm-qa','warden/sbx:qa','quarantined','预热容器卷标签不匹配',now())`); err != nil {
		t.Fatal(err)
	}

	script := filepath.Join("..", "browser", "governance_live.py")
	browser := exec.CommandContext(ctx, python, script)
	browser.Env = append(os.Environ(), "WARDEN_CONSOLE_URL="+endpoint.URL, "WARDEN_CONSOLE_BOT="+shadow, "WARDEN_CONSOLE_PASSWORD="+password)
	output, err := browser.CombinedOutput()
	if err != nil {
		t.Fatalf("browser: %v\n%s", err, output)
	}
	t.Logf("%s", output)
	select {
	case path := <-finished:
		var stopped string
		if err := pool.QueryRow(ctx, `SELECT id FROM tasks WHERE title='critic-annotated' AND status='stopped'`).Scan(&stopped); err != nil {
			t.Fatal(err)
		}
		if path != "/v1/tasks/"+stopped+"/finish" {
			t.Fatalf("unexpected gateway finish path: %s", path)
		}
	default:
		t.Fatal("gateway did not receive a finish request for the stopped task")
	}
	invoke(shadow, "qa-owner", "after-promotion", "approval_required")
	if unexpectedRun {
		t.Fatal("gateway executed a fixture change")
	}
}
