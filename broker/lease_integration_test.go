package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/internal/testdb"
)

type leaseFixture struct {
	t   *testing.T
	srv *httptest.Server
}

func (f *leaseFixture) post(path string, body any) (int, map[string]any) {
	f.t.Helper()
	b, _ := json.Marshal(body)
	resp, err := http.Post(f.srv.URL+path, "application/json", bytes.NewReader(b))
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{"_raw": string(raw)}
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

// Requires WARDEN_TEST_DATABASE_URL; uses an isolated schema via testdb.Open.
func TestLeaseBoundToExecutionGrant(t *testing.T) {
	pool := testdb.Open(t)
	ctx := context.Background()
	scope := charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order", "payment"}, Repos: []string{"org/repo"}}
	user := testdb.User(t, pool, "broker-user", "sre", nil, scope)
	bot := testdb.Bot(t, pool, testdb.BotSpec{Name: "broker-bot", Role: "k8s-troubleshooter", OwnerID: user, Team: "sre", Trust: 2,
		Charter: testdb.NewCharter("broker-bot", "broker-user", "k8s-troubleshooter", scope, []string{"k8s.read.*"})})
	other := testdb.Bot(t, pool, testdb.BotSpec{Name: "broker-other", Role: "k8s-troubleshooter", OwnerID: user, Team: "other", Trust: 2,
		Charter: testdb.NewCharter("broker-other", "broker-user", "k8s-troubleshooter", scope, []string{"k8s.read.*"})})
	var task string
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		grant := testdb.Grant(t, tx, bot, user, []string{"k8s.read.pods"}, charter.Scope{Namespaces: []string{"order"}, Repos: []string{"org/repo"}})
		var err error
		task, err = tasks.Insert(ctx, tx, tasks.Spec{BotID: bot, RequestedBy: user, Source: "chat", Input: "test", GrantID: grant.ID})
		if err != nil {
			return err
		}
		testdb.BindGrant(t, tx, grant, task)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE tasks SET status='running' WHERE id=$1`, task); err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}

	var hits []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits = append(hits, r.URL.Path)
		_, _ = w.Write([]byte(`{"items":[]}`))
	}))
	defer upstream.Close()

	b, err := New(pool, strings.Repeat("k", 40))
	if err != nil {
		t.Fatal(err)
	}
	const gitSecret = "ghp_integration_secret_value"
	if err := b.PutConnection(ctx, Connection{Name: "lab", Kind: "k8s", Endpoint: upstream.URL, Secret: "k8s-token"}); err != nil {
		t.Fatal(err)
	}
	if err := b.PutConnection(ctx, Connection{Name: "gh", Kind: "git", Endpoint: "https://api.github.invalid", Secret: gitSecret,
		Config: map[string]any{"cloneBase": "https://github.invalid"}}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(b.Handler())
	defer srv.Close()
	f := &leaseFixture{t: t, srv: srv}

	// Issuance: requested scope is intersected with the grant target scope.
	code, out := f.post("/v1/leases", map[string]any{"taskId": task, "botId": bot, "connection": "lab",
		"scope": map[string]any{"namespaces": []string{"order", "kube-system"}, "methods": []string{"GET"}}})
	if code != http.StatusCreated {
		t.Fatalf("issue: %d %v", code, out)
	}
	lease := out["leaseId"].(string)
	if ns := out["scope"].(map[string]any)["namespaces"].([]any); len(ns) != 1 || ns[0] != "order" {
		t.Fatalf("scope not narrowed: %v", out["scope"])
	}
	if code, out := f.post("/v1/leases", map[string]any{"taskId": task, "botId": bot, "connection": "lab",
		"scope": map[string]any{"namespaces": []string{"kube-system"}, "methods": []string{"GET"}}}); code != http.StatusForbidden {
		t.Fatalf("disjoint scope issued: %d %v", code, out)
	}
	if code, out := f.post("/v1/leases", map[string]any{"taskId": task, "botId": other, "connection": "lab",
		"scope": map[string]any{"namespaces": []string{"order"}, "methods": []string{"GET"}}}); code != http.StatusForbidden {
		t.Fatalf("lease issued to foreign bot: %d %v", code, out)
	}
	proxy := func(path string) int {
		code, _ := f.post("/v1/proxy", map[string]any{"leaseId": lease, "method": "GET", "path": path})
		return code
	}
	if c := proxy("/api/v1/namespaces/order/pods"); c != http.StatusOK {
		t.Fatalf("in-scope proxy: %d", c)
	}
	if c := proxy("/api/v1/namespaces/kube-system/pods"); c != http.StatusForbidden {
		t.Fatalf("out-of-scope proxy: %d", c)
	}
	if c := proxy("/api/v1/namespaces/order/pods/%2e%2e/%2e%2e/kube-system/pods"); c != http.StatusForbidden {
		t.Fatalf("encoded traversal proxied: %d", c)
	}

	// E-Stop on team, bot and global each block use; clearing restores it.
	for _, s := range [][2]string{{"team", "sre"}, {"bot", bot}, {"global", "global"}} {
		exec(`INSERT INTO estops(scope,target,active,reason,actor) VALUES ($1,$2,true,'drill','test')
			ON CONFLICT (scope,target) DO UPDATE SET active=true`, s[0], s[1])
		if c := proxy("/api/v1/namespaces/order/pods"); c != http.StatusConflict {
			t.Fatalf("%s estop not enforced: %d", s[0], c)
		}
		if code, _ := f.post("/v1/leases", map[string]any{"taskId": task, "botId": bot, "connection": "lab",
			"scope": map[string]any{"namespaces": []string{"order"}, "methods": []string{"GET"}}}); code != http.StatusConflict {
			t.Fatalf("%s estop: lease issued: %d", s[0], code)
		}
		exec(`UPDATE estops SET active=false WHERE scope=$1 AND target=$2`, s[0], s[1])
	}
	exec(`INSERT INTO estops(scope,target,active,reason,actor) VALUES ('team','other',true,'unrelated','test')`)
	if c := proxy("/api/v1/namespaces/order/pods"); c != http.StatusOK {
		t.Fatalf("unrelated team estop blocked: %d", c)
	}

	// Terminal task blocks use.
	exec(`UPDATE tasks SET status='completed' WHERE id=$1`, task)
	if c := proxy("/api/v1/namespaces/order/pods"); c != http.StatusForbidden {
		t.Fatalf("terminal task lease used: %d", c)
	}
	exec(`UPDATE tasks SET status='running' WHERE id=$1`, task)

	// H5: git credential never in argv; output with the Basic value is redacted.
	bin := t.TempDir()
	argvLog := filepath.Join(bin, "argv")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" >> " + argvLog + "\necho \"fatal: sent $GIT_CONFIG_VALUE_0 token " + gitSecret + "\" >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	code, out = f.post("/v1/leases", map[string]any{"taskId": task, "botId": bot, "connection": "gh",
		"scope": map[string]any{"repos": []string{"org/repo", "org/other"}, "methods": []string{"GET"}}})
	if code != http.StatusCreated {
		t.Fatalf("git lease: %d %v", code, out)
	}
	gitLease := out["leaseId"].(string)
	if code, out := f.post("/v1/git/archive", map[string]any{"leaseId": gitLease, "repo": "org/other"}); code != http.StatusForbidden {
		t.Fatalf("repo outside grant cloned: %d %v", code, out)
	}
	code, out = f.post("/v1/git/archive", map[string]any{"leaseId": gitLease, "repo": "org/repo"})
	if code != http.StatusBadGateway {
		t.Fatalf("fake git: %d %v", code, out)
	}
	enc := basic("x-access-token", gitSecret)
	if raw := out["_raw"].(string); strings.Contains(raw, gitSecret) || strings.Contains(raw, enc) || !strings.Contains(raw, "[REDACTED]") {
		t.Fatalf("clone error not sanitized: %s", raw)
	}
	argv, err := os.ReadFile(argvLog)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(argv), gitSecret) || strings.Contains(string(argv), enc) || strings.Contains(string(argv), "extraHeader") {
		t.Fatalf("credential in git argv:\n%s", argv)
	}

	// Revoked grant blocks use (fail closed) even though the lease row itself is untouched.
	exec(`UPDATE execution_grants SET status='revoked', revoked_at=now(), revoked_by='test' WHERE task_id=$1`, task)
	if c := proxy("/api/v1/namespaces/order/pods"); c != http.StatusForbidden {
		t.Fatalf("revoked grant lease used: %d", c)
	}
	if code, _ := f.post("/v1/leases", map[string]any{"taskId": task, "botId": bot, "connection": "lab",
		"scope": map[string]any{"namespaces": []string{"order"}, "methods": []string{"GET"}}}); code != http.StatusForbidden {
		t.Fatalf("lease issued on revoked grant: %d", code)
	}
	if len(hits) != 2 {
		t.Fatalf("upstream should be reached exactly twice, got %v", hits)
	}
}
