package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yangguangdijia/warden/core/sandbox"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/ids"
)

type lifecycleProvider struct {
	calls     []string
	finishErr error
	claim     sandbox.ClaimRequest
}

func (p *lifecycleProvider) Claim(_ context.Context, r sandbox.ClaimRequest) (sandbox.ClaimResult, error) {
	p.calls = append(p.calls, "claim")
	p.claim = r
	return sandbox.ClaimResult{ID: r.SandboxID}, nil
}
func (p *lifecycleProvider) Exec(_ context.Context, id string, r sandbox.ExecRequest) (sandbox.ExecResult, error) {
	p.calls = append(p.calls, "exec:"+id+":"+r.Command+":"+r.Actor)
	return sandbox.ExecResult{ExitCode: 7, Cast: "cast"}, nil
}
func (p *lifecycleProvider) Archive(_ context.Context, id, dir string, r io.Reader) error {
	b, e := io.ReadAll(r)
	p.calls = append(p.calls, "archive:"+id+":"+dir+":"+string(b))
	return e
}
func (p *lifecycleProvider) Pause(_ context.Context, id string) error {
	p.calls = append(p.calls, "pause:"+id)
	return nil
}
func (p *lifecycleProvider) Resume(_ context.Context, id string) error {
	p.calls = append(p.calls, "resume:"+id)
	return nil
}
func (p *lifecycleProvider) Finish(_ context.Context, id string) (sandbox.FinishResult, error) {
	p.calls = append(p.calls, "finish:"+id)
	return sandbox.FinishResult{Files: []string{"changed"}}, p.finishErr
}
func (p *lifecycleProvider) List(context.Context) (map[string]any, error) {
	p.calls = append(p.calls, "list")
	return map[string]any{"sandboxes": []string{p.claim.SandboxID}}, nil
}
func (p *lifecycleProvider) Reconcile(context.Context) error {
	return errors.New("gateway has no reconcile path")
}

func gatewayTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv("WARDEN_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("WARDEN_TEST_DATABASE_URL not set; gateway lifecycle requires PostgreSQL")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	schema := "gateway_test_" + strings.ReplaceAll(ids.UUID(), "-", "")
	_, err = admin.Exec(ctx, `CREATE SCHEMA `+schema)
	if err != nil {
		admin.Close()
		t.Fatal(err)
	}
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		if _, err := admin.Exec(ctx, `DROP SCHEMA `+schema+` CASCADE`); err != nil {
			t.Errorf("drop test schema: %v", err)
		}
		admin.Close()
	})
	_, err = pool.Exec(ctx, `CREATE TABLE tasks (id text PRIMARY KEY, finished_at timestamptz);
 INSERT INTO tasks (id) VALUES ('task');
 CREATE TABLE sandboxes (id text PRIMARY KEY, task_id text, bot_id text, level text, image text, status text, limits jsonb, created_at timestamptz DEFAULT now(), destroyed_at timestamptz, files text[], destroy_reason text);
 CREATE TABLE sandbox_sessions (sandbox_id text, task_id text, actor text, command text, exit_code int, duration_ms int, recording text);
 CREATE TABLE resource_locks (task_id text);
 CREATE TABLE usage_ledger (bot_id text, task_id text, kind text, sandbox_seconds double precision)`)
	if err != nil {
		t.Fatal(err)
	}
	return pool
}

func TestGatewayProviderLifecycle(t *testing.T) {
	pool := gatewayTestPool(t)
	ctx := context.Background()
	p := &lifecycleProvider{}
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/git/archive":
			fmt.Fprint(w, "tar")
		case "/v1/leases/revoke":
			fmt.Fprint(w, `{}`)
		default:
			t.Errorf("unexpected broker path %s", r.URL.Path)
			http.Error(w, "unexpected", 500)
		}
	}))
	defer broker.Close()
	g, err := New(pool, Config{Sandbox: p, Broker: httpx.NewClient(broker.URL, "token", time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	task := &taskCtx{ID: "task", BotID: "bot", BotName: "worker", Image: "image"}
	id, err := g.sandbox(ctx, task)
	if err != nil || id == "" || id != p.claim.SandboxID {
		t.Fatalf("claim %q: %v", id, err)
	}
	if p.claim.TaskID != "task" || p.claim.BotID != "bot" || p.claim.Image != "image" {
		t.Fatalf("claim input %+v", p.claim)
	}
	id2, err := g.sandbox(ctx, task)
	if err != nil || id2 != id {
		t.Fatalf("cached claim %q: %v", id2, err)
	}
	out, err := g.execSandbox(ctx, task, id, "echo", 12)
	if err != nil || out.ExitCode != 7 {
		t.Fatalf("exec %+v: %v", out, err)
	}
	if n, err := g.pipeArchive(ctx, "lease", "repo", "ref", id); err != nil || n != 3 {
		t.Fatalf("archive %d: %v", n, err)
	}
	for _, path := range []string{"/v1/tasks/task/freeze", "/v1/tasks/task/thaw"} {
		w := httptest.NewRecorder()
		g.Handler().ServeHTTP(w, httptest.NewRequest("POST", path, nil))
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
	}
	w := httptest.NewRecorder()
	g.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/v1/sandboxes", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), id) {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}
	if err := g.Finish(ctx, "task", "done"); err != nil {
		t.Fatal(err)
	}
	var status, reason string
	var files []string
	if err := pool.QueryRow(ctx, `SELECT status,destroy_reason,files FROM sandboxes WHERE id=$1`, id).Scan(&status, &reason, &files); err != nil || status != "destroyed" || reason != "done" || !reflect.DeepEqual(files, []string{"changed"}) {
		t.Fatalf("persisted finish %q %q %v %v", status, reason, files, err)
	}
	want := []string{"claim", "exec:" + id + ":echo:bot:worker", "archive:" + id + ":repo:tar", "pause:" + id, "resume:" + id, "list", "finish:" + id}
	if !reflect.DeepEqual(p.calls, want) {
		t.Fatalf("calls %v want %v", p.calls, want)
	}
}
