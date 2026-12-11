package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/yangguangdijia/warden/core/sandbox"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
)

type memoryLifecycle struct {
	id, task, bot, image, status, reason string
	files                                []string
	session                              []any
	events                               []string
}
type memoryConn struct{ *memoryLifecycle }

func (m *memoryLifecycle) Acquire(context.Context) (sandboxLifecycleConn, error) {
	return memoryConn{m}, nil
}
func (c memoryConn) Release() {}
func (c memoryConn) Discard() {}

type memoryRow func(...any) error

func (r memoryRow) Scan(dest ...any) error { return r(dest...) }
func (c memoryConn) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	return memoryRow(func(d ...any) error {
		if strings.Contains(sql, "advisory_") {
			*d[0].(*bool) = true
			return nil
		}
		if c.id == "" || c.status == "destroyed" {
			return pgx.ErrNoRows
		}
		*d[0].(*string) = c.id
		*d[1].(*string) = c.status
		*d[2].(*string) = c.image
		*d[3].(*string) = c.bot
		return nil
	})
}
func (m *memoryLifecycle) Exec(_ context.Context, sql string, a ...any) (pgconn.CommandTag, error) {
	switch {
	case strings.Contains(sql, "INSERT INTO sandboxes"):
		m.id = a[0].(string)
		m.task = a[1].(string)
		m.bot = a[2].(string)
		m.image = a[3].(string)
		m.status = "claiming"
		m.events = append(m.events, "claiming")
	case strings.Contains(sql, "SET status='running', limits"):
		if m.status != "claiming" {
			return pgconn.NewCommandTag("UPDATE 0"), nil
		}
		m.status = "running"
		m.events = append(m.events, "running")
	case strings.Contains(sql, "INSERT INTO sandbox_sessions"):
		m.session = append([]any(nil), a...)
		m.events = append(m.events, "session")
	case strings.Contains(sql, "SET status=$2"):
		m.status = a[1].(string)
		m.events = append(m.events, m.status)
	case strings.Contains(sql, "SET status='destroyed'"):
		m.status = "destroyed"
		m.files = a[1].([]string)
		m.reason = a[2].(string)
		m.events = append(m.events, "destroyed")
	}
	return pgconn.NewCommandTag("UPDATE 1"), nil
}

type memoryRows struct {
	pgx.Rows
	m    *memoryLifecycle
	sql  string
	next bool
}

func (r *memoryRows) Next() bool {
	if r.next || r.m.id == "" || r.m.status == "destroyed" {
		return false
	}
	r.next = true
	return true
}
func (r *memoryRows) Scan(d ...any) error {
	*d[0].(*string) = r.m.id
	if len(d) > 1 {
		*d[1].(*string) = r.m.bot
		*d[2].(*time.Time) = time.Now()
	}
	return nil
}
func (r *memoryRows) Values() ([]any, error) { return []any{r.m.id}, nil }
func (r *memoryRows) Err() error             { return nil }
func (r *memoryRows) Close()                 {}
func (m *memoryLifecycle) Query(_ context.Context, sql string, _ ...any) (pgx.Rows, error) {
	return &memoryRows{m: m, sql: sql}, nil
}
func (m *memoryLifecycle) Audit(context.Context, audit.Entry) {}

type checkedLifecycleProvider struct {
	*lifecycleProvider
	store *memoryLifecycle
	t     *testing.T
}

func (p *checkedLifecycleProvider) Claim(ctx context.Context, req sandbox.ClaimRequest) (sandbox.ClaimResult, error) {
	if p.store.status != "claiming" || p.store.id != req.SandboxID {
		p.t.Errorf("claim before publication: %+v", p.store)
	}
	return p.lifecycleProvider.Claim(ctx, req)
}
func (p *checkedLifecycleProvider) Exec(ctx context.Context, id string, req sandbox.ExecRequest) (sandbox.ExecResult, error) {
	if req.TimeoutSec != 12 {
		p.t.Errorf("exec timeout: %d", req.TimeoutSec)
	}
	return p.lifecycleProvider.Exec(ctx, id, req)
}

func TestGatewayLifecycleWithoutPostgres(t *testing.T) {
	ctx := context.Background()
	store := &memoryLifecycle{}
	p := &checkedLifecycleProvider{lifecycleProvider: &lifecycleProvider{}, store: store, t: t}
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer token" {
			t.Errorf("unexpected broker request: %s %s", r.Method, r.URL.Path)
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		switch r.URL.Path {
		case "/v1/git/archive":
			if !reflect.DeepEqual(body, map[string]any{"leaseId": "lease", "repo": "source", "ref": "main"}) {
				t.Errorf("archive body: %v", body)
			}
			fmt.Fprint(w, "tar")
		case "/v1/leases/revoke":
			if !reflect.DeepEqual(body, map[string]any{"taskId": "task"}) {
				t.Errorf("revoke body: %v", body)
			}
			fmt.Fprint(w, "{}")
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			http.Error(w, "unexpected", 500)
		}
	}))
	defer broker.Close()
	g, err := New(nil, Config{Sandbox: p, Broker: httpx.NewClient(broker.URL, "token", time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	g.lifecycle = store
	task := &taskCtx{ID: "task", BotID: "bot", BotName: "worker", Image: "image"}
	id, err := g.sandbox(ctx, task)
	if err != nil || id == "" {
		t.Fatalf("claim: %q %v", id, err)
	}
	if store.status != "running" || p.claim.SandboxID != id || p.claim.TaskID != "task" || p.claim.BotID != "bot" || p.claim.Image != "image" {
		t.Fatalf("claim: %+v store %+v", p.claim, store)
	}
	if got, err := g.sandbox(ctx, task); err != nil || got != id {
		t.Fatalf("reuse: %q %v", got, err)
	}
	if n, err := g.pipeArchive(ctx, "lease", "source", "main", id); err != nil || n != 3 {
		t.Fatalf("archive: %d %v", n, err)
	}
	if _, err := g.execSandbox(ctx, task, id, "echo", 12); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(store.session, []any{id, "task", "bot:worker", "echo", 7, 0, "cast"}) {
		t.Fatalf("session: %#v", store.session)
	}
	for _, step := range []struct{ path, status string }{{"freeze", "frozen"}, {"thaw", "running"}} {
		w := httptest.NewRecorder()
		g.Handler().ServeHTTP(w, httptest.NewRequest("POST", "/v1/tasks/task/"+step.path, nil))
		if w.Code != 200 || store.status != step.status {
			t.Fatalf("%s: %d %s status %s", step.path, w.Code, w.Body.String(), store.status)
		}
	}
	if err := g.Finish(ctx, "task", "done"); err != nil {
		t.Fatal(err)
	}
	if store.status != "destroyed" || store.reason != "done" || !reflect.DeepEqual(store.files, []string{"changed"}) {
		t.Fatalf("finish: %+v", store)
	}
	want := []string{"claim", "archive:" + id + ":repo:tar", "exec:" + id + ":echo:bot:worker", "pause:" + id, "resume:" + id, "finish:" + id}
	if !reflect.DeepEqual(p.calls, want) {
		t.Fatalf("provider calls %v want %v", p.calls, want)
	}
	if want := []string{"claiming", "running", "session", "frozen", "running", "destroyed"}; !reflect.DeepEqual(store.events, want) {
		t.Fatalf("store events %v want %v", store.events, want)
	}
}
