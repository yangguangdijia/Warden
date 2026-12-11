// core/api/missions_test.go
package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/core/api"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/modelgw"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/testdb"
)

type apiEnv struct {
	pool *pgxpool.Pool
	srv  *httptest.Server
	core *api.Server
}

func newAPI(t *testing.T) (*apiEnv, func(user string) string) {
	pool := testdb.Open(t)
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(gw.Close)
	core := api.New(pool, modelgw.New(pool, nil), httpx.NewClient(gw.URL, "t", time.Second), nil, false)
	srv := httptest.NewServer(core.Handler())
	t.Cleanup(srv.Close)
	scope := charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}}
	alice := testdb.User(t, pool, "alice", "sre", nil, scope)
	testdb.User(t, pool, "carol", "sre", nil, scope)
	testdb.User(t, pool, "dave", "other", nil, scope)
	testdb.Bot(t, pool, testdb.BotSpec{Name: "order-sre", Role: "k8s-troubleshooter", OwnerID: alice, Team: "sre", Trust: 2,
		Charter: testdb.NewCharter("order-sre", "alice", "k8s-troubleshooter", scope, []string{"k8s.read.*"})})
	token := func(user string) string {
		tok, err := api.CreateToken(context.Background(), core, user, "test", 1)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	return &apiEnv{pool: pool, srv: srv, core: core}, token
}

func (e *apiEnv) call(t *testing.T, token, method, path string, body any, out any) int {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, &buf)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil {
		_ = json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}

func TestMissionAPI(t *testing.T) {
	e, token := newAPI(t)
	alice, carol, dave := token("alice"), token("carol"), token("dave")
	var blocked struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if code := e.call(t, alice, "POST", "/api/missions", map[string]any{"input": "order", "tasks": []map[string]any{{"bot": "order-sre"}}}, &blocked); code != 409 || blocked.Error.Code != "direct_dispatch_blocked" {
		t.Fatalf("create: %d %+v", code, blocked)
	}
	var count int
	if err := e.pool.QueryRow(context.Background(), `SELECT count(*) FROM missions`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("blocked create wrote missions: %d %v", count, err)
	}
	var id string
	err := e.pool.QueryRow(context.Background(), `INSERT INTO missions(title,input,requested_by,source) SELECT 'fixture','x',id,'web' FROM users WHERE username='alice' RETURNING id::text`).Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	for i, status := range []string{"queued", "blocked"} {
		_, err = e.pool.Exec(context.Background(), `INSERT INTO tasks(bot_id,bot_version,requested_by,source,title,input,status,mission_id,created_at) SELECT b.id,1,u.id,'mission','fixture','x',$2,$1,now()+$3*interval '1 second' FROM bots b,users u WHERE b.name='order-sre' AND u.username='alice'`, id, status, i)
		if err != nil {
			t.Fatal(err)
		}
	}

	if code := e.call(t, dave, "GET", "/api/missions/"+id, nil, nil); code != 404 {
		t.Fatalf("invisible mission: %d", code)
	}
	if code := e.call(t, carol, "GET", "/api/missions/"+id, nil, nil); code != 200 {
		t.Fatalf("teammate sees the mission: %d", code)
	}
	if code := e.call(t, carol, "POST", "/api/missions/"+id+"/stop", map[string]any{}, nil); code != 403 {
		t.Fatalf("teammate cannot stop: %d", code)
	}
	if code := e.call(t, alice, "POST", "/api/missions/"+id+"/stop", map[string]any{}, nil); code != 200 {
		t.Fatalf("requester stops: %d", code)
	}
	var detail struct {
		Mission map[string]any   `json:"mission"`
		Tasks   []map[string]any `json:"tasks"`
	}
	e.call(t, alice, "GET", "/api/missions/"+id, nil, &detail)
	if detail.Mission["status"] != "stopped" || detail.Tasks[1]["status"] != "stopped" {
		t.Fatalf("after stop: %+v", detail)
	}
}
