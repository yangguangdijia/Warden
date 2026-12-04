package skills_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yangguangdijia/warden/core/api"
	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/harness"
	"github.com/yangguangdijia/warden/core/modelgw"
	"github.com/yangguangdijia/warden/core/skills"
	"github.com/yangguangdijia/warden/gateway"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/testdb"
)

const pods = "k8s.read.pods"
const events = "k8s.read.events"

type env struct {
	ctx                               context.Context
	pool                              *pgxpool.Pool
	s                                 skills.Service
	bot                               string
	owner, reviewer, member, outsider *bots.User
	ids                               []string
}

func setup(t *testing.T) *env {
	t.Helper()
	p := testdb.Open(t)
	e := &env{ctx: context.Background(), pool: p, s: skills.Service{Pool: p}}
	scope := charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order", "test"}}
	user := func(name, team string, roles ...string) *bots.User {
		return &bots.User{ID: testdb.User(t, p, name, team, roles, scope), Username: name, Team: team, Roles: roles, Scopes: scope}
	}
	e.owner = user("alice", "ops", "admin")
	e.reviewer = user("bob", "sec", "security")
	e.member = user("user", "ops")
	e.outsider = user("stranger", "")
	e.bot = testdb.Bot(t, p, testdb.BotSpec{Name: "ops-skill", Role: "k8s-troubleshooter", OwnerID: e.owner.ID, Team: "ops", Trust: 2, Charter: testdb.NewCharter("ops-skill", "alice", "k8s-troubleshooter", scope, []string{"k8s.read.*"})})
	for _, ns := range []string{"order", "order", "test"} {
		e.ids = append(e.ids, e.seed(t, e.bot, ns, pods, events))
	}
	return e
}
func (e *env) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := e.pool.Exec(e.ctx, q, args...); err != nil {
		t.Fatal(err)
	}
}
func (e *env) seed(t *testing.T, bot, ns string, tools ...string) string {
	t.Helper()
	var id string
	if err := e.pool.QueryRow(e.ctx, `INSERT INTO tasks(bot_id,bot_version,requested_by,source,title,input,status)VALUES($1,1,$2,'chat','old title','private input','completed') RETURNING id`, bot, e.owner.ID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	for idx, tool := range tools {
		e.exec(t, `INSERT INTO task_steps(task_id,idx,title,objective,tools,criteria,status,verified) VALUES($1,$2,'old title','private objective',$3,$4,'done',true)`, id, idx, []string{tool}, map[string]string{"type": "tool_succeeded", "tool": tool})
		e.exec(t, `INSERT INTO tool_calls(task_id,bot_id,step_idx,tool,args,risk,decision,status) VALUES($1,$2,$3,$4,$5,'read','allow','ok')`, id, bot, idx, tool, skills.Params{Cluster: "lab", Namespace: ns})
	}
	return id
}
func code(t *testing.T, err error, want int) {
	t.Helper()
	var h *httpx.Error
	if !errors.As(err, &h) || h.Status != want {
		t.Fatalf("expected HTTP %d, got %v", want, err)
	}
}
func (e *env) propose(t *testing.T, ids []string) skills.Ref {
	t.Helper()
	r, err := e.s.Propose(e.ctx, e.owner, e.bot, skills.Proposal{Name: "inspect", TaskIDs: ids})
	if err != nil {
		t.Fatal(err)
	}
	return r
}
func (e *env) review(u *bots.User, r skills.Ref, dec string) error {
	return e.s.Review(e.ctx, u, e.bot, r.ID, skills.Review{Version: r.Version, Digest: r.Digest, Decision: dec, Reason: "compared gateway evidence"})
}
func (e *env) send(u *bots.User, r skills.Ref, key, ns string) (skills.Receipt, error) {
	return e.s.Dispatch(e.ctx, u, e.bot, r.ID, skills.Dispatch{Version: r.Version, RequestKey: key, Params: skills.Params{Cluster: "lab", Namespace: ns}})
}

func TestSkillsEvidence(t *testing.T) {
	e := setup(t)
	bad := func(ids ...string) {
		_, err := e.s.Propose(e.ctx, e.owner, e.bot, skills.Proposal{Name: "inspect", TaskIDs: ids})
		code(t, err, 422)
	}
	a, b := e.ids[0], e.ids[1]
	bad(a, b)
	bad(a, b, b)
	bad(a, b, e.seed(t, e.bot, "order", events, pods))
	bad(a, b, e.seed(t, e.bot, "order", "sandbox.run"))
	bad(a, b, e.seed(t, e.bot, "order", pods))
	other := testdb.Bot(t, e.pool, testdb.BotSpec{Name: "other", Role: "k8s-troubleshooter", OwnerID: e.owner.ID, Charter: testdb.NewCharter("other", "alice", "k8s-troubleshooter", e.owner.Scopes, []string{pods})})
	bad(a, b, e.seed(t, other, "order", pods, events))
	for _, mutation := range []string{`UPDATE tasks SET status='needs_human' WHERE id=$1`, `UPDATE tasks SET source='skill' WHERE id=$1`, `UPDATE tasks SET bot_version=2 WHERE id=$1`, `UPDATE task_steps SET verified=false WHERE task_id=$1 AND idx=0`, `UPDATE tool_calls SET dry_run=true WHERE task_id=$1 AND step_idx=0`, `UPDATE tool_calls SET status='denied' WHERE task_id=$1 AND step_idx=0`, `UPDATE tool_calls SET args=args||'{"command":"extra"}' WHERE task_id=$1 AND step_idx=0`} {
		id := e.seed(t, e.bot, "order", pods, events)
		e.exec(t, mutation, id)
		bad(a, b, id)
	}
	r := e.propose(t, e.ids)
	cat, err := e.s.Catalog(e.ctx, e.member, e.bot)
	if err != nil || len(cat.Versions) != 1 || len(cat.Versions[0].Evaluation.Cases) != 3 || r.Digest != cat.Versions[0].Digest || !slices.Equal(cat.Versions[0].Workflow.Tools, []string{pods, events}) {
		t.Fatalf("catalog: %+v %v", cat, err)
	}
	_, err = e.s.Catalog(e.ctx, e.outsider, e.bot)
	code(t, err, 404)
	_, err = e.s.Propose(e.ctx, e.member, e.bot, skills.Proposal{Name: "another", TaskIDs: e.ids})
	code(t, err, 403)
}

func TestSkillsLifecycle(t *testing.T) {
	e := setup(t)
	r := e.propose(t, e.ids)
	_, err := e.send(e.owner, r, "initial-1", "order")
	code(t, err, 409)
	for _, d := range []string{"approve", "reject"} {
		code(t, e.review(e.owner, r, d), 403)
	}
	code(t, e.review(e.member, r, "approve"), 403)
	wrong := r
	wrong.Digest = "other"
	code(t, e.review(e.reviewer, wrong, "approve"), 409)
	if err = e.review(e.reviewer, r, "approve"); err != nil {
		t.Fatal(err)
	}
	code(t, e.review(e.reviewer, r, "reject"), 409)
	rejected := e.propose(t, e.ids)
	if err = e.review(e.reviewer, rejected, "reject"); err != nil {
		t.Fatal(err)
	}
	_, err = e.send(e.owner, rejected, "reject-01", "order")
	code(t, err, 409)
	newer := e.propose(t, []string{e.seed(t, e.bot, "order", events), e.seed(t, e.bot, "order", events), e.seed(t, e.bot, "test", events)})
	if err = e.review(e.reviewer, newer, "approve"); err != nil {
		t.Fatal(err)
	}
	_, err = e.send(e.owner, r, "obsolete-1", "order")
	code(t, err, 409)
	rb := func(u *bots.User, from, to int) error {
		return e.s.Rollback(e.ctx, u, e.bot, r.ID, skills.Rollback{From: from, To: to, Reason: "restore verified path"})
	}
	code(t, rb(e.member, 3, 1), 403)
	code(t, rb(e.owner, 3, 2), 409)
	if err = rb(e.owner, 3, 1); err != nil {
		t.Fatal(err)
	}
	code(t, rb(e.owner, 3, 0), 409)
	_, err = e.send(e.outsider, r, "foreign-01", "order")
	code(t, err, 404)
	_, err = e.send(e.member, r, "scope-001", "other")
	code(t, err, 403)
	_, err = e.send(e.member, r, "input-001", "../bad")
	code(t, err, 400)
	const n = 6
	rs := make([]skills.Receipt, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() { defer wg.Done(); rs[i], errs[i] = e.send(e.member, r, "request-123", "order") }()
	}
	wg.Wait()
	fresh := 0
	for i, res := range rs {
		if errs[i] != nil || res.TaskID == "" || res.TaskID != rs[0].TaskID {
			t.Fatalf("retry %d: %+v %v", i, res, errs[i])
		}
		if !res.Existing {
			fresh++
		}
	}
	if fresh != 1 {
		t.Fatal("duplicate task", fresh)
	}
	_, err = e.send(e.member, r, "request-123", "test")
	code(t, err, 409)
	e.exec(t, `INSERT INTO estops(scope,target,active,reason,actor)VALUES('global','*',true,'test','test')`)
	_, err = e.send(e.owner, r, "stopped-01", "order")
	code(t, err, 403)
	e.exec(t, `DELETE FROM estops`)
	e.exec(t, `UPDATE bots SET status='paused' WHERE id=$1`, e.bot)
	_, err = e.send(e.owner, r, "paused-01", "order")
	code(t, err, 409)
	e.exec(t, `UPDATE bots SET status='running',current_version=2 WHERE id=$1`, e.bot)
	_, err = e.send(e.owner, r, "drift-001", "order")
	code(t, err, 409)
	if err = rb(e.owner, 1, 0); err != nil {
		t.Fatal(err)
	}
	_, err = e.send(e.member, r, "off-0001", "order")
	code(t, err, 409)
	log, err := audit.Verify(e.ctx, e.pool)
	if err != nil || !log.OK {
		t.Fatal(log, err)
	}
}

// Production HTTP routes -> PostgreSQL queue -> unchanged harness -> real gateway.
// Only the credential broker / upstream Kubernetes service is replaced by a loopback fixture.
func TestSkillsHTTPWorkerGateway(t *testing.T) {
	e := setup(t)
	var mu sync.Mutex
	var paths []string
	finished := make(chan struct{}, 2)
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/leases":
			httpx.JSON(w, 200, map[string]any{"leaseId": "fixture", "expiresAt": time.Now().Add(time.Hour)})
		case "/v1/proxy":
			var in struct{ Method, Path string }
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Method != "GET" {
				t.Errorf("unexpected proxy request: %+v %v", in, err)
			}
			mu.Lock()
			paths = append(paths, in.Path)
			mu.Unlock()
			body := `{"items":[]}`
			if in.Path == "/api/v1/namespaces/test/pods" {
				body = `{"items":[{"metadata":{"name":"sample"},"status":{"phase":"Pending","reason":"OOMKilled","containerStatuses":[{"name":"app","ready":false,"restartCount":2,"state":{"waiting":{"reason":"OOMKilled"}}}]}}]}`
			}
			httpx.JSON(w, 200, map[string]any{"status": 200, "body": body})
		case "/v1/leases/revoke":
			httpx.JSON(w, 200, map[string]any{})
			finished <- struct{}{}
		default:
			t.Errorf("unexpected broker path: %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer broker.Close()
	g, err := gateway.New(e.pool, gateway.Config{Broker: httpx.NewClient(broker.URL, "", time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	gs := httptest.NewServer(g.Handler())
	defer gs.Close()
	gw := httpx.NewClient(gs.URL, "", time.Second)
	models := modelgw.New(e.pool, nil)
	core := api.New(e.pool, models, gw, nil, false)
	handler := core.Handler()
	base := "/api/bots/" + e.bot + "/skills"
	req := func(u *bots.User, path, method string, in, out any, want int) {
		t.Helper()
		b, _ := json.Marshal(in)
		r := httptest.NewRequest(method, path, bytes.NewReader(b))
		if u != nil {
			token, err := api.CreateToken(e.ctx, core, u.Username, "fixture", 1)
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Authorization", "Bearer "+token)
		}
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, r)
		if resp.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, resp.Code, resp.Body.String())
		}
		if out != nil {
			if err := json.Unmarshal(resp.Body.Bytes(), out); err != nil {
				t.Fatal(err)
			}
		}
	}
	req(nil, base, "GET", nil, nil, 401)
	req(e.outsider, base, "GET", nil, nil, 404)
	var ref skills.Ref
	req(e.owner, base, "POST", skills.Proposal{Name: "inspect", TaskIDs: e.ids}, &ref, 201)
	review := skills.Review{Version: 1, Digest: ref.Digest, Decision: "approve", Reason: "verified"}
	req(e.owner, base+"/"+ref.ID+"/review", "POST", review, nil, 403)
	req(e.reviewer, base+"/"+ref.ID+"/review", "POST", review, nil, 200)
	var receipt skills.Receipt
	send := skills.Dispatch{Version: 1, RequestKey: "worker-001", Params: skills.Params{Cluster: "lab", Namespace: "test"}}
	req(e.member, base+"/"+ref.ID+"/dispatch", "POST", send, &receipt, 201)
	req(e.member, base+"/"+ref.ID+"/dispatch", "POST", send, nil, 200)
	var before int
	if err = e.pool.QueryRow(e.ctx, `SELECT count(*) FROM tool_calls WHERE task_id=$1`, receipt.TaskID).Scan(&before); err != nil || before != 0 {
		t.Fatal("dispatch must not invoke tools", before, err)
	}
	runOne := func() {
		t.Helper()
		ctx, cancel := context.WithCancel(e.ctx)
		done := make(chan struct{})
		go func() { defer close(done); harness.New(e.pool, models, gw).Run(ctx) }()
		defer func() { cancel(); <-done }()
		select {
		case <-finished:
		case <-time.After(15 * time.Second):
			t.Fatal("worker did not finish")
		}
	}
	runOne()
	mu.Lock()
	got := slices.Clone(paths)
	mu.Unlock()
	if !slices.Equal(got, []string{"/api/v1/namespaces/test/pods", "/api/v1/namespaces/test/events"}) {
		t.Fatalf("broker reads: %v", got)
	}
	var verified, callCount, planning int
	var status string
	if err = e.pool.QueryRow(e.ctx, `SELECT status,(SELECT count(*) FROM task_steps WHERE task_id=t.id AND verified AND status='done'),(SELECT count(*) FROM tool_calls WHERE task_id=t.id AND status='ok' AND decision='allow'),(SELECT count(*) FROM usage_ledger WHERE task_id=t.id AND purpose IN ('plan','step')) FROM tasks t WHERE id=$1`, receipt.TaskID).Scan(&status, &verified, &callCount, &planning); err != nil || status != "completed" || verified != 2 || callCount != 2 || planning != 0 {
		t.Fatalf("worker status=%s verified=%d calls=%d modelPlanOrStep=%d err=%v", status, verified, callCount, planning, err)
	}
	// The approval is not a policy exemption: revoke requester scope AFTER enqueue.
	send.RequestKey = "worker-002"
	req(e.member, base+"/"+ref.ID+"/dispatch", "POST", send, &receipt, 201)
	e.exec(t, `UPDATE users SET scopes='{}' WHERE id=$1`, e.member.ID)
	runOne()
	if err = e.pool.QueryRow(e.ctx, `SELECT status,(SELECT count(*) FROM tool_calls WHERE task_id=t.id AND status='denied') FROM tasks t WHERE id=$1`, receipt.TaskID).Scan(&status, &callCount); err != nil || status != "needs_human" || callCount != 1 {
		t.Fatalf("live denial: %s %d %v", status, callCount, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(paths) != 2 {
		t.Fatalf("denied call reached broker: %v", paths)
	}
}
