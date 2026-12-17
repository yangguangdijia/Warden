package skills_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yangguangdijia/warden/core/api"
	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/modelgw"
	"github.com/yangguangdijia/warden/core/skills"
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
	newer := e.propose(t, []string{e.seed(t, e.bot, "order", events), e.seed(t, e.bot, "order", events), e.seed(t, e.bot, "test", events)})
	if err = e.review(e.reviewer, newer, "approve"); err != nil {
		t.Fatal(err)
	}
	rb := func(u *bots.User, from, to int) error {
		return e.s.Rollback(e.ctx, u, e.bot, r.ID, skills.Rollback{From: from, To: to, Reason: "restore verified path"})
	}
	code(t, rb(e.member, 3, 1), 403)
	code(t, rb(e.owner, 3, 2), 409)
	if err = rb(e.owner, 3, 1); err != nil {
		t.Fatal(err)
	}
	code(t, rb(e.owner, 3, 0), 409)
	for _, u := range []*bots.User{e.owner, e.member, e.outsider} {
		receipt, err := e.send(u, r, "request-123", "order")
		var he *httpx.Error
		if receipt.TaskID != "" || !errors.As(err, &he) || he.Status != 409 || he.Code != "direct_dispatch_blocked" {
			t.Fatalf("dispatch: %+v %v", receipt, err)
		}
	}
	var count int
	if err := e.pool.QueryRow(e.ctx, `SELECT count(*) FROM tasks WHERE source='skill'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("skill tasks: %d %v", count, err)
	}
	if err = rb(e.owner, 1, 0); err != nil {
		t.Fatal(err)
	}
	log, err := audit.Verify(e.ctx, e.pool)
	if err != nil || !log.OK {
		t.Fatal(log, err)
	}
}

func TestSkillsHTTPDispatchBlocked(t *testing.T) {
	e := setup(t)
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Errorf("unexpected gateway call: %s", r.URL.Path) }))
	defer gw.Close()
	core := api.New(e.pool, modelgw.New(e.pool, nil), httpx.NewClient(gw.URL, "", time.Second), nil, false)
	r := e.propose(t, e.ids)
	if err := e.review(e.reviewer, r, "approve"); err != nil {
		t.Fatal(err)
	}
	token, err := api.CreateToken(e.ctx, core, e.member.Username, "fixture", 1)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(skills.Dispatch{Version: r.Version, RequestKey: "worker-001", Params: skills.Params{Cluster: "lab", Namespace: "test"}})
	req := httptest.NewRequest("POST", "/api/bots/"+e.bot+"/skills/"+r.ID+"/dispatch", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	core.Handler().ServeHTTP(rec, req)
	var result struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil || rec.Code != 409 || result.Error.Code != "direct_dispatch_blocked" {
		t.Fatalf("dispatch: %d %s %v", rec.Code, rec.Body.String(), err)
	}
	var count int
	if err := e.pool.QueryRow(e.ctx, `SELECT count(*) FROM tasks WHERE source='skill'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("skill tasks: %d %v", count, err)
	}
}
