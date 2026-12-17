package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/ids"
	"github.com/yangguangdijia/warden/internal/testdb"
)

type liveFixture struct {
	pool     *pgxpool.Pool
	srv      *Server
	web      *httptest.Server
	task     string
	grant    *grants.ExecutionGrant
	sessions map[string]string // username -> session token
	gwCalls  []string
	gwMu     sync.Mutex
	gwReply  map[string]any
}

// newLiveFixture: Bot "live-bot" (team sre, owner bob) with a needs_human task requested by
// alice; step 0 is read-only and failed, step 1 mutates (k8s.scale) and is pending.
func newLiveFixture(t *testing.T) *liveFixture {
	t.Helper()
	f := &liveFixture{pool: testdb.Open(t), sessions: map[string]string{}}
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.gwMu.Lock()
		f.gwCalls = append(f.gwCalls, r.Method+" "+r.URL.Path)
		reply := f.gwReply
		f.gwMu.Unlock()
		if reply == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if code, ok := reply["status"].(int); ok {
			httpx.JSON(w, code, map[string]any{"error": map[string]any{"code": "call_not_running", "message": "gone"}})
			return
		}
		httpx.JSON(w, http.StatusOK, reply)
	}))
	t.Cleanup(gw.Close)
	scope := charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"default"}}
	ctx := httpx.WithTraceID(context.Background(), "live-trace")
	users := map[string]string{}
	for _, spec := range []struct {
		name, team string
		roles      []string
	}{{"alice", "sre", nil}, {"bob", "sre", nil}, {"carol", "sre", nil}, {"lena", "sre", []string{"lead"}}, {"otto", "web", []string{"lead"}}, {"eve", "web", nil}, {"root", "", []string{"admin"}}, {"audrey", "", []string{"auditor"}}} {
		users[spec.name] = testdb.User(t, f.pool, spec.name, spec.team, spec.roles, scope)
		token := ids.Secret(32)
		if _, err := f.pool.Exec(ctx, `INSERT INTO user_sessions(token_hash,user_id,expires_at) VALUES ($1,$2,now()+interval '1 hour')`, ids.SHA256(token), users[spec.name]); err != nil {
			t.Fatal(err)
		}
		f.sessions[spec.name] = token
	}
	bot := testdb.Bot(t, f.pool, testdb.BotSpec{Name: "live-bot", Role: "k8s-troubleshooter", OwnerID: users["bob"], Team: "sre", Trust: 2,
		Charter: testdb.NewCharter("live-bot", "bob", "k8s-troubleshooter", scope, []string{"k8s.read.*", "k8s.scale"})})
	if err := pgx.BeginFunc(ctx, f.pool, func(tx pgx.Tx) error {
		f.grant = testdb.Grant(t, tx, bot, users["alice"], []string{"k8s.read.pods", "k8s.scale"}, scope)
		id, err := tasks.Insert(ctx, tx, tasks.Spec{BotID: bot, RequestedBy: users["alice"], Source: "chat", Input: "排查 default 并扩容", GrantID: f.grant.ID})
		if err != nil {
			return err
		}
		f.task = id
		testdb.BindGrant(t, tx, f.grant, id)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.exec(t, `INSERT INTO task_steps(task_id,idx,title,objective,tools,criteria,status,attempts,transcript) VALUES
		($1,0,'读取 Pod','查看异常 Pod','{k8s.read.pods}','{}','failed',3,'[{"kind":"queued","tool":"k8s.read.pods"},{"kind":"model","text":"m","input":"token=abcdef123456"}]'),
		($1,1,'扩容','扩容到 3','{k8s.scale}','{}','pending',0,'[]')`, f.task)
	f.exec(t, `UPDATE tasks SET status='needs_human', error='步骤「读取 Pod」未通过判据', finished_at=now() WHERE id=$1`, f.task)
	f.exec(t, `INSERT INTO task_events(task_id,kind,data) VALUES ($1,'status','{"status":"needs_human"}')`, f.task)
	f.srv = New(f.pool, nil, httpx.NewClient(gw.URL, "token", 2*time.Second), nil, false)
	f.srv.livePoll, f.srv.liveHeartbeat = 100*time.Millisecond, 150*time.Millisecond
	f.web = httptest.NewServer(f.srv.Handler())
	t.Cleanup(f.web.Close)
	return f
}

func (f *liveFixture) setReply(v map[string]any) {
	f.gwMu.Lock()
	defer f.gwMu.Unlock()
	f.gwReply = v
}

func (f *liveFixture) lastGatewayCall() string {
	f.gwMu.Lock()
	defer f.gwMu.Unlock()
	if len(f.gwCalls) == 0 {
		return ""
	}
	return f.gwCalls[len(f.gwCalls)-1]
}

func (f *liveFixture) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := f.pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func (f *liveFixture) request(t *testing.T, method, path, user, body string, header map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, f.web.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", f.web.URL)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	if user != "" {
		req.AddCookie(&http.Cookie{Name: cookieName, Value: f.sessions[user]})
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func (f *liveFixture) intervene(t *testing.T, user, body string) (int, map[string]any) {
	t.Helper()
	resp := f.request(t, "POST", "/api/tasks/"+f.task+"/intervene", user, body, nil)
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func errCode(out map[string]any) string {
	e, _ := out["error"].(map[string]any)
	c, _ := e["code"].(string)
	return c
}

type sseFrame struct {
	ID, Event, Data string
}

// readFrames parses an SSE body into frames on a channel until the body ends.
func readFrames(body io.Reader) <-chan sseFrame {
	ch := make(chan sseFrame, 64)
	go func() {
		defer close(ch)
		sc := bufio.NewScanner(body)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		var fr sseFrame
		for sc.Scan() {
			line := sc.Text()
			switch {
			case line == "":
				if fr.Event != "" || fr.Data != "" {
					ch <- fr
				}
				fr = sseFrame{}
			case strings.HasPrefix(line, "id: "):
				fr.ID = strings.TrimPrefix(line, "id: ")
			case strings.HasPrefix(line, "event: "):
				fr.Event = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				fr.Data = strings.TrimPrefix(line, "data: ")
			}
		}
	}()
	return ch
}

func waitFrame(t *testing.T, ch <-chan sseFrame, want func(sseFrame) bool) sseFrame {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case fr, ok := <-ch:
			if !ok {
				t.Fatal("stream ended before the expected frame")
			}
			if want(fr) {
				return fr
			}
		case <-timeout:
			t.Fatal("timed out waiting for frame")
		}
	}
}

func TestTaskStreamAuthResumeAndHeartbeat(t *testing.T) {
	f := newLiveFixture(t)
	path := "/api/tasks/" + f.task + "/stream"
	if resp := f.request(t, "GET", path, "", "", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous stream: %d", resp.StatusCode)
	}
	if resp := f.request(t, "GET", path, "eve", "", nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("stranger stream must not reveal the task: %d", resp.StatusCode)
	}
	resp := f.request(t, "GET", path, "alice", "", nil)
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("stream: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	frames := readFrames(resp.Body)
	state := waitFrame(t, frames, func(fr sseFrame) bool { return fr.Event == "state" })
	var st map[string]any
	if err := json.Unmarshal([]byte(state.Data), &st); err != nil {
		t.Fatal(err)
	}
	waiting, _ := st["waiting"].(map[string]any)
	step, _ := st["step"].(map[string]any)
	if waiting["kind"] != "human" || step["number"] != float64(1) {
		t.Fatalf("live state: %s", state.Data)
	}
	// A new event is pushed with its seq as the SSE id.
	f.exec(t, `INSERT INTO task_events(task_id,kind,data) VALUES ($1,'probe','{"n":1}')`, f.task)
	probe := waitFrame(t, frames, func(fr sseFrame) bool { return fr.Event == "task" && strings.Contains(fr.Data, `"probe"`) })
	resp.Body.Close()
	probeID, err := strconv.ParseInt(probe.ID, 10, 64)
	if err != nil || probeID <= 0 {
		t.Fatalf("event id %q", probe.ID)
	}
	f.exec(t, `INSERT INTO task_events(task_id,kind,data) VALUES ($1,'probe2','{"n":2}')`, f.task)
	// Reconnect with Last-Event-ID: only events after it are replayed.
	resp = f.request(t, "GET", path, "alice", "", map[string]string{"Last-Event-ID": probe.ID})
	frames = readFrames(resp.Body)
	first := waitFrame(t, frames, func(fr sseFrame) bool { return fr.Event == "task" })
	if id, _ := strconv.ParseInt(first.ID, 10, 64); id <= probeID || !strings.Contains(first.Data, `"probe2"`) {
		t.Fatalf("resume replayed %s %s after %d", first.ID, first.Data, probeID)
	}
	// Revoking the session ends the stream at the next heartbeat.
	f.exec(t, `DELETE FROM user_sessions WHERE token_hash=$1`, ids.SHA256(f.sessions["alice"]))
	waitFrame(t, frames, func(fr sseFrame) bool { return fr.Event == "denied" })
	resp.Body.Close()
	// A team member who can see the Bot may stream; a terminal task ends the stream.
	resp = f.request(t, "GET", path, "carol", "", nil)
	frames = readFrames(resp.Body)
	waitFrame(t, frames, func(fr sseFrame) bool { return fr.Event == "state" })
	f.exec(t, `UPDATE tasks SET status='completed' WHERE id=$1`, f.task)
	f.exec(t, `INSERT INTO task_events(task_id,kind,data) VALUES ($1,'status','{"status":"completed"}')`, f.task)
	waitFrame(t, frames, func(fr sseFrame) bool { return fr.Event == "end" })
	resp.Body.Close()
}

func TestInterventionPermissions(t *testing.T) {
	f := newLiveFixture(t)
	skip := `{"action":"skip_step","step":0}`
	if code, out := f.intervene(t, "eve", skip); code != http.StatusNotFound {
		t.Fatalf("stranger: %d %v", code, out)
	}
	if code, out := f.intervene(t, "otto", skip); code != http.StatusNotFound {
		t.Fatalf("lead of another team: %d %v", code, out)
	}
	if code, out := f.intervene(t, "audrey", skip); code != http.StatusNotFound {
		t.Fatalf("auditor must not intervene: %d %v", code, out)
	}
	if code, out := f.intervene(t, "carol", skip); code != http.StatusForbidden {
		t.Fatalf("plain team member: %d %v", code, out)
	}
	if code, out := f.intervene(t, "lena", `{"action":"bogus"}`); code != http.StatusBadRequest {
		t.Fatalf("bad action: %d %v", code, out)
	}
	resp := f.request(t, "GET", "/api/tasks/"+f.task, "carol", "", nil)
	var detail map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&detail)
	resp.Body.Close()
	if list, _ := detail["interventions"].([]any); len(list) != 0 {
		t.Fatalf("plain member offered interventions: %v", list)
	}
	if tr, _ := detail["trace"].(map[string]any); tr["available"] != false || tr["traceId"] != nil {
		t.Fatalf("trace offered to member: %v", tr)
	}
	resp = f.request(t, "GET", "/api/tasks/"+f.task, "lena", "", nil)
	detail = map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&detail)
	resp.Body.Close()
	if list, _ := detail["interventions"].([]any); len(list) != 3 {
		t.Fatalf("lead interventions: %v", detail["interventions"])
	}
	steps, _ := detail["steps"].([]any)
	if b, _ := json.Marshal(steps); strings.Contains(string(b), "abcdef123456") {
		t.Fatalf("transcript secret not masked: %s", b)
	}
	// The team lead may intervene on the team's Bot.
	if code, out := f.intervene(t, "lena", skip); code != http.StatusOK || out["resumed"] != true {
		t.Fatalf("lead skip: %d %v", code, out)
	}
	var status, stepStatus string
	if err := f.pool.QueryRow(context.Background(), `SELECT t.status, s.status FROM tasks t JOIN task_steps s ON s.task_id=t.id AND s.idx=0 WHERE t.id=$1`, f.task).Scan(&status, &stepStatus); err != nil {
		t.Fatal(err)
	}
	if status != "running" || stepStatus != "skipped" {
		t.Fatalf("after skip: task %s step %s", status, stepStatus)
	}
	var audits int
	_ = f.pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_log WHERE action='task.step_skip' AND target=$1 AND actor='user:lena'`, "task:"+f.task).Scan(&audits)
	if audits != 1 {
		t.Fatalf("skip audit: %d", audits)
	}
	// Admin sees the trace entry.
	resp = f.request(t, "GET", "/api/tasks/"+f.task, "audrey", "", nil)
	resp.Body.Close()
	resp = f.request(t, "GET", "/api/tasks/"+f.task, "root", "", nil)
	detail = map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&detail)
	resp.Body.Close()
	if tr, _ := detail["trace"].(map[string]any); tr["available"] != true || tr["traceId"] != "live-trace" {
		t.Fatalf("admin trace: %v", detail["trace"])
	}
}

func TestSupplementInjectsGuidance(t *testing.T) {
	f := newLiveFixture(t)
	ctx := context.Background()
	if code, out := f.intervene(t, "alice", `{"action":"supplement","text":"   "}`); code != http.StatusBadRequest {
		t.Fatalf("empty text: %d %v", code, out)
	}
	body, _ := json.Marshal(map[string]any{"action": "supplement", "text": "目标命名空间是 default；password=hunter2secret 不要用"})
	if code, out := f.intervene(t, "alice", string(body)); code != http.StatusOK {
		t.Fatalf("supplement: %d %v", code, out)
	}
	var status string
	var finished *time.Time
	var notes []byte
	if err := f.pool.QueryRow(ctx, `SELECT status, finished_at, notes FROM tasks WHERE id=$1`, f.task).Scan(&status, &finished, &notes); err != nil {
		t.Fatal(err)
	}
	if status != "running" || finished != nil {
		t.Fatalf("task not continued: %s %v", status, finished)
	}
	var n struct {
		Guidance []struct{ Text, By string } `json:"guidance"`
	}
	_ = json.Unmarshal(notes, &n)
	if len(n.Guidance) != 1 || n.Guidance[0].By != "alice" || !strings.Contains(n.Guidance[0].Text, "default") || strings.Contains(n.Guidance[0].Text, "hunter2secret") {
		t.Fatalf("guidance: %s", notes)
	}
	var stepStatus string
	var attempts int
	var transcript []byte
	if err := f.pool.QueryRow(ctx, `SELECT status, attempts, transcript FROM task_steps WHERE task_id=$1 AND idx=0`, f.task).Scan(&stepStatus, &attempts, &transcript); err != nil {
		t.Fatal(err)
	}
	if stepStatus != "pending" || attempts != 0 || !strings.Contains(string(transcript), `"kind": "human"`) || strings.Contains(string(transcript), `"queued"`) {
		t.Fatalf("step not re-armed: %s %d %s", stepStatus, attempts, transcript)
	}
	var audits, events int
	_ = f.pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action='task.supplement' AND target=$1`, "task:"+f.task).Scan(&audits)
	_ = f.pool.QueryRow(ctx, `SELECT count(*) FROM task_events WHERE task_id=$1 AND kind='intervention' AND data->>'action'='supplement'`, f.task).Scan(&events)
	if audits != 1 || events != 1 {
		t.Fatalf("audit %d events %d", audits, events)
	}
	// Running now: a second supplement is refused.
	if code, out := f.intervene(t, "alice", string(body)); code != http.StatusConflict {
		t.Fatalf("supplement on running task: %d %v", code, out)
	}
	// A closed grant blocks continuing.
	f.exec(t, `UPDATE tasks SET status='needs_human' WHERE id=$1`, f.task)
	f.exec(t, `UPDATE execution_grants SET status='consumed', consumed_at=now() WHERE id=$1`, f.grant.ID)
	if code, out := f.intervene(t, "bob", string(body)); code != http.StatusConflict || errCode(out) != "grant_closed" {
		t.Fatalf("closed grant: %d %v", code, out)
	}
}

func TestMutatingStepCannotBeSkippedAndRetryBudget(t *testing.T) {
	f := newLiveFixture(t)
	if code, out := f.intervene(t, "root", `{"action":"skip_step","step":1}`); code != http.StatusConflict || errCode(out) != "mutating_step_not_skippable" {
		t.Fatalf("mutating skip: %d %v", code, out)
	}
	// Step 1 (k8s.scale) failed after its first attempt failed: one retry is within budget.
	f.exec(t, `UPDATE task_steps SET status='done' WHERE task_id=$1 AND idx=0`, f.task)
	f.exec(t, `UPDATE task_steps SET status='failed', attempts=3 WHERE task_id=$1 AND idx=1`, f.task)
	use := func(attempt int, result string) {
		f.exec(t, `INSERT INTO execution_grant_uses(grant_id,invocation_id,task_id,tool,step_kind,attempt,result) VALUES ($1,$2,$3,'k8s.scale','mutate',$4,$5)`, f.grant.ID, ids.UUID(), f.task, attempt, result)
	}
	use(1, "unknown")
	if code, out := f.intervene(t, "alice", `{"action":"retry_step","step":1}`); code != http.StatusConflict || errCode(out) != "grant_step_outcome_unknown" {
		t.Fatalf("unknown outcome retry: %d %v", code, out)
	}
	if code, out := f.intervene(t, "alice", `{"action":"retry_step","step":0}`); code != http.StatusConflict || errCode(out) != "step_not_failed" {
		t.Fatalf("retry of a done step: %d %v", code, out)
	}
	// Fresh task state: attempts 1..(1+max) all failed exhausts the budget.
	g := newLiveFixture(t)
	g.exec(t, `UPDATE task_steps SET status='done' WHERE task_id=$1 AND idx=0`, g.task)
	g.exec(t, `UPDATE task_steps SET status='failed', attempts=3 WHERE task_id=$1 AND idx=1`, g.task)
	g.exec(t, `INSERT INTO execution_grant_uses(grant_id,invocation_id,task_id,tool,step_kind,attempt,result) VALUES ($1,$2,$3,'k8s.scale','mutate',1,'failed')`, g.grant.ID, ids.UUID(), g.task)
	if code, out := g.intervene(t, "bob", `{"action":"retry_step","step":1}`); code != http.StatusOK {
		t.Fatalf("retry within budget: %d %v", code, out)
	}
	var status, stepStatus string
	if err := g.pool.QueryRow(context.Background(), `SELECT t.status, s.status FROM tasks t JOIN task_steps s ON s.task_id=t.id AND s.idx=1 WHERE t.id=$1`, g.task).Scan(&status, &stepStatus); err != nil {
		t.Fatal(err)
	}
	if status != "running" || stepStatus != "pending" {
		t.Fatalf("after retry: %s %s", status, stepStatus)
	}
	g.exec(t, `UPDATE tasks SET status='needs_human' WHERE id=$1`, g.task)
	g.exec(t, `UPDATE task_steps SET status='failed' WHERE task_id=$1 AND idx=1`, g.task)
	for a := 2; a <= 1+g.grant.MaxStepRetries; a++ {
		g.exec(t, `INSERT INTO execution_grant_uses(grant_id,invocation_id,task_id,tool,step_kind,attempt,result) VALUES ($1,$2,$3,'k8s.scale','mutate',$4,'failed')`, g.grant.ID, ids.UUID(), g.task, a)
	}
	if code, out := g.intervene(t, "bob", `{"action":"retry_step","step":1}`); code != http.StatusConflict || errCode(out) != "grant_step_retries_exhausted" {
		t.Fatalf("exhausted retry: %d %v", code, out)
	}
}

func TestCancelInflightCall(t *testing.T) {
	f := newLiveFixture(t)
	call := ids.UUID()
	body := `{"action":"cancel_call","toolCall":"` + call + `"}`
	if code, out := f.intervene(t, "alice", body); code != http.StatusConflict {
		t.Fatalf("cancel on needs_human task: %d %v", code, out)
	}
	f.exec(t, `UPDATE tasks SET status='running', finished_at=NULL WHERE id=$1`, f.task)
	if code, out := f.intervene(t, "alice", body); code != http.StatusNotFound {
		t.Fatalf("unknown call: %d %v", code, out)
	}
	f.exec(t, `INSERT INTO task_events(task_id,kind,step_idx,data) VALUES ($1,'tool.start',0,$2)`, f.task, map[string]any{"tool": "k8s.read.pods", "toolCall": call, "risk": "read", "cancelable": true})
	st, err := f.srv.liveState(context.Background(), f.task)
	if err != nil {
		t.Fatal(err)
	}
	if w, _ := st["waiting"].(map[string]any); w["kind"] != "tool" {
		t.Fatalf("open call not reported as waiting on a tool: %v", st)
	}
	f.setReply(map[string]any{"cancelled": true, "tool": "k8s.read.pods", "risk": "read"})
	if code, out := f.intervene(t, "alice", body); code != http.StatusOK || out["cancelled"] != true {
		t.Fatalf("cancel read call: %d %v", code, out)
	}
	if got := f.lastGatewayCall(); got != "POST /v1/tasks/"+f.task+"/calls/"+call+"/cancel" {
		t.Fatalf("gateway call: %s", got)
	}
	// A mutating call already sent is not cancelled but flagged for verification.
	f.setReply(map[string]any{"cancelled": false, "mutating": true, "tool": "k8s.scale", "risk": "change"})
	if code, out := f.intervene(t, "bob", body); code != http.StatusOK || out["cancelled"] != false || out["needsReview"] != true {
		t.Fatalf("mutating cancel: %d %v", code, out)
	}
	var cancels, reviews, audits int
	ctx := context.Background()
	_ = f.pool.QueryRow(ctx, `SELECT count(*) FROM task_events WHERE task_id=$1 AND kind='tool.cancel'`, f.task).Scan(&cancels)
	_ = f.pool.QueryRow(ctx, `SELECT count(*) FROM task_events WHERE task_id=$1 AND kind='tool.review'`, f.task).Scan(&reviews)
	_ = f.pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE target=$1 AND action IN ('task.call_cancel','task.call_review_required')`, "task:"+f.task).Scan(&audits)
	if cancels != 1 || reviews != 1 || audits != 2 {
		t.Fatalf("cancel %d review %d audit %d", cancels, reviews, audits)
	}
	f.setReply(map[string]any{"status": http.StatusNotFound})
	if code, out := f.intervene(t, "alice", body); code != http.StatusNotFound {
		t.Fatalf("finished call: %d %v", code, out)
	}
}

func TestNeedsHumanCanBeStopped(t *testing.T) {
	if !bytes.Equal([]byte(strings.Join(taskActions("needs_human", ""), ",")), []byte("stop")) {
		t.Fatalf("needs_human actions: %v", taskActions("needs_human", ""))
	}
}

// The Bot team's lead may pause, resume and stop the team's tasks through the existing control
// endpoint, the same people who may intervene; plain members and other teams' leads may not.
func TestTeamLeadCanControlTask(t *testing.T) {
	f := newLiveFixture(t)
	f.exec(t, `UPDATE tasks SET status='running', control='', error='', finished_at=NULL WHERE id=$1`, f.task)
	control := func(user, action string) (int, map[string]any) {
		t.Helper()
		resp := f.request(t, "POST", "/api/tasks/"+f.task+"/control", user, `{"action":"`+action+`"}`, nil)
		defer resp.Body.Close()
		out := map[string]any{}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	detail := func(user string) map[string]any {
		t.Helper()
		resp := f.request(t, "GET", "/api/tasks/"+f.task, user, "", nil)
		defer resp.Body.Close()
		out := map[string]any{}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out
	}
	state := func() (string, string) {
		t.Helper()
		var status, ctl string
		if err := f.pool.QueryRow(context.Background(), `SELECT status, control FROM tasks WHERE id=$1`, f.task).Scan(&status, &ctl); err != nil {
			t.Fatal(err)
		}
		return status, ctl
	}
	// 看不到任务的用户得到 404（与介入接口一致）；同团队普通成员看得到但无权控制，得到 403。
	for _, user := range []string{"otto", "eve", "audrey"} {
		if code, out := control(user, "pause"); code != http.StatusNotFound {
			t.Fatalf("%s pause: %d %v", user, code, out)
		}
	}
	if code, out := control("carol", "pause"); code != http.StatusForbidden || errCode(out) != "forbidden" {
		t.Fatalf("carol pause: %d %v", code, out)
	}
	if d := detail("carol"); d["task"].(map[string]any)["can_control"] != false || len(d["actions"].([]any)) != 0 {
		t.Fatalf("plain member offered control: %v %v", d["task"].(map[string]any)["can_control"], d["actions"])
	}
	if d := detail("lena"); d["task"].(map[string]any)["can_control"] != true || len(d["actions"].([]any)) != 2 {
		t.Fatalf("lead control actions: %v", d["actions"])
	}
	if code, out := control("lena", "pause"); code != http.StatusOK {
		t.Fatalf("lead pause: %d %v", code, out)
	}
	if _, ctl := state(); ctl != "pause" || f.lastGatewayCall() != "POST /v1/tasks/"+f.task+"/freeze" {
		t.Fatalf("after pause: control=%s gateway=%s", ctl, f.lastGatewayCall())
	}
	f.exec(t, `UPDATE tasks SET status='paused' WHERE id=$1`, f.task)
	if code, out := control("lena", "resume"); code != http.StatusOK {
		t.Fatalf("lead resume: %d %v", code, out)
	}
	if status, ctl := state(); status != "running" || ctl != "" {
		t.Fatalf("after resume: %s %s", status, ctl)
	}
	f.exec(t, `UPDATE tasks SET status='needs_human' WHERE id=$1`, f.task)
	if code, out := control("lena", "stop"); code != http.StatusOK {
		t.Fatalf("lead stop: %d %v", code, out)
	}
	if status, _ := state(); status != "stopped" {
		t.Fatalf("after stop: %s", status)
	}
	var audits int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_log WHERE actor='user:lena' AND target=$1 AND action IN ('task.pause','task.resume','task.stop')`, "task:"+f.task).Scan(&audits); err != nil || audits != 3 {
		t.Fatalf("control audits: %d %v", audits, err)
	}
}
