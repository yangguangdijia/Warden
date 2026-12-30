// Package harness runs Bot tasks: small-step planning, per-step tool scoping, verifier-based
// step criteria, structured retries, model escalation, task notes and confidence gating.
package harness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/inbox"
	"github.com/yangguangdijia/warden/core/modelgw"
	"github.com/yangguangdijia/warden/core/plans/execplan"
	"github.com/yangguangdijia/warden/core/policy"
	"github.com/yangguangdijia/warden/core/roles"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/gateway"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/ids"
)

const maxAttempts = 3

// Harness is the task worker.
type Harness struct {
	pool    *pgxpool.Pool
	models  *modelgw.Gateway
	gw      *httpx.Client
	gate    *grants.Gate
	grants  grants.Authorizer
	worker  string
	catalog map[string]gateway.ToolInfo
}

// New creates a worker with a fail-closed execution gate by default.
func New(pool *pgxpool.Pool, models *modelgw.Gateway, gw *httpx.Client) *Harness {
	gate := grants.FailClosedGate()
	var auth grants.Authorizer
	if pool != nil {
		auth = &grants.PGStore{Pool: pool, Gate: gate}
	}
	return &Harness{pool: pool, models: models, gw: gw, gate: gate, grants: auth, worker: "core-" + ids.UUID()[:8]}
}

// WithGate configures the execution gate (and updates the default PG authorizer if present).
func (h *Harness) WithGate(gate *grants.Gate) *Harness {
	if gate == nil {
		gate = grants.FailClosedGate()
	}
	h.gate = gate
	if pg, ok := h.grants.(*grants.PGStore); ok {
		pg.Gate = gate
	} else if h.grants == nil && h.pool != nil {
		h.grants = &grants.PGStore{Pool: h.pool, Gate: gate}
	}
	return h
}

// WithAuthorizer configures a custom ExecutionGrant authorizer (e.g., for isolated tests).
func (h *Harness) WithAuthorizer(auth grants.Authorizer) *Harness {
	h.grants = auth
	return h
}

// Step is a persisted plan step.
type Step struct {
	Idx       int            `json:"idx"`
	Title     string         `json:"title"`
	Objective string         `json:"objective"`
	Tools     []string       `json:"tools"`
	Criteria  roles.Criteria `json:"criteria"`
	Hints     []roles.Hint   `json:"hints,omitempty"`
	Status    string         `json:"status"`
	Attempts  int            `json:"attempts"`
	Entries   []Entry        `json:"transcript"`
	Verified  bool           `json:"verified"`
}

// Entry is one transcript item of a step.
type Entry struct {
	Kind      string         `json:"kind"` // call | feedback | model | pending | human
	Tool      string         `json:"tool,omitempty"`
	Args      map[string]any `json:"args,omitempty"`
	Status    string         `json:"status,omitempty"`
	BusyCount int            `json:"busyCount,omitempty"`
	ToolCall  string         `json:"toolCall,omitempty"`
	Approval  string         `json:"approvalId,omitempty"`
	Text      string         `json:"text,omitempty"`
	Input     string         `json:"input,omitempty"`  // model entries: redacted input summary
	Output    string         `json:"output,omitempty"` // model entries: redacted output summary
	By        string         `json:"by,omitempty"`     // human entries: who intervened
	Result    any            `json:"-"`
}

type task struct {
	ID, BotID, BotName, Team, Input, Status, Control, ConvID, Requester, Role string
	BotVersion                                                                int
	Trust                                                                     int
	Charter                                                                   *charter.Charter
	Prompt                                                                    string
	RoleSpec                                                                  *roles.Role
	Notes                                                                     Notes
	RequestedBy, MissionID, GrantID                                           string
	Depth, LastStep                                                           int
	Context                                                                   []tasks.Ref
	IntentInput                                                               *string
	Offline                                                                   bool
	HasPlan                                                                   bool
	// Allowlist is the ExecutionGrant step allowlist (nil = no grant restriction loaded);
	// ExecPlan is the reviewed execution plan the grant is bound to (nil for legacy grants).
	Allowlist []string
	ExecPlan  *execplan.Plan
	riskOf    func(string) string
}

// Event appends to the task timeline.
func Event(ctx context.Context, pool *pgxpool.Pool, taskID, kind string, step *int, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	if trace := httpx.TraceIDFromContext(ctx); trace != "" {
		copyData := make(map[string]any, len(data)+1)
		for k, v := range data {
			copyData[k] = v
		}
		if _, exists := copyData["trace_id"]; !exists {
			copyData["trace_id"] = trace
		}
		data = copyData
	}
	if _, err := pool.Exec(ctx, `INSERT INTO task_events(task_id, kind, step_idx, data) VALUES ($1,$2,$3,$4)`, taskID, kind, step, data); err != nil {
		slog.Error("task event", "err", err)
	}
}

// Run polls for work until ctx is done.
func (h *Harness) Run(ctx context.Context) {
	for {
		id, err := h.claim(ctx)
		if err != nil && ctx.Err() == nil {
			slog.Error("claim task", "err", err)
		}
		if id == "" {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
			continue
		}
		h.process(ctx, id)
	}
}

func (h *Harness) claim(ctx context.Context) (string, error) {
	if !h.gate.Enabled() || h.pool == nil {
		return "", nil
	}
	var id string
	err := h.pool.QueryRow(ctx, `UPDATE tasks SET lease_owner=$1, lease_until=now() + interval '10 minutes',
		status = CASE WHEN status='queued' THEN 'planning' ELSE status END, started_at=coalesce(started_at, now()), updated_at=now()
		WHERE id = (
			SELECT t.id FROM tasks t
			JOIN execution_grants g ON g.id = t.grant_id
			JOIN bots b ON b.id = t.bot_id
			WHERE (t.status='queued' OR (t.status IN ('planning','running') AND (t.lease_until IS NULL OR t.lease_until < now())))
			  AND g.status IN ('issued','active')
			  AND g.revoked_at IS NULL
			  AND g.expires_at > clock_timestamp()
			  AND g.executions_used < g.max_executions
			  AND NOT EXISTS (
				  SELECT 1 FROM estops e
				  WHERE e.active AND (e.scope='global' OR (e.scope='bot' AND e.target=b.id::text) OR (e.scope='team' AND b.team<>'' AND e.target=b.team))
			  )
			ORDER BY t.created_at FOR UPDATE OF t SKIP LOCKED LIMIT 1
		) RETURNING id`, h.worker).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return id, err
}

// VerifyTaskGrant checks fail-closed gate, live E-Stop, and ExecutionGrant validity before worker execution.
func (h *Harness) VerifyTaskGrant(ctx context.Context, taskID, botID string, botVersion int, requestedBy, team, grantID, toolName string) (grants.AuthorizeResult, error) {
	if !h.gate.Enabled() {
		return grants.AuthorizeResult{Allowed: false, Code: "execution_disabled", Reason: "执行授权门禁默认关闭（fail-closed）"}, nil
	}
	if h.grants == nil || grantID == "" {
		return grants.AuthorizeResult{Allowed: false, Code: "execution_grant_required", Reason: "任务缺少有效的 ExecutionGrant，禁止 Worker 执行"}, nil
	}
	var tool policy.Tool
	if toolName != "" {
		tool = policy.Tool{Name: toolName, Risk: h.risk(toolName)}
	}
	return h.grants.Authorize(ctx, grants.AuthorizeRequest{
		GrantID:     grantID,
		TaskID:      taskID,
		BotID:       botID,
		BotVersion:  botVersion,
		RequestedBy: requestedBy,
		Team:        team,
		Tool:        tool,
		Consume:     false,
	})
}

func (h *Harness) load(ctx context.Context, id string) (*task, error) {
	t := &task{ID: id}
	var yaml string
	var notes, plan, refs []byte
	var conv *string
	err := h.pool.QueryRow(ctx, `SELECT t.bot_id, t.bot_version, t.input, t.status, t.control, t.conversation_id, u.username, b.name, b.team, b.role, b.trust_level,
		c.yaml, v.prompt, t.notes, t.plan, t.requested_by::text, coalesce(t.mission_id::text,''), coalesce(t.grant_id::text,''), t.depth,t.context,t.intent_input
		FROM tasks t JOIN bots b ON b.id=t.bot_id JOIN users u ON u.id=t.requested_by
		JOIN bot_versions v ON v.bot_id=t.bot_id AND v.version=t.bot_version JOIN charters c ON c.id=v.charter_id WHERE t.id=$1`, id).
		Scan(&t.BotID, &t.BotVersion, &t.Input, &t.Status, &t.Control, &conv, &t.Requester, &t.BotName, &t.Team, &t.Role, &t.Trust, &yaml, &t.Prompt, &notes, &plan, &t.RequestedBy, &t.MissionID, &t.GrantID, &t.Depth, &refs, &t.IntentInput)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(refs, &t.Context); err != nil {
		return nil, err
	}
	if conv != nil {
		t.ConvID = *conv
	}
	if t.Charter, err = charter.Parse(yaml); err != nil {
		return nil, err
	}
	if t.RoleSpec, err = roles.Get(ctx, h.pool, t.Role); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(notes, &t.Notes)
	if t.Notes.Vars == nil {
		t.Notes.Vars = map[string]any{}
	}
	t.HasPlan = len(plan) > 0 && string(plan) != "null"
	return t, nil
}

func (h *Harness) saveNotes(ctx context.Context, t *task) {
	_, _ = h.pool.Exec(ctx, `UPDATE tasks SET notes=$2, lease_until=now() + interval '10 minutes', updated_at=now() WHERE id=$1`, t.ID, t.Notes)
}

func (h *Harness) setStatus(ctx context.Context, t *task, status, errMsg string) {
	final := status == "completed" || status == "failed" || status == "stopped" || status == "needs_human" || status == "cancelled"
	changed := false
	err := pgx.BeginFunc(ctx, h.pool, func(tx pgx.Tx) error {
		var old string
		if err := tx.QueryRow(ctx, `SELECT status FROM tasks WHERE id=$1 FOR UPDATE`, t.ID).Scan(&old); err != nil {
			return err
		}
		if slices.Contains([]string{"completed", "stopped", "failed", "cancelled"}, old) || (old == "needs_human" && old == status) {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE tasks SET status=$2,error=$3,lease_owner='',lease_until=NULL,updated_at=now(),
            finished_at=CASE WHEN $4 THEN now() ELSE finished_at END WHERE id=$1`, t.ID, status, errMsg, final); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO task_events(task_id,kind,data) VALUES ($1,'status',$2)`, t.ID, map[string]any{"status": status, "error": errMsg}); err != nil {
			return err
		}
		changed = true
		if !final {
			return nil
		} // 与 M0 相同：只有终态写审计
		if status == "needs_human" {
			if err := inbox.Add(ctx, tx, t.RequestedBy, "task", "任务需要人工确认", clip(errMsg, 500), "#/admin/tasks/"+t.ID); err != nil {
				return err
			}
		}
		// 审计咨询锁总在最后获取（全局锁顺序：任务网络 → 审批 → 任务 → 审计）。
		if err := audit.Append(ctx, tx, audit.Entry{Actor: "bot:" + t.BotName, OnBehalfOf: t.Requester, Action: "task." + status, Target: "task:" + t.ID, Detail: map[string]any{"error": errMsg}}); err != nil {
			return err
		}
		_, err := tasks.Delivery(ctx, tx, t.ID, status)
		return err
	})
	if err != nil {
		slog.Error("更新任务状态失败", "task", t.ID, "err", err)
		return
	}
	if changed && final {
		// needs_human pauses for a person: the grant stays open (until its TTL or a stop) so
		// "补充信息后继续" / 单步重试 can continue under the very same authorization.
		if h.grants != nil && status != "needs_human" {
			if err := h.grants.CompleteTaskGrant(ctx, t.ID, "system:harness", status); err != nil {
				slog.Warn("收口任务执行授权失败", "task", t.ID, "err", err)
			}
		}
		if h.gw != nil {
			if err := h.gw.Do(ctx, "POST", "/v1/tasks/"+t.ID+"/finish", map[string]any{"reason": status}, nil); err != nil {
				slog.Warn("释放任务资源失败", "task", t.ID, "err", err)
			}
		}
	}
}

func (h *Harness) say(ctx context.Context, t *task, content string, evidence any) {
	if t.ConvID == "" {
		return
	}
	if evidence == nil {
		evidence = []any{}
	}
	_, _ = h.pool.Exec(ctx, `INSERT INTO messages(conversation_id, role, content, task_id, evidence) VALUES ($1,'assistant',$2,$3,$4)`, t.ConvID, content, t.ID, evidence)
	_, _ = h.pool.Exec(ctx, `UPDATE conversations SET updated_at=now() WHERE id=$1`, t.ConvID)
}

func (h *Harness) process(ctx context.Context, id string) {
	var err error
	ctx, err = tasks.TraceContext(ctx, h.pool, id)
	if err != nil {
		slog.Error("load task trace", "task", id, "err", err)
		return
	}
	if err := h.models.FreezeTaskConfig(ctx, id); err != nil {
		slog.Error("freeze task model config", "task", id, "err", err)
		h.failUnloaded(ctx, id, "model configuration unavailable")
		return
	}
	t, err := h.load(ctx, id)
	if err != nil {
		slog.Error("load task", "task", id, "err", err)
		h.failUnloaded(ctx, id, err.Error())
		return
	}
	t.Offline, err = h.models.OfflineForTask(ctx, id)
	if err != nil {
		h.setStatus(ctx, t, "failed", "model configuration unavailable")
		return
	}
	defer func() {
		if r := recover(); r != nil {
			slog.Error("task panic", "task", id, "panic", r)
			h.setStatus(ctx, t, "failed", fmt.Sprint(r))
		}
	}()
	if authRes, aerr := h.VerifyTaskGrant(ctx, t.ID, t.BotID, t.BotVersion, t.RequestedBy, t.Team, t.GrantID, ""); aerr != nil || !authRes.Allowed {
		reason := authRes.Reason
		if aerr != nil {
			reason = aerr.Error()
		}
		h.setStatus(ctx, t, "stopped", "执行授权校验未通过: "+reason)
		return
	}
	t.riskOf = h.risk
	if err := h.loadBinding(ctx, t); err != nil {
		h.setStatus(ctx, t, "failed", "读取执行授权失败: "+err.Error())
		return
	}
	if !t.HasPlan {
		if err := h.plan(ctx, t); err != nil {
			var modelErr *modelgw.CompletionError
			if errors.As(err, &modelErr) {
				h.setStatus(ctx, t, "needs_human", "模型规划已停止: "+err.Error())
			} else {
				h.setStatus(ctx, t, "failed", "规划失败: "+err.Error())
			}
			return
		}
	}
	steps, err := h.steps(ctx, t.ID)
	if err != nil {
		h.setStatus(ctx, t, "failed", err.Error())
		return
	}
	_, _ = h.pool.Exec(ctx, `UPDATE tasks SET status='running' WHERE id=$1 AND status='planning'`, t.ID)
	t.LastStep = len(steps) - 1
	for i := range steps {
		s := &steps[i]
		if s.Status == "done" || s.Status == "skipped" {
			continue
		}
		if stop := h.control(ctx, t); stop {
			return
		}
		if authRes, aerr := h.VerifyTaskGrant(ctx, t.ID, t.BotID, t.BotVersion, t.RequestedBy, t.Team, t.GrantID, ""); aerr != nil || !authRes.Allowed {
			reason := authRes.Reason
			if aerr != nil {
				reason = aerr.Error()
			}
			h.setStatus(ctx, t, "stopped", "执行授权校验未通过: "+reason)
			return
		}
		// Resume an already-issued operation before pausing for the next step.
		if s.Status != "waiting" && s.Status != "busy" {
			if err := modelgw.BudgetAvailable(ctx, h.pool, t.BotID, t.Charter.Spec.Budget.MonthlyTokensCNY); err != nil {
				h.setStatus(ctx, t, "needs_human", "模型预算不可用，未启动下一步骤")
				return
			}
		}
		outcome := h.runStep(ctx, t, s)
		h.saveStep(ctx, t.ID, s)
		h.saveNotes(ctx, t)
		switch outcome {
		case "busy":
			if _, err := h.pool.Exec(ctx, `UPDATE tasks SET status='running', lease_owner='', lease_until=now()+interval '15 seconds', updated_at=now() WHERE id=$1`, t.ID); err != nil {
				slog.Error("延后资源占用任务失败", "task", t.ID, "err", err)
			}
			return
		case "waiting":
			h.setStatus(ctx, t, "waiting_approval", "")
			return
		case "model_blocked":
			h.setStatus(ctx, t, "needs_human", "模型请求已停止，未继续执行本步骤")
			return
		case "failed":
			h.finalize(ctx, t, steps, fmt.Sprintf("步骤「%s」未通过判据", s.Title))
			return
		case "deviation":
			h.say(ctx, t, "执行中出现与已批准计划不一致的变更调用，已被拦截。需要负责人追加修订并重新审批后才能继续。", nil)
			h.setStatus(ctx, t, "needs_human", fmt.Sprintf("步骤「%s」的变更调用偏离已批准的执行计划，已拦截；请追加修订后重新审批", s.Title))
			return
		}
	}
	h.finalize(ctx, t, steps, "")
}

// control honours pause/stop requests between steps.
func (h *Harness) control(ctx context.Context, t *task) bool {
	var control string
	_ = h.pool.QueryRow(ctx, `SELECT control FROM tasks WHERE id=$1`, t.ID).Scan(&control)
	switch control {
	case "pause":
		_ = h.gw.Do(ctx, "POST", "/v1/tasks/"+t.ID+"/freeze", nil, nil)
		h.setStatus(ctx, t, "paused", "")
		return true
	case "stop":
		h.say(ctx, t, "任务已被人工终止。", nil)
		h.setStatus(ctx, t, "stopped", "人工终止")
		return true
	}
	return false
}

func (h *Harness) steps(ctx context.Context, taskID string) ([]Step, error) {
	rows, err := h.pool.Query(ctx, `SELECT idx, title, objective, tools, criteria, status, attempts, transcript, verified FROM task_steps WHERE task_id=$1 ORDER BY idx`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Step
	for rows.Next() {
		var s Step
		var crit, tr []byte
		if err := rows.Scan(&s.Idx, &s.Title, &s.Objective, &s.Tools, &crit, &s.Status, &s.Attempts, &tr, &s.Verified); err != nil {
			return nil, err
		}
		var c struct {
			roles.Criteria
			Hints []roles.Hint `json:"hints"`
		}
		_ = json.Unmarshal(crit, &c)
		s.Criteria, s.Hints = c.Criteria, c.Hints
		_ = json.Unmarshal(tr, &s.Entries)
		out = append(out, s)
	}
	return out, rows.Err()
}

func (h *Harness) saveStep(ctx context.Context, taskID string, s *Step) {
	if s.Entries == nil {
		s.Entries = []Entry{}
	}
	_, err := h.pool.Exec(ctx, `UPDATE task_steps SET status=$3, attempts=$4, transcript=$5, verified=$6,
		started_at=coalesce(started_at, now()), finished_at = CASE WHEN $3 IN ('done','skipped','failed') THEN now() ELSE NULL END
		WHERE task_id=$1 AND idx=$2`, taskID, s.Idx, s.Status, s.Attempts, s.Entries, s.Verified)
	if err != nil {
		slog.Error("save step", "err", err)
	}
}

var (
	repoRe   = regexp.MustCompile(`\b([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)\b`)
	branchRe = regexp.MustCompile(`(?:分支|branch)\s*[:：]?\s*([A-Za-z0-9._/-]+)|([A-Za-z0-9._-]+/[A-Za-z0-9._/-]+)\s*分支`)
	prRe     = regexp.MustCompile(`(?i)(?:PR|pull request|合并请求)\s*#?(\d+)|#(\d+)`)

	scaleRe = regexp.MustCompile(`(?:扩容|缩容|副本数?)\D{0,6}(\d{1,2})`)
)

func pick(scope []string, input string) string {
	for _, s := range scope {
		if s != "*" && strings.Contains(input, s) {
			return s
		}
	}
	for _, s := range scope {
		if s != "*" {
			return s
		}
	}
	return ""
}

// variables derives template variables from the request and the Charter scope.
func baseVariables(t *task) map[string]any {
	in, sc := t.Input, t.Charter.Spec.Scope
	v := map[string]any{"cluster": pick(sc.Clusters, in), "namespace": pick(sc.Namespaces, in), "base": ""}
	if strings.Contains(in, "命名空间") || strings.Contains(in, "namespace") {
		for _, w := range regexp.MustCompile(`([a-z0-9-]+)\s*(?:命名空间|namespace)|(?:命名空间|namespace)\s*([a-z0-9-]+)`).FindAllStringSubmatch(in, -1) {
			if n := w[1] + w[2]; n != "" {
				v["namespace"] = n
			}
		}
	}
	repo := ""
	for _, m := range repoRe.FindAllStringSubmatch(in, -1) {
		for _, r := range sc.Repos {
			if r == m[1] || r == "*" {
				repo = m[1]
			}
		}
		if repo != "" {
			break
		}
	}
	if repo == "" {
		repo = pick(sc.Repos, in)
	}
	if repo != "" {
		v["repo"] = repo
	}
	if m := prRe.FindStringSubmatch(in); m != nil {
		n := m[1] + m[2]
		v["pr"] = n
		v["ref"] = "refs/pull/" + n + "/head"
	} else if m := branchRe.FindStringSubmatch(in); m != nil {
		v["ref"] = m[1] + m[2]
	} else {
		v["ref"] = ""
	}
	if m := scaleRe.FindStringSubmatch(in); m != nil {
		v["replicas"] = m[1]
	}
	return v
}

func (h *Harness) plan(ctx context.Context, t *task) error {
	t.Notes.Vars = variables(t)
	steps := make([]Step, 0, len(t.RoleSpec.Playbook))
	source := "playbook"
	if !t.Offline {
		if s, err := h.modelPlan(ctx, t); err == nil {
			steps, source = s, "model"
		} else {
			var modelErr *modelgw.CompletionError
			if errors.As(err, &modelErr) {
				return err
			}
			Event(ctx, h.pool, t.ID, "plan.fallback", nil, map[string]any{"error": err.Error()})
		}
	} else {
		h.models.Record(ctx, modelgw.Request{BotID: t.BotID, TaskID: t.ID, Purpose: "plan"}, modelgw.Response{Provider: "offline", Model: "warden-offline", Tier: "medium"}, true, 0, 0)
	}
	if len(steps) == 0 {
		for i, p := range t.RoleSpec.Playbook {
			steps = append(steps, Step{Idx: i, Title: p.Title, Objective: p.Objective, Tools: p.Tools, Criteria: p.Criteria, Hints: p.Hints})
		}
	}
	t.LastStep = len(steps) - 1
	if len(steps) > 0 && canDelegate(t) {
		last := &steps[len(steps)-1]
		if !slices.Contains(last.Tools, "bot.delegate") {
			last.Tools = append(last.Tools, "bot.delegate")
		}
	}
	plan := []map[string]any{}
	err := pgx.BeginFunc(ctx, h.pool, func(tx pgx.Tx) error {
		for i, s := range steps {
			s.Idx = i
			allowed := []string{}
			for _, tool := range s.Tools {
				if toolAllowed(t, tool) {
					allowed = append(allowed, tool)
				}
			}
			crit := map[string]any{"type": s.Criteria.Type, "tool": s.Criteria.Tool, "optional": s.Criteria.Optional, "hints": s.Hints}
			if _, err := tx.Exec(ctx, `INSERT INTO task_steps(task_id, idx, title, objective, tools, criteria, status) VALUES ($1,$2,$3,$4,$5,$6,'pending')`,
				t.ID, i, s.Title, s.Objective, allowed, crit); err != nil {
				return err
			}
			plan = append(plan, map[string]any{"idx": i, "title": s.Title, "tools": allowed})
		}
		_, err := tx.Exec(ctx, `UPDATE tasks SET plan=$2, notes=$3, status='running' WHERE id=$1`, t.ID, map[string]any{"source": source, "steps": plan}, t.Notes)
		return err
	})
	if err != nil {
		return err
	}
	Event(ctx, h.pool, t.ID, "plan", nil, map[string]any{"source": source, "steps": plan, "vars": t.Notes.Vars})
	titles := []string{}
	for _, p := range plan {
		titles = append(titles, fmt.Sprint(p["title"]))
	}
	h.say(ctx, t, "收到，计划分 "+fmt.Sprint(len(plan))+" 步："+strings.Join(titles, " → "), nil)
	return nil
}

var placeholder = regexp.MustCompile(`\{\{(\w+)\}\}`)

// render fills hint templates; ok is false when a required variable is missing.
func render(v any, vars map[string]any) (any, bool) {
	switch x := v.(type) {
	case string:
		if m := placeholder.FindStringSubmatch(x); m != nil && m[0] == x {
			val, ok := vars[m[1]]
			if !ok || val == nil || val == "" {
				if m[1] == "base" || m[1] == "ref" {
					return "", true
				}
				return nil, false
			}
			return val, true
		}
		ok := true
		out := placeholder.ReplaceAllStringFunc(x, func(p string) string {
			val, has := vars[p[2:len(p)-2]]
			if !has {
				ok = false
			}
			return str(val)
		})
		return strings.TrimSpace(out), ok
	case map[string]any:
		out := map[string]any{}
		for k, val := range x {
			r, ok := render(val, vars)
			if !ok {
				return nil, false
			}
			if r != "" {
				out[k] = r
			}
		}
		return out, true
	}
	return v, true
}

// typed converts template strings to the JSON types tools expect.
func typed(args map[string]any) map[string]any {
	for k, v := range args {
		if s, ok := v.(string); ok {
			switch {
			case s == "true" || s == "false":
				args[k] = s == "true"
			case regexp.MustCompile(`^\d{1,6}$`).MatchString(s) && (k == "replicas" || k == "number" || k == "tailLines" || k == "timeoutSec"):
				var n int
				fmt.Sscan(s, &n)
				args[k] = n
			}
		}
	}
	return args
}

type call struct {
	Tool string         `json:"tool"`
	Args map[string]any `json:"args"`
}

func (h *Harness) offlineCalls(t *task, s *Step) []call {
	var out []call
	for _, hint := range s.Hints {
		args, ok := render(map[string]any(hint.Args), t.Notes.Vars)
		if !ok {
			continue
		}
		c := call{Tool: hint.Tool, Args: typed(args.(map[string]any))}
		if risk := h.risk(c.Tool); risk != "read" {
			if !changeRequested(t, c.Tool) {
				t.Notes.Proposals = append(t.Notes.Proposals, Proposal{Tool: c.Tool, Args: c.Args, Status: "proposed",
					Summary: fmt.Sprintf("建议执行 %s（%s），需发起人明确要求后经审批执行", c.Tool, argSummary(c.Args))})
				continue
			}
			if c.Tool == "k8s.restart" && !t.Notes.has("CrashLoopBackOff") && !t.Notes.has("Unhealthy") && t.Notes.Vars["unhealthy_deployment"] == nil {
				continue
			}
		}
		out = append(out, c)
	}
	if len(out) == 0 && s.Idx == len(t.RoleSpec.Playbook)-1 && t.Role == "code-reviewer" && t.Notes.Vars["pr"] != nil && changeRequested(t, "git.pr.comment") {
		out = append(out, call{Tool: "git.pr.comment", Args: map[string]any{"repo": t.Notes.Vars["repo"], "number": typed(map[string]any{"number": t.Notes.Vars["pr"]})["number"], "body": reviewBody(t)}})
	}
	return append(out, delegationCalls(t, s)...)
}

func (h *Harness) risk(tool string) string {
	if h.catalog == nil && h.gw != nil {
		var out struct {
			Tools []gateway.ToolInfo `json:"tools"`
		}
		if err := h.gw.Do(context.Background(), "GET", "/v1/tools", nil, &out); err == nil {
			h.catalog = map[string]gateway.ToolInfo{}
			for _, ti := range out.Tools {
				h.catalog[ti.Name] = ti
			}
		}
	}
	if ti, ok := h.catalog[tool]; ok {
		return ti.Risk
	}
	return "change"
}

func (h *Harness) invoke(ctx context.Context, t *task, s *Step, c call, approval string) (*gateway.InvokeResult, error) {
	var res gateway.InvokeResult
	err := h.gw.Do(ctx, "POST", "/v1/invoke", gateway.InvokeRequest{TaskID: t.ID, StepIdx: s.Idx, Tool: c.Tool, Args: c.Args, ApprovalID: approval, ProposeOnly: h.risk(c.Tool) != "read" && !changeRequested(t, c.Tool)}, &res)
	if err != nil {
		return nil, err
	}
	idx := s.Idx
	Event(ctx, h.pool, t.ID, "tool", &idx, map[string]any{"tool": c.Tool, "status": res.Status, "toolCall": res.ToolCallID, "error": res.Error})
	return &res, nil
}

// apply records a gateway result in the step transcript and the task notes.
func (h *Harness) apply(t *task, s *Step, c call, res *gateway.InvokeResult) {
	e := Entry{Kind: "call", Tool: c.Tool, Args: c.Args, Status: res.Status, ToolCall: res.ToolCallID, Approval: res.ApprovalID, Text: res.Error, Result: res.Result}
	if r := asMap(res.Result); r != nil {
		if code, ok := r["exitCode"]; ok {
			e.Text = strings.TrimSpace(e.Text + fmt.Sprintf(" exit=%v", code))
		}
	}
	s.Entries = append(s.Entries, e)
	switch res.Status {
	case "ok":
		if c.Tool == "bot.delegate" {
			r := asMap(res.Result)
			d := Delegation{TaskID: str(r["taskId"]), Bot: str(r["bot"]), MissionID: str(r["missionId"])}
			if d.TaskID != "" {
				exists := false
				for _, old := range t.Notes.Delegations {
					exists = exists || old.TaskID == d.TaskID
				}
				if !exists {
					t.Notes.Delegations = append(t.Notes.Delegations, d)
				}
				t.Notes.fact("已委派 "+d.Bot+" 协作", c.Tool, res.ToolCallID)
			}
		}
		t.Notes.absorb(c.Tool, c.Args, res.Result, res.ToolCallID)
		if h.risk(c.Tool) != "read" {
			t.Notes.Proposals = append(t.Notes.Proposals, Proposal{Tool: c.Tool, Args: c.Args, Summary: planSummary(res), Status: "executed", ToolCall: res.ToolCallID, Approval: res.ApprovalID})
			t.Notes.fact("已执行并验证："+planSummary(res), c.Tool, res.ToolCallID)
		}
	case "proposed":
		t.Notes.Proposals = append(t.Notes.Proposals, Proposal{Tool: c.Tool, Args: c.Args, Summary: planSummary(res), Status: "proposed", ToolCall: res.ToolCallID})
	case "compensated", "error":
		if h.risk(c.Tool) != "read" {
			t.Notes.Proposals = append(t.Notes.Proposals, Proposal{Tool: c.Tool, Args: c.Args, Summary: planSummary(res), Status: res.Status, ToolCall: res.ToolCallID, Approval: res.ApprovalID})
		}
		t.Notes.fact(fmt.Sprintf("%s 失败：%s", c.Tool, clip(res.Error, 300)), c.Tool, res.ToolCallID)
	case "denied":
		t.Notes.fact(fmt.Sprintf("%s 被策略拒绝：%s", c.Tool, clip(res.Error, 300)), c.Tool, res.ToolCallID)
	}
}

func planSummary(res *gateway.InvokeResult) string {
	if res.Plan != nil {
		return res.Plan.Summary
	}
	return res.ToolCallID
}

// verify checks the step criteria from tool results, never from model claims.
func verify(s *Step) bool {
	switch s.Criteria.Type {
	case "", "none":
		return true
	}
	for _, e := range s.Entries {
		if e.Kind != "call" || (s.Criteria.Tool != "" && e.Tool != s.Criteria.Tool) || e.Status != "ok" {
			continue
		}
		if s.Criteria.Type == "exit_code_zero" && !strings.Contains(e.Text, "exit=0") {
			continue
		}
		return true
	}
	return false
}

func (h *Harness) runStep(ctx context.Context, t *task, s *Step) string {
	idx := s.Idx
	if s.Status == "waiting" || s.Status == "busy" {
		return h.resume(ctx, t, s)
	}
	s.Status = "running"
	h.saveStep(ctx, t.ID, s)
	Event(ctx, h.pool, t.ID, "step.start", &idx, map[string]any{"title": s.Title})
	feedback := ""
	tier := "medium"
	for s.Attempts < maxAttempts+1 {
		s.Attempts++
		var calls []call
		if t.Offline {
			calls = h.offlineCalls(t, s)
		} else {
			var err error
			calls, err = h.modelStep(ctx, t, s, feedback, tier)
			if err != nil {
				s.Entries = append(s.Entries, Entry{Kind: "feedback", Text: "模型请求或输出无效: " + err.Error()})
				var modelErr *modelgw.CompletionError
				if errors.As(err, &modelErr) {
					s.Status = "pending"
					return "model_blocked"
				}
				feedback = err.Error()
				if s.Attempts >= 2 {
					tier = "large"
				}
				continue
			}
		}
		queueCalls(s, calls)
		h.saveStep(ctx, t.ID, s)
		if outcome := h.runQueued(ctx, t, s); outcome != "done" {
			return outcome
		}
		if verify(s) {
			s.Status, s.Verified = "done", s.Criteria.Type != "none" && s.Criteria.Type != ""
			Event(ctx, h.pool, t.ID, "step.done", &idx, map[string]any{"verified": s.Verified})
			return "done"
		}
		if t.Offline {
			break
		}
		if feedback == "" {
			feedback = fmt.Sprintf("判据 %s(%s) 尚未满足，请调整工具调用。", s.Criteria.Type, s.Criteria.Tool)
		}
		s.Entries = append(s.Entries, Entry{Kind: "feedback", Text: feedback})
		if s.Attempts >= 2 {
			tier = "large"
		}
	}
	if s.Criteria.Optional {
		s.Status = "skipped"
		Event(ctx, h.pool, t.ID, "step.skipped", &idx, nil)
		return "done"
	}
	s.Status = "failed"
	Event(ctx, h.pool, t.ID, "step.failed", &idx, nil)
	return "failed"
}

func dedupe(ps []Proposal, approval string) []Proposal {
	out := ps[:0]
	for _, p := range ps {
		if p.Approval == approval && p.Status == "approval_required" {
			continue
		}
		out = append(out, p)
	}
	return out
}

func argSummary(a map[string]any) string {
	keys := make([]string, 0, len(a))
	for k := range a {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%v", k, a[k]))
	}
	return strings.Join(parts, " ")
}

// failUnloaded fails a claimed task that could not be loaded or configured,
// writing the status event and delivery receipt in one transaction.
func (h *Harness) failUnloaded(ctx context.Context, id, msg string) {
	err := pgx.BeginFunc(ctx, h.pool, func(tx pgx.Tx) error {
		result, err := tx.Exec(ctx, `UPDATE tasks SET status='failed', error=$2, lease_owner='', lease_until=NULL, finished_at=now(), updated_at=now() WHERE id=$1 AND status IN ('planning','running')`, id, msg)
		if err != nil || result.RowsAffected() == 0 {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO task_events(task_id,kind,data) VALUES ($1,'status',$2)`, id, map[string]any{"status": "failed", "error": msg}); err != nil {
			return err
		}
		_, err = tasks.Delivery(ctx, tx, id, "failed")
		return err
	})
	if err != nil {
		slog.Error("fail unloaded task", "task", id, "err", err)
	}
}
