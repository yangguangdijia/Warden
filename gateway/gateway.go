// Package gateway is the tool gateway: every side effect a Bot causes passes through here.
// It validates arguments, applies policy (person × Bot × resource), runs dry-runs, binds
// approvals to plan digests, writes with CAS, verifies and compensates, and audits.
package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/critic"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/plans/execplan"
	"github.com/yangguangdijia/warden/core/policy"
	"github.com/yangguangdijia/warden/core/sandbox"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/ids"
	"github.com/yangguangdijia/warden/internal/redact"
)

// Config for the gateway.
type Config struct {
	Broker          *httpx.Client
	Sandbox         sandbox.SandboxProvider
	LockWait        time.Duration
	MaxSandbox      int // highest sandbox level provided by this deployment (S1 in M0)
	VerifyTimeout   time.Duration
	PollEvery       time.Duration
	Gate            *grants.Gate
	GrantAuthorizer grants.Authorizer
}

// Gateway serves tool invocations.
type Gateway struct {
	pool          *pgxpool.Pool
	lifecycle     sandboxLifecycleDB
	broker        *httpx.Client
	sbx           sandbox.SandboxProvider
	maxSandbox    int
	lockWait      time.Duration
	verifyTimeout time.Duration
	pollEvery     time.Duration
	gate          *grants.Gate
	grantAuth     grants.Authorizer
	tools         map[string]*Tool
	order         []string
	schemas       map[string]*jsonschema.Schema
	mu            sync.Mutex
	leases        map[string]leaseRef
	boxes         map[string]string // task -> sandbox id
	taskLocks     sync.Map
	inflight      inflightSet
	// Optional seams for isolated unit/contract tests without a live PostgreSQL instance.
	loadTaskFn func(ctx context.Context, id string) (*taskCtx, error)
	estopFn    func(ctx context.Context, t *taskCtx) (string, error)
	recordFn   func(ctx context.Context, t *taskCtx, req InvokeRequest, res *InvokeResult, approval string)
	auditFn    func(ctx context.Context, t *taskCtx, tool *Tool, args Args, res *InvokeResult, approvedBy string)
	// Planning-phase and plan-binding seams (n5/plan).
	planningRunFn    func(ctx context.Context, id string) (*planningRun, error)
	planningRecordFn func(run *planningRun, req PlanInvokeRequest, kind string, res *InvokeResult)
	boundPlanFn      func(ctx context.Context, t *taskCtx) (*execplan.Plan, error)
	deviationFn      func(t *taskCtx, req InvokeRequest, reasons []string)
}

type leaseRef struct {
	id  string
	exp time.Time
}

// New builds a gateway with the built-in connectors.
// Execution gate defaults strictly to fail-closed (disabled) when cfg.Gate is nil.
func New(pool *pgxpool.Pool, cfg Config) (*Gateway, error) {
	gate := cfg.Gate
	if gate == nil {
		gate = grants.FailClosedGate()
	}
	auth := cfg.GrantAuthorizer
	if auth == nil && pool != nil {
		auth = &grants.PGStore{Pool: pool, Gate: gate}
	}
	g := &Gateway{pool: pool, broker: cfg.Broker, sbx: cfg.Sandbox, maxSandbox: cfg.MaxSandbox,
		verifyTimeout: cfg.VerifyTimeout, pollEvery: cfg.PollEvery, gate: gate, grantAuth: auth,
		tools: map[string]*Tool{}, schemas: map[string]*jsonschema.Schema{}, leases: map[string]leaseRef{}, boxes: map[string]string{}}
	g.lifecycle = postgresLifecycleDB{pool}
	g.lockWait = cfg.LockWait
	if g.lockWait == 0 {
		g.lockWait = 10 * time.Second
	}
	if g.verifyTimeout == 0 {
		g.verifyTimeout = 90 * time.Second
	}
	if g.pollEvery == 0 {
		g.pollEvery = 2 * time.Second
	}
	for _, t := range builtinTools() {
		if err := g.Register(t); err != nil {
			return nil, err
		}
	}
	return g, nil
}

// Register adds a tool after compiling its schema.
func (g *Gateway) Register(t *Tool) error {
	doc, err := jsonschema.UnmarshalJSON(strings.NewReader(t.Schema))
	if err != nil {
		return fmt.Errorf("tool %s schema: %w", t.Name, err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource(t.Name+".json", doc); err != nil {
		return err
	}
	s, err := c.Compile(t.Name + ".json")
	if err != nil {
		return fmt.Errorf("tool %s schema: %w", t.Name, err)
	}
	if t.Risk != policy.RiskRead && (t.Plan == nil || t.Verify == nil) {
		return fmt.Errorf("change tool %s must define Plan and Verify", t.Name)
	}
	g.tools[t.Name], g.schemas[t.Name] = t, s
	g.order = append(g.order, t.Name)
	return nil
}

// ToolInfo is the public catalog entry.
type ToolInfo struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Risk        string          `json:"risk"`
	MinSandbox  int             `json:"minSandbox"`
	Schema      json.RawMessage `json:"schema"`
}

// Catalog lists tools.
func (g *Gateway) Catalog() []ToolInfo {
	out := make([]ToolInfo, 0, len(g.order))
	for _, n := range g.order {
		t := g.tools[n]
		var compact bytes.Buffer
		_ = json.Compact(&compact, []byte(t.Schema))
		out = append(out, ToolInfo{t.Name, t.Description, t.Risk, t.MinSandbox, compact.Bytes()})
	}
	return out
}

type subject struct {
	ID, Name string
	Scopes   charter.Scope
}

type taskCtx struct {
	ShadowPeriod                                                      *string
	CurrentVersion                                                    int
	ID, BotID, BotName, Team, Status, Control, BotStatus, Role, Image string
	MissionID, Input, Title, SignalID, GrantID                        string
	PlanningRun                                                       string // set for read-only planning calls (no task)
	Depth                                                             int
	TrustCap                                                          *int
	ScopeCap                                                          *charter.Scope
	Context                                                           []tasks.Ref
	IntentInput                                                       *string
	BotVersion, Trust                                                 int
	Charter                                                           *charter.Charter
	Owner, Requester                                                  subject
}

func (g *Gateway) loadTask(ctx context.Context, id string) (*taskCtx, error) {
	if g.loadTaskFn != nil {
		return g.loadTaskFn(ctx, id)
	}
	t := &taskCtx{ID: id}
	var yaml string
	var ownerScopes, reqScopes []byte
	var scopeCap, refs []byte
	var roleSpec map[string]any
	err := g.pool.QueryRow(ctx, `
		SELECT t.status, t.control, t.bot_id, t.bot_version, b.name, b.team, b.status, b.trust_level, b.role, c.yaml,
		       o.id, o.username, o.scopes, u.id, u.username, u.scopes, r.spec, coalesce(t.mission_id::text,''), t.input, t.title, coalesce(t.signal_id::text,''), coalesce(t.grant_id::text,''), t.depth, t.trust_cap, t.scope_cap, t.context, t.intent_input
		       , sp.id, b.current_version
		FROM tasks t JOIN bots b ON b.id=t.bot_id
		LEFT JOIN shadow_periods sp ON sp.bot_id=b.id AND sp.superseded_at IS NULL AND sp.promoted_at IS NULL
		JOIN bot_versions v ON v.bot_id=t.bot_id AND v.version=t.bot_version
		JOIN charters c ON c.id=v.charter_id
		JOIN users o ON o.id=b.owner_id JOIN users u ON u.id=t.requested_by
		JOIN roles r ON r.name=b.role
		WHERE t.id=$1`, id).Scan(&t.Status, &t.Control, &t.BotID, &t.BotVersion, &t.BotName, &t.Team, &t.BotStatus, &t.Trust, &t.Role, &yaml,
		&t.Owner.ID, &t.Owner.Name, &ownerScopes, &t.Requester.ID, &t.Requester.Name, &reqScopes, &roleSpec, &t.MissionID, &t.Input, &t.Title, &t.SignalID, &t.GrantID, &t.Depth, &t.TrustCap, &scopeCap, &refs, &t.IntentInput, &t.ShadowPeriod, &t.CurrentVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpx.Errf(http.StatusNotFound, "task_not_found", "任务 %s 不存在", id)
	}
	if err != nil {
		return nil, err
	}
	if len(scopeCap) > 0 && string(scopeCap) != "null" {
		var sc charter.Scope
		if err := json.Unmarshal(scopeCap, &sc); err != nil {
			return nil, fmt.Errorf("scope_cap for task %s: %w", id, err)
		}
		t.ScopeCap = &sc
	}
	if err := json.Unmarshal(refs, &t.Context); err != nil {
		return nil, err
	}
	if t.Charter, err = charter.Parse(yaml); err != nil {
		return nil, fmt.Errorf("charter for task %s: %w", id, err)
	}
	_ = json.Unmarshal(ownerScopes, &t.Owner.Scopes)
	_ = json.Unmarshal(reqScopes, &t.Requester.Scopes)
	if sb, ok := roleSpec["sandbox"].(map[string]any); ok {
		t.Image, _ = sb["image"].(string)
	}
	return t, nil
}

func (g *Gateway) estop(ctx context.Context, t *taskCtx) (string, error) {
	if g.estopFn != nil {
		return g.estopFn(ctx, t)
	}
	var reason string
	err := g.pool.QueryRow(ctx, `SELECT reason FROM estops WHERE active AND (
		(scope='global') OR (scope='bot' AND target=$1) OR (scope='team' AND target=$2 AND $2<>'')) LIMIT 1`, t.BotID, t.Team).Scan(&reason)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if reason == "" {
		reason = "已触发急停"
	}
	return reason, err
}

func (g *Gateway) isProd(ctx context.Context, conn string) bool {
	if conn == "" {
		return false
	}
	var env string
	_ = g.pool.QueryRow(ctx, `SELECT coalesce(config->>'env','') FROM connections WHERE name=$1`, conn).Scan(&env)
	return env == "prod" || env == "production"
}

// InvokeRequest is a Bot's intent to call a tool.
type InvokeRequest struct {
	TaskID      string         `json:"taskId"`
	StepIdx     int            `json:"stepIdx"`
	Tool        string         `json:"tool"`
	Args        map[string]any `json:"args"`
	ProposeOnly bool           `json:"proposeOnly,omitempty"`
	ApprovalID  string         `json:"approvalId,omitempty"`
}

// InvokeResult is what the Harness sees.
type InvokeResult struct {
	ToolCallID string   `json:"toolCallId"`
	Status     string   `json:"status"` // ok|error|denied|rejected|approval_required|proposed|compensated|busy
	Decision   string   `json:"decision"`
	Risk       string   `json:"risk"`
	Result     any      `json:"result,omitempty"`
	Error      string   `json:"error,omitempty"`
	Plan       *Plan    `json:"plan,omitempty"`
	ApprovalID string   `json:"approvalId,omitempty"`
	Reasons    []string `json:"reasons,omitempty"`
	DurationMs int      `json:"durationMs"`
}

// Digest binds an approval to exactly this action against exactly this observed state.
func Digest(taskID, botID string, botVersion int, tool string, args map[string]any, pre map[string]any) string {
	b, _ := json.Marshal([]any{taskID, botID, botVersion, tool, args, pre})
	return ids.SHA256(string(b))
}

func (g *Gateway) lockTask(id string) func() {
	m, _ := g.taskLocks.LoadOrStore(id, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func (g *Gateway) policyInput(t *taskCtx, tool *Tool, target policy.Target, stop string) policy.Input {
	in := policy.Input{Charter: t.Charter, BotStatus: t.BotStatus, TrustLevel: t.Trust,
		Tool: policy.Tool{Name: tool.Name, Risk: tool.Risk, MinSandbox: tool.MinSandbox}, Target: target,
		Owner:     policy.Subject{Name: t.Owner.Name, Scopes: t.Owner.Scopes},
		Requester: policy.Subject{Name: t.Requester.Name, Scopes: t.Requester.Scopes},
		EStop:     stop, Now: time.Now(), MaxSandboxOS: g.maxSandbox, TrustCap: t.TrustCap}
	if t.ScopeCap != nil {
		in.Caps = []policy.Subject{{Name: "委派链", Scopes: *t.ScopeCap}}
	}
	return in
}

// decide evaluates policy and downgrades executable changes to proposals when the
// requester did not ask for execution (B7, B9).
func decide(in policy.Input, tool *Tool, proposeOnly bool) policy.Decision {
	d := policy.Evaluate(in)
	if proposeOnly && tool.Risk != policy.RiskRead && (d.Decision == policy.Allow || d.Decision == policy.RequireApproval) {
		d.Decision, d.ApproverRoles = policy.Propose, nil
		d.Reasons = append(d.Reasons, "发起人未要求执行，只出方案")
	}
	return d
}

// escalations collects dry-run reasons that force high risk (B2).
func escalations(tool *Tool, a Args, p *Plan) []string {
	if tool.Risk == policy.RiskRead || p == nil {
		return nil
	}
	var out []string
	if tool.Escalate != nil {
		out = append(out, tool.Escalate(a, p)...)
	}
	if strings.TrimSpace(p.Rollback) == "" {
		out = append(out, "变更没有回滚方案")
	}
	return out
}

// Invoke runs the full gateway pipeline for one tool call.
func (g *Gateway) Invoke(ctx context.Context, req InvokeRequest) (*InvokeResult, error) {
	start := time.Now()
	unlock := g.lockTask(req.TaskID)
	defer unlock()
	t, err := g.loadTask(ctx, req.TaskID)
	if err != nil {
		return nil, err
	}
	switch t.Status {
	case "running", "waiting_approval", "planning":
	default:
		return nil, httpx.Errf(http.StatusConflict, "task_not_running", "任务状态为 %s，不能调用工具", t.Status)
	}
	if t.Control == "stop" || t.Control == "pause" {
		return nil, httpx.Errf(http.StatusConflict, "task_control", "任务已被人工%s，不能调用工具", map[string]string{"stop": "终止", "pause": "暂停"}[t.Control])
	}
	tool := g.tools[req.Tool]
	res := &InvokeResult{ToolCallID: ids.UUID()}
	if req.Args == nil {
		req.Args = map[string]any{}
	}
	rec := func(status string, approval string) {
		res.Status, res.DurationMs = status, int(time.Since(start).Milliseconds())
		g.record(ctx, t, req, res, approval)
	}
	if tool == nil {
		res.Decision, res.Error = policy.Deny, fmt.Sprintf("未知工具 %s", req.Tool)
		rec("rejected", "")
		return res, nil
	}
	res.Risk = tool.Risk
	if err := g.schemas[tool.Name].Validate(normalize(req.Args)); err != nil {
		res.Decision, res.Error = policy.Deny, "参数校验失败: "+err.Error()
		rec("rejected", "")
		return res, nil
	}
	args := Args(req.Args)
	target := tool.Target(args)
	if tool.Connection != nil && g.pool != nil {
		target.Prod = g.isProd(ctx, tool.Connection(args))
	}
	stop, err := g.estop(ctx, t)
	if err != nil {
		return nil, err
	}
	if !g.gate.Enabled() {
		res.Decision = policy.Deny
		res.Reasons = []string{"execution_disabled", "执行授权门禁默认关闭（fail-closed）"}
		res.Error = "执行授权门禁默认关闭（fail-closed）"
		rec("denied", "")
		return res, nil
	}
	if stop != "" {
		res.Decision = policy.Deny
		res.Reasons = []string{"estop_active", "急停生效: " + stop}
		res.Error = "急停生效: " + stop
		rec("denied", "")
		return res, nil
	}
	if g.grantAuth == nil || t.GrantID == "" {
		res.Decision = policy.Deny
		res.Reasons = []string{"execution_grant_required", "任务缺少有效的 ExecutionGrant，禁止执行工具"}
		res.Error = "任务缺少有效的 ExecutionGrant，禁止执行工具"
		rec("denied", "")
		return res, nil
	}
	grantReq := grants.AuthorizeRequest{
		GrantID:      t.GrantID,
		TaskID:       t.ID,
		BotID:        t.BotID,
		BotVersion:   t.BotVersion,
		RequestedBy:  t.Requester.ID,
		Team:         t.Team,
		Tool:         policy.Tool{Name: tool.Name, Risk: tool.Risk, MinSandbox: tool.MinSandbox},
		Target:       target,
		InvocationID: res.ToolCallID,
	}
	grantRes, err := g.grantAuth.Authorize(ctx, grantReq)
	if err != nil {
		return nil, err
	}
	if !grantRes.Allowed {
		res.Decision = policy.Deny
		res.Reasons = []string{grantRes.Code, grantRes.Reason}
		res.Error = grantRes.Reason
		rec("denied", "")
		return res, nil
	}
	if bound, err := g.checkPlanBinding(ctx, t, tool, req, target, res); err != nil {
		return nil, err
	} else if !bound {
		rec("denied", "")
		return res, nil
	}
	in := g.policyInput(t, tool, target, stop)
	if tool.Risk != policy.RiskRead {
		intent := t.Input
		if t.IntentInput != nil {
			intent = *t.IntentInput
		}
		action := tool.IntentAction
		if action == "" {
			action = tool.Name
		}
		req.ProposeOnly = req.ProposeOnly || !ChangeRequested(intent, action)
	}
	evaluate := func() policy.Decision { return shadowDecision(t, tool, decide(in, tool, req.ProposeOnly)) }
	d := evaluate()
	setDecision := func() { res.Decision, res.Risk, res.Reasons = d.Decision, d.Risk, d.Reasons }
	setDecision()
	if d.Decision == policy.Deny {
		res.Error = strings.Join(d.Reasons, "; ")
		rec("denied", "")
		return res, nil
	}
	// Observe the plan and its approval digest under the same resource lock as
	// the write. A waiting caller must not use the previous holder's old state.
	if tool.Risk != policy.RiskRead && (d.Decision == policy.Allow || (d.Decision == policy.RequireApproval && req.ApprovalID != "")) {
		key := resourceKey(tool, args, target)
		release, owner, ok, err := g.acquire(ctx, key, t.ID, res.ToolCallID)
		if err != nil {
			return nil, err
		}
		if !ok {
			res.ApprovalID = req.ApprovalID
			res.Error = fmt.Sprintf("资源 %s 正由任务 %s 变更，稍后自动重试", key, owner)
			rec("busy", res.ApprovalID)
			return res, nil
		}
		defer release()
	}
	env := &Env{Ctx: ctx, g: g, task: t, tool: tool, readOnly: true}
	var plan *Plan
	if tool.Plan != nil {
		if plan, err = tool.Plan(env, args); err != nil {
			res.Error = "预演失败: " + err.Error()
			rec("error", "")
			return res, nil
		}
		res.Plan = plan
		if plan == nil {
			res.Error = "工具没有返回预演计划"
			rec("error", "")
			return res, nil
		}
		if esc := escalations(tool, args, plan); len(esc) > 0 {
			in.Escalations = esc
			d = evaluate()
			setDecision()
			if d.Decision == policy.Deny {
				res.Error = strings.Join(d.Reasons, "; ")
				rec("denied", "")
				return res, nil
			}
		}
	}
	digest := ""
	var review critic.Result
	if plan != nil && (d.Decision == policy.RequireApproval || (d.Decision == policy.Allow && req.ApprovalID != "")) {
		review = critic.Review(tool.Name, d.Risk, plan.Summary, plan.Impact, plan.Rollback, target, req.Args)
		if review.Decision == "escalate" && d.Risk != policy.RiskHigh {
			in.Escalations = append(in.Escalations, review.Reasons...)
			d = evaluate()
			setDecision()
			if d.Decision == policy.Deny {
				review.Decision = "deny"
				review.Reasons = append(review.Reasons, d.Reasons...)
			}
		}
		if review.Decision == "deny" {
			res.Decision, res.Error = policy.Deny, strings.Join(review.Reasons, "; ")
			res.Reasons = append(res.Reasons, review.Reasons...)
			digest = Digest(t.ID, t.BotID, t.BotVersion, tool.Name, req.Args, plan.Precondition)
			id, err := g.requestApproval(ctx, t, req, res, d, digest, review)
			if err != nil {
				return nil, err
			}
			res.ApprovalID = id
			rec("denied", id)
			return res, nil
		}
	}
	switch d.Decision {
	case policy.Propose:
		if t.ShadowPeriod != nil {
			res.Status, res.DurationMs = "proposed", int(time.Since(start).Milliseconds())
			return res, g.recordShadow(ctx, t, req, res)
		}
		rec("proposed", "")
		return res, nil
	case policy.RequireApproval:
		digest = Digest(t.ID, t.BotID, t.BotVersion, tool.Name, req.Args, plan.Precondition)
		if req.ApprovalID == "" {
			id, err := g.requestApproval(ctx, t, req, res, d, digest, review)
			if err != nil {
				return nil, err
			}
			res.ApprovalID = id
			rec("approval_required", id)
			return res, nil
		}
		res.ApprovalID = req.ApprovalID
	}
	env.readOnly = false
	approvedBy := ""
	if req.ApprovalID != "" {
		if plan == nil {
			res.Error = "只读调用不接受变更审批单"
			rec("denied", "")
			return res, nil
		}
		if digest == "" {
			digest = Digest(t.ID, t.BotID, t.BotVersion, tool.Name, req.Args, plan.Precondition)
			res.ApprovalID = req.ApprovalID
		}
		if approvedBy, err = g.consumeApproval(ctx, req.ApprovalID, t.ID, digest, d.ApproverRoles); err != nil {
			res.Error = err.Error()
			rec("denied", req.ApprovalID)
			return res, nil
		}
	}
	grantReq.Consume = true
	grantRes, err = g.grantAuth.Authorize(ctx, grantReq)
	if err != nil {
		return nil, err
	}
	if !grantRes.Allowed {
		res.Decision = policy.Deny
		res.Reasons = []string{grantRes.Code, grantRes.Reason}
		res.Error = grantRes.Reason
		rec("denied", res.ApprovalID)
		return res, nil
	}
	// Until the outcome is reported below, the attempt stays "pending" in the grant store,
	// which (like "unknown") never unlocks a retry: a crash mid-run needs a human.
	stepOutcome := grants.StepUnknown
	if grantRes.Attempt > 0 && grantRes.InvocationID != "" {
		defer func() {
			g.recordStepResult(ctx, t, grantRes.InvocationID, grantRes.Attempt, stepOutcome, res.Error)
		}()
	}
	runCtx, done := g.track(ctx, t, req, tool, res.ToolCallID)
	env.Ctx = runCtx
	out, err := tool.Run(env, args, plan)
	cancelled := errors.Is(context.Cause(runCtx), errCallCancelled)
	done()
	env.Ctx = ctx
	if cancelled && err == nil {
		err = errCallCancelled
	}
	if env.Sandbox != "" {
		res.Reasons = append(res.Reasons, "sandbox:"+env.Sandbox)
	}
	if err != nil {
		res.Error = err.Error()
		if cancelled {
			res.Error = errCallCancelled.Error()
		}
		stepOutcome = classifyStepError(ctx, err)
		rec("error", res.ApprovalID)
		g.auditCall(ctx, t, tool, args, res, approvedBy)
		return res, nil
	}
	res.Result, _ = redact.JSON(out)
	status := "ok"
	if tool.Verify != nil {
		if verr := tool.Verify(env, args, plan, out); verr != nil {
			res.Error = "验证失败: " + verr.Error()
			status = "error"
			if tool.Compensate != nil {
				if cerr := tool.Compensate(env, args, plan, out); cerr != nil {
					res.Error += "; 补偿失败: " + cerr.Error()
				} else {
					status = "compensated"
					res.Error += "; 已执行补偿: " + plan.Rollback
				}
			}
		}
	}
	if status == "ok" {
		stepOutcome = grants.StepSucceeded
	} else {
		// Verification failed (with or without compensation): the executor reported failure.
		stepOutcome = grants.StepFailed
	}
	rec(status, res.ApprovalID)
	g.auditCall(ctx, t, tool, args, res, approvedBy)
	if tool.Verify != nil && tool.Risk != policy.RiskRead {
		if err := g.recordVerification(ctx, t, res.ToolCallID, status == "ok"); err != nil {
			slog.Error("记录变更验证结果失败", "toolCall", res.ToolCallID, "err", err)
			return res, fmt.Errorf("变更已执行，验证结果持久化失败，请人工核查（调用 %s）", res.ToolCallID)
		}
	}
	return res, nil
}

// classifyStepError maps a tool error to a step outcome. Timeouts and cancellations are
// "unknown" (the change may or may not have happened) and never unlock an automatic retry;
// any other error returned by the tool is an explicit failure.
func classifyStepError(ctx context.Context, err error) grants.StepResult {
	if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return grants.StepUnknown
	}
	return grants.StepFailed
}

// recordStepResult writes the outcome of a consumed mutating attempt back to the grant store.
// A failed write leaves the attempt pending, which blocks retries (fail-closed).
func (g *Gateway) recordStepResult(ctx context.Context, t *taskCtx, invocation string, attempt int, outcome grants.StepResult, detail string) {
	if g.grantAuth == nil {
		return
	}
	err := g.grantAuth.RecordStepResult(context.WithoutCancel(ctx), grants.StepResultRequest{
		GrantID: t.GrantID, InvocationID: invocation, Result: outcome, Actor: "bot:" + t.BotName, Detail: detail,
	})
	if err != nil {
		slog.Error("回写变更步骤执行结果失败", "grant", t.GrantID, "invocation", invocation, "attempt", attempt, "result", outcome, "err", err)
	}
}

func normalize(v map[string]any) any {
	b, _ := json.Marshal(v)
	out, _ := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	return out
}

func (g *Gateway) record(ctx context.Context, t *taskCtx, req InvokeRequest, res *InvokeResult, approval string) {
	if g.recordFn != nil {
		g.recordFn(ctx, t, req, res, approval)
		return
	}
	if g.pool == nil {
		return
	}
	var approvalID any
	if approval != "" {
		approvalID = approval
	}
	var errJSON any
	if res.Error != "" {
		errJSON = map[string]any{"message": res.Error, "reasons": res.Reasons}
	}
	sandbox := ""
	for _, r := range res.Reasons {
		if strings.HasPrefix(r, "sandbox:") {
			sandbox = strings.TrimPrefix(r, "sandbox:")
		}
	}
	result := map[string]any{"result": res.Result}
	if res.Plan != nil {
		result["plan"] = res.Plan
	}
	args, _ := redact.JSON(req.Args)
	_, err := g.pool.Exec(ctx, `INSERT INTO tool_calls(id, task_id, step_idx, bot_id, tool, args, risk, decision, status, dry_run, result, error, approval_id, sandbox_id, duration_ms)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,NULLIF($14,''),$15)`,
		res.ToolCallID, t.ID, req.StepIdx, t.BotID, req.Tool, args, orRead(res.Risk), orDeny(res.Decision), res.Status,
		res.Status == "proposed" || res.Status == "approval_required", result, errJSON, approvalID, sandbox, res.DurationMs)
	if err != nil {
		slog.Error("record tool call", "err", err)
	}
	if res.Status == "denied" || res.Status == "rejected" {
		_ = audit.Record(ctx, g.pool, audit.Entry{Actor: "bot:" + t.BotName, OnBehalfOf: t.Requester.Name, Action: "tool." + res.Status,
			Target: "task:" + t.ID, Detail: map[string]any{"tool": req.Tool, "args": args, "reason": res.Error, "toolCall": res.ToolCallID}})
	}
}

func orRead(s string) string {
	if s == "" {
		return policy.RiskRead
	}
	return s
}

func orDeny(s string) string {
	if s == "" {
		return policy.Deny
	}
	return s
}

func (g *Gateway) auditCall(ctx context.Context, t *taskCtx, tool *Tool, args Args, res *InvokeResult, approvedBy string) {
	if g.auditFn != nil {
		g.auditFn(ctx, t, tool, args, res, approvedBy)
		return
	}
	if g.pool == nil {
		return
	}
	if tool.Risk == policy.RiskRead && res.Status == "ok" {
		return // read calls are kept in tool_calls; the audit chain holds actions and decisions
	}
	a, _ := redact.JSON(map[string]any(args))
	detail := map[string]any{"tool": tool.Name, "args": a, "status": res.Status, "risk": res.Risk, "toolCall": res.ToolCallID}
	if res.Plan != nil {
		detail["plan"] = res.Plan.Summary
		detail["precondition"] = res.Plan.Precondition
	}
	if res.Error != "" {
		detail["error"] = res.Error
	}
	_ = audit.Record(ctx, g.pool, audit.Entry{Actor: "bot:" + t.BotName, OnBehalfOf: t.Requester.Name, ApprovedBy: approvedBy,
		Action: "tool.execute", Target: "task:" + t.ID, Detail: detail})
}

func (g *Gateway) requestApproval(ctx context.Context, t *taskCtx, req InvokeRequest, res *InvokeResult, d policy.Decision, digest string, review critic.Result) (string, error) {
	tx, err := g.pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	args, _ := redact.JSON(req.Args)
	summary := map[string]any{"critic": review, "tool": req.Tool, "args": args, "risk": d.Risk, "plan": res.Plan, "reasons": d.Reasons,
		"bot": t.BotName, "botVersion": t.BotVersion, "requester": t.Requester.Name, "owner": t.Owner.Name}
	var id string
	status := "pending"
	if review.Decision == "deny" {
		status = "rejected"
		d.ApproverRoles = []string{}
	}
	if status == "pending" {
		err = tx.QueryRow(ctx, `SELECT id FROM approvals WHERE task_id=$1 AND digest=$2 AND status='pending' AND summary=$3 AND required=$4`, t.ID, digest, summary, d.ApproverRoles).Scan(&id)
		if err == nil {
			return id, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return "", err
		}
	}
	if _, err = tx.Exec(ctx, `UPDATE approvals SET status='stale' WHERE task_id=$1 AND digest=$2 AND status='pending'`, t.ID, digest); err != nil {
		return "", err
	}
	err = tx.QueryRow(ctx, `INSERT INTO approvals(kind, target_id, bot_id, task_id, title, summary, digest, required, status, requested_by, expires_at)
		VALUES ('tool', $1, $2, $3, $4, $5, $6, $7, $9, $8, now() + interval '24 hours') RETURNING id`,
		res.ToolCallID, t.BotID, t.ID, res.Plan.Summary, summary, digest, d.ApproverRoles, "bot:"+t.BotName, status).Scan(&id)
	if err != nil {
		return "", err
	}
	err = audit.Append(ctx, tx, audit.Entry{Actor: "bot:" + t.BotName, OnBehalfOf: t.Requester.Name, Action: "approval.request",
		Target: "approval:" + id, Detail: map[string]any{"critic": review, "status": status, "tool": req.Tool, "digest": digest, "required": d.ApproverRoles, "task": t.ID}})
	if err != nil {
		return "", err
	}
	return id, tx.Commit(ctx)
}

// consumeApproval atomically marks an approved request as used. The digest must match the
// freshly computed plan, so a resource changed after approval invalidates it.
func (g *Gateway) consumeApproval(ctx context.Context, id, taskID, digest string, need []string) (string, error) {
	tx, err := g.pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)

	var status, stored string
	var required []string
	var decisions []map[string]any
	var exp *time.Time
	err = tx.QueryRow(ctx, `SELECT status, digest, required, decisions, expires_at FROM approvals WHERE id=$1 AND kind='tool' AND task_id=$2 FOR UPDATE`, id, taskID).
		Scan(&status, &stored, &required, &decisions, &exp)
	if err != nil {
		return "", errors.New("审批单不存在")
	}
	if status != "approved" {
		return "", fmt.Errorf("审批单状态为 %s", status)
	}
	if exp != nil && time.Now().After(*exp) {
		return "", errors.New("审批单已过期")
	}
	stale := func(msg string) (string, error) {
		if _, err := tx.Exec(ctx, `UPDATE approvals SET status='stale' WHERE id=$1 AND status='approved'`, id); err != nil {
			return "", err
		}
		if err := tx.Commit(ctx); err != nil {
			return "", err
		}
		return "", errors.New(msg)
	}
	if stored != digest {
		return stale("计划已失效: 目标状态在审批后发生变化，需要重新审批")
	}
	names := map[string]string{"owner": "负责人", "security": "安全"}
	for _, r := range need {
		if !slices.Contains(required, r) {
			var want []string
			for _, x := range need {
				want = append(want, names[x])
			}
			return stale("审批级别不足：本次动作需要" + strings.Join(want, "与") + "审批，请重新发起审批")
		}
	}
	var who []string
	voted := map[string]bool{}
	for _, d := range decisions {
		user, _ := d["user"].(string)
		role, _ := d["role"].(string)
		if d["decision"] != "approve" || user == "" || slices.Contains(who, user) || voted[role] || !slices.Contains(required, role) {
			return stale("审批记录无效，需要重新审批")
		}
		who = append(who, user)
		voted[role] = true
	}
	if len(who) == 0 || slices.ContainsFunc(required, func(r string) bool { return !voted[r] }) {
		return stale("审批记录不完整，需要重新审批")
	}
	if _, err := tx.Exec(ctx, `UPDATE approvals SET status='consumed' WHERE id=$1 AND status='approved' AND digest=$2`, id, digest); err != nil {
		return "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", err
	}
	return strings.Join(who, ","), nil
}

func (g *Gateway) lease(ctx context.Context, t *taskCtx, conn string, write bool) (string, error) {
	key := t.ID + "|" + conn + "|" + fmt.Sprint(write)
	g.mu.Lock()
	l, ok := g.leases[key]
	g.mu.Unlock()
	if ok && time.Until(l.exp) > time.Minute {
		return l.id, nil
	}
	methods := []string{"GET"}
	if t.PlanningRun != "" {
		if write {
			return "", errors.New("规划阶段不签发可写凭据")
		}
		var out struct {
			LeaseID   string    `json:"leaseId"`
			ExpiresAt time.Time `json:"expiresAt"`
		}
		effective := charter.Intersect(charter.Intersect(t.Charter.Spec.Scope, t.Owner.Scopes), t.Requester.Scopes)
		if t.ScopeCap != nil {
			effective = charter.Intersect(effective, *t.ScopeCap)
		}
		if err := g.broker.Do(ctx, "POST", "/v1/leases", map[string]any{"planningRunId": t.PlanningRun, "botId": t.BotID, "connection": conn,
			"scope": map[string]any{"methods": methods, "namespaces": effective.Namespaces, "repos": effective.Repos}, "ttlSeconds": 600}, &out); err != nil {
			return "", err
		}
		g.mu.Lock()
		g.leases[key] = leaseRef{out.LeaseID, out.ExpiresAt}
		g.mu.Unlock()
		return out.LeaseID, nil
	}
	if write {
		methods = []string{"GET", "POST", "PATCH", "DELETE"}
	}
	effective := charter.Intersect(charter.Intersect(t.Charter.Spec.Scope, t.Owner.Scopes), t.Requester.Scopes)
	if t.ScopeCap != nil {
		effective = charter.Intersect(effective, *t.ScopeCap)
	}
	scope := map[string]any{"methods": methods, "namespaces": effective.Namespaces, "repos": effective.Repos}
	var out struct {
		LeaseID   string    `json:"leaseId"`
		ExpiresAt time.Time `json:"expiresAt"`
	}
	if err := g.broker.Do(ctx, "POST", "/v1/leases", map[string]any{"taskId": t.ID, "botId": t.BotID, "connection": conn,
		"scope": scope, "ttlSeconds": 900}, &out); err != nil {
		return "", err
	}
	g.mu.Lock()
	g.leases[key] = leaseRef{out.LeaseID, out.ExpiresAt}
	g.mu.Unlock()
	return out.LeaseID, nil
}

func (g *Gateway) sandbox(ctx context.Context, t *taskCtx) (string, error) {
	if t.PlanningRun != "" {
		return "", errors.New("规划阶段不启动沙箱")
	}
	conn, err := g.lifecycle.Acquire(ctx)
	if err != nil {
		return "", err
	}
	defer conn.Release()
	var locked bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock(727011, hashtext($1))`, t.ID).Scan(&locked); err != nil {
		return "", err
	}
	if !locked {
		return "", errors.New("sandbox claim already in progress")
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var unlocked bool
		if err := conn.QueryRow(unlockCtx, `SELECT pg_advisory_unlock(727011, hashtext($1))`, t.ID).Scan(&unlocked); err != nil || !unlocked {
			conn.Discard()
		}
	}()
	var id, status, image, botID string
	if err := conn.QueryRow(ctx, `SELECT s.id, s.status, s.image, s.bot_id::text FROM sandboxes s JOIN tasks t ON t.id=s.task_id WHERE s.task_id=$1 AND s.destroyed_at IS NULL AND t.finished_at IS NULL LIMIT 1`, t.ID).Scan(&id, &status, &image, &botID); err == nil {
		if status == "running" {
			g.mu.Lock()
			g.boxes[t.ID] = id
			g.mu.Unlock()
			return id, nil
		}
		if status != "claiming" {
			return "", fmt.Errorf("sandbox %s is not ready: %s", id, status)
		}
		if g.sbx == nil {
			return "", errors.New("sandbox provider is not configured")
		}
		retryTask := *t
		retryTask.Image, retryTask.BotID = image, botID
		out, err := claimPublishedSandbox(ctx, conn, g.sbx, &retryTask, id, true)
		if err != nil {
			return "", err
		}
		g.mu.Lock()
		g.boxes[t.ID] = out.ID
		g.mu.Unlock()
		return out.ID, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	if t.Image == "" {
		return "", errors.New("角色未配置沙箱镜像")
	}
	if g.sbx == nil {
		return "", errors.New("sandbox provider is not configured")
	}
	out, err := publishSandbox(ctx, conn, g.sbx, t)
	if err != nil {
		return "", err
	}
	g.lifecycle.Audit(ctx, audit.Entry{Actor: "bot:" + t.BotName, OnBehalfOf: t.Requester.Name, Action: "sandbox.create",
		Target: "sandbox:" + out.ID, Detail: map[string]any{"task": t.ID, "image": t.Image, "level": "S1", "limits": out.Limits, "network": "none"}})
	g.mu.Lock()
	g.boxes[t.ID] = out.ID
	g.mu.Unlock()
	return out.ID, nil
}

func (g *Gateway) execSandbox(ctx context.Context, t *taskCtx, sbx, cmd string, timeout int) (*sandbox.ExecResult, error) {
	if g.sbx == nil {
		return nil, errors.New("sandbox provider is not configured")
	}
	res, err := g.sbx.Exec(ctx, sbx, sandbox.ExecRequest{Command: cmd, TimeoutSec: timeout, Actor: "bot:" + t.BotName})
	if err != nil {
		return nil, err
	}
	if _, err := g.lifecycle.Exec(ctx, `INSERT INTO sandbox_sessions(sandbox_id, task_id, actor, command, exit_code, duration_ms, recording) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		sbx, t.ID, "bot:"+t.BotName, cmd, res.ExitCode, res.DurationMs, res.Cast); err != nil {
		slog.Error("record sandbox session", "err", err)
	}
	return &res, nil
}

// pipeArchive streams a git archive from the broker into the sandbox; credentials stay in the broker.
func (g *Gateway) pipeArchive(ctx context.Context, lease, repo, ref, sbx string) (int64, error) {
	body, _ := json.Marshal(map[string]any{"leaseId": lease, "repo": repo, "ref": ref})
	req, _ := http.NewRequestWithContext(ctx, "POST", g.broker.Base+"/v1/git/archive", bytes.NewReader(body))
	httpx.SetTraceHeader(req)
	req.Header.Set("Authorization", "Bearer "+g.broker.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 5 * time.Minute}).Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return 0, fmt.Errorf("检出失败: %s", strings.TrimSpace(string(b)))
	}
	counter := &countReader{r: resp.Body}
	if g.sbx == nil {
		return 0, errors.New("sandbox provider is not configured")
	}
	if err := g.sbx.Archive(ctx, sbx, "repo", counter); err != nil {
		return 0, err
	}
	return counter.n, nil
}

type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// Finish destroys the task sandbox and revokes credentials.
func (g *Gateway) Finish(ctx context.Context, taskID, reason string) error {
	unlock := g.lockTask(taskID)
	defer unlock()
	if _, err := g.lifecycle.Exec(ctx, `DELETE FROM resource_locks WHERE task_id=$1`, taskID); err != nil {
		return err
	}
	g.mu.Lock()
	delete(g.boxes, taskID)
	for k := range g.leases {
		if strings.HasPrefix(k, taskID+"|") {
			delete(g.leases, k)
		}
	}
	g.mu.Unlock()
	rows, err := g.lifecycle.Query(ctx, `SELECT id, bot_id, created_at FROM sandboxes WHERE task_id=$1 AND destroyed_at IS NULL`, taskID)
	if err != nil {
		return err
	}
	type box struct {
		id, bot string
		at      time.Time
	}
	var boxes []box
	for rows.Next() {
		var b box
		if err := rows.Scan(&b.id, &b.bot, &b.at); err != nil {
			rows.Close()
			return err
		}
		boxes = append(boxes, b)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	// A sandbox that fails to tear down must not keep leases or the grant alive:
	// collect teardown errors, always revoke, then report them together.
	var finishErrs []error
	for _, b := range boxes {
		if g.sbx == nil {
			finishErrs = append(finishErrs, errors.New("sandbox provider is not configured"))
			break
		}
		out, err := g.sbx.Finish(ctx, b.id)
		if err != nil {
			finishErrs = append(finishErrs, fmt.Errorf("destroy sandbox %s: %w", b.id, err))
			continue
		}
		secs := time.Since(b.at).Seconds()
		_, _ = g.lifecycle.Exec(ctx, `UPDATE sandboxes SET status='destroyed', destroyed_at=now(), files=$2, destroy_reason=$3 WHERE id=$1`, b.id, orEmptyList(out.Files), reason)
		_, _ = g.lifecycle.Exec(ctx, `INSERT INTO usage_ledger(bot_id, task_id, kind, sandbox_seconds) VALUES ($1,$2,'sandbox',$3)`, b.bot, taskID, secs)
		g.lifecycle.Audit(ctx, audit.Entry{Actor: "system:gateway", Action: "sandbox.destroy", Target: "sandbox:" + b.id,
			Detail: map[string]any{"task": taskID, "reason": reason, "files": orEmptyList(out.Files), "seconds": int(secs)}})
	}
	// needs_human only pauses for a person (补充信息后继续 / 单步重试): resources are released but
	// the grant stays open until its TTL, a stop, or the task's real terminal state.
	if g.grantAuth != nil && reason != "needs_human" {
		if err := g.grantAuth.CompleteTaskGrant(ctx, taskID, "system:gateway", reason); err != nil {
			slog.Warn("complete task grant", "task", taskID, "err", err)
		}
	}
	finishErrs = append(finishErrs, g.broker.Do(ctx, "POST", "/v1/leases/revoke", map[string]any{"taskId": taskID}, nil))
	return errors.Join(finishErrs...)
}

func orEmptyList(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (g *Gateway) freeze(pause bool) http.HandlerFunc {
	return httpx.Handler(func(w http.ResponseWriter, r *http.Request) error {
		id := r.PathValue("id")
		rows, err := g.lifecycle.Query(r.Context(), `SELECT id FROM sandboxes WHERE task_id=$1 AND destroyed_at IS NULL`, id)
		if err != nil {
			return err
		}
		list, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		status := "running"
		if pause {
			status = "frozen"
		}
		for _, s := range list {
			if g.sbx == nil {
				return errors.New("sandbox provider is not configured")
			}
			var err error
			if pause {
				err = g.sbx.Pause(r.Context(), s)
			} else {
				err = g.sbx.Resume(r.Context(), s)
			}
			if err != nil {
				return err
			}
			_, _ = g.lifecycle.Exec(r.Context(), `UPDATE sandboxes SET status=$2 WHERE id=$1`, s, status)
		}
		httpx.JSON(w, http.StatusOK, map[string]any{"sandboxes": list, "status": status})
		return nil
	})
}

// Handler returns the gateway HTTP API.
func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /v1/tools", httpx.Handler(func(w http.ResponseWriter, r *http.Request) error {
		httpx.JSON(w, http.StatusOK, map[string]any{"tools": g.Catalog()})
		return nil
	}))
	mux.Handle("POST /v1/invoke", httpx.Handler(func(w http.ResponseWriter, r *http.Request) error {
		var req InvokeRequest
		if err := httpx.Decode(r, 1<<20, &req); err != nil {
			return err
		}
		res, err := g.Invoke(r.Context(), req)
		if err != nil {
			return err
		}
		httpx.JSON(w, http.StatusOK, res)
		return nil
	}))
	mux.Handle("POST /v1/plan-invoke", httpx.Handler(func(w http.ResponseWriter, r *http.Request) error {
		var req PlanInvokeRequest
		if err := httpx.Decode(r, 1<<20, &req); err != nil {
			return err
		}
		res, err := g.PlanInvoke(r.Context(), req)
		if err != nil {
			return err
		}
		httpx.JSON(w, http.StatusOK, res)
		return nil
	}))
	g.inflightRoutes(mux)
	mux.Handle("POST /v1/tasks/{id}/freeze", g.freeze(true))
	mux.Handle("POST /v1/tasks/{id}/thaw", g.freeze(false))
	mux.Handle("POST /v1/tasks/{id}/finish", httpx.Handler(func(w http.ResponseWriter, r *http.Request) error {
		var req struct {
			Reason string `json:"reason"`
		}
		_ = httpx.Decode(r, 4096, &req)
		if err := g.Finish(r.Context(), r.PathValue("id"), req.Reason); err != nil {
			return err
		}
		httpx.JSON(w, http.StatusOK, map[string]any{"ok": true})
		return nil
	}))
	mux.Handle("POST /v1/sandboxes/{id}/purge", httpx.Handler(func(w http.ResponseWriter, r *http.Request) error {
		purger, ok := g.sbx.(sandbox.Purger)
		if !ok {
			return errors.New("sandbox provider does not support purge")
		}
		var req sandbox.PurgeRequest
		if err := httpx.Decode(r, 1<<14, &req); err != nil {
			return err
		}
		out, err := purger.Purge(r.Context(), r.PathValue("id"), req)
		if err != nil {
			return err
		}
		httpx.JSON(w, http.StatusOK, out)
		return nil
	}))
	mux.Handle("GET /v1/sandboxes", httpx.Handler(func(w http.ResponseWriter, r *http.Request) error {
		if g.sbx == nil {
			return errors.New("sandbox provider is not configured")
		}
		out, err := g.sbx.List(r.Context())
		if err != nil {
			return err
		}
		httpx.JSON(w, http.StatusOK, out)
		return nil
	}))
	return httpx.Trace(mux)
}
