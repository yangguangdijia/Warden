package gateway

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/policy"
	"github.com/yangguangdijia/warden/internal/ids"
)

func testCharter(t *testing.T) *charter.Charter {
	t.Helper()
	c := &charter.Charter{
		APIVersion: "warden/v1",
		Kind:       "Charter",
		Metadata:   charter.Metadata{Name: "order-sre", Owner: "owner-1", Team: "sre"},
		Spec: charter.Spec{
			Role:     "sre-k8s",
			Scope:    charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}},
			Autonomy: charter.Autonomy{Level: "L2", MaxLevel: "L2"},
			Tools:    charter.Tools{Allow: []string{"k8s.get", "k8s.logs", "bot.delegate", "test.read"}},
			Risk:     charter.Risk{Change: "require_approval", High: "require_approval"},
			Sandbox:  charter.Sandbox{MaxLevel: "S1"},
		},
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("validate charter: %v", err)
	}
	return c
}

func newTestGateway(t *testing.T, gate *grants.Gate, store *grants.MemoryStore, task *taskCtx) (*Gateway, *int) {
	t.Helper()
	g, err := New(nil, Config{Gate: gate, GrantAuthorizer: store})
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	runs := 0
	if err := g.Register(&Tool{
		Name:        "test.read",
		Risk:        policy.RiskRead,
		Description: "isolated test read tool",
		Schema: `{"type":"object","additionalProperties":false,"properties":{
			"cluster":{"type":"string"},
			"namespace":{"type":"string"}
		}}`,
		Target: func(a Args) policy.Target {
			cl, _ := a["cluster"].(string)
			ns, _ := a["namespace"].(string)
			return policy.Target{Cluster: cl, Namespace: ns}
		},
		Run: func(_ *Env, a Args, _ *Plan) (any, error) {
			runs++
			cl, _ := a["cluster"].(string)
			ns, _ := a["namespace"].(string)
			return map[string]any{"ok": true, "cluster": cl, "namespace": ns}, nil
		},
	}); err != nil {
		t.Fatalf("register test.read: %v", err)
	}
	g.loadTaskFn = func(context.Context, string) (*taskCtx, error) { return task, nil }
	g.estopFn = func(context.Context, *taskCtx) (string, error) { return "", nil }
	g.recordFn = func(context.Context, *taskCtx, InvokeRequest, *InvokeResult, string) {}
	g.auditFn = func(context.Context, *taskCtx, *Tool, Args, *InvokeResult, string) {}
	return g, &runs
}

func newTestTask(t *testing.T, grantID string) *taskCtx {
	t.Helper()
	scope := charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}}
	return &taskCtx{
		ID:             ids.UUID(),
		BotID:          ids.UUID(),
		BotName:        "order-sre",
		Team:           "sre",
		Status:         "running",
		BotStatus:      "running",
		Role:           "sre-k8s",
		BotVersion:     1,
		CurrentVersion: 1,
		Trust:          2,
		GrantID:        grantID,
		Charter:        testCharter(t),
		Owner:          subject{ID: ids.UUID(), Name: "owner-1", Scopes: scope},
		Requester:      subject{ID: ids.UUID(), Name: "req-1", Scopes: scope},
		Input:          "inspect lab order",
	}
}

func issueValidGrant(t *testing.T, store *grants.MemoryStore, task *taskCtx, allowlist []string, maxExec int) *grants.ExecutionGrant {
	t.Helper()
	now := time.Date(2026, 4, 21, 12, 0, 0, 0, time.UTC)
	store.Now = func() time.Time { return now }
	grant, err := store.IssueAndBind(task.Team, grants.IssueRequest{
		PlanID:         ids.UUID(),
		Revision:       1,
		Digest:         ids.SHA256("plan-v1"),
		BotID:          task.BotID,
		BotVersion:     task.BotVersion,
		RequestedBy:    task.Requester.ID,
		IssuedByUserID: task.Owner.ID,
		IssuedBy:       "user:" + task.Owner.Name,
		IdempotencyKey: "gw-test-" + ids.UUID()[:8],
		StepAllowlist:  allowlist,
		Charter:        task.Charter,
		OwnerScope:     task.Owner.Scopes,
		RequesterScope: task.Requester.Scopes,
		MaxExecutions:  maxExec,
		TTL:            time.Hour,
		Now:            now,
	}, func(_ *grants.ExecutionGrant) (string, error) {
		return task.ID, nil
	})
	if err != nil {
		t.Fatalf("IssueAndBind: %v", err)
	}
	task.GrantID = grant.ID
	return grant
}

func TestGatewayFailClosedDefaultBlocksInvoke(t *testing.T) {
	store := grants.NewMemoryStore(grants.NewGate(true))
	task := newTestTask(t, "")
	issueValidGrant(t, store, task, []string{"test.read"}, 2)

	// Nil gate in Config must default strictly to fail-closed.
	g, runs := newTestGateway(t, nil, store, task)
	res, err := g.Invoke(context.Background(), InvokeRequest{
		TaskID: task.ID,
		Tool:   "test.read",
		Args:   map[string]any{"cluster": "lab", "namespace": "order"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Status != "denied" || res.Decision != policy.Deny {
		t.Fatalf("expected denied under fail-closed gate, got status=%s decision=%s", res.Status, res.Decision)
	}
	if len(res.Reasons) == 0 || res.Reasons[0] != "execution_disabled" {
		t.Fatalf("expected execution_disabled reason, got %v", res.Reasons)
	}
	if *runs != 0 {
		t.Fatalf("tool must not run when gate is closed, ran %d times", *runs)
	}
}

func TestGatewayBlocksMissingRevokedExpiredOutOfScopeAndEStop(t *testing.T) {
	ctx := context.Background()
	gate := grants.NewGate(true)

	t.Run("missing grant", func(t *testing.T) {
		store := grants.NewMemoryStore(gate)
		task := newTestTask(t, "")
		g, runs := newTestGateway(t, gate, store, task)
		res, err := g.Invoke(ctx, InvokeRequest{TaskID: task.ID, Tool: "test.read", Args: map[string]any{"cluster": "lab", "namespace": "order"}})
		if err != nil {
			t.Fatalf("Invoke error: %v", err)
		}
		if res.Status != "denied" || len(res.Reasons) == 0 || res.Reasons[0] != "execution_grant_required" {
			t.Fatalf("expected execution_grant_required, got status=%s reasons=%v", res.Status, res.Reasons)
		}
		if *runs != 0 {
			t.Fatalf("tool executed without grant")
		}
	})

	t.Run("out of allowlist", func(t *testing.T) {
		store := grants.NewMemoryStore(gate)
		task := newTestTask(t, "")
		issueValidGrant(t, store, task, []string{"k8s.get"}, 2)
		g, runs := newTestGateway(t, gate, store, task)
		res, err := g.Invoke(ctx, InvokeRequest{TaskID: task.ID, Tool: "test.read", Args: map[string]any{"cluster": "lab", "namespace": "order"}})
		if err != nil {
			t.Fatalf("Invoke error: %v", err)
		}
		if res.Status != "denied" || len(res.Reasons) == 0 || res.Reasons[0] != "grant_tool_denied" {
			t.Fatalf("expected grant_tool_denied, got status=%s reasons=%v", res.Status, res.Reasons)
		}
		if *runs != 0 {
			t.Fatalf("tool outside allowlist must not execute")
		}
	})

	t.Run("out of target scope", func(t *testing.T) {
		store := grants.NewMemoryStore(gate)
		task := newTestTask(t, "")
		issueValidGrant(t, store, task, []string{"test.read"}, 2)
		g, runs := newTestGateway(t, gate, store, task)
		res, err := g.Invoke(ctx, InvokeRequest{TaskID: task.ID, Tool: "test.read", Args: map[string]any{"cluster": "prod", "namespace": "order"}})
		if err != nil {
			t.Fatalf("Invoke error: %v", err)
		}
		if res.Status != "denied" || len(res.Reasons) == 0 || res.Reasons[0] != "grant_scope_denied" {
			t.Fatalf("expected grant_scope_denied, got status=%s reasons=%v", res.Status, res.Reasons)
		}
		if *runs != 0 {
			t.Fatalf("out-of-scope tool must not execute")
		}
	})

	t.Run("revoked grant", func(t *testing.T) {
		store := grants.NewMemoryStore(gate)
		task := newTestTask(t, "")
		grant := issueValidGrant(t, store, task, []string{"test.read"}, 2)
		if _, err := store.Revoke(ctx, grants.RevokeRequest{GrantID: grant.ID, Actor: "user:admin", Reason: "manual revoke"}); err != nil {
			t.Fatalf("Revoke: %v", err)
		}
		g, runs := newTestGateway(t, gate, store, task)
		res, err := g.Invoke(ctx, InvokeRequest{TaskID: task.ID, Tool: "test.read", Args: map[string]any{"cluster": "lab", "namespace": "order"}})
		if err != nil {
			t.Fatalf("Invoke error: %v", err)
		}
		if res.Status != "denied" || len(res.Reasons) == 0 || res.Reasons[0] != "grant_revoked" {
			t.Fatalf("expected grant_revoked, got status=%s reasons=%v", res.Status, res.Reasons)
		}
		if *runs != 0 {
			t.Fatalf("revoked grant must not execute")
		}
	})

	t.Run("expired grant", func(t *testing.T) {
		store := grants.NewMemoryStore(gate)
		task := newTestTask(t, "")
		grant := issueValidGrant(t, store, task, []string{"test.read"}, 2)
		store.Now = func() time.Time { return grant.ExpiresAt.Add(time.Minute) }
		g, runs := newTestGateway(t, gate, store, task)
		res, err := g.Invoke(ctx, InvokeRequest{TaskID: task.ID, Tool: "test.read", Args: map[string]any{"cluster": "lab", "namespace": "order"}})
		if err != nil {
			t.Fatalf("Invoke error: %v", err)
		}
		if res.Status != "denied" || len(res.Reasons) == 0 || res.Reasons[0] != "grant_expired" {
			t.Fatalf("expected grant_expired, got status=%s reasons=%v", res.Status, res.Reasons)
		}
		if *runs != 0 {
			t.Fatalf("expired grant must not execute")
		}
	})

	t.Run("estop active blocks immediately", func(t *testing.T) {
		store := grants.NewMemoryStore(gate)
		task := newTestTask(t, "")
		issueValidGrant(t, store, task, []string{"test.read"}, 2)
		g, runs := newTestGateway(t, gate, store, task)
		g.estopFn = func(context.Context, *taskCtx) (string, error) { return "incident-42", nil }
		res, err := g.Invoke(ctx, InvokeRequest{TaskID: task.ID, Tool: "test.read", Args: map[string]any{"cluster": "lab", "namespace": "order"}})
		if err != nil {
			t.Fatalf("Invoke error: %v", err)
		}
		if res.Status != "denied" || len(res.Reasons) == 0 || res.Reasons[0] != "estop_active" {
			t.Fatalf("expected estop_active, got status=%s reasons=%v", res.Status, res.Reasons)
		}
		if *runs != 0 {
			t.Fatalf("tool must not execute under estop")
		}
	})
}

func TestGatewayValidGrantExecutesAndEnforcesConsumptionLimit(t *testing.T) {
	ctx := context.Background()
	gate := grants.NewGate(true)
	store := grants.NewMemoryStore(gate)
	task := newTestTask(t, "")
	grant := issueValidGrant(t, store, task, []string{"test.read"}, 1)
	g, runs := newTestGateway(t, gate, store, task)

	// Read-only invocations are authorized within the grant TTL and do not spend maxExecutions.
	for i := 1; i <= 2; i++ {
		res, err := g.Invoke(ctx, InvokeRequest{TaskID: task.ID, Tool: "test.read", Args: map[string]any{"cluster": "lab", "namespace": "order"}})
		if err != nil {
			t.Fatalf("Invoke %d error: %v", i, err)
		}
		if res.Status != "ok" || res.Decision != policy.Allow {
			t.Fatalf("expected ok/allow on valid grant, got status=%s decision=%s err=%s", res.Status, res.Decision, res.Error)
		}
	}
	if *runs != 2 {
		t.Fatalf("expected 2 runs, got %d", *runs)
	}
	stored, err := store.Get(grant.ID)
	if err != nil {
		t.Fatalf("store.Get: %v", err)
	}
	if stored.Status != grants.StatusActive || stored.ExecutionsUsed != 0 {
		t.Fatalf("expected active grant with 0 uses, got status=%s used=%d", stored.Status, stored.ExecutionsUsed)
	}

	// Once the grant is consumed (task finished), further calls are blocked.
	if err := store.CompleteTaskGrant(ctx, task.ID, "", "done"); err != nil {
		t.Fatal(err)
	}
	res2, err := g.Invoke(ctx, InvokeRequest{TaskID: task.ID, Tool: "test.read", Args: map[string]any{"cluster": "lab", "namespace": "order"}})
	if err != nil {
		t.Fatalf("post-consume Invoke error: %v", err)
	}
	if res2.Status != "denied" || len(res2.Reasons) == 0 || res2.Reasons[0] != "grant_consumed" {
		t.Fatalf("expected grant_consumed on replay, got status=%s reasons=%v", res2.Status, res2.Reasons)
	}
	if *runs != 2 {
		t.Fatalf("consumed grant must not execute tool, got %d runs", *runs)
	}
}

func TestGrantNotConsumedBeforeExecution(t *testing.T) {
	for _, tc := range []struct {
		name   string
		setup  func(*Gateway, *taskCtx)
		tool   string
		args   map[string]any
		status string
	}{
		{"policy denied", func(_ *Gateway, task *taskCtx) { task.BotStatus = "disabled" }, "test.read", map[string]any{"cluster": "lab", "namespace": "order"}, "denied"},
		{"proposed", func(g *Gateway, task *taskCtx) {
			task.Charter.Spec.Tools.Allow = append(task.Charter.Spec.Tools.Allow, "test.change")
			if err := g.Register(fakeChange("test.change", &fakeRuns{}, "undo", nil)); err != nil {
				t.Fatal(err)
			}
		}, "test.change", map[string]any{"cluster": "lab", "namespace": "order", "deployment": "app"}, "proposed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gate := grants.NewGate(true)
			store := grants.NewMemoryStore(gate)
			task := newTestTask(t, "")
			g, runs := newTestGateway(t, gate, store, task)
			tc.setup(g, task)
			grant := issueValidGrant(t, store, task, []string{tc.tool}, 1)
			res, err := g.Invoke(context.Background(), InvokeRequest{TaskID: task.ID, Tool: tc.tool, Args: tc.args, ProposeOnly: true})
			if err != nil || res.Status != tc.status {
				t.Fatalf("Invoke = %#v, %v; want %s", res, err, tc.status)
			}
			stored, err := store.Get(grant.ID)
			if err != nil || stored.ExecutionsUsed != 0 || *runs != 0 {
				t.Fatalf("grant = %#v, runs = %d, err = %v", stored, *runs, err)
			}
		})
	}
}

func TestGrantRevokedDuringPlanPreventsExecution(t *testing.T) {
	ctx := context.Background()
	gate := grants.NewGate(true)
	store := grants.NewMemoryStore(gate)
	task := newTestTask(t, "")
	grant := issueValidGrant(t, store, task, []string{"test.read"}, 1)
	g, runs := newTestGateway(t, gate, store, task)
	g.tools["test.read"].Plan = func(*Env, Args) (*Plan, error) {
		_, err := store.Revoke(ctx, grants.RevokeRequest{GrantID: grant.ID, Actor: "user:admin", Reason: "revoked during plan"})
		return &Plan{}, err
	}
	res, err := g.Invoke(ctx, InvokeRequest{TaskID: task.ID, Tool: "test.read", Args: map[string]any{"cluster": "lab", "namespace": "order"}})
	if err != nil || res.Status != "denied" || len(res.Reasons) == 0 || res.Reasons[0] != "grant_revoked" || *runs != 0 {
		t.Fatalf("Invoke = %#v, runs = %d, err = %v", res, *runs, err)
	}
	stored, err := store.Get(grant.ID)
	if err != nil || stored.ExecutionsUsed != 0 {
		t.Fatalf("grant = %#v, err = %v", stored, err)
	}
}

func TestDelegateDirectBypassBlocked(t *testing.T) {
	ctx := context.Background()
	gate := grants.NewGate(true)
	store := grants.NewMemoryStore(gate)
	task := newTestTask(t, "")
	issueValidGrant(t, store, task, []string{"bot.delegate"}, 2)
	g, _ := newTestGateway(t, gate, store, task)

	res, err := g.Invoke(ctx, InvokeRequest{
		TaskID: task.ID,
		Tool:   "bot.delegate",
		Args:   map[string]any{"bot": "helper-bot", "note": "please restart"},
	})
	if err != nil {
		t.Fatalf("Invoke error: %v", err)
	}
	if res.Status != "error" || !strings.Contains(res.Error, "bot.delegate") {
		t.Fatalf("expected bot.delegate direct dispatch block error, got status=%s err=%q", res.Status, res.Error)
	}
}
