package grants

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/policy"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/ids"
)

func sampleCharter(t *testing.T) *charter.Charter {
	t.Helper()
	c := &charter.Charter{
		APIVersion: "warden/v1",
		Kind:       "Charter",
		Metadata:   charter.Metadata{Name: "ops-bot", Owner: "owner", Team: "orders"},
		Spec: charter.Spec{
			Role:     "k8s-troubleshooter",
			Scope:    charter.Scope{Clusters: []string{"lab", "staging"}, Namespaces: []string{"demo", "orders"}, Repos: []string{"org/app"}},
			Autonomy: charter.Autonomy{Level: "L2", MaxLevel: "L2"},
			Tools:    charter.Tools{Allow: []string{"k8s.read.*", "k8s.restart"}},
			Risk:     charter.Risk{Change: "require_approval", High: "require_approval"},
			Sandbox:  charter.Sandbox{MaxLevel: "S1"},
		},
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

func baseIssueReq(t *testing.T, now time.Time) IssueRequest {
	t.Helper()
	return IssueRequest{
		PlanID:         ids.UUID(),
		Revision:       1,
		Digest:         ids.SHA256("plan-v1"),
		BotID:          ids.UUID(),
		BotVersion:     1,
		RequestedBy:    ids.UUID(),
		IssuedByUserID: ids.UUID(),
		IssuedBy:       "user:owner",
		IdempotencyKey: "approve-1",
		StepAllowlist:  []string{"k8s.read.pods"},
		Charter:        sampleCharter(t),
		OwnerScope:     charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"demo", "orders"}, Repos: []string{"org/app"}},
		RequesterScope: charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"demo"}, Repos: []string{"org/app"}},
		MaxExecutions:  2,
		TTL:            30 * time.Minute,
		PlanExpiresAt:  now.Add(24 * time.Hour),
		Now:            now,
	}
}

func TestGateFailClosedDefault(t *testing.T) {
	var zero Gate
	var nilGate *Gate
	if zero.Enabled() || nilGate.Enabled() || FailClosedGate().Enabled() {
		t.Fatal("default/nil/fail-closed gate must be disabled")
	}
	for _, val := range []string{"", "false", "0", "1", "yes", "on"} {
		t.Setenv("WARDEN_EXECUTION_ENABLED", val)
		if GateFromEnv().Enabled() {
			t.Fatalf("WARDEN_EXECUTION_ENABLED=%q must remain closed", val)
		}
	}
	t.Setenv("WARDEN_EXECUTION_ENABLED", "true")
	if !GateFromEnv().Enabled() {
		t.Fatal("explicit WARDEN_EXECUTION_ENABLED=true should enable gate")
	}
}

func TestLifecycleTransitions(t *testing.T) {
	allowed := [][2]Status{
		{StatusIssued, StatusActive},
		{StatusIssued, StatusConsumed},
		{StatusIssued, StatusRevoked},
		{StatusIssued, StatusExpired},
		{StatusActive, StatusConsumed},
		{StatusActive, StatusRevoked},
		{StatusActive, StatusExpired},
	}
	for _, pair := range allowed {
		if !CanTransition(pair[0], pair[1]) {
			t.Errorf("expected transition %s -> %s to be allowed", pair[0], pair[1])
		}
	}
	forbidden := [][2]Status{
		{StatusIssued, StatusIssued},
		{StatusActive, StatusIssued},
		{StatusConsumed, StatusActive},
		{StatusConsumed, StatusRevoked},
		{StatusRevoked, StatusActive},
		{StatusRevoked, StatusIssued},
		{StatusExpired, StatusActive},
		{StatusExpired, StatusConsumed},
	}
	for _, pair := range forbidden {
		if CanTransition(pair[0], pair[1]) {
			t.Errorf("transition %s -> %s must be forbidden", pair[0], pair[1])
		}
	}
}

func TestValidateIssueBoundaries(t *testing.T) {
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)

	t.Run("valid narrows scope and caps expiry", func(t *testing.T) {
		req := baseIssueReq(t, now)
		req.PlanExpiresAt = now.Add(10 * time.Minute)
		g, err := ValidateIssue(req)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if g.Status != StatusIssued {
			t.Fatalf("status=%s, want issued", g.Status)
		}
		if !g.ExpiresAt.Equal(now.Add(10 * time.Minute)) {
			t.Fatalf("expiry not capped at plan expiry: %v", g.ExpiresAt)
		}
		if len(g.TargetScope.Clusters) != 1 || g.TargetScope.Clusters[0] != "lab" ||
			len(g.TargetScope.Namespaces) != 1 || g.TargetScope.Namespaces[0] != "demo" {
			t.Fatalf("scope not intersected tightly: %+v", g.TargetScope)
		}
	})

	t.Run("rejects self approval", func(t *testing.T) {
		req := baseIssueReq(t, now)
		req.IssuedByUserID = req.RequestedBy
		if _, err := ValidateIssue(req); err == nil {
			t.Fatal("expected self approval rejection")
		}
	})

	t.Run("rejects empty wildcard redline and non-charter tools", func(t *testing.T) {
		cases := [][]string{
			nil,
			{"*"},
			{"*secret*"},
			{"k8s.read.secrets"},
			{"host.exec"},
			{"db.drop_table"},
			{"k8s.delete.pod"}, // not in charter allowlist
		}
		for _, allow := range cases {
			req := baseIssueReq(t, now)
			req.StepAllowlist = allow
			if _, err := ValidateIssue(req); err == nil {
				t.Errorf("expected allowlist %v to be rejected", allow)
			}
		}
	})

	t.Run("rejects bad TTL and expired plan", func(t *testing.T) {
		req := baseIssueReq(t, now)
		req.TTL = 10 * time.Second
		if _, err := ValidateIssue(req); err == nil {
			t.Fatal("expected too-short TTL error")
		}
		req = baseIssueReq(t, now)
		req.TTL = 48 * time.Hour
		if _, err := ValidateIssue(req); err == nil {
			t.Fatal("expected too-long TTL error")
		}
		req = baseIssueReq(t, now)
		req.PlanExpiresAt = now.Add(-time.Second)
		if _, err := ValidateIssue(req); err == nil {
			t.Fatal("expected expired plan error")
		}
	})
}

func TestMemoryStoreAtomicRollback(t *testing.T) {
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		name  string
		setup func(s *MemoryStore)
		enq   func(g *ExecutionGrant) (string, error)
	}{
		{
			name:  "fail on issue",
			setup: func(s *MemoryStore) { s.FailOnIssue = errors.New("db issue fail") },
			enq:   func(g *ExecutionGrant) (string, error) { return ids.UUID(), nil },
		},
		{
			name:  "fail on enqueue",
			setup: func(s *MemoryStore) {},
			enq:   func(g *ExecutionGrant) (string, error) { return "", errors.New("enqueue fail") },
		},
		{
			name:  "fail on bind",
			setup: func(s *MemoryStore) { s.FailOnBind = errors.New("bind fail") },
			enq:   func(g *ExecutionGrant) (string, error) { return ids.UUID(), nil },
		},
		{
			name:  "fail on audit",
			setup: func(s *MemoryStore) { s.FailOnAudit = errors.New("audit fail") },
			enq:   func(g *ExecutionGrant) (string, error) { return ids.UUID(), nil },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := NewMemoryStore(NewGate(true))
			store.Now = func() time.Time { return now }
			tc.setup(store)
			if _, err := store.IssueAndBind("orders", baseIssueReq(t, now), tc.enq); err == nil {
				t.Fatalf("expected failure in %s", tc.name)
			}
			if store.Count() != 0 || len(store.Audits()) != 0 {
				t.Fatalf("rollback failed: grants=%d audits=%d", store.Count(), len(store.Audits()))
			}
		})
	}
}

func TestMemoryStoreAuthorizeReplayRevokeExpiryEStop(t *testing.T) {
	ctx := context.Background()
	cur := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	gate := NewGate(false)
	store := NewMemoryStore(gate)
	store.Now = func() time.Time { return cur }

	req := baseIssueReq(t, cur)
	// Fail-closed gate blocks issuance.
	if _, err := store.IssueAndBind("orders", req, func(g *ExecutionGrant) (string, error) { return ids.UUID(), nil }); err == nil {
		t.Fatal("fail-closed gate must reject grant issuance")
	} else if he, ok := err.(*httpx.Error); !ok || he.Code != "execution_grant_unavailable" {
		t.Fatalf("unexpected error: %v", err)
	}

	// Open gate and issue a 2-execution grant.
	gate.Set(true)
	taskID := ids.UUID()
	grant, err := store.IssueAndBind("orders", req, func(g *ExecutionGrant) (string, error) { return taskID, nil })
	if err != nil {
		t.Fatalf("issue grant: %v", err)
	}

	authReq := AuthorizeRequest{
		GrantID:        grant.ID,
		TaskID:         taskID,
		BotID:          req.BotID,
		BotVersion:     req.BotVersion,
		RequestedBy:    req.RequestedBy,
		Team:           "orders",
		ExpectedDigest: req.Digest,
		Tool:           policy.Tool{Name: "k8s.read.pods", Risk: policy.RiskRead},
		Target:         policy.Target{Cluster: "lab", Namespace: "demo"},
		InvocationID:   "call-1",
		Consume:        true,
	}

	// 1. Out-of-allowlist tool denied without consuming budget.
	badTool := authReq
	badTool.Tool = policy.Tool{Name: "k8s.restart", Risk: policy.RiskChange}
	if res, err := store.Authorize(ctx, badTool); err != nil || res.Allowed || res.Code != "grant_tool_denied" {
		t.Fatalf("expected grant_tool_denied, got %+v %v", res, err)
	}

	// 2. Out-of-scope target denied without consuming budget.
	badScope := authReq
	badScope.Target = policy.Target{Cluster: "prod", Namespace: "demo"}
	if res, err := store.Authorize(ctx, badScope); err != nil || res.Allowed || res.Code != "grant_scope_denied" {
		t.Fatalf("expected grant_scope_denied, got %+v %v", res, err)
	}

	// 3. Digest mismatch denied.
	badDigest := authReq
	badDigest.ExpectedDigest = ids.SHA256("tampered")
	if res, err := store.Authorize(ctx, badDigest); err != nil || res.Allowed || res.Code != "grant_digest_mismatch" {
		t.Fatalf("expected grant_digest_mismatch, got %+v %v", res, err)
	}

	// 4. First read-only invocation succeeds, activates the grant, and spends no budget.
	res1, err := store.Authorize(ctx, authReq)
	if err != nil || !res1.Allowed || res1.Grant.Status != StatusActive || res1.Grant.ExecutionsUsed != 0 {
		t.Fatalf("first valid authorize: %+v %v", res1, err)
	}

	// 5. Replaying the exact same InvocationID is blocked.
	if resDup, err := store.Authorize(ctx, authReq); err != nil || resDup.Allowed || resDup.Code != "grant_replay" {
		t.Fatalf("expected grant_replay, got %+v %v", resDup, err)
	}

	// 6/7. Read-only calls may repeat within the TTL beyond maxExecutions without consuming it.
	for i := 2; i <= 5; i++ {
		r := authReq
		r.InvocationID = "call-" + string(rune('0'+i))
		res, err := store.Authorize(ctx, r)
		if err != nil || !res.Allowed || res.Grant.Status != StatusActive || res.Grant.ExecutionsUsed != 0 {
			t.Fatalf("repeat read %d: %+v %v", i, res, err)
		}
	}

	// 8. Test revocation blocks immediately.
	req2 := baseIssueReq(t, cur)
	task2 := ids.UUID()
	grant2, err := store.IssueAndBind("orders", req2, func(g *ExecutionGrant) (string, error) { return task2, nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Revoke(ctx, RevokeRequest{GrantID: grant2.ID, Actor: "user:owner", Reason: "误批撤销"}); err != nil {
		t.Fatal(err)
	}
	if res, err := store.Authorize(ctx, AuthorizeRequest{
		GrantID: grant2.ID, TaskID: task2, BotID: req2.BotID, BotVersion: 1, RequestedBy: req2.RequestedBy, Team: "orders",
		Tool: policy.Tool{Name: "k8s.read.pods", Risk: policy.RiskRead}, Target: policy.Target{Cluster: "lab", Namespace: "demo"}, Consume: true,
	}); err != nil || res.Allowed || res.Code != "grant_revoked" {
		t.Fatalf("expected grant_revoked, got %+v %v", res, err)
	}

	// 9. Test expiry blocks immediately.
	req3 := baseIssueReq(t, cur)
	task3 := ids.UUID()
	grant3, err := store.IssueAndBind("orders", req3, func(g *ExecutionGrant) (string, error) { return task3, nil })
	if err != nil {
		t.Fatal(err)
	}
	cur = cur.Add(31 * time.Minute)
	if res, err := store.Authorize(ctx, AuthorizeRequest{
		GrantID: grant3.ID, TaskID: task3, BotID: req3.BotID, BotVersion: 1, RequestedBy: req3.RequestedBy, Team: "orders",
		Tool: policy.Tool{Name: "k8s.read.pods", Risk: policy.RiskRead}, Target: policy.Target{Cluster: "lab", Namespace: "demo"}, Consume: true,
	}); err != nil || res.Allowed || res.Code != "grant_expired" || res.Grant.Status != StatusExpired {
		t.Fatalf("expected grant_expired, got %+v %v", res, err)
	}

	// 10. Test E-Stop blocks active grant and new issuance.
	req4 := baseIssueReq(t, cur)
	task4 := ids.UUID()
	grant4, err := store.IssueAndBind("orders", req4, func(g *ExecutionGrant) (string, error) { return task4, nil })
	if err != nil {
		t.Fatal(err)
	}
	revokedIDs := store.SetEStop("global", "*", true, "emergency freeze", "user:admin", map[string]string{req4.BotID: "orders"})
	// grant (read-only use never exhausts it) and grant4 are both live and revoked.
	if len(revokedIDs) != 2 || !slices.Contains(revokedIDs, grant4.ID) || !slices.Contains(revokedIDs, grant.ID) {
		t.Fatalf("expected E-Stop to revoke grant and grant4, got %v", revokedIDs)
	}
	if res, err := store.Authorize(ctx, AuthorizeRequest{
		GrantID: grant4.ID, TaskID: task4, BotID: req4.BotID, BotVersion: 1, RequestedBy: req4.RequestedBy, Team: "orders",
		Tool: policy.Tool{Name: "k8s.read.pods", Risk: policy.RiskRead}, Target: policy.Target{Cluster: "lab", Namespace: "demo"}, Consume: true,
	}); err != nil || res.Allowed || res.Code != "estop_active" {
		t.Fatalf("expected estop_active, got %+v %v", res, err)
	}
	// Even after releasing E-Stop, grant4 stays revoked (terminal, cannot resurrect).
	store.SetEStop("global", "*", false, "released", "user:admin", nil)
	if res, err := store.Authorize(ctx, AuthorizeRequest{
		GrantID: grant4.ID, TaskID: task4, BotID: req4.BotID, BotVersion: 1, RequestedBy: req4.RequestedBy, Team: "orders",
		Tool: policy.Tool{Name: "k8s.read.pods", Risk: policy.RiskRead}, Target: policy.Target{Cluster: "lab", Namespace: "demo"}, Consume: true,
	}); err != nil || res.Allowed || res.Code != "grant_revoked" {
		t.Fatalf("expected grant_revoked after E-Stop release, got %+v %v", res, err)
	}
}

func TestRedLineCannotBeBypassedByGrant(t *testing.T) {
	now := time.Now().UTC()
	gate := NewGate(true)
	tamperedGrant := &ExecutionGrant{
		ID:            ids.UUID(),
		PlanID:        ids.UUID(),
		Revision:      1,
		Digest:        ids.SHA256("d"),
		BotID:         ids.UUID(),
		BotVersion:    1,
		RequestedBy:   ids.UUID(),
		TaskID:        ids.UUID(),
		StepAllowlist: []string{"k8s.read.secrets"}, // even if injected directly into struct
		TargetScope:   charter.Scope{Clusters: []string{"*"}, Namespaces: []string{"*"}},
		MaxExecutions: 1,
		Status:        StatusActive,
		IssuedAt:      now.Add(-time.Minute),
		ExpiresAt:     now.Add(time.Hour),
	}
	res := Evaluate(gate, tamperedGrant, AuthorizeRequest{
		GrantID:     tamperedGrant.ID,
		TaskID:      tamperedGrant.TaskID,
		BotID:       tamperedGrant.BotID,
		BotVersion:  1,
		RequestedBy: tamperedGrant.RequestedBy,
		Tool:        policy.Tool{Name: "k8s.read.secrets", Risk: policy.RiskRead},
		Target:      policy.Target{Cluster: "lab", Namespace: "demo"},
		Now:         now,
	}, "")
	if res.Allowed || res.Code != "redline_denied" {
		t.Fatalf("expected redline_denied, got %+v", res)
	}
}

func TestMemoryStoreMutatingStepConsumedOnce(t *testing.T) {
	ctx := context.Background()
	cur := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	store := NewMemoryStore(NewGate(true))
	store.Now = func() time.Time { return cur }
	req := baseIssueReq(t, cur)
	req.StepAllowlist = []string{"k8s.read.pods", "k8s.restart"}
	req.MaxExecutions = 2
	taskID := ids.UUID()
	grant, err := store.IssueAndBind("orders", req, func(g *ExecutionGrant) (string, error) { return taskID, nil })
	if err != nil {
		t.Fatal(err)
	}
	base := AuthorizeRequest{GrantID: grant.ID, TaskID: taskID, BotID: req.BotID, BotVersion: 1, RequestedBy: req.RequestedBy, Team: "orders",
		Tool: policy.Tool{Name: "k8s.restart", Risk: policy.RiskChange}, Target: policy.Target{Cluster: "lab", Namespace: "demo"}, InvocationID: "m-1", Consume: true}
	res, err := store.Authorize(ctx, base)
	if err != nil || !res.Allowed || res.Grant.ExecutionsUsed != 1 || res.Grant.Status != StatusActive {
		t.Fatalf("first mutating call: %+v %v", res, err)
	}
	again := base
	again.InvocationID = "m-2"
	if res, err := store.Authorize(ctx, again); err != nil || res.Allowed || res.Code != "grant_step_outcome_unknown" || res.Grant.ExecutionsUsed != 1 {
		t.Fatalf("expected grant_step_outcome_unknown, got %+v %v", res, err)
	}
	// Unknown/empty risk is treated as mutating (fail-closed).
	unknown := again
	unknown.InvocationID = "m-3"
	unknown.Tool.Risk = ""
	if res, _ := store.Authorize(ctx, unknown); res.Allowed || res.Code != "grant_step_outcome_unknown" {
		t.Fatalf("empty risk must be mutating, got %+v", res)
	}
	read := base
	read.InvocationID = "r-1"
	read.Tool = policy.Tool{Name: "k8s.read.pods", Risk: policy.RiskRead}
	if res, _ := store.Authorize(ctx, read); !res.Allowed || res.Grant.ExecutionsUsed != 1 {
		t.Fatalf("read after mutate: %+v", res)
	}
}

func TestEvaluateConsumeRequiresCompleteRequest(t *testing.T) {
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	g, err := ValidateIssue(baseIssueReq(t, now))
	if err != nil {
		t.Fatal(err)
	}
	g.ID, g.TaskID = ids.UUID(), ids.UUID()
	full := AuthorizeRequest{TaskID: g.TaskID, BotID: g.BotID, RequestedBy: g.RequestedBy,
		Tool: policy.Tool{Name: "k8s.read.pods", Risk: policy.RiskRead}, Target: policy.Target{Cluster: "lab"}, Now: now, Consume: true}
	if res := Evaluate(NewGate(true), g, full, ""); !res.Allowed {
		t.Fatalf("complete request denied: %+v", res)
	}
	for name, mutate := range map[string]func(*AuthorizeRequest){
		"task":      func(r *AuthorizeRequest) { r.TaskID = "" },
		"bot":       func(r *AuthorizeRequest) { r.BotID = " " },
		"requester": func(r *AuthorizeRequest) { r.RequestedBy = "" },
		"tool":      func(r *AuthorizeRequest) { r.Tool.Name = "" },
	} {
		r := full
		mutate(&r)
		if res := Evaluate(NewGate(true), g, r, ""); res.Allowed || res.Code != "grant_request_incomplete" {
			t.Fatalf("%s: expected grant_request_incomplete, got %+v", name, res)
		}
		r.Consume = false
		if name != "tool" && name != "bot" && name != "requester" {
			if res := Evaluate(NewGate(true), g, r, ""); res.Code == "grant_request_incomplete" {
				t.Fatalf("%s: non-consuming check must not require full request", name)
			}
		}
	}
}

func TestMemoryStoreReplayWithDifferentOptions(t *testing.T) {
	cur := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	store := NewMemoryStore(NewGate(true))
	store.Now = func() time.Time { return cur }
	req := baseIssueReq(t, cur)
	req.OptionsDigest = "opts-a"
	first, err := store.IssueAndBind("orders", req, func(g *ExecutionGrant) (string, error) { return ids.UUID(), nil })
	if err != nil {
		t.Fatal(err)
	}
	same, err := store.IssueAndBind("orders", req, func(g *ExecutionGrant) (string, error) { return ids.UUID(), nil })
	if err != nil || same.ID != first.ID {
		t.Fatalf("identical replay must return original grant: %v", err)
	}
	req.OptionsDigest = "opts-b"
	if _, err := store.IssueAndBind("orders", req, func(g *ExecutionGrant) (string, error) { return ids.UUID(), nil }); err == nil {
		t.Fatal("replay with different options must fail")
	} else if he, ok := err.(*httpx.Error); !ok || he.Code != "grant_replay_mismatch" || he.Status != 409 {
		t.Fatalf("unexpected error: %v", err)
	}
	if store.Count() != 1 {
		t.Fatalf("expected a single grant, got %d", store.Count())
	}
}
