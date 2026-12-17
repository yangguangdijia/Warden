package harness

import (
	"context"
	"testing"
	"time"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/internal/ids"
)

func testWorkerCharter(t *testing.T) *charter.Charter {
	t.Helper()
	c := &charter.Charter{
		APIVersion: "warden/v1",
		Kind:       "Charter",
		Metadata:   charter.Metadata{Name: "order-sre", Owner: "owner", Team: "sre"},
		Spec: charter.Spec{
			Role:     "sre-k8s",
			Scope:    charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}},
			Autonomy: charter.Autonomy{Level: "L2", MaxLevel: "L2"},
			Tools:    charter.Tools{Allow: []string{"k8s.get", "k8s.logs"}},
			Risk:     charter.Risk{Change: "require_approval", High: "require_approval"},
			Sandbox:  charter.Sandbox{MaxLevel: "S1"},
		},
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("validate charter: %v", err)
	}
	return c
}

func TestHarnessFailClosedDefault(t *testing.T) {
	ctx := context.Background()
	h := New(nil, nil, nil)

	// Default claim with fail-closed gate returns empty without touching DB.
	id, err := h.claim(ctx)
	if err != nil || id != "" {
		t.Fatalf("expected empty claim under fail-closed gate, got id=%q err=%v", id, err)
	}

	res, err := h.VerifyTaskGrant(ctx, ids.UUID(), ids.UUID(), 1, ids.UUID(), "sre", ids.UUID(), "k8s.get")
	if err != nil {
		t.Fatalf("VerifyTaskGrant error: %v", err)
	}
	if res.Allowed || res.Code != "execution_disabled" {
		t.Fatalf("expected execution_disabled, got %+v", res)
	}
}

func TestHarnessVerifyTaskGrantLifecycleAndGuards(t *testing.T) {
	ctx := context.Background()
	gate := grants.NewGate(true)
	store := grants.NewMemoryStore(gate)
	now := time.Date(2026, 4, 21, 12, 0, 0, 0, time.UTC)
	store.Now = func() time.Time { return now }

	taskID := ids.UUID()
	botID := ids.UUID()
	reqID := ids.UUID()
	ownerID := ids.UUID()
	scope := charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}}
	ch := testWorkerCharter(t)

	grant, err := store.IssueAndBind("sre", grants.IssueRequest{
		PlanID:         ids.UUID(),
		Revision:       1,
		Digest:         ids.SHA256("plan-rev-1"),
		BotID:          botID,
		BotVersion:     1,
		RequestedBy:    reqID,
		IssuedByUserID: ownerID,
		IssuedBy:       "user:owner",
		IdempotencyKey: "harness-test-1",
		StepAllowlist:  []string{"k8s.get"},
		Charter:        ch,
		OwnerScope:     scope,
		RequesterScope: scope,
		MaxExecutions:  2,
		TTL:            time.Hour,
		Now:            now,
	}, func(_ *grants.ExecutionGrant) (string, error) {
		return taskID, nil
	})
	if err != nil {
		t.Fatalf("IssueAndBind: %v", err)
	}

	h := New(nil, nil, nil).WithGate(gate).WithAuthorizer(store)

	// Missing grant ID is blocked.
	missing, err := h.VerifyTaskGrant(ctx, taskID, botID, 1, reqID, "sre", "", "k8s.get")
	if err != nil || missing.Allowed || missing.Code != "execution_grant_required" {
		t.Fatalf("expected execution_grant_required, got res=%+v err=%v", missing, err)
	}

	// Valid grant & allowlisted tool passes without consuming execution count.
	okRes, err := h.VerifyTaskGrant(ctx, taskID, botID, 1, reqID, "sre", grant.ID, "k8s.get")
	if err != nil || !okRes.Allowed || okRes.Code != "allowed" {
		t.Fatalf("expected allowed, got res=%+v err=%v", okRes, err)
	}
	if okRes.Grant == nil || okRes.Grant.ExecutionsUsed != 0 || okRes.Grant.Status != grants.StatusActive {
		t.Fatalf("expected active grant with 0 executions used on pre-check, got %+v", okRes.Grant)
	}

	// Tool outside allowlist is rejected.
	deniedTool, err := h.VerifyTaskGrant(ctx, taskID, botID, 1, reqID, "sre", grant.ID, "k8s.logs")
	if err != nil || deniedTool.Allowed || deniedTool.Code != "grant_tool_denied" {
		t.Fatalf("expected grant_tool_denied, got res=%+v err=%v", deniedTool, err)
	}

	// Bot version drift is rejected.
	drift, err := h.VerifyTaskGrant(ctx, taskID, botID, 2, reqID, "sre", grant.ID, "k8s.get")
	if err != nil || drift.Allowed || drift.Code != "grant_mismatch" {
		t.Fatalf("expected grant_mismatch on bot version drift, got res=%+v err=%v", drift, err)
	}

	// E-Stop linkage immediately revokes and blocks worker pre-check.
	revoked := store.SetEStop("team", "sre", true, "prod freeze", "user:sec", map[string]string{botID: "sre"})
	if len(revoked) != 1 || revoked[0] != grant.ID {
		t.Fatalf("expected grant %s revoked by estop, got %v", grant.ID, revoked)
	}
	stopped, err := h.VerifyTaskGrant(ctx, taskID, botID, 1, reqID, "sre", grant.ID, "k8s.get")
	if err != nil || stopped.Allowed || stopped.Code != "estop_active" {
		t.Fatalf("expected estop_active, got res=%+v err=%v", stopped, err)
	}

	// Even after releasing E-Stop, the revoked grant stays permanently blocked.
	store.SetEStop("team", "sre", false, "released", "user:sec", nil)
	stillRevoked, err := h.VerifyTaskGrant(ctx, taskID, botID, 1, reqID, "sre", grant.ID, "k8s.get")
	if err != nil || stillRevoked.Allowed || stillRevoked.Code != "grant_revoked" {
		t.Fatalf("expected grant_revoked after estop release, got res=%+v err=%v", stillRevoked, err)
	}
}
