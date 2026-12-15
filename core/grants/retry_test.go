package grants

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/yangguangdijia/warden/core/policy"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/ids"
)

func TestNextStepAttempt(t *testing.T) {
	cases := []struct {
		name    string
		prior   []StepAttempt
		retries int
		attempt int
		code    string
	}{
		{"first run", nil, 2, 1, ""},
		{"retry after failure", []StepAttempt{{1, StepFailed}}, 2, 2, ""},
		{"second retry", []StepAttempt{{2, StepFailed}, {1, StepFailed}}, 2, 3, ""},
		{"retries exhausted", []StepAttempt{{1, StepFailed}, {2, StepFailed}, {3, StepFailed}}, 2, 0, "grant_step_retries_exhausted"},
		{"zero retries", []StepAttempt{{1, StepFailed}}, 0, 0, "grant_step_retries_exhausted"},
		{"pending blocks", []StepAttempt{{1, StepPending}}, 2, 0, "grant_step_outcome_unknown"},
		{"unknown blocks", []StepAttempt{{1, StepFailed}, {2, StepUnknown}}, 5, 0, "grant_step_outcome_unknown"},
		{"success closes", []StepAttempt{{1, StepFailed}, {2, StepSucceeded}}, 5, 0, "grant_step_consumed"},
		{"success first", []StepAttempt{{1, StepSucceeded}}, 5, 0, "grant_step_consumed"},
	}
	for _, c := range cases {
		attempt, code, _ := NextStepAttempt("k8s.restart", c.prior, c.retries)
		if attempt != c.attempt || code != c.code {
			t.Errorf("%s: got attempt=%d code=%q, want %d %q", c.name, attempt, code, c.attempt, c.code)
		}
	}
}

func TestValidateIssueMaxStepRetries(t *testing.T) {
	now := time.Now().UTC()
	req := baseIssueReq(t, now)
	g, err := ValidateIssue(req)
	if err != nil || g.MaxStepRetries != DefaultMaxStepRetries {
		t.Fatalf("default retries: %+v %v", g, err)
	}
	for _, v := range []int{0, 5} {
		v := v
		req.MaxStepRetries = &v
		if g, err := ValidateIssue(req); err != nil || g.MaxStepRetries != v {
			t.Fatalf("retries %d: %+v %v", v, g, err)
		}
	}
	for _, v := range []int{-1, 6} {
		v := v
		req.MaxStepRetries = &v
		var he *httpx.Error
		if _, err := ValidateIssue(req); !errors.As(err, &he) || he.Code != "invalid_grant_retries" {
			t.Fatalf("retries %d: expected invalid_grant_retries, got %v", v, err)
		}
	}
}

func newRetryStore(t *testing.T, maxExec int, retries *int) (*MemoryStore, AuthorizeRequest) {
	t.Helper()
	cur := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	store := NewMemoryStore(NewGate(true))
	store.Now = func() time.Time { return cur }
	req := baseIssueReq(t, cur)
	req.StepAllowlist = []string{"k8s.read.pods", "k8s.restart"}
	req.MaxExecutions = maxExec
	req.MaxStepRetries = retries
	taskID := ids.UUID()
	grant, err := store.IssueAndBind("orders", req, func(g *ExecutionGrant) (string, error) { return taskID, nil })
	if err != nil {
		t.Fatal(err)
	}
	return store, AuthorizeRequest{GrantID: grant.ID, TaskID: taskID, BotID: req.BotID, BotVersion: 1, RequestedBy: req.RequestedBy, Team: "orders",
		Tool: policy.Tool{Name: "k8s.restart", Risk: policy.RiskChange}, Target: policy.Target{Cluster: "lab", Namespace: "demo"}, Consume: true}
}

func consumeAs(t *testing.T, store *MemoryStore, base AuthorizeRequest, inv string) AuthorizeResult {
	t.Helper()
	r := base
	r.InvocationID = inv
	res, err := store.Authorize(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func settle(t *testing.T, store *MemoryStore, grantID, inv string, result StepResult) {
	t.Helper()
	if err := store.RecordStepResult(context.Background(), StepResultRequest{GrantID: grantID, InvocationID: inv, Result: result}); err != nil {
		t.Fatalf("record %s=%s: %v", inv, result, err)
	}
}

func TestMemoryStoreStepRetry(t *testing.T) {
	t.Run("failed then retry succeeds, then closed", func(t *testing.T) {
		store, base := newRetryStore(t, 10, nil)
		if res := consumeAs(t, store, base, "a1"); !res.Allowed || res.Attempt != 1 {
			t.Fatalf("attempt 1: %+v", res)
		}
		settle(t, store, base.GrantID, "a1", StepFailed)
		res := consumeAs(t, store, base, "a2")
		if !res.Allowed || res.Attempt != 2 || res.Grant.ExecutionsUsed != 2 {
			t.Fatalf("retry: %+v", res)
		}
		settle(t, store, base.GrantID, "a2", StepSucceeded)
		if res := consumeAs(t, store, base, "a3"); res.Allowed || res.Code != "grant_step_consumed" {
			t.Fatalf("after success: %+v", res)
		}
		// A settled outcome never changes.
		err := store.RecordStepResult(context.Background(), StepResultRequest{GrantID: base.GrantID, InvocationID: "a2", Result: StepFailed})
		var he *httpx.Error
		if !errors.As(err, &he) || he.Code != "step_result_settled" {
			t.Fatalf("expected step_result_settled, got %v", err)
		}
		found := false
		for _, a := range store.Audits() {
			if a.Action == "grant.step_retry" && a.Detail["attempt"] == 2 {
				found = true
			}
		}
		if !found {
			t.Fatal("retry must be audited with its attempt number")
		}
	})
	t.Run("unknown outcome cannot be retried", func(t *testing.T) {
		store, base := newRetryStore(t, 10, nil)
		consumeAs(t, store, base, "u1")
		if res := consumeAs(t, store, base, "u2"); res.Allowed || res.Code != "grant_step_outcome_unknown" {
			t.Fatalf("pending: %+v", res)
		}
		settle(t, store, base.GrantID, "u1", StepUnknown)
		if res := consumeAs(t, store, base, "u3"); res.Allowed || res.Code != "grant_step_outcome_unknown" {
			t.Fatalf("unknown: %+v", res)
		}
	})
	t.Run("retries exhausted", func(t *testing.T) {
		one := 1
		store, base := newRetryStore(t, 10, &one)
		consumeAs(t, store, base, "x1")
		settle(t, store, base.GrantID, "x1", StepFailed)
		if res := consumeAs(t, store, base, "x2"); !res.Allowed || res.Attempt != 2 {
			t.Fatalf("retry: %+v", res)
		}
		settle(t, store, base.GrantID, "x2", StepFailed)
		if res := consumeAs(t, store, base, "x3"); res.Allowed || res.Code != "grant_step_retries_exhausted" {
			t.Fatalf("exhausted: %+v", res)
		}
	})
	t.Run("retry counts toward maxExecutions", func(t *testing.T) {
		store, base := newRetryStore(t, 1, nil)
		consumeAs(t, store, base, "m1")
		settle(t, store, base.GrantID, "m1", StepFailed)
		if res := consumeAs(t, store, base, "m2"); res.Allowed || (res.Code != "grant_consumed" && res.Code != "grant_exhausted") {
			t.Fatalf("maxExecutions must bound retries: %+v", res)
		}
	})
	t.Run("estop blocks retry", func(t *testing.T) {
		store, base := newRetryStore(t, 10, nil)
		consumeAs(t, store, base, "e1")
		settle(t, store, base.GrantID, "e1", StepFailed)
		store.SetEStop("global", "", true, "drill", "user:sec", nil)
		if res := consumeAs(t, store, base, "e2"); res.Allowed || res.Code != "estop_active" {
			t.Fatalf("estop: %+v", res)
		}
	})
}

func TestDefaultMaxExecutions(t *testing.T) {
	cases := []struct {
		allow   []string
		retries int
		want    int
	}{
		{[]string{"k8s.read.pods"}, 2, 1},
		{[]string{"k8s.read.pods", "k8s.restart"}, 2, 4},
		{[]string{"k8s.read.pods", "k8s.restart", "k8s.scale"}, 0, 3},
		{[]string{"k8s.restart", "git.pr.comment"}, 5, 12},
		{[]string{"k8s.*"}, 1, 2}, // patterns count as mutating
		{nil, 2, 1},
	}
	for _, c := range cases {
		if got := DefaultMaxExecutions(c.allow, c.retries); got != c.want {
			t.Errorf("%v retries=%d: got %d want %d", c.allow, c.retries, got, c.want)
		}
	}
	many := make([]string, MaxAllowlistItems)
	for i := range many {
		many[i] = "k8s.restart"
	}
	if got := DefaultMaxExecutions(many, MaxStepRetriesLimit); got != MaxGrantExecutions {
		t.Errorf("clamp: got %d", got)
	}
}

func TestValidateIssueDefaultMaxExecutions(t *testing.T) {
	now := time.Now().UTC()
	req := baseIssueReq(t, now)
	req.StepAllowlist = []string{"k8s.read.pods", "k8s.restart"}
	req.MaxExecutions = 0
	g, err := ValidateIssue(req)
	if err != nil || g.MaxExecutions != 1+(1+DefaultMaxStepRetries) {
		t.Fatalf("derived default: %+v %v", g, err)
	}
	zero := 0
	req.MaxStepRetries = &zero
	if g, err = ValidateIssue(req); err != nil || g.MaxExecutions != 2 {
		t.Fatalf("derived default without retries: %+v %v", g, err)
	}
	req.MaxStepRetries = nil
	req.MaxExecutions = 1
	if g, err = ValidateIssue(req); err != nil || g.MaxExecutions != 1 {
		t.Fatalf("explicit value must be honored: %+v %v", g, err)
	}
}

func TestMemoryStoreDefaultGrantRetries(t *testing.T) {
	store, base := newRetryStore(t, 0, nil)
	for i, inv := range []string{"d1", "d2"} {
		res := consumeAs(t, store, base, inv)
		if !res.Allowed || res.Attempt != i+1 {
			t.Fatalf("attempt %d under default grant: %+v", i+1, res)
		}
		settle(t, store, base.GrantID, inv, StepFailed)
	}
	res := consumeAs(t, store, base, "d3")
	if !res.Allowed || res.Attempt != 3 {
		t.Fatalf("last retry under default grant: %+v", res)
	}
	settle(t, store, base.GrantID, "d3", StepSucceeded)
	if res := consumeAs(t, store, base, "d4"); res.Allowed || res.Code != "grant_step_consumed" {
		t.Fatalf("after success: %+v", res)
	}
}
