package gateway

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/policy"
)

func TestClassifyStepError(t *testing.T) {
	ctx := context.Background()
	if got := classifyStepError(ctx, errors.New("kubectl: forbidden")); got != grants.StepFailed {
		t.Fatalf("tool error: %s", got)
	}
	if got := classifyStepError(ctx, fmt.Errorf("call: %w", context.DeadlineExceeded)); got != grants.StepUnknown {
		t.Fatalf("timeout: %s", got)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if got := classifyStepError(cctx, errors.New("connection reset")); got != grants.StepUnknown {
		t.Fatalf("cancelled request: %s", got)
	}
}

func TestGatewayRecordsStepResultForRetry(t *testing.T) {
	ctx := context.Background()
	gate := grants.NewGate(true)
	store := grants.NewMemoryStore(gate)
	task := newTestTask(t, "")
	task.Charter.Spec.Tools.Allow = append(task.Charter.Spec.Tools.Allow, "test.change")
	issueValidGrant(t, store, task, []string{"test.change"}, 5)
	g, _ := newTestGateway(t, gate, store, task)
	req := grants.AuthorizeRequest{GrantID: task.GrantID, TaskID: task.ID, BotID: task.BotID, BotVersion: 1, RequestedBy: task.Requester.ID, Team: task.Team,
		Tool: policy.Tool{Name: "test.change", Risk: policy.RiskChange}, Target: policy.Target{Cluster: "lab", Namespace: "order"}, Consume: true}
	req.InvocationID = "call-1"
	res, err := store.Authorize(ctx, req)
	if err != nil || !res.Allowed || res.Attempt != 1 {
		t.Fatalf("attempt 1: %+v %v", res, err)
	}
	g.recordStepResult(ctx, task, res.InvocationID, res.Attempt, classifyStepError(ctx, errors.New("boom")), "boom")
	req.InvocationID = "call-2"
	if res, err = store.Authorize(ctx, req); err != nil || !res.Allowed || res.Attempt != 2 {
		t.Fatalf("retry after reported failure: %+v %v", res, err)
	}
	g.recordStepResult(ctx, task, res.InvocationID, res.Attempt, classifyStepError(ctx, context.DeadlineExceeded), "timeout")
	req.InvocationID = "call-3"
	if res, err = store.Authorize(ctx, req); err != nil || res.Allowed || res.Code != "grant_step_outcome_unknown" {
		t.Fatalf("timeout must need a human: %+v %v", res, err)
	}
}
