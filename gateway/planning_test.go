package gateway

import (
	"context"
	"slices"
	"testing"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/plans/execplan"
	"github.com/yangguangdijia/warden/core/policy"
	"github.com/yangguangdijia/warden/internal/ids"
)

// planningGateway registers test.read plus a mutating test.change that counts runs and previews.
func planningGateway(t *testing.T) (*Gateway, *taskCtx, *int, *fakeRuns) {
	t.Helper()
	store := grants.NewMemoryStore(grants.NewGate(true))
	task := newTestTask(t, "")
	task.Charter.Spec.Tools.Allow = append(task.Charter.Spec.Tools.Allow, "test.change")
	g, reads := newTestGateway(t, grants.NewGate(true), store, task)
	changes := &fakeRuns{}
	if err := g.Register(fakeChange("test.change", changes, "回滚到上一版本", nil)); err != nil {
		t.Fatal(err)
	}
	return g, task, reads, changes
}

func TestPlanInvokeIsReadOnly(t *testing.T) {
	g, task, reads, changes := planningGateway(t)
	run := &planningRun{ID: ids.UUID(), BotID: task.BotID, BotName: task.BotName, Team: task.Team, Status: "running", Live: true, BotVersion: 1,
		ReadTools: []string{"test.read"}, PreviewTools: []string{"test.change"}, Charter: task.Charter,
		Scope: charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}}, Owner: task.Owner, Requester: task.Requester}
	g.planningRunFn = func(context.Context, string) (*planningRun, error) { return run, nil }
	var recorded []string
	g.planningRecordFn = func(_ *planningRun, req PlanInvokeRequest, kind string, res *InvokeResult) {
		recorded = append(recorded, req.Tool+"/"+kind+"/"+res.Status)
	}
	call := func(tool string, args map[string]any, preview bool) *InvokeResult {
		t.Helper()
		res, err := g.PlanInvoke(context.Background(), PlanInvokeRequest{RunID: run.ID, Tool: tool, Args: args, Preview: preview})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	inScope := map[string]any{"cluster": "lab", "namespace": "order"}
	change := map[string]any{"cluster": "lab", "namespace": "order", "deployment": "api"}

	if res := call("test.read", inScope, false); res.Status != "ok" || *reads != 1 {
		t.Fatalf("read call: %+v runs=%d", res, *reads)
	}
	if res := call("test.change", change, false); res.Status != "denied" || res.Reasons[0] != "planning_read_only" {
		t.Fatalf("mutating call must be refused while planning: %+v", res)
	}
	res := call("test.change", change, true)
	if res.Status != "ok" || res.Plan == nil || res.Decision != "preview" {
		t.Fatalf("preview: %+v", res)
	}
	if changes.count() != 0 {
		t.Fatalf("planning executed a change: %d", changes.count())
	}
	if res := call("test.read", inScope, true); res.Status != "denied" || res.Reasons[0] != "planning_preview_denied" {
		t.Fatalf("preview of a read tool: %+v", res)
	}
	if res := call("test.read", map[string]any{"cluster": "lab", "namespace": "pay"}, false); res.Status != "denied" || res.Reasons[0] != "grant_scope_denied" {
		t.Fatalf("out of planning scope: %+v", res)
	}
	if res := call("k8s.get", inScope, false); res.Status != "denied" {
		t.Fatalf("tool outside planning set: %+v", res)
	}
	run.Live = false
	if res := call("test.read", inScope, false); res.Status != "denied" || res.Reasons[0] != "planning_expired" {
		t.Fatalf("expired planning authorization: %+v", res)
	}
	if *reads != 1 {
		t.Fatalf("denied calls ran the tool: %d", *reads)
	}
	if len(recorded) != 7 || recorded[2] != "test.change/preview/ok" {
		t.Fatalf("every planning call must be recorded: %v", recorded)
	}
}

func TestPlanBindingRejectsDeviation(t *testing.T) {
	g, task, _, _ := planningGateway(t)
	task.GrantID = ids.UUID()
	ep := &execplan.Plan{Steps: []execplan.Step{{Title: "重启 api", Tool: "test.change", Risk: policy.RiskChange,
		Fixed: map[string]any{"deployment": "api"}, Variable: []string{"cluster", "namespace"},
		Target: charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}}}}}
	ep.Normalize()
	g.boundPlanFn = func(context.Context, *taskCtx) (*execplan.Plan, error) { return ep, nil }
	var deviations [][]string
	g.deviationFn = func(_ *taskCtx, _ InvokeRequest, reasons []string) { deviations = append(deviations, reasons) }
	tool := g.tools["test.change"]
	bind := func(args map[string]any, propose bool) (bool, *InvokeResult) {
		t.Helper()
		res := &InvokeResult{ToolCallID: ids.UUID()}
		ok, err := g.checkPlanBinding(context.Background(), task, tool, InvokeRequest{TaskID: task.ID, Tool: tool.Name, Args: args, ProposeOnly: propose},
			tool.Target(Args(args)), res)
		if err != nil {
			t.Fatal(err)
		}
		return ok, res
	}
	if ok, res := bind(map[string]any{"cluster": "lab", "namespace": "order", "deployment": "api"}, false); !ok || res.Decision != "" {
		t.Fatalf("planned call refused: %+v", res)
	}
	ok, res := bind(map[string]any{"cluster": "lab", "namespace": "order", "deployment": "web"}, false)
	if ok || res.Decision != policy.Deny || res.Reasons[0] != "plan_deviation" || len(deviations) != 1 {
		t.Fatalf("deviation not refused: %+v %v", res, deviations)
	}
	if ok, _ := bind(map[string]any{"cluster": "lab", "namespace": "pay", "deployment": "api"}, false); ok || len(deviations) != 2 {
		t.Fatalf("target outside the step accepted: %v", deviations)
	}
	if ok, _ := bind(map[string]any{"cluster": "lab", "namespace": "order", "deployment": "web"}, true); !ok || len(deviations) != 2 {
		t.Fatal("a proposal never executes and is not a deviation")
	}
	if ok, _ := g.checkPlanBinding(context.Background(), task, g.tools["test.read"], InvokeRequest{Tool: "test.read"}, policy.Target{}, &InvokeResult{}); !ok {
		t.Fatal("read calls are not bound to plan steps")
	}
	g.boundPlanFn = func(context.Context, *taskCtx) (*execplan.Plan, error) { return nil, nil }
	if ok, _ := bind(map[string]any{"cluster": "lab", "namespace": "order", "deployment": "web"}, false); !ok {
		t.Fatal("legacy grants without a plan keep the allowlist rule")
	}

	// End to end: the gateway refuses the deviating call before policy, approval or execution.
	g.boundPlanFn = func(context.Context, *taskCtx) (*execplan.Plan, error) { return ep, nil }
	store := grants.NewMemoryStore(grants.NewGate(true))
	issueValidGrant(t, store, task, []string{"test.read", "test.change"}, 3)
	g.grantAuth = store
	inv, err := g.Invoke(context.Background(), InvokeRequest{TaskID: task.ID, Tool: "test.change",
		Args: map[string]any{"cluster": "lab", "namespace": "order", "deployment": "web"}})
	if err != nil {
		t.Fatal(err)
	}
	if inv.Status != "denied" || !slices.Contains(inv.Reasons, "plan_deviation") {
		t.Fatalf("invoke deviation: %+v", inv)
	}
}
