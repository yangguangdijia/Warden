package harness

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/yangguangdijia/warden/core/plans"
	"github.com/yangguangdijia/warden/core/plans/execplan"
)

// loadBinding loads the ExecutionGrant allowlist and the execution plan it is bound to.
func (h *Harness) loadBinding(ctx context.Context, t *task) error {
	if t.GrantID == "" || h.pool == nil {
		return nil
	}
	var allowlist []string
	if err := h.pool.QueryRow(ctx, `SELECT step_allowlist FROM execution_grants WHERE id::text=$1`, t.GrantID).Scan(&allowlist); err != nil {
		return err
	}
	t.Allowlist = allowlist
	if t.Allowlist == nil {
		t.Allowlist = []string{}
	}
	ep, err := plans.BoundPlan(ctx, h.pool, t.GrantID)
	if err != nil {
		return err
	}
	t.ExecPlan = ep
	return nil
}

// toolAllowed is the execution-time tool filter: Charter ∩ ExecutionGrant allowlist, and for
// mutating tools additionally a step of the bound execution plan (read tools stay free
// within the allowlist). The gateway enforces the full binding (parameters, targets) per call.
func toolAllowed(t *task, tool string) bool {
	if t.Charter == nil || !t.Charter.ToolAllowed(tool) {
		return false
	}
	if t.Allowlist != nil && !slices.Contains(t.Allowlist, tool) {
		return false
	}
	if t.ExecPlan == nil {
		return true
	}
	for _, s := range t.ExecPlan.Steps {
		if s.Tool == tool {
			return true
		}
	}
	return t.riskOf != nil && t.riskOf(tool) == "read"
}

// approvedPlanPrompt tells the step model which mutating calls the reviewer approved.
func approvedPlanPrompt(t *task) string {
	if t.ExecPlan == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n已批准的执行计划（变更调用必须与其中某一步的工具、固定参数和目标完全一致，否则会被拦截并转人工）：")
	for _, s := range t.ExecPlan.Steps {
		if !execplan.IsMutating(s.Risk) {
			continue
		}
		fixed, _ := json.Marshal(s.Fixed)
		fmt.Fprintf(&b, "\n- 第 %d 步 %s：工具 %s，固定参数 %s，可变参数 %v", s.Idx+1, s.Title, s.Tool, fixed, s.Variable)
	}
	return b.String()
}
