package api

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/core/plans"
	"github.com/yangguangdijia/warden/core/plans/execplan"
	"github.com/yangguangdijia/warden/core/policy"
)

// planVsActual pairs the reviewed execution plan bound to a task's grant with the task's
// actual tool calls. Deviation flags come from the gateway's own decision (plan_deviation);
// the step pairing for display uses the plan matcher over the recorded arguments.
func planVsActual(ctx context.Context, pool *pgxpool.Pool, grantID any, calls []map[string]any) map[string]any {
	id, _ := grantID.(string)
	if id == "" {
		return nil
	}
	ep, err := plans.BoundPlan(ctx, pool, id)
	if err != nil || ep == nil {
		return nil
	}
	type actual struct {
		ID        any            `json:"id"`
		Tool      string         `json:"tool"`
		Status    any            `json:"status"`
		Args      map[string]any `json:"args"`
		CreatedAt any            `json:"createdAt"`
		Deviation bool           `json:"deviation"`
		Reasons   []string       `json:"reasons,omitempty"`
	}
	type row struct {
		execplan.Step
		Calls []actual `json:"calls"`
	}
	rows := make([]row, len(ep.Steps))
	for i, s := range ep.Steps {
		rows[i] = row{Step: s, Calls: []actual{}}
	}
	unplanned := []actual{}
	for _, c := range calls {
		a := actual{ID: c["id"], Status: c["status"], CreatedAt: c["created_at"]}
		a.Tool, _ = c["tool"].(string)
		a.Args = asObject(c["args"])
		if e := asObject(c["error"]); e != nil {
			if reasons, ok := e["reasons"].([]any); ok && len(reasons) > 0 && reasons[0] == "plan_deviation" {
				a.Deviation = true
				for _, r := range reasons[1:] {
					if s, ok := r.(string); ok {
						a.Reasons = append(a.Reasons, s)
					}
				}
			}
		}
		risk, _ := c["risk"].(string)
		idx := -1
		if !a.Deviation {
			if risk == policy.RiskRead {
				for _, s := range ep.Steps {
					if s.Tool == a.Tool {
						idx = s.Idx
						break
					}
				}
			} else {
				str := func(k string) string { v, _ := a.Args[k].(string); return v }
				idx, _ = ep.Match(a.Tool, a.Args, policy.Target{Cluster: str("cluster"), Namespace: str("namespace"), Repo: str("repo")})
			}
		}
		if idx >= 0 && idx < len(rows) {
			rows[idx].Calls = append(rows[idx].Calls, a)
		} else if risk != policy.RiskRead || a.Deviation {
			unplanned = append(unplanned, a)
		}
	}
	return map[string]any{"source": ep.Source, "summary": ep.Summary, "steps": rows, "unplanned": unplanned}
}

func asObject(v any) map[string]any {
	switch x := v.(type) {
	case map[string]any:
		return x
	case []byte:
		var m map[string]any
		_ = json.Unmarshal(x, &m)
		return m
	case string:
		var m map[string]any
		_ = json.Unmarshal([]byte(x), &m)
		return m
	}
	return nil
}
