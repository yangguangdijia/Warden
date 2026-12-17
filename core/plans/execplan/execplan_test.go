package execplan

import (
	"strings"
	"testing"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/policy"
)

func restartPlan() Plan {
	p := Plan{Version: Version, Source: "model", Steps: []Step{
		{Title: "查看副本", Tool: "k8s.get", Target: charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}}},
		{Title: "重启 api", Tool: "k8s.restart", Fixed: map[string]any{"deployment": "api", "replicas": 3},
			Variable: []string{"reason"}, Target: charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}}},
	}}
	p.Normalize()
	return p
}

func TestMatchBindsToolFixedVariableAndTarget(t *testing.T) {
	p := restartPlan()
	in := policy.Target{Cluster: "lab", Namespace: "order"}
	cases := []struct {
		name   string
		tool   string
		args   map[string]any
		target policy.Target
		want   int
		reason string
	}{
		{"exact", "k8s.restart", map[string]any{"deployment": "api", "replicas": 3}, in, 1, ""},
		{"variable allowed", "k8s.restart", map[string]any{"deployment": "api", "replicas": 3, "reason": "oom"}, in, 1, ""},
		{"json number equal", "k8s.restart", map[string]any{"deployment": "api", "replicas": 3.0}, in, 1, ""},
		{"string is not number", "k8s.restart", map[string]any{"deployment": "api", "replicas": "3"}, in, -1, "参数 replicas 与计划不一致"},
		{"fixed changed", "k8s.restart", map[string]any{"deployment": "web", "replicas": 3}, in, -1, "参数 deployment 与计划不一致"},
		{"fixed missing", "k8s.restart", map[string]any{"replicas": 3}, in, -1, "参数 deployment 与计划不一致"},
		{"extra arg", "k8s.restart", map[string]any{"deployment": "api", "replicas": 3, "force": true}, in, -1, "参数 force 不在计划中"},
		{"other namespace", "k8s.restart", map[string]any{"deployment": "api", "replicas": 3}, policy.Target{Cluster: "lab", Namespace: "pay"}, -1, "目标 pay 不在该步目标内"},
		{"unplanned tool", "k8s.delete", map[string]any{}, in, -1, "计划中没有使用 k8s.delete 的步骤"},
	}
	for _, c := range cases {
		idx, reasons := p.Match(c.tool, c.args, c.target)
		if idx != c.want {
			t.Fatalf("%s: idx=%d reasons=%v, want %d", c.name, idx, reasons, c.want)
		}
		if c.want >= 0 && reasons != nil {
			t.Fatalf("%s: matched with reasons %v", c.name, reasons)
		}
		if c.reason != "" && (len(reasons) != 1 || !strings.Contains(reasons[0], c.reason)) {
			t.Fatalf("%s: reasons %v, want %q", c.name, reasons, c.reason)
		}
	}
}

func TestMatchTriesEveryStepOfTheTool(t *testing.T) {
	scope := charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}}
	p := Plan{Version: Version, Steps: []Step{
		{Title: "重启 api", Tool: "k8s.restart", Fixed: map[string]any{"deployment": "api"}, Target: scope},
		{Title: "重启 web", Tool: "k8s.restart", Fixed: map[string]any{"deployment": "web"}, Target: scope},
	}}
	p.Normalize()
	if idx, _ := p.Match("k8s.restart", map[string]any{"deployment": "web"}, policy.Target{Cluster: "lab"}); idx != 1 {
		t.Fatalf("second step not matched: %d", idx)
	}
	if idx, reasons := p.Match("k8s.restart", map[string]any{"deployment": "db"}, policy.Target{}); idx != -1 || len(reasons) != 2 {
		t.Fatalf("every step should report its mismatch: %d %v", idx, reasons)
	}
}

func TestValidateUsesCatalogRiskAndScopeCeiling(t *testing.T) {
	c := Constraints{Tools: map[string]string{"k8s.get": policy.RiskRead, "k8s.restart": policy.RiskChange},
		Scope: charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order", "pay"}}}
	p := Plan{Version: Version, Steps: []Step{{Title: " 重启 ", Tool: "k8s.restart", Risk: policy.RiskRead,
		Fixed: map[string]any{"deployment": "api", "pod": "{{pod}}"}, Target: charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"pay"}}}}}
	if err := p.Validate(c); err != nil {
		t.Fatal(err)
	}
	s := p.Steps[0]
	if s.Risk != policy.RiskChange || s.Title != "重启" || s.Verification == "" {
		t.Fatalf("catalog risk / trim / default verification not applied: %+v", s)
	}
	if _, fixed := s.Fixed["pod"]; fixed || len(s.Variable) != 1 || s.Variable[0] != "pod" {
		t.Fatalf("placeholder should become a variable parameter: %+v", s)
	}
	if p.Summary.Mutating != 1 || p.Summary.MaxRisk != policy.RiskChange {
		t.Fatalf("summary: %+v", p.Summary)
	}
	bad := []Plan{
		{Steps: nil},
		{Steps: []Step{{Title: "x", Tool: "k8s.delete"}}},
		{Steps: []Step{{Title: "", Tool: "k8s.get"}}},
		{Steps: []Step{{Title: "x", Tool: "k8s.get", Target: charter.Scope{Namespaces: []string{"prod"}}}}},
		{Steps: []Step{{Title: "x", Tool: "k8s.get", Target: charter.Scope{Namespaces: []string{"*"}}}}},
		{Steps: []Step{{Title: "x", Tool: "k8s.get", Fixed: map[string]any{"a": 1}, Variable: []string{"a"}}}},
		{Steps: make([]Step, MaxSteps+1)},
	}
	for i, b := range bad {
		if err := b.Validate(c); err == nil {
			t.Fatalf("bad plan %d accepted: %+v", i, b)
		}
	}
}

func TestDigestIsStableAndBindsPlan(t *testing.T) {
	a, b := restartPlan(), restartPlan()
	da, err := a.Digest()
	if err != nil {
		t.Fatal(err)
	}
	db, _ := b.Digest()
	if da != db || len(da) != 64 {
		t.Fatalf("digest not stable: %s %s", da, db)
	}
	b.Steps[1].Fixed["deployment"] = "web"
	if changed, _ := b.Digest(); changed == da {
		t.Fatal("digest ignores fixed parameters")
	}
	c1, _ := CombinedDigest("rev-a", 1, da)
	c2, _ := CombinedDigest("rev-b", 1, da)
	c3, _ := CombinedDigest("rev-a", 2, da)
	if c1 == c2 || c1 == da || c1 == c3 {
		t.Fatal("combined digest must bind revision, attempt and plan")
	}
}
