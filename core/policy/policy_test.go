package policy

import (
	"testing"
	"time"

	"github.com/yangguangdijia/warden/core/charter"
)

func testCharter(t *testing.T) *charter.Charter {
	t.Helper()
	c, err := charter.Parse(`apiVersion: warden/v1
kind: Charter
metadata: {name: order-sre, owner: alice}
spec:
  role: k8s-troubleshooter
  scope: {clusters: [lab, prod], namespaces: [order]}
  autonomy: {level: L2, maxLevel: L3}
  tools: {allow: ["k8s.read.*", k8s.restart, k8s.scale], deny: [k8s.scale], autoApprove: [k8s.restart]}
  risk: {change: auto_whitelist, high: require_approval, prodChangeWindow: "Mon-Fri 10:00-17:00"}
  sandbox: {maxLevel: S1}
  budget: {monthlyTokensCNY: 100, sandboxHours: 10}
  output: {language: zh-CN, format: 结论-证据-方案-风险}
  expires: "2099-01-01"
`)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

var all = charter.Scope{Clusters: []string{"*"}, Namespaces: []string{"*"}, Repos: []string{"*"}}

func input(t *testing.T) Input {
	return Input{Charter: testCharter(t), BotStatus: "running", TrustLevel: 2,
		Tool:   Tool{Name: "k8s.restart", Risk: RiskChange},
		Target: Target{Cluster: "lab", Namespace: "order"},
		Owner:  Subject{Name: "alice", Scopes: all}, Requester: Subject{Name: "bob", Scopes: all},
		Now: time.Date(2026, 12, 1, 11, 0, 0, 0, time.UTC), MaxSandboxOS: 1}
}

func TestEvaluate(t *testing.T) {
	cases := []struct {
		name   string
		mod    func(*Input)
		want   string
		approv []string
	}{
		{"read allowed", func(in *Input) { in.Tool = Tool{Name: "k8s.read.pods", Risk: RiskRead} }, Allow, nil},
		{"estop wins", func(in *Input) { in.EStop = "global" }, Deny, nil},
		{"paused bot", func(in *Input) { in.BotStatus = "paused" }, Deny, nil},
		{"deny overrides allow", func(in *Input) { in.Tool.Name = "k8s.scale" }, Deny, nil},
		{"tool not allowed", func(in *Input) { in.Tool.Name = "host.exec" }, Deny, nil},
		{"bot scope", func(in *Input) { in.Target.Namespace = "payment" }, Deny, nil},
		{"owner scope", func(in *Input) {
			in.Owner.Scopes = charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"other"}}
		}, Deny, nil},
		{"requester scope", func(in *Input) { in.Requester.Scopes = charter.Scope{} }, Deny, nil},
		{"L0 no writes", func(in *Input) { in.TrustLevel = 0 }, Deny, nil},
		{"L1 proposes", func(in *Input) { in.TrustLevel = 1 }, Propose, nil},
		{"L2 needs owner", func(in *Input) {}, RequireApproval, []string{"owner"}},
		{"L3 whitelist auto", func(in *Input) { in.TrustLevel = 3 }, Allow, nil},
		{"L4 auto", func(in *Input) { in.TrustLevel = 4 }, Allow, nil},
		{"prod change is high", func(in *Input) { in.Target.Cluster, in.Target.Prod, in.TrustLevel = "prod", true, 4 }, RequireApproval, []string{"owner", "security"}},
		{"prod outside window", func(in *Input) {
			in.Target.Cluster, in.Target.Prod = "prod", true
			in.Now = time.Date(2026, 12, 5, 11, 0, 0, 0, time.UTC) // Saturday
		}, Deny, nil},
		{"sandbox beyond deployment", func(in *Input) { in.Tool = Tool{Name: "k8s.read.x", Risk: RiskRead, MinSandbox: 2} }, Deny, nil},
		{"expired charter", func(in *Input) { in.Now = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC) }, Deny, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := input(t)
			tc.mod(&in)
			d := Evaluate(in)
			if d.Decision != tc.want {
				t.Fatalf("got %s (%v), want %s", d.Decision, d.Reasons, tc.want)
			}
			if tc.approv != nil && len(d.ApproverRoles) != len(tc.approv) {
				t.Fatalf("approvers %v, want %v", d.ApproverRoles, tc.approv)
			}
		})
	}
}
