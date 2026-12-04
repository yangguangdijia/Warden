package policy

import (
	"slices"
	"strings"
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

func TestRedLines(t *testing.T) {
	for tool, want := range map[Tool]bool{
		{Name: "k8s.read.secrets", Risk: RiskRead}:     true,
		{Name: "vault.credential.get", Risk: RiskRead}: true,
		{Name: "ssh.private_key.read", Risk: RiskRead}: true,
		{Name: "host.exec", Risk: RiskRead}:            true,
		{Name: "iam.attach_policy", Risk: RiskChange}:  true,
		{Name: "cloud.iam.update", Risk: RiskHigh}:     true,
		{Name: "iam.list_users", Risk: RiskRead}:       false,
		{Name: "audit.disable", Risk: RiskChange}:      true,
		{Name: "audit.read", Risk: RiskRead}:           false,
		{Name: "bot.charter.update", Risk: RiskChange}: true,
		{Name: "bot.trust.raise", Risk: RiskChange}:    true,
		{Name: "policy.update", Risk: RiskChange}:      true,
		{Name: "k8s.delete_namespace", Risk: RiskHigh}: true,
		{Name: "db.drop_table", Risk: RiskChange}:      true,
		{Name: "bot.delegate", Risk: RiskRead}:         false,
		{Name: "k8s.restart", Risk: RiskChange}:        false,
	} {
		if _, hit := RedLine(tool); hit != want {
			t.Errorf("RedLine(%+v) = %v, want %v", tool, hit, want)
		}
	}
	in := input(t)
	in.TrustLevel = 4
	in.Tool = Tool{Name: "k8s.read.secrets", Risk: RiskRead} // the Charter allows k8s.read.*
	if d := Evaluate(in); d.Decision != Deny || !strings.Contains(strings.Join(d.Reasons, "；"), "红线") {
		t.Fatalf("red line must deny even when the Charter allows the tool: %+v", d)
	}
}

func TestEscalationAndCeilings(t *testing.T) {
	mk := func(mod func(*Input)) Decision { in := input(t); mod(&in); return Evaluate(in) }
	why := func(d Decision) string { return strings.Join(d.Reasons, "；") }
	both := []string{"owner", "security"}

	d := mk(func(in *Input) {
		in.TrustLevel = 4
		in.Escalations = []string{"副本数缩到 0 会中断服务（2 → 0）"}
	})
	if d.Decision != RequireApproval || d.Risk != RiskHigh || !slices.Equal(d.ApproverRoles, both) || !strings.Contains(why(d), "缩到 0") {
		t.Fatalf("L4 + escalation: %+v", d)
	}
	d = mk(func(in *Input) { in.TrustLevel = 3; in.Escalations = []string{"变更没有回滚方案"} })
	if d.Decision != RequireApproval || !slices.Equal(d.ApproverRoles, both) {
		t.Fatalf("L3 whitelisted + escalation: %+v", d)
	}
	d = mk(func(in *Input) { in.Tool = Tool{Name: "k8s.read.pods", Risk: RiskRead}; in.Escalations = []string{"x"} })
	if d.Decision != Allow || d.Risk != RiskRead {
		t.Fatalf("escalation must not affect read tools: %+v", d)
	}
	forbidHigh := testCharter(t)
	forbidHigh.Spec.Risk.High = "forbidden"
	if d = mk(func(in *Input) { in.Charter = forbidHigh; in.TrustLevel = 4; in.Escalations = []string{"x"} }); d.Decision != Deny {
		t.Fatalf("escalated change with high forbidden: %+v", d)
	}

	one, zero, nine := 1, 0, 9
	d = mk(func(in *Input) { in.TrustLevel = 3; in.TrustCap = &one })
	if d.Decision != Propose || d.Trust != 1 || !strings.Contains(why(d), "L3 → L1") {
		t.Fatalf("trust cap 1: %+v", d)
	}
	if d = mk(func(in *Input) { in.TrustLevel = 4; in.TrustCap = &zero }); d.Decision != Deny || d.Trust != 0 {
		t.Fatalf("trust cap 0 change: %+v", d)
	}
	if d = mk(func(in *Input) {
		in.TrustLevel = 4
		in.TrustCap = &zero
		in.Tool = Tool{Name: "k8s.read.pods", Risk: RiskRead}
	}); d.Decision != Allow {
		t.Fatalf("trust cap 0 read: %+v", d)
	}
	if d = mk(func(in *Input) { in.TrustCap = &nine }); d.Decision != RequireApproval || d.Trust != 2 {
		t.Fatalf("cap above level must not raise trust: %+v", d)
	}

	chain := Subject{Name: "委派链", Scopes: charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"payment"}}}
	if d = mk(func(in *Input) { in.Caps = []Subject{chain} }); d.Decision != Deny || !strings.Contains(why(d), "委派链") {
		t.Fatalf("delegation scope cap: %+v", d)
	}
	if d = mk(func(in *Input) { in.Caps = []Subject{{Name: "委派链", Scopes: all}} }); d.Decision != RequireApproval {
		t.Fatalf("wildcard cap: %+v", d)
	}
}
