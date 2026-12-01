// Package policy decides whether a Bot may perform a tool action and under which conditions.
package policy

import (
	"fmt"
	"strings"
	"time"

	"github.com/yangguangdijia/warden/core/charter"
)

// Risk levels for tools.
const (
	RiskRead   = "read"
	RiskChange = "change"
	RiskHigh   = "high"
)

// Decisions.
const (
	Allow           = "allow"
	Deny            = "deny"
	RequireApproval = "require_approval"
	Propose         = "propose" // L1: produce a plan, never execute
)

// Tool is the policy-relevant part of a tool definition.
type Tool struct {
	Name       string
	Risk       string
	MinSandbox int
}

// Target describes the resource an invocation touches.
type Target struct {
	Cluster   string
	Namespace string
	Repo      string
	Prod      bool
}

// Subject is a person's resource scope ("*" = everything).
type Subject struct {
	Name   string
	Scopes charter.Scope
}

// Input to a decision.
type Input struct {
	Charter      *charter.Charter
	BotStatus    string
	TrustLevel   int
	Tool         Tool
	Target       Target
	Owner        Subject
	Requester    Subject
	EStop        string // non-empty reason when an emergency stop applies
	Now          time.Time
	MaxSandboxOS int // highest sandbox level this deployment provides
}

// Decision is the outcome plus the effective risk and sandbox level.
type Decision struct {
	Decision      string   `json:"decision"`
	Risk          string   `json:"risk"`
	SandboxLevel  int      `json:"sandboxLevel"`
	Reasons       []string `json:"reasons"`
	ApproverRoles []string `json:"approverRoles,omitempty"`
}

func deny(d Decision, f string, a ...any) Decision {
	d.Decision = Deny
	d.Reasons = append(d.Reasons, fmt.Sprintf(f, a...))
	return d
}

func inScope(list []string, v string) bool {
	if v == "" {
		return true
	}
	for _, x := range list {
		if x == "*" || x == v {
			return true
		}
	}
	return false
}

func scopeCheck(who string, s charter.Scope, t Target) error {
	if !inScope(s.Clusters, t.Cluster) {
		return fmt.Errorf("集群 %s 不在%s的资源范围内", t.Cluster, who)
	}
	if !inScope(s.Namespaces, t.Namespace) {
		return fmt.Errorf("命名空间 %s 不在%s的资源范围内", t.Namespace, who)
	}
	if !inScope(s.Repos, t.Repo) {
		return fmt.Errorf("仓库 %s 不在%s的资源范围内", t.Repo, who)
	}
	return nil
}

// Evaluate applies the Warden rules in order: kill switches, scope (person × Bot × resource),
// tool lists, risk escalation, change windows, trust level, sandbox level.
func Evaluate(in Input) Decision {
	d := Decision{Risk: in.Tool.Risk, SandboxLevel: in.Tool.MinSandbox}
	c := in.Charter
	if in.EStop != "" {
		return deny(d, "急停生效: %s", in.EStop)
	}
	if in.BotStatus != "running" {
		return deny(d, "Bot 当前状态为 %s，不能执行动作", in.BotStatus)
	}
	if c == nil {
		return deny(d, "缺少 Charter")
	}
	if c.Spec.Expires != "" {
		if exp, err := time.Parse("2006-01-02", c.Spec.Expires); err == nil && in.Now.After(exp.Add(24*time.Hour)) {
			return deny(d, "Charter 已于 %s 过期", c.Spec.Expires)
		}
	}
	if !c.ToolAllowed(in.Tool.Name) {
		return deny(d, "工具 %s 不在 Charter 允许列表中或被明确禁止", in.Tool.Name)
	}
	if err := scopeCheck("Bot", c.Spec.Scope, in.Target); err != nil {
		return deny(d, "%v", err)
	}
	if err := scopeCheck("负责人", in.Owner.Scopes, in.Target); err != nil {
		return deny(d, "%v (Bot 权限不能超过负责人)", err)
	}
	if err := scopeCheck("发起人", in.Requester.Scopes, in.Target); err != nil {
		return deny(d, "%v", err)
	}

	if d.Risk == RiskChange && in.Target.Prod {
		d.Risk = RiskHigh
		d.Reasons = append(d.Reasons, "生产环境的变更自动视为 high 风险")
	}

	maxSandbox, _ := charter.SandboxLevel(c.Spec.Sandbox.MaxLevel)
	if in.Tool.MinSandbox > maxSandbox {
		return deny(d, "工具需要沙箱 S%d，Charter 最高只允许 S%d", in.Tool.MinSandbox, maxSandbox)
	}
	if in.Tool.MinSandbox > in.MaxSandboxOS {
		return deny(d, "工具需要沙箱 S%d，本部署最高提供 S%d", in.Tool.MinSandbox, in.MaxSandboxOS)
	}

	switch d.Risk {
	case RiskRead:
		d.Decision = Allow
		return d
	case RiskHigh:
		if c.Spec.Risk.High == "forbidden" {
			return deny(d, "Charter 禁止 high 风险动作")
		}
	case RiskChange:
		if c.Spec.Risk.Change == "forbidden" {
			return deny(d, "Charter 禁止变更动作")
		}
	default:
		return deny(d, "未知风险等级 %q", d.Risk)
	}

	if in.Target.Prod && c.Spec.Risk.ProdChangeWindow != "" {
		ws, err := charter.ParseWindow(c.Spec.Risk.ProdChangeWindow)
		if err != nil || !charter.InWindow(ws, in.Now) {
			return deny(d, "当前不在生产变更窗口 (%s) 内", c.Spec.Risk.ProdChangeWindow)
		}
	}

	switch {
	case in.TrustLevel <= 0:
		return deny(d, "L0 观察级 Bot 只能执行只读动作")
	case in.TrustLevel == 1:
		d.Decision = Propose
		d.Reasons = append(d.Reasons, "L1 建议级: 只生成方案，不执行")
		return d
	}

	d.ApproverRoles = []string{"owner"}
	if d.Risk == RiskHigh {
		d.ApproverRoles = []string{"owner", "security"}
		d.Decision = RequireApproval
		d.Reasons = append(d.Reasons, "high 风险动作需负责人与安全双人审批")
		return d
	}
	whitelisted := charter.MatchAny(c.Spec.Tools.AutoApprove, in.Tool.Name)
	switch {
	case in.TrustLevel >= 4:
		d.Decision, d.ApproverRoles = Allow, nil
		d.Reasons = append(d.Reasons, "L4 自主: 范围内变更自动执行")
	case in.TrustLevel == 3 && whitelisted && c.Spec.Risk.Change == "auto_whitelist":
		d.Decision, d.ApproverRoles = Allow, nil
		d.Reasons = append(d.Reasons, "L3 白名单自动执行")
	default:
		d.Decision = RequireApproval
		d.Reasons = append(d.Reasons, "变更需负责人确认")
	}
	return d
}

// String renders a decision for logs and models.
func (d Decision) String() string {
	return fmt.Sprintf("%s (risk=%s, sandbox=S%d): %s", d.Decision, d.Risk, d.SandboxLevel, strings.Join(d.Reasons, "; "))
}
