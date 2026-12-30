package roles

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/policy"
)

const TemplateSchema = "warden.role-template/v2"

var templateID = regexp.MustCompile(`^[a-z][a-z0-9-]{1,62}$`)
var templateVersion = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)
var exactTool = regexp.MustCompile(`^[a-z0-9_]+(\.[a-z0-9_]+)+$`)
var resourceID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
var previewTools = []string{"k8s.read.pods", "k8s.read.deployments", "k8s.read.events"}

type Parameter struct {
	Name         string   `json:"name"`
	Type         string   `json:"type"`
	Required     bool     `json:"required"`
	ResourceKind string   `json:"resourceKind,omitempty"`
	Values       []string `json:"values,omitempty"`
}

type RiskProfile struct {
	MaxRisk       string `json:"maxRisk"`
	AllowChange   bool   `json:"allowChange"`
	HumanBoundary string `json:"humanBoundary"`
}

type Template struct {
	SchemaVersion string      `json:"schemaVersion"`
	Role          Role        `json:"role"`
	Params        []Parameter `json:"params"`
	Triggers      []string    `json:"triggers"`
	EvalSuite     string      `json:"evalSuite"`
	Risk          RiskProfile `json:"riskProfile"`
}

// Preview templates only propose work. They are not published into the runtime catalog.
func PreviewTemplates() []Template {
	return []Template{
		previewTemplate("duty-assistant", "值班助手", "namespace", []string{"web", "im", "alert"}, []string{"triage", "handoff"}, []string{"k8s.read.pods", "k8s.read.events"}, "重启和扩缩容仅是人工处理项，预览不可执行。"),
		previewTemplate("inspection-assistant", "巡检员", "namespace", []string{"web", "schedule"}, []string{"health", "capacity"}, []string{"k8s.read.pods", "k8s.read.deployments"}, "只读巡检与报告，不提交变更。"),
		previewTemplate("release-assistant", "发布助手", "namespace", []string{"web"}, []string{"rollout", "rollback"}, []string{"k8s.read.deployments", "k8s.read.events"}, "推进及回滚仅可拟案，须另走星枢变更单与人工审批。"),
		previewTemplate("dba-assistant", "DBA 助手", "database", []string{"web"}, []string{"slow-query", "capacity"}, nil, "只拟离线诊断，不访问数据库；SQL 变更另走堡垒机审批。"),
	}
}

func previewTemplate(name, title, resource string, triggers, modes, tools []string, boundary string) Template {
	r := Role{Name: name, Title: title, Version: "1.0.0", Description: boundary, Persona: "只整理已授权的观察和人工建议，不采取变更动作。", Deny: []string{"*secret*", "*credential*", "host.*"}, MustAskHuman: []string{boundary}}
	r.Capabilities.Readonly = tools
	r.Sandbox.MaxLevel = "S0"
	r.Output.Language, r.Output.Format = "zh-CN", "结论-证据-方案-风险"
	r.Budget.MonthlyTokensCNY, r.Budget.MaxMonthlyTokensCNY = 10, 10
	r.Playbook = []Step{{Title: "核对现状", Objective: boundary, Tools: tools, Criteria: Criteria{Type: "none"}}}
	return Template{SchemaVersion: TemplateSchema, Role: r, Triggers: triggers, Risk: RiskProfile{MaxRisk: policy.RiskRead, HumanBoundary: boundary}, Params: []Parameter{
		{Name: "resource", Type: "resource", ResourceKind: resource, Required: true}, {Name: "mode", Type: "enum", Values: modes, Required: true}, {Name: "note", Type: "text"},
	}}
}

func (t Template) BindParams(input map[string]string, trigger string) error {
	if !slices.Contains(t.Triggers, trigger) {
		return errors.New("模板不允许该入口")
	}
	if len(input) > len(t.Params) {
		return errors.New("包含未声明的模板参数")
	}
	for key := range input {
		if !slices.ContainsFunc(t.Params, func(p Parameter) bool { return p.Name == key }) {
			return errors.New("包含未声明的模板参数")
		}
	}
	for _, p := range t.Params {
		value, ok := input[p.Name]
		if !ok && !p.Required {
			continue
		}
		if value == "" || len(value) > 512 || strings.TrimSpace(value) != value {
			return fmt.Errorf("参数 %s 缺失或格式无效", p.Name)
		}
		switch p.Type {
		case "resource":
			if !resourceID.MatchString(value) {
				return fmt.Errorf("参数 %s 必须是环境地图资源 ID", p.Name)
			}
		case "enum":
			if !slices.Contains(p.Values, value) {
				return fmt.Errorf("参数 %s 不在允许的选项内", p.Name)
			}
		case "text":
		default:
			return errors.New("不支持的模板参数类型")
		}
	}
	return nil
}

func (t Template) ValidatePreview() error {
	r := t.Role
	if t.SchemaVersion != TemplateSchema || !templateID.MatchString(r.Name) || (len(r.Version) > 32 || !templateVersion.MatchString(r.Version)) || r.Title == "" || len(r.Playbook) == 0 ||
		t.Risk.MaxRisk != policy.RiskRead || t.Risk.AllowChange || t.Risk.HumanBoundary == "" || len(r.Capabilities.Change) > 0 || len(r.AutoApprove) > 0 || r.Sandbox.MaxLevel != "S0" || len(r.DelegateWhen) > 0 {
		return errors.New("模板不符合只读预览契约")
	}
	for _, amount := range []float64{r.Budget.MonthlyTokensCNY, r.Budget.MaxMonthlyTokensCNY, r.Budget.SandboxHours, r.Budget.MaxSandboxHours} {
		if math.IsNaN(amount) || math.IsInf(amount, 0) || amount < 0 {
			return errors.New("模板预算无效")
		}
	}
	if r.Budget.MonthlyTokensCNY > r.Budget.MaxMonthlyTokensCNY || r.Budget.SandboxHours != 0 || r.Budget.MaxSandboxHours != 0 {
		return errors.New("模板预算超出只读预览边界")
	}
	tools := map[string]bool{}
	for _, tool := range r.Capabilities.Readonly {
		if tools[tool] {
			return errors.New("模板工具重复")
		}
		tools[tool] = true
		if _, denied := policy.RedLine(policy.Tool{Name: tool, Risk: policy.RiskChange}); denied {
			return errors.New("模板命中工具红线")
		}
		if !exactTool.MatchString(tool) || !slices.Contains(previewTools, tool) {
			return errors.New("模板只允许当前目录中获准的明确只读工具")
		}
	}
	for _, step := range r.Playbook {
		if len(step.Hints) > 0 || (step.Criteria.Type != "none" && (step.Criteria.Type != "tool_succeeded" || !slices.Contains(step.Tools, step.Criteria.Tool))) {
			return errors.New("模板预览不得携带执行提示或未知判据")
		}
		for _, tool := range step.Tools {
			if !slices.Contains(r.Capabilities.Readonly, tool) {
				return errors.New("步骤工具超出模板能力")
			}
		}
	}
	if len(t.Triggers) == 0 || len(t.Params) == 0 {
		return errors.New("模板缺少入口或参数")
	}
	seen := map[string]bool{}
	for _, trigger := range t.Triggers {
		if seen[trigger] || !slices.Contains([]string{"web", "im", "alert", "schedule"}, trigger) {
			return errors.New("模板入口无效或重复")
		}
		seen[trigger] = true
	}
	seen = map[string]bool{}
	for _, p := range t.Params {
		if !templateID.MatchString(p.Name) || seen[p.Name] {
			return errors.New("模板参数无效或重复")
		}
		seen[p.Name] = true
		switch p.Type {
		case "resource":
			if !slices.Contains([]string{"namespace", "database"}, p.ResourceKind) || len(p.Values) != 0 {
				return errors.New("资源参数无效")
			}
		case "enum":
			if len(p.Values) == 0 || p.ResourceKind != "" {
				return errors.New("枚举参数无效")
			}
		case "text":
			if p.ResourceKind != "" || len(p.Values) > 0 {
				return errors.New("文本参数无效")
			}
		default:
			return errors.New("未知参数类型")
		}
	}
	return nil
}

func (t Template) AllowsPreview(c *charter.Charter) bool {
	if c.Spec.Role != t.Role.Name || c.Spec.Sandbox.MaxLevel != "S0" || len(c.Spec.Sandbox.Egress) > 0 || c.Spec.Collaboration != nil ||
		c.Spec.Autonomy.Level != "L0" || c.Spec.Autonomy.MaxLevel != "L0" || c.Spec.Risk.Change != "forbidden" || c.Spec.Risk.High != "forbidden" || len(c.Spec.Tools.AutoApprove) > 0 ||
		!policy.PreservesRestrictions(t.Role.Deny, c.Spec.Tools.Deny) {
		return false
	}
	for _, tool := range c.Spec.Tools.Allow {
		if !slices.Contains(t.Role.Capabilities.Readonly, tool) {
			return false
		}
	}
	return true
}
