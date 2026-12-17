// Package execplan holds the reviewed execution plan produced by the read-only planning
// phase, its digest, and the matcher the gateway uses to bind mutating calls to it.
package execplan

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/policy"
	"github.com/yangguangdijia/warden/internal/canonjson"
)

// Version of the plan document format; part of every digest.
const Version = 1

// MaxSteps bounds the number of steps a plan may contain.
const MaxSteps = 12

// Preview is the dry-run outcome of a mutating step (tool.Plan in a read-only environment).
type Preview struct {
	Status       string         `json:"status"` // ok | error | unsupported
	Summary      string         `json:"summary,omitempty"`
	Impact       string         `json:"impact,omitempty"`
	Rollback     string         `json:"rollback,omitempty"`
	Precondition map[string]any `json:"precondition,omitempty"`
	Error        string         `json:"error,omitempty"`
}

// Step is one ordered, reviewed step.
type Step struct {
	Idx          int            `json:"idx"`
	Title        string         `json:"title"`
	Tool         string         `json:"tool"`
	Fixed        map[string]any `json:"fixed"`              // parameters that must match exactly at execution
	Variable     []string       `json:"variable,omitempty"` // parameters the executor may choose
	Target       charter.Scope  `json:"target"`             // resources the step may touch
	Risk         string         `json:"risk"`               // read | change | high (from the tool catalog, never the model)
	Effect       string         `json:"effect"`
	Rollback     string         `json:"rollback"`
	Verification string         `json:"verification"`
	Preview      *Preview       `json:"preview,omitempty"`
}

// Observation is a read-only call made while planning (kept for the reviewer).
type Observation struct {
	Tool    string         `json:"tool"`
	Args    map[string]any `json:"args"`
	Status  string         `json:"status"`
	Summary string         `json:"summary,omitempty"`
}

// Summary aggregates risk and impact for reviewers.
type Summary struct {
	Steps      int            `json:"steps"`
	Mutating   int            `json:"mutating"`
	ByRisk     map[string]int `json:"byRisk"`
	MaxRisk    string         `json:"maxRisk"`
	Impact     charter.Scope  `json:"impact"`
	NoRollback int            `json:"noRollback"`
	Previewed  int            `json:"previewed"`
}

// Plan is the execution plan document stored with a plan revision.
type Plan struct {
	Version      int           `json:"v"`
	Source       string        `json:"source"` // model | playbook
	Steps        []Step        `json:"steps"`
	Observations []Observation `json:"observations,omitempty"`
	Summary      Summary       `json:"summary"`
	// Static is set when the execution switch was off while planning: the plan was produced without
	// read-only observation or dry-run previews.
	Static bool `json:"static,omitempty"`
}

var placeholderRe = regexp.MustCompile(`^\{\{\w+\}\}$`)

// IsMutating reports whether a catalog risk is not read-only.
func IsMutating(risk string) bool { return risk != policy.RiskRead }

func riskRank(r string) int {
	switch r {
	case policy.RiskRead:
		return 0
	case policy.RiskHigh:
		return 2
	}
	return 1
}

// Normalize sorts set-like fields, fills indexes and recomputes the summary.
func (p *Plan) Normalize() {
	p.Version = Version
	impact := charter.Scope{}
	p.Summary = Summary{ByRisk: map[string]int{}, MaxRisk: policy.RiskRead}
	for i := range p.Steps {
		s := &p.Steps[i]
		s.Idx = i
		if s.Fixed == nil {
			s.Fixed = map[string]any{}
		}
		s.Variable = canonjson.SortedSet(s.Variable)
		s.Target = normScope(s.Target)
		p.Summary.Steps++
		p.Summary.ByRisk[s.Risk]++
		if riskRank(s.Risk) > riskRank(p.Summary.MaxRisk) {
			p.Summary.MaxRisk = s.Risk
		}
		if IsMutating(s.Risk) {
			p.Summary.Mutating++
			if strings.TrimSpace(s.Rollback) == "" || s.Rollback == "无" {
				p.Summary.NoRollback++
			}
			if s.Preview != nil && s.Preview.Status == "ok" {
				p.Summary.Previewed++
			}
		}
		impact.Clusters = append(impact.Clusters, s.Target.Clusters...)
		impact.Namespaces = append(impact.Namespaces, s.Target.Namespaces...)
		impact.Repos = append(impact.Repos, s.Target.Repos...)
		impact.Metrics = append(impact.Metrics, s.Target.Metrics...)
	}
	p.Summary.Impact = normScope(impact)
}

func normScope(s charter.Scope) charter.Scope {
	return charter.Scope{Clusters: nonNil(canonjson.SortedSet(s.Clusters)), Namespaces: nonNil(canonjson.SortedSet(s.Namespaces)),
		Repos: nonNil(canonjson.SortedSet(s.Repos)), Metrics: nonNil(canonjson.SortedSet(s.Metrics))}
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// Digest is the canonical digest of a normalized plan.
func (p Plan) Digest() (string, error) {
	return canonjson.Digest([]any{"warden.execplan", p.Version, p})
}

// CombinedDigest binds a revision digest to one planning attempt and its execution plan
// digest; it is what the reviewer confirms and what the ExecutionGrant carries. The attempt
// is part of it so a re-plan always supersedes the digest reviewers saw before, even when
// the new plan happens to be identical.
func CombinedDigest(revisionDigest string, attempt int, planDigest string) (string, error) {
	return canonjson.Digest([]any{"warden.plan+execplan", Version, revisionDigest, attempt, planDigest})
}

// Constraints are the planning-time ceilings a plan must respect.
type Constraints struct {
	Tools map[string]string // tool name -> catalog risk; already Charter ∩ requested allowlist
	Scope charter.Scope     // effective scope (Charter ∩ owner ∩ requester ∩ request)
}

// Validate checks a plan against its constraints and overrides model-claimed risk with the catalog.
func (p *Plan) Validate(c Constraints) error {
	if len(p.Steps) == 0 || len(p.Steps) > MaxSteps {
		return fmt.Errorf("计划步骤数 %d 不在 1-%d 之间", len(p.Steps), MaxSteps)
	}
	for i := range p.Steps {
		s := &p.Steps[i]
		s.Title, s.Tool = strings.TrimSpace(s.Title), strings.TrimSpace(s.Tool)
		risk, ok := c.Tools[s.Tool]
		if s.Title == "" || !ok {
			return fmt.Errorf("第 %d 步缺少标题或使用了未授权工具 %q", i+1, s.Tool)
		}
		s.Risk = risk
		for _, dim := range []struct {
			name            string
			values, ceiling []string
		}{{"集群", s.Target.Clusters, c.Scope.Clusters}, {"命名空间", s.Target.Namespaces, c.Scope.Namespaces}, {"仓库", s.Target.Repos, c.Scope.Repos}, {"指标", s.Target.Metrics, c.Scope.Metrics}} {
			for _, v := range dim.values {
				if v == "" || strings.ContainsAny(v, "*?[]") || !inList(dim.ceiling, v) {
					return fmt.Errorf("第 %d 步目标%s %q 超出授权范围或不是精确目标", i+1, dim.name, v)
				}
			}
		}
		for k, v := range s.Fixed {
			if str, ok := v.(string); ok && placeholderRe.MatchString(str) {
				delete(s.Fixed, k)
				s.Variable = append(s.Variable, k)
			}
		}
		for _, k := range s.Variable {
			if _, dup := s.Fixed[k]; dup {
				return fmt.Errorf("第 %d 步参数 %s 不能同时固定和可变", i+1, k)
			}
		}
		if IsMutating(s.Risk) && strings.TrimSpace(s.Verification) == "" {
			s.Verification = "以工具执行结果与验证器为准"
		}
	}
	p.Normalize()
	return nil
}

func inList(list []string, v string) bool {
	return slices.Contains(list, "*") || slices.Contains(list, v)
}

// Match reports which step (index) a call matches, or -1 with the reasons it did not.
// A call matches a step when the tool is the same, every fixed parameter is equal, every
// other argument is a declared variable parameter, and every non-empty target field is
// inside the step's target.
func (p Plan) Match(tool string, args map[string]any, target policy.Target) (int, []string) {
	var reasons []string
	for _, s := range p.Steps {
		if s.Tool != tool {
			continue
		}
		if why := s.mismatch(args, target); why != "" {
			reasons = append(reasons, fmt.Sprintf("第 %d 步：%s", s.Idx+1, why))
			continue
		}
		return s.Idx, nil
	}
	if len(reasons) == 0 {
		reasons = []string{fmt.Sprintf("计划中没有使用 %s 的步骤", tool)}
	}
	return -1, reasons
}

func (s Step) mismatch(args map[string]any, target policy.Target) string {
	for k, want := range s.Fixed {
		got, ok := args[k]
		if !ok || !sameValue(want, got) {
			return fmt.Sprintf("参数 %s 与计划不一致", k)
		}
	}
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if _, fixed := s.Fixed[k]; !fixed && !slices.Contains(s.Variable, k) {
			return fmt.Sprintf("参数 %s 不在计划中", k)
		}
	}
	for _, dim := range [][2]any{{s.Target.Clusters, target.Cluster}, {s.Target.Namespaces, target.Namespace}, {s.Target.Repos, target.Repo}} {
		values, value := dim[0].([]string), dim[1].(string)
		if value != "" && !slices.Contains(values, value) {
			return fmt.Sprintf("目标 %s 不在该步目标内", value)
		}
	}
	return ""
}

// sameValue compares JSON values canonically (numbers as numbers, 3 == 3.0 == "3" is false).
func sameValue(a, b any) bool {
	ja, err1 := json.Marshal(a)
	jb, err2 := json.Marshal(b)
	if err1 != nil || err2 != nil {
		return false
	}
	var va, vb any
	_ = json.Unmarshal(ja, &va)
	_ = json.Unmarshal(jb, &vb)
	return reflect.DeepEqual(va, vb)
}
