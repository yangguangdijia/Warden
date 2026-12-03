// Package charter parses and validates the declarative Bot work charter (warden/v1 Charter).
package charter

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Metadata struct {
	Name  string `yaml:"name" json:"name"`
	Owner string `yaml:"owner" json:"owner"`
	Team  string `yaml:"team,omitempty" json:"team,omitempty"`
}

type Scope struct {
	Clusters   []string `yaml:"clusters,omitempty" json:"clusters,omitempty"`
	Namespaces []string `yaml:"namespaces,omitempty" json:"namespaces,omitempty"`
	Repos      []string `yaml:"repos,omitempty" json:"repos,omitempty"`
	Metrics    []string `yaml:"metrics,omitempty" json:"metrics,omitempty"`
}

type Autonomy struct {
	Level    string `yaml:"level" json:"level"`
	MaxLevel string `yaml:"maxLevel" json:"maxLevel"`
}

type Tools struct {
	Allow       []string `yaml:"allow" json:"allow"`
	Deny        []string `yaml:"deny,omitempty" json:"deny,omitempty"`
	AutoApprove []string `yaml:"autoApprove,omitempty" json:"autoApprove,omitempty"`
}

type Risk struct {
	Change           string `yaml:"change" json:"change"`
	High             string `yaml:"high" json:"high"`
	ProdChangeWindow string `yaml:"prodChangeWindow,omitempty" json:"prodChangeWindow,omitempty"`
}

type Sandbox struct {
	MaxLevel string   `yaml:"maxLevel" json:"maxLevel"`
	Egress   []string `yaml:"egress,omitempty" json:"egress,omitempty"`
}

type Budget struct {
	MonthlyTokensCNY float64 `yaml:"monthlyTokensCNY" json:"monthlyTokensCNY"`
	SandboxHours     float64 `yaml:"sandboxHours" json:"sandboxHours"`
}

type Output struct {
	Language string `yaml:"language" json:"language"`
	Format   string `yaml:"format" json:"format"`
}

// Collaboration lists the Bots this Bot may hand follow-up work to (B6).
type Collaboration struct {
	DelegateTo []string `yaml:"delegateTo,omitempty" json:"delegateTo,omitempty"`
	MaxTasks   int      `yaml:"maxTasks,omitempty" json:"maxTasks,omitempty"`
}

// Delegation limits (B6).
const (
	DefaultDelegations = 3
	MaxDelegations     = 5
)

type Spec struct {
	Collaboration *Collaboration `yaml:"collaboration,omitempty" json:"collaboration,omitempty"`
	Role          string         `yaml:"role" json:"role"`
	Scope         Scope          `yaml:"scope" json:"scope"`
	Autonomy      Autonomy       `yaml:"autonomy" json:"autonomy"`
	Tools         Tools          `yaml:"tools" json:"tools"`
	Risk          Risk           `yaml:"risk" json:"risk"`
	MustAskHuman  []string       `yaml:"mustAskHuman,omitempty" json:"mustAskHuman,omitempty"`
	Sandbox       Sandbox        `yaml:"sandbox" json:"sandbox"`
	Budget        Budget         `yaml:"budget" json:"budget"`
	Output        Output         `yaml:"output" json:"output"`
	Expires       string         `yaml:"expires,omitempty" json:"expires,omitempty"`
}

// Charter is the Bot's job description plus red lines.
type Charter struct {
	APIVersion string   `yaml:"apiVersion" json:"apiVersion"`
	Kind       string   `yaml:"kind" json:"kind"`
	Metadata   Metadata `yaml:"metadata" json:"metadata"`
	Spec       Spec     `yaml:"spec" json:"spec"`
}

var namePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var toolPattern = regexp.MustCompile(`^[a-z0-9_*]+(\.[a-z0-9_*]+)*$`)

// Parse decodes YAML strictly and validates the result.
func Parse(src string) (*Charter, error) {
	dec := yaml.NewDecoder(strings.NewReader(src))
	dec.KnownFields(true)
	var c Charter
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("charter YAML 无法解析: %w", err)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// YAML renders the charter.
func (c *Charter) YAML() string {
	b, _ := yaml.Marshal(c)
	return string(b)
}

// Digest is a stable hash of the charter content.
func (c *Charter) Digest() string {
	b, _ := json.Marshal(c)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Level parses "L0".."L4".
func Level(s string) (int, error) {
	if len(s) == 2 && s[0] == 'L' && s[1] >= '0' && s[1] <= '4' {
		return int(s[1] - '0'), nil
	}
	return 0, fmt.Errorf("无效的信任等级 %q (应为 L0–L4)", s)
}

// SandboxLevel parses "S0".."S3".
func SandboxLevel(s string) (int, error) {
	if len(s) == 2 && s[0] == 'S' && s[1] >= '0' && s[1] <= '3' {
		return int(s[1] - '0'), nil
	}
	return 0, fmt.Errorf("无效的沙箱级别 %q (应为 S0–S3)", s)
}

// Validate checks structural and semantic rules.
func (c *Charter) Validate() error {
	var errs []string
	add := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	if c.APIVersion != "warden/v1" {
		add("apiVersion 必须为 warden/v1")
	}
	if c.Kind != "Charter" {
		add("kind 必须为 Charter")
	}
	if !namePattern.MatchString(c.Metadata.Name) {
		add("metadata.name 必须是小写字母、数字和连字符")
	}
	if c.Metadata.Owner == "" {
		add("metadata.owner 必填")
	}
	if c.Spec.Role == "" {
		add("spec.role 必填")
	}
	lvl, err := Level(c.Spec.Autonomy.Level)
	if err != nil {
		add("spec.autonomy.level: %v", err)
	}
	maxLvl, err := Level(c.Spec.Autonomy.MaxLevel)
	if err != nil {
		add("spec.autonomy.maxLevel: %v", err)
	}
	if lvl > maxLvl {
		add("spec.autonomy.level 不能高于 maxLevel")
	}
	if maxLvl > 3 {
		add("spec.autonomy.maxLevel 最高为 L3；L4 需在信任阶梯中挣得")
	}
	if len(c.Spec.Tools.Allow) == 0 {
		add("spec.tools.allow 至少包含一个工具")
	}
	for _, list := range [][]string{c.Spec.Tools.Allow, c.Spec.Tools.Deny, c.Spec.Tools.AutoApprove} {
		for _, t := range list {
			if !toolPattern.MatchString(t) {
				add("工具模式 %q 无效", t)
			}
		}
	}
	switch c.Spec.Risk.Change {
	case "require_approval", "forbidden", "auto_whitelist":
	default:
		add("spec.risk.change 必须是 require_approval / auto_whitelist / forbidden")
	}
	switch c.Spec.Risk.High {
	case "require_approval", "forbidden":
	default:
		add("spec.risk.high 必须是 require_approval / forbidden")
	}
	if c.Spec.Risk.ProdChangeWindow != "" {
		if _, err := ParseWindow(c.Spec.Risk.ProdChangeWindow); err != nil {
			add("spec.risk.prodChangeWindow: %v", err)
		}
	}
	if _, err := SandboxLevel(c.Spec.Sandbox.MaxLevel); err != nil {
		add("spec.sandbox.maxLevel: %v", err)
	}
	if c.Spec.Budget.MonthlyTokensCNY < 0 || c.Spec.Budget.SandboxHours < 0 {
		add("spec.budget 不能为负数")
	}
	if c.Spec.Expires != "" {
		if _, err := time.Parse("2006-01-02", c.Spec.Expires); err != nil {
			add("spec.expires 必须是 YYYY-MM-DD")
		}
	}
	if col := c.Spec.Collaboration; col != nil {
		if col.MaxTasks < 0 || col.MaxTasks > MaxDelegations {
			add("spec.collaboration.maxTasks 需在 0–%d 之间", MaxDelegations)
		}
		if len(col.DelegateTo) > MaxDelegations {
			add("spec.collaboration.delegateTo 最多 %d 个", MaxDelegations)
		}
		for _, b := range col.DelegateTo {
			if !namePattern.MatchString(b) {
				add("spec.collaboration.delegateTo: %q 不是有效的 Bot 名称", b)
			}
			if b == c.Metadata.Name {
				add("spec.collaboration.delegateTo 不能包含自己")
			}
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("charter 校验失败: %s", strings.Join(errs, "; "))
	}
	return nil
}

// Match reports whether name matches a pattern where * matches any run of characters.
func Match(pattern, name string) bool {
	if !strings.Contains(pattern, "*") {
		return pattern == name
	}
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(name, parts[0]) {
		return false
	}
	rest := name[len(parts[0]):]
	for i := 1; i < len(parts); i++ {
		p := parts[i]
		if i == len(parts)-1 {
			return strings.HasSuffix(rest, p)
		}
		j := strings.Index(rest, p)
		if j < 0 {
			return false
		}
		rest = rest[j+len(p):]
	}
	return true
}

// MatchAny reports whether name matches any of the patterns.
func MatchAny(patterns []string, name string) bool {
	for _, p := range patterns {
		if Match(p, name) {
			return true
		}
	}
	return false
}

// ToolAllowed applies deny-over-allow.
func (c *Charter) ToolAllowed(tool string) bool {
	return MatchAny(c.Spec.Tools.Allow, tool) && !MatchAny(c.Spec.Tools.Deny, tool)
}

var thresholdPattern = regexp.MustCompile(`(?:低于|<|below)\s*(0?\.\d+)`)

// ConfidenceThreshold extracts the "ask a human below X" confidence threshold, defaulting to 0.6.
func (c *Charter) ConfidenceThreshold() float64 {
	for _, item := range c.Spec.MustAskHuman {
		if m := thresholdPattern.FindStringSubmatch(item); m != nil {
			if v, err := strconv.ParseFloat(m[1], 64); err == nil {
				return v
			}
		}
	}
	return 0.6
}

// Window is a weekly change window such as "Mon-Fri 10:00-18:00".
type Window struct {
	Days       [7]bool
	Start, End int // minutes after midnight
}

var dayIndex = map[string]int{"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6}

// ParseWindow parses one or more comma-separated windows.
func ParseWindow(s string) ([]Window, error) {
	var out []Window
	for _, part := range strings.Split(s, ",") {
		fields := strings.Fields(strings.TrimSpace(part))
		if len(fields) != 2 {
			return nil, fmt.Errorf("变更窗口 %q 格式应为 \"Mon-Fri 10:00-18:00\"", part)
		}
		var w Window
		days := strings.Split(strings.ToLower(fields[0]), "-")
		a, ok1 := dayIndex[days[0]]
		b := a
		ok2 := true
		if len(days) == 2 {
			b, ok2 = dayIndex[days[1]]
		}
		if !ok1 || !ok2 || len(days) > 2 {
			return nil, fmt.Errorf("变更窗口日期 %q 无效", fields[0])
		}
		for d := a; ; d = (d + 1) % 7 {
			w.Days[d] = true
			if d == b {
				break
			}
		}
		times := strings.Split(fields[1], "-")
		if len(times) != 2 {
			return nil, fmt.Errorf("变更窗口时间 %q 无效", fields[1])
		}
		var err error
		if w.Start, err = clock(times[0]); err != nil {
			return nil, err
		}
		if w.End, err = clock(times[1]); err != nil {
			return nil, err
		}
		if w.End <= w.Start {
			return nil, fmt.Errorf("变更窗口结束时间必须晚于开始时间")
		}
		out = append(out, w)
	}
	return out, nil
}

func clock(s string) (int, error) {
	t, err := time.Parse("15:04", s)
	if err != nil {
		return 0, fmt.Errorf("时间 %q 无效", s)
	}
	return t.Hour()*60 + t.Minute(), nil
}

// InWindow reports whether t falls inside any window.
func InWindow(ws []Window, t time.Time) bool {
	m := t.Hour()*60 + t.Minute()
	for _, w := range ws {
		if w.Days[int(t.Weekday())] && m >= w.Start && m < w.End {
			return true
		}
	}
	return false
}

// DelegateLimit is how many tasks one task of this Bot may delegate (0 = none).
func (c *Charter) DelegateLimit() int {
	col := c.Spec.Collaboration
	if col == nil || len(col.DelegateTo) == 0 {
		return 0
	}
	if col.MaxTasks > 0 {
		return col.MaxTasks
	}
	return DefaultDelegations
}

// CanDelegateTo reports whether bot is a registered collaborator.
func (c *Charter) CanDelegateTo(bot string) bool {
	return c.Spec.Collaboration != nil && slices.Contains(c.Spec.Collaboration.DelegateTo, bot)
}

// Intersect returns the scope allowed by both a and b; "*" admits anything.
// An empty result list admits nothing, matching the policy engine's scope checks.
func Intersect(a, b Scope) Scope {
	return Scope{Clusters: intersect(a.Clusters, b.Clusters), Namespaces: intersect(a.Namespaces, b.Namespaces),
		Repos: intersect(a.Repos, b.Repos), Metrics: intersect(a.Metrics, b.Metrics)}
}

func intersect(a, b []string) []string {
	switch {
	case slices.Contains(a, "*"):
		return slices.Clone(b)
	case slices.Contains(b, "*"):
		return slices.Clone(a)
	}
	out := []string{}
	for _, x := range a {
		if slices.Contains(b, x) && !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}
