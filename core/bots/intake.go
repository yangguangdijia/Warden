package bots

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/yangguangdijia/warden/core/roles"
	"github.com/yangguangdijia/warden/internal/httpx"
)

type ParseResponse struct {
	Form         Form         `json:"form"`
	Notes        []string     `json:"notes"`
	Draft        *Draft       `json:"draft"`
	PreviewError *httpx.Error `json:"previewError"`
}

var (
	intakeNamespace = regexp.MustCompile(`(?:命名空间\s*|namespace\s+)([a-z0-9][a-z0-9_.-]*)|([a-z0-9][a-z0-9_.-]*)\s*命名空间`)
	intakeCluster   = regexp.MustCompile(`(?:集群\s*|cluster\s+)([a-z0-9][a-z0-9_.-]*)|([a-z0-9][a-z0-9_.-]*)\s*集群`)
	intakeRepo      = regexp.MustCompile(`[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*`)
	intakeDelegate  = regexp.MustCompile(`(?:委派给\s*|协作\s*bot\s+)([a-z][a-z0-9-]*)`)
	intakeLevel     = regexp.MustCompile(`l[0-9]+`)
	intakeWindow    = regexp.MustCompile(`(?:mon-fri|工作日)\s+([0-9]{2}:[0-9]{2})-([0-9]{2}:[0-9]{2})`)
	intakeNameChars = regexp.MustCompile(`[^a-z0-9-]+`)
)

// 否定子句仅产生限制；不把否定中的等级、资源、协作对象转成授权。
func intakeAffirmative(text string) (string, []string) {
	var positive, negative []string
	clauses := strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
		return strings.ContainsRune("，,。；;！!？?\n\r", r)
	})
	for _, clause := range clauses {
		cut := len(clause)
		for _, word := range []string{"不能", "禁止", "不要", "不允许", "别"} {
			if i := strings.Index(clause, word); i >= 0 && i < cut {
				cut = i
			}
		}
		positive = append(positive, clause[:cut])
		if cut < len(clause) {
			negative = append(negative, clause[cut:])
		}
	}
	return strings.Join(positive, "，"), negative
}

func intakeTokenByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || strings.ContainsRune("_.-/*", rune(b))
}

// group=0 用完整匹配；其余 group 用捕获字段。边界检查防止将 URL、三级路径和通配词截短成授权值。
func intakeExtract(re *regexp.Regexp, text string, groups ...int) []string {
	out := []string{}
	for _, match := range re.FindAllStringSubmatchIndex(text, -1) {
		for _, group := range groups {
			start, end := match[group*2], match[group*2+1]
			if start < 0 {
				continue
			}
			if start > 0 && intakeTokenByte(text[start-1]) || end < len(text) && intakeTokenByte(text[end]) {
				continue
			}
			value := text[start:end]
			if !slices.Contains(out, value) {
				out = append(out, value)
			}
		}
	}
	return out
}

func ParseRequest(text string, list []roles.Role, applicant *User) (Form, []string, error) {
	if applicant == nil {
		return Form{}, nil, httpx.Errf(401, "unauthenticated", "请先登录")
	}
	if !utf8.ValidString(text) || strings.TrimSpace(text) == "" || utf8.RuneCountInString(text) > 4000 {
		return Form{}, nil, bad("text", "申请说明需为 1-4000 个有效字符")
	}
	positive, negative := intakeAffirmative(text)
	sorted := slices.Clone(list)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	best, ties, score := -1, 0, 0
	for i := range sorted {
		r, points := &sorted[i], 0
		if title := strings.TrimSpace(strings.ToLower(r.Title)); title != "" && strings.Contains(positive, title) {
			points += 3
		}
		keywords := []string{}
		for _, kw := range r.Keywords {
			keywords = append(keywords, strings.ToLower(kw))
		}
		for _, kw := range clean(keywords) {
			if strings.Contains(positive, kw) {
				points++
			}
		}
		if points > score {
			best, ties, score = i, 1, points
		} else if points > 0 && points == score {
			ties++
		}
	}
	if best < 0 {
		return Form{}, nil, bad("role", "无法判断角色，请在表单中选择")
	}
	r, notes := &sorted[best], []string{}
	if ties > 1 {
		notes = append(notes, "多个角色同分，按名称选择 "+r.Name)
	}
	f := Form{
		Role: r.Name, DisplayName: r.Title + "助理", Description: text, Justification: text, Team: applicant.Team,
		Clusters: intakeExtract(intakeCluster, positive, 1, 2), Namespaces: intakeExtract(intakeNamespace, positive, 1, 2),
		Repos: intakeExtract(intakeRepo, positive, 0), DelegateTo: intakeExtract(intakeDelegate, positive, 1),
		DisableTools: []string{}, MonthlyTokensCNY: r.Budget.MonthlyTokensCNY, SandboxHours: r.Budget.SandboxHours, ExpiresDays: 180,
	}
	if allowed := clean(applicant.Scopes.Clusters); len(f.Clusters) == 0 && len(allowed) == 1 && allowed[0] != "*" {
		f.Clusters = append(f.Clusters, allowed[0])
		notes = append(notes, "未指定集群，使用申请人唯一集群 "+allowed[0])
	}
	levels := []string{}
	for _, value := range intakeExtract(intakeLevel, positive, 0) {
		level := strings.ToUpper(value)
		if !slices.Contains([]string{"L0", "L1", "L2", "L3"}, level) {
			return Form{}, nil, bad("level", "申请等级只能为 L0-L3")
		}
		levels = append(levels, level)
	}
	for _, alias := range []struct{ text, level string }{
		{"只读", "L0"}, {"只看", "L0"}, {"观察", "L0"}, {"只出方案", "L1"}, {"建议", "L1"}, {"审批后执行", "L2"},
	} {
		if strings.Contains(positive, alias.text) {
			levels = append(levels, alias.level)
		}
	}
	levels = clean(levels)
	if len(levels) == 0 {
		f.Level = "L1"
		notes = append(notes, "未指定自主等级，默认 L1（只出方案）")
	} else {
		sort.Strings(levels)
		f.Level = levels[0]
		if len(levels) > 1 {
			notes = append(notes, "存在多个等级表述，采用更保守的 "+f.Level)
		}
	}
	allTools := append(slices.Clone(r.Capabilities.Readonly), r.Capabilities.Change...)
	denied := strings.Join(negative, "，")
	for _, rule := range []struct {
		tool  string
		words []string
	}{
		{"k8s.scale", []string{"扩缩容", "扩容", "缩容"}},
		{"k8s.restart", []string{"重启"}},
		{"git.pr.comment", []string{"评论", "回帖"}},
	} {
		if !slices.Contains(allTools, rule.tool) {
			continue
		}
		for _, word := range rule.words {
			if strings.Contains(denied, word) {
				f.DisableTools = append(f.DisableTools, rule.tool)
				break
			}
		}
	}
	for _, window := range intakeWindow.FindAllStringSubmatch(positive, -1) {
		start, e1 := time.Parse("15:04", window[1])
		end, e2 := time.Parse("15:04", window[2])
		if e1 != nil || e2 != nil || !start.Before(end) {
			return Form{}, nil, bad("prodChangeWindow", "变更窗口需为有效且起点早于终点的 HH:MM-HH:MM")
		}
		value := "Mon-Fri " + window[1] + "-" + window[2]
		if f.ProdChangeWindow != "" && f.ProdChangeWindow != value {
			return Form{}, nil, bad("prodChangeWindow", "只能指定一个变更窗口")
		}
		f.ProdChangeWindow = value
	}
	prefix, _, _ := strings.Cut(r.Name, "-")
	resource := "bot"
	if len(f.Namespaces) > 0 {
		resource = f.Namespaces[0]
	} else if len(f.Repos) > 0 {
		_, resource, _ = strings.Cut(f.Repos[0], "/")
	}
	f.Name = strings.Trim(intakeNameChars.ReplaceAllString(strings.ToLower(prefix+"-"+resource), "-"), "-")
	if !nameRe.MatchString(f.Name) {
		f.Name = prefix + "-bot"
		notes = append(notes, "自动名称不符合规则，使用 "+f.Name)
	}
	return f, notes, nil
}

// Parse 只读：Preview 复用既有协作校验与 Generate 的权限收窄，不进入 Apply。
func (s *Service) Parse(ctx context.Context, u *User, text string) (*ParseResponse, error) {
	list, err := roles.List(ctx, s.Pool)
	if err != nil {
		return nil, err
	}
	form, notes, err := ParseRequest(text, list, u)
	if err != nil {
		return nil, err
	}
	response := &ParseResponse{Form: form, Notes: notes}
	response.Draft, err = s.Preview(ctx, u, form)
	if err != nil {
		var he *httpx.Error
		if !errors.As(err, &he) || he.Status != http.StatusBadRequest {
			return nil, err
		}
		response.Draft, response.PreviewError = nil, he
	}
	return response, nil
}
