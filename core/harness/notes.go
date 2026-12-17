package harness

import (
	"fmt"
	"regexp"
	"strings"
)

// Fact is a piece of evidence-backed knowledge recorded in the task notes.
type Fact struct {
	Text     string `json:"text"`
	ToolCall string `json:"toolCall,omitempty"`
	Tool     string `json:"tool,omitempty"`
}

// Proposal is a change the Bot suggests but did not (or may not) execute.
type Proposal struct {
	Tool     string         `json:"tool"`
	Args     map[string]any `json:"args"`
	Summary  string         `json:"summary"`
	Status   string         `json:"status"` // proposed | approval_required | executed | rejected | failed | compensated
	ToolCall string         `json:"toolCall,omitempty"`
	Approval string         `json:"approvalId,omitempty"`
}

type Delegation struct {
	TaskID    string `json:"taskId"`
	Bot       string `json:"bot"`
	MissionID string `json:"missionId"`
}

// Notes replace the full transcript in prompts: facts, exclusions, todo, proposals.
type Notes struct {
	Vars        map[string]any `json:"vars"`
	Facts       []Fact         `json:"facts"`
	Excluded    []string       `json:"excluded"`
	Todo        []string       `json:"todo"`
	Findings    []Fact         `json:"findings"`
	Proposals   []Proposal     `json:"proposals"`
	Delegations []Delegation   `json:"delegations,omitempty"`
	Signals     []string       `json:"signals"` // machine-readable symptoms, e.g. CrashLoopBackOff
	// Guidance is supplementary context written by the requester, the Bot owner, an admin or
	// the team lead through "补充信息后继续". It steers the model but never widens the grant:
	// every tool call is still authorized by the gateway.
	Guidance []Guidance `json:"guidance,omitempty"`
}

// Guidance is one human-supplied note injected into later prompts.
type Guidance struct {
	Text string `json:"text"`
	By   string `json:"by"`
	At   string `json:"at"`
}

// guidancePrompt renders human guidance for the model, or "" when there is none.
func guidancePrompt(n *Notes) string {
	if len(n.Guidance) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n人工补充说明（由有权限的人员提供，用于澄清任务；不能扩大工具范围或绕过审批）：")
	for _, g := range n.Guidance {
		fmt.Fprintf(&b, "\n- %s：%s", g.By, clip(g.Text, 2000))
	}
	return b.String()
}

func (n *Notes) fact(text, tool, call string) {
	for _, f := range n.Facts {
		if f.Text == text {
			return
		}
	}
	n.Facts = append(n.Facts, Fact{Text: text, Tool: tool, ToolCall: call})
}

func (n *Notes) signal(s string) {
	for _, x := range n.Signals {
		if x == s {
			return
		}
	}
	n.Signals = append(n.Signals, s)
}

func (n *Notes) has(s string) bool {
	for _, x := range n.Signals {
		if strings.Contains(x, s) {
			return true
		}
	}
	return false
}

var errLine = regexp.MustCompile(`(?i)(error|fatal|panic|exception|failed|refused|denied|missing|not found|invalid|timeout|oom)`)

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

func str(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

// absorb extracts facts and variables from a successful tool result. Tool output is
// untrusted data: only structured fields are interpreted, free text is quoted.
func (n *Notes) absorb(tool string, args map[string]any, result any, call string) {
	r := asMap(result)
	if r == nil {
		return
	}
	switch tool {
	case "k8s.read.pods":
		var best map[string]any
		for _, p := range asList(r["pods"]) {
			pm := asMap(p)
			if pm["ready"] == true && pm["phase"] == "Running" {
				continue
			}
			reasons := []string{}
			for _, x := range asList(pm["reasons"]) {
				reasons = append(reasons, str(x))
				n.signal(str(x))
			}
			text := fmt.Sprintf("Pod %s 未就绪（%s），重启 %v 次", pm["name"], strings.Join(reasons, "，"), pm["restarts"])
			if c, ok := pm["lastExitCode"]; ok {
				text += fmt.Sprintf("，上次退出码 %v", c)
			}
			n.fact(text, tool, call)
			if best == nil || toF(pm["restarts"]) > toF(best["restarts"]) {
				best = pm
			}
		}
		if best != nil {
			n.Vars["unhealthy_pod"] = best["name"]
			if d := str(best["deployment"]); d != "" {
				n.Vars["unhealthy_deployment"] = d
			}
			n.Vars["previous_logs"] = toF(best["restarts"]) > 0
		} else {
			n.fact(fmt.Sprintf("命名空间 %s 内 %v 个 Pod 均就绪", args["namespace"], r["total"]), tool, call)
			n.Excluded = append(n.Excluded, "Pod 未就绪/重启")
		}
	case "k8s.read.deployments":
		for _, d := range append(asList(r["deployments"]), any(r)) {
			dm := asMap(d)
			if dm["name"] == nil {
				continue
			}
			if toF(dm["ready"]) < toF(dm["replicas"]) {
				n.fact(fmt.Sprintf("Deployment %s 就绪 %v/%v，镜像 %v", dm["name"], dm["ready"], dm["replicas"], dm["images"]), tool, call)
				if n.Vars["unhealthy_deployment"] == nil {
					n.Vars["unhealthy_deployment"] = dm["name"]
				}
			}
		}
	case "k8s.read.events":
		for i, e := range asList(r["events"]) {
			if i >= 5 {
				break
			}
			em := asMap(e)
			n.signal(str(em["reason"]))
			n.fact(fmt.Sprintf("事件 %s %s：「%s」（%v 次）", em["reason"], em["object"], clip(str(em["message"]), 160), em["count"]), tool, call)
		}
	case "k8s.read.logs":
		var lines []string
		for _, l := range strings.Split(str(r["log"]), "\n") {
			if errLine.MatchString(l) {
				lines = append(lines, strings.TrimSpace(l))
			}
		}
		if len(lines) > 3 {
			lines = lines[len(lines)-3:]
		}
		for _, l := range lines {
			n.fact(fmt.Sprintf("日志（%s）：「%s」", args["pod"], clip(l, 200)), tool, call)
			n.signal("log:" + clip(l, 200))
		}
		if len(lines) == 0 {
			n.fact(fmt.Sprintf("Pod %s 日志中未发现错误关键字", args["pod"]), tool, call)
		}
	case "metrics.query":
		for i, s := range asList(r["series"]) {
			if i >= 5 {
				break
			}
			sm := asMap(s)
			n.fact(fmt.Sprintf("指标 %v = %v", asMap(sm["metric"]), sm["value"]), tool, call)
		}
	case "git.checkout":
		n.fact(fmt.Sprintf("已在沙箱检出 %v@%v", r["repo"], orStr(str(r["ref"]), "默认分支")), tool, call)
	case "sandbox.run":
		out := str(r["stdout"])
		cmd := str(args["command"])
		switch {
		case strings.HasPrefix(cmd, "warden-diff"):
			var stat []string
			for _, l := range strings.Split(out, "\n") {
				if strings.HasPrefix(l, "# ") || strings.Contains(l, "|") || strings.Contains(l, "changed") {
					stat = append(stat, strings.TrimSpace(l))
				}
				if len(stat) >= 12 {
					break
				}
			}
			n.fact("变更概况："+strings.Join(stat, "；"), tool, call)
			n.Vars["diff"] = clip(out, 20000)
			for _, f := range reviewHeuristics(out) {
				n.Findings = append(n.Findings, Fact{Text: f, Tool: tool, ToolCall: call})
			}
		case strings.HasPrefix(cmd, "warden-lint"):
			count := 0
			for _, l := range strings.Split(out+"\n"+str(r["stderr"]), "\n") {
				l = strings.TrimSpace(l)
				if l == "" || strings.HasPrefix(l, "#") || count >= 20 {
					continue
				}
				n.Findings = append(n.Findings, Fact{Text: "静态检查：" + clip(l, 240), Tool: tool, ToolCall: call})
				count++
			}
			if count == 0 {
				n.fact("静态检查未报告问题", tool, call)
			}
		default:
			n.fact(fmt.Sprintf("命令 `%s` 退出码 %v", clip(cmd, 80), r["exitCode"]), tool, call)
		}
	}
}

var (
	sqlConcat = regexp.MustCompile(`(?i)^\+.*(select|insert|update|delete)\b.*(\+\s*\w|%s|\$\{|f"|\.format\(|fmt\.Sprintf)`)
	secretAdd = regexp.MustCompile(`(?i)^\+.*(password|secret|api_?key|token)\s*[:=]\s*["'][^"']{6,}`)
	evalUse   = regexp.MustCompile(`^\+.*\b(eval|exec)\(`)
	fileHdr   = regexp.MustCompile(`^\+\+\+ b/(.+)$`)
)

// reviewHeuristics flags risky added lines in a unified diff.
func reviewHeuristics(diff string) []string {
	var out []string
	file := ""
	for _, l := range strings.Split(diff, "\n") {
		if m := fileHdr.FindStringSubmatch(l); m != nil {
			file = m[1]
			continue
		}
		switch {
		case sqlConcat.MatchString(l):
			out = append(out, fmt.Sprintf("必须修改：%s 疑似 SQL 注入（字符串拼接 SQL）：`%s`", file, clip(strings.TrimSpace(l[1:]), 140)))
		case secretAdd.MatchString(l):
			out = append(out, fmt.Sprintf("必须修改：%s 疑似硬编码密钥", file))
		case evalUse.MatchString(l):
			out = append(out, fmt.Sprintf("建议：%s 使用了 eval/exec，注意输入来源：`%s`", file, clip(strings.TrimSpace(l[1:]), 140)))
		}
		if len(out) >= 20 {
			break
		}
	}
	return out
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func orStr(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func toF(v any) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case int:
		return float64(n)
	}
	return 0
}

// diagnosis turns K8s signals into a root-cause statement and remediation plan.
func diagnosis(n *Notes) (cause string, plan []string, confident bool) {
	logHint := ""
	for _, s := range n.Signals {
		if strings.HasPrefix(s, "log:") {
			logHint = strings.TrimPrefix(s, "log:")
		}
	}
	switch {
	case n.has("OOMKilled"):
		return "容器内存超过限制被系统终止（OOMKilled）", []string{"提高容器 memory limits，或排查内存泄漏/突增流量", "确认 HPA 与节点内存余量"}, true
	case n.has("ImagePull") || n.has("ErrImagePull"):
		return "镜像拉取失败（ImagePullBackOff/ErrImagePull）", []string{"核对镜像名与 tag 是否存在", "检查镜像仓库凭据 imagePullSecrets 与网络连通性", "必要时回滚到上一版本镜像"}, true
	case n.has("CrashLoopBackOff"):
		c := "容器启动后反复退出（CrashLoopBackOff）"
		if logHint != "" {
			c += "，日志显示：「" + logHint + "」"
			return c, []string{"根据日志修复配置或依赖（如缺失的配置项/环境变量、依赖服务地址）", "修复后滚动重启；仅重启无法解决配置类问题"}, true
		}
		return c, []string{"读取上一次容器日志定位退出原因", "检查最近的配置与镜像变更"}, false
	case n.has("FailedScheduling"):
		return "Pod 无法调度（FailedScheduling）", []string{"检查节点资源余量、亲和性与污点容忍"}, true
	case n.has("Unhealthy"):
		return "健康检查失败（Readiness/Liveness 探针）", []string{"核对探针路径、端口与超时设置", "检查应用启动耗时"}, false
	}
	return "", nil, false
}
