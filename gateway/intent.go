package gateway

import "regexp"

// ChangeRequested recognizes explicit directives for a specific kind of change.
// Keep this vocabulary small: an unknown tool or ambiguous instruction is a
// proposal, never blanket authorization for all tools on the task.
var changeVerbs = map[string]*regexp.Regexp{
	"k8s.restart":    directive(`(?:滚动)?重启`, `(?:rollout\s+)?restart`),
	"k8s.scale":      directive(`(?:扩容|缩容)`, `scale`),
	"git.pr.comment": directive(`(?:回帖|评论到|发表评论)`, `comment`),
}

func directive(zh, en string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)(?:帮我|请|并|然后|执行|直接|尝试)\s*` + zh + `|\b(?:please|pls|go ahead and|then|and)\s+` + en + `\b`)
}

var nonExecuting = regexp.MustCompile(`(?i)不要|禁止|不能|不允许|别|无需|不必|只出方案|只预演|\b(?:not|don't|don’t|never|without|dry[- ]run|proposal only)\b`)

func ChangeRequested(input, tool string) bool {
	re := changeVerbs[tool]
	return re != nil && !nonExecuting.MatchString(input) && re.MatchString(input)
}
