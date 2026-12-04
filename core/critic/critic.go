// Package critic inspects approval evidence. It cannot grant authority or execute tools.
package critic

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/yangguangdijia/warden/core/policy"
)

type Result struct {
	Decision string   `json:"decision"`
	Reasons  []string `json:"reasons"`
}

var sensitive = regexp.MustCompile(`(?i)\b(iam|rbac|secrets?|credentials?|private[ _-]?key|drop[ _-]+database|delete[ _-]+namespace)\b`)
var destructive = regexp.MustCompile(`(?i)(^|[. _-])(delete|purge|truncate|drain|destroy)([. _-]|$)`)

func evidence(s string) bool {
	if len(s) > 8192 || !utf8.ValidString(s) {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "?", "-", "tbd", "todo", "n/a", "unknown", "null":
		return false
	}
	return strings.ContainsFunc(s, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }) && !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) && !unicode.IsSpace(r) })
}

// Review compares nested resource selectors to the single target already checked
// by policy against charter, requester, owner and delegation ceilings. Unmodeled
// selectors fail closed. Work is bounded independently of connector schemas.
func Review(tool, risk, summary, impact, rollback string, target policy.Target, args map[string]any) Result {
	reasons := []string{}
	if !evidence(summary) {
		reasons = append(reasons, "invalid plan summary")
	}
	if !evidence(impact) {
		reasons = append(reasons, "invalid impact")
	}
	if !evidence(rollback) || strings.EqualFold(strings.TrimSpace(rollback), "none") {
		reasons = append(reasons, "invalid rollback")
	}
	red := func(s string) bool {
		_, hit := policy.RedLine(policy.Tool{Name: strings.ToLower(s), Risk: policy.RiskChange})
		return hit || sensitive.MatchString(strings.ReplaceAll(s, "_", " "))
	}
	flagged := map[string]bool{}
	high := risk == policy.RiskHigh || destructive.MatchString(tool)
	budget := 131072
	nodes := 0
	if red(tool) {
		flagged["red-line tool"] = true
	}
	var walk func(string, any, int)
	walk = func(key string, v any, depth int) {
		nodes++
		if nodes > 512 || depth > 12 || budget < 0 {
			flagged["argument review limit exceeded"] = true
			return
		}
		key = strings.ToLower(key)
		s, isString := v.(string)
		switch key {
		case "cluster", "namespace", "repo", "repository":
			want := target.Repo
			if key == "cluster" {
				want = target.Cluster
			}
			if key == "namespace" {
				want = target.Namespace
			}
			if !isString || s == "" || s != want || strings.ContainsAny(s, "*?") {
				flagged["scope widening"] = true
			}
		case "clusters", "namespaces", "repos", "repositories", "scope", "allnamespaces", "all_namespaces":
			flagged["scope widening"] = true
		case "replicas":
			switch v := v.(type) {
			case int:
				high = high || v == 0
			case float64:
				high = high || v == 0
			case json.Number:
				high = high || v.String() == "0"
			}
		}
		if red(key) {
			flagged["red-line arguments"] = true
		}
		switch x := v.(type) {
		case string:
			budget -= len(x)
			if budget < 0 {
				flagged["argument review limit exceeded"] = true
				return
			}
			if red(x) {
				flagged["red-line arguments"] = true
			}
			if key == "action" || key == "operation" {
				high = high || destructive.MatchString(x)
			}
		case map[string]any:
			if len(x) > 512-nodes {
				flagged["argument review limit exceeded"] = true
				return
			}
			for k, val := range x {
				if len(k) > 256 {
					flagged["argument review limit exceeded"] = true
					continue
				}
				walk(k, val, depth+1)
			}
		case []any:
			if len(x) > 512-nodes {
				flagged["argument review limit exceeded"] = true
				return
			}
			for _, val := range x {
				walk("", val, depth+1)
			}
		case nil, bool, int, int64, float64, json.Number:
		default:
			flagged["unsupported argument type"] = true
		}
	}
	walk("", args, 0)
	if flagged["argument review limit exceeded"] {
		return Result{"deny", []string{"argument review limit exceeded"}}
	}
	for reason := range flagged {
		reasons = append(reasons, reason)
	}
	slices.Sort(reasons)
	if len(reasons) > 0 {
		return Result{"deny", reasons}
	}
	if high {
		return Result{"escalate", []string{"high-risk change requires owner and security review"}}
	}
	return Result{"annotate", []string{"no critic objection; policy approval still required"}}
}
