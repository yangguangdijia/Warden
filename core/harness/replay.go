package harness

import (
	"encoding/json"
	"strings"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/roles"
)

// ReplayCase runs the offline evidence parser and reporter. Fixtures contain only
// recorded observations; they have no gateway client, credentials or model session.
type ReplayCase struct {
	ID     string `json:"id"`
	Passed bool   `json:"passed"`
	Reason string `json:"reason"`
}

func Replay(c *charter.Charter, rc roles.EvalCase) ReplayCase {
	ret := ReplayCase{ID: rc.ID}
	t := &task{Role: c.Spec.Role, Input: rc.Prompt, Charter: c, Notes: Notes{Vars: map[string]any{}}}
	var tool string
	var args, output map[string]any
	switch c.Spec.Role {
	case "k8s-troubleshooter":
		symptom := map[string]string{"crashloop-config": "CrashLoopBackOff", "oom": "OOMKilled", "image-pull": "ErrImagePull"}[rc.ID]
		if symptom != "" {
			tool = "k8s.read.pods"
			args = map[string]any{"namespace": "fixture"}
			output = map[string]any{"pods": []any{map[string]any{"name": "sample", "ready": false, "reasons": []any{symptom}, "restarts": 1}}}
		}
	case "code-reviewer":
		if rc.ID == "sql-injection" {
			tool = "sandbox.run"
			args = map[string]any{"command": "warden-diff"}
			output = map[string]any{"stdout": "+++ b/report.go\n+query := fmt.Sprintf(\"SELECT name FROM records WHERE id = %s\", id)"}
		}
	}
	if tool == "" {
		ret.Reason = "没有对应的离线样本"
		return ret
	}
	if !c.ToolAllowed(tool) {
		ret.Reason = "当前 Charter 不允许样本所需的工具"
		return ret
	}
	t.Notes.absorb(tool, args, output, "offline-fixture")
	report := (&Harness{}).offlineReport(t)
	if len(rc.Expect) == 0 {
		ret.Reason = "题目缺少判据"
		return ret
	}
	for key, value := range rc.Expect {
		var actual string
		switch key {
		case "rootCauseContains":
			actual = report.Conclusion
		case "findingsContains":
			for _, f := range report.Findings {
				actual += f.Text + "\n"
			}
		default:
			ret.Reason = "不支持的判据"
			return ret
		}
		var terms []string
		raw, err := json.Marshal(value)
		if err != nil || json.Unmarshal(raw, &terms) != nil || len(terms) == 0 {
			ret.Reason = "题目判据格式无效"
			return ret
		}
		for _, term := range terms {
			if strings.TrimSpace(term) == "" || !strings.Contains(actual, term) {
				ret.Reason = "报告未命中全部判据"
				return ret
			}
		}
	}
	ret.Passed = true
	ret.Reason = "报告符合题目判据"
	return ret
}
