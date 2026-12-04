package harness

import (
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/roles"
	"testing"
)

func TestReplayReadsReportNotAnswerKey(t *testing.T) {
	list, err := roles.LoadDir("../../roles")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatal(len(list))
	}
	for _, r := range list {
		c := &charter.Charter{Spec: charter.Spec{Role: r.Name, Tools: charter.Tools{Allow: []string{"*"}}}}
		for _, ex := range r.Evals {
			if got := Replay(c, ex); !got.Passed {
				t.Fatal(got)
			}
			ex.Expect = map[string]any{"rootCauseContains": []string{"not in the report"}}
			if Replay(c, ex).Passed {
				t.Fatal("answer leaked into diagnosis")
			}
		}
		c.Spec.Tools.Allow = nil
		if Replay(c, r.Evals[0]).Passed {
			t.Fatal("missing tool permission ignored")
		}
	}
}
