package harness

import (
	"strings"
	"testing"
)

func TestGuidancePromptAndModelSummaries(t *testing.T) {
	n := Notes{}
	if guidancePrompt(&n) != "" {
		t.Fatal("no guidance must add nothing to the prompt")
	}
	n.Guidance = []Guidance{{Text: "只看 default 命名空间", By: "alice"}}
	p := guidancePrompt(&n)
	if !strings.Contains(p, "alice：只看 default 命名空间") || !strings.Contains(p, "不能扩大工具范围") {
		t.Fatalf("guidance prompt: %q", p)
	}
	s := &Step{Title: "读取 Pod", Objective: "查看异常 Pod"}
	in, out := modelSummaries(s, "判据未满足", []call{{Tool: "k8s.read.pods", Args: map[string]any{"namespace": "default", "token": "token=abcdefgh1234"}}})
	if !strings.Contains(in, "读取 Pod") || !strings.Contains(in, "判据未满足") {
		t.Fatalf("input summary: %q", in)
	}
	if !strings.Contains(out, "k8s.read.pods(") || strings.Contains(out, "abcdefgh1234") {
		t.Fatalf("output summary: %q", out)
	}
	if _, out := modelSummaries(s, "", nil); out != "无需调用工具" {
		t.Fatalf("empty output summary: %q", out)
	}
}
