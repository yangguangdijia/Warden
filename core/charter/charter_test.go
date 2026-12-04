package charter

import (
	"slices"
	"strings"
	"testing"
	"time"
)

const base = `apiVersion: warden/v1
kind: Charter
metadata: {name: bot-a, owner: alice}
spec:
  role: code-reviewer
  scope: {repos: [org/repo]}
  autonomy: {level: L1, maxLevel: L3}
  tools: {allow: ["git.*"], deny: [git.push]}
  risk: {change: require_approval, high: require_approval}
  sandbox: {maxLevel: S1}
  budget: {monthlyTokensCNY: 10, sandboxHours: 1}
  output: {language: zh-CN, format: x}
  mustAskHuman: ["置信度 < 0.7"]
`

func TestParseValidateRoundTrip(t *testing.T) {
	c, err := Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Parse(c.YAML())
	if err != nil || again.Digest() != c.Digest() {
		t.Fatalf("round trip changed charter: %v", err)
	}
	if got := c.ConfidenceThreshold(); got != 0.7 {
		t.Fatalf("threshold %v", got)
	}
}

func TestValidateRejects(t *testing.T) {
	for name, repl := range map[string][2]string{
		"bad version": {"warden/v1", "warden/v9"},
		"bad name":    {"name: bot-a", "name: Bot_A"},
		"L4 max":      {"maxLevel: L3", "maxLevel: L4"},
		"empty allow": {`allow: ["git.*"]`, "allow: []"},
		"bad change":  {"change: require_approval", "change: yolo"},
		"neg budget":  {"monthlyTokensCNY: 10", "monthlyTokensCNY: -1"},
		"bad sandbox": {"maxLevel: S1", "maxLevel: S9"},
		"level>max":   {"level: L1", "level: L3\n    maxLevel: L2 #"},
	} {
		if _, err := Parse(strings.Replace(base, repl[0], repl[1], 1)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestToolAllowed(t *testing.T) {
	c, _ := Parse(base)
	if !c.ToolAllowed("git.checkout") || c.ToolAllowed("git.push") || c.ToolAllowed("k8s.read.pods") {
		t.Fatal("allow/deny matching wrong")
	}
	if !Match("k8s.read.*", "k8s.read.pods") || Match("k8s.read.*", "k8s.restart") || !Match("*", "x") {
		t.Fatal("wildcard matching wrong")
	}
}

func TestWindow(t *testing.T) {
	ws, err := ParseWindow("Mon-Fri 10:00-17:00")
	if err != nil {
		t.Fatal(err)
	}
	loc := time.UTC
	if !InWindow(ws, time.Date(2026, 12, 1, 10, 30, 0, 0, loc)) || InWindow(ws, time.Date(2026, 12, 1, 18, 0, 0, 0, loc)) || InWindow(ws, time.Date(2026, 12, 6, 11, 0, 0, 0, loc)) {
		t.Fatal("window evaluation wrong")
	}
	if _, err := ParseWindow("someday"); err == nil {
		t.Fatal("expected parse error")
	}
}

func TestCollaboration(t *testing.T) {
	fresh := func() *Charter {
		c, err := Parse(base)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := fresh()
	if c.DelegateLimit() != 0 || c.CanDelegateTo("x-bot") {
		t.Fatal("no collaboration configured: limit must be 0")
	}
	if strings.Contains(c.YAML(), "collaboration") {
		t.Fatal("nil collaboration must not be serialised (keeps M0 digests stable)")
	}
	c.Spec.Collaboration = &Collaboration{DelegateTo: []string{"code-review-bot"}}
	if err := c.Validate(); err != nil || c.DelegateLimit() != DefaultDelegations || !c.CanDelegateTo("code-review-bot") || c.CanDelegateTo("other") {
		t.Fatalf("collaboration: err=%v limit=%d", err, c.DelegateLimit())
	}
	c.Spec.Collaboration.MaxTasks = 5
	if c.DelegateLimit() != 5 {
		t.Fatal("explicit maxTasks must win")
	}
	for name, col := range map[string]*Collaboration{
		"bad name":      {DelegateTo: []string{"Bad_Name"}},
		"self":          {DelegateTo: []string{fresh().Metadata.Name}},
		"too many":      {DelegateTo: []string{"a-1", "a-2", "a-3", "a-4", "a-5", "a-6"}},
		"max too large": {DelegateTo: []string{"a-1"}, MaxTasks: 6},
		"negative max":  {DelegateTo: []string{"a-1"}, MaxTasks: -1},
	} {
		x := fresh()
		x.Spec.Collaboration = col
		if x.Validate() == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}
	y, err := Parse(base + "  collaboration: {delegateTo: [code-review-bot], maxTasks: 2}\n")
	if err != nil || y.DelegateLimit() != 2 {
		t.Fatalf("parse collaboration: %v", err)
	}
}

func TestIntersect(t *testing.T) {
	all := Scope{Clusters: []string{"*"}, Namespaces: []string{"*"}, Repos: []string{"*"}}
	a := Scope{Clusters: []string{"lab", "prod"}, Namespaces: []string{"order", "payment"}}
	b := Scope{Clusters: []string{"lab"}, Namespaces: []string{"order", "kube-system"}, Repos: []string{"org/repo"}}
	got := Intersect(a, b)
	if !slices.Equal(got.Clusters, []string{"lab"}) || !slices.Equal(got.Namespaces, []string{"order"}) || len(got.Repos) != 0 {
		t.Fatalf("intersect: %+v", got)
	}
	if g := Intersect(all, b); !slices.Equal(g.Repos, []string{"org/repo"}) || !slices.Equal(g.Namespaces, b.Namespaces) {
		t.Fatalf("wildcard left: %+v", g)
	}
	if g := Intersect(a, all); !slices.Equal(g.Clusters, a.Clusters) || len(g.Repos) != 0 {
		t.Fatalf("wildcard right: %+v", g)
	}
}
