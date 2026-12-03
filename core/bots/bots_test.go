package bots

import (
	"context"
	"github.com/yangguangdijia/warden/internal/testdb"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/roles"
)

func k8sRole(t *testing.T) *roles.Role {
	list, err := roles.LoadDir("../../roles")
	if err != nil {
		t.Fatal(err)
	}
	for i := range list {
		if list[i].Name == "k8s-troubleshooter" {
			return &list[i]
		}
	}
	t.Fatal("role not found")
	return nil
}

func TestGenerateNarrowsScope(t *testing.T) {
	u := &User{Username: "alice", Scopes: charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}}}
	c, d, err := Generate(k8sRole(t), Form{Role: "k8s-troubleshooter", Name: "order-sre", Clusters: []string{"lab", "prod"}, Namespaces: []string{"order", "kube-system"}, Level: "L3"}, u, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Spec.Scope.Clusters) != 1 || len(c.Spec.Scope.Namespaces) != 1 {
		t.Fatalf("scope not narrowed: %+v", c.Spec.Scope)
	}
	if d.TrustLevel != 2 {
		t.Fatalf("initial trust must be capped at L2, got %d", d.TrustLevel)
	}
	if len(d.Warnings) < 3 || !strings.Contains(d.Prompt, "不可信") {
		t.Fatalf("warnings/prompt missing: %v", d.Warnings)
	}
	if len(d.Approvers) != 2 {
		t.Fatalf("change-capable L3 bot needs admin+security, got %v", d.Approvers)
	}
}

func TestGenerateRejects(t *testing.T) {
	u := &User{Username: "alice", Scopes: charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}}}
	r := k8sRole(t)
	for name, f := range map[string]Form{
		"bad name":       {Name: "X", Clusters: []string{"lab"}, Namespaces: []string{"order"}},
		"no scope left":  {Name: "abc", Clusters: []string{"prod"}, Namespaces: []string{"order"}},
		"L4 not allowed": {Name: "abc", Clusters: []string{"lab"}, Namespaces: []string{"order"}, Level: "L4"},
	} {
		if _, _, err := Generate(r, f, u, time.Now()); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestGenerateCollaboration(t *testing.T) {
	u := &User{Username: "alice", Scopes: charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}}}
	f := Form{Role: "k8s-troubleshooter", Name: "order-sre", Clusters: []string{"lab"}, Namespaces: []string{"order"}, DelegateTo: []string{"order-changer", "order-changer"}}
	c, _, err := Generate(k8sRole(t), f, u, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if c.Spec.Collaboration == nil || !slices.Equal(c.Spec.Collaboration.DelegateTo, []string{"order-changer"}) || !slices.Contains(c.Spec.Tools.Allow, "bot.delegate") {
		t.Fatalf("collaboration not generated: %+v %v", c.Spec.Collaboration, c.Spec.Tools.Allow)
	}
	f.DelegateTo = nil
	if c, _, _ = Generate(k8sRole(t), f, u, time.Now()); c.Spec.Collaboration != nil || slices.Contains(c.Spec.Tools.Allow, "bot.delegate") {
		t.Fatal("no collaborators: no collaboration and no bot.delegate")
	}
	for name, list := range map[string][]string{
		"self":     {"order-sre"},
		"too many": {"a-1", "a-2", "a-3", "a-4", "a-5", "a-6"},
		"bad name": {"Bad Name"},
	} {
		f.DelegateTo = list
		if _, _, err := Generate(k8sRole(t), f, u, time.Now()); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestCollaboratorsMustBeVisible(t *testing.T) {
	pool := testdb.Open(t)
	ctx := context.Background()
	scope := charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}}
	alice := testdb.User(t, pool, "alice", "sre", nil, scope)
	bob := testdb.User(t, pool, "bob", "payments", nil, scope)
	testdb.Bot(t, pool, testdb.BotSpec{Name: "bob-bot", Role: "k8s-troubleshooter", OwnerID: bob, Team: "payments", Trust: 1,
		Charter: testdb.NewCharter("bob-bot", "bob", "k8s-troubleshooter", scope, []string{"k8s.read.*"})})
	testdb.Bot(t, pool, testdb.BotSpec{Name: "old-bot", Role: "k8s-troubleshooter", OwnerID: alice, Team: "sre", Trust: 1, Status: "retired",
		Charter: testdb.NewCharter("old-bot", "alice", "k8s-troubleshooter", scope, []string{"k8s.read.*"})})
	s := &Service{Pool: pool}
	u := &User{ID: alice, Username: "alice", Team: "sre", Scopes: scope}
	f := Form{Role: "k8s-troubleshooter", Name: "alice-sre", Clusters: []string{"lab"}, Namespaces: []string{"order"}}
	for name, want := range map[string]string{"bob-bot": "无权", "old-bot": "已退役", "ghost-bot": "不存在"} {
		f.DelegateTo = []string{name}
		if _, err := s.Preview(ctx, u, f); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: want %q, got %v", name, want, err)
		}
	}
	u.Roles = []string{"security"}
	f.DelegateTo = []string{"bob-bot"}
	if d, err := s.Preview(ctx, u, f); err != nil || !strings.Contains(d.CharterYAML, "bob-bot") {
		t.Fatalf("security sees every Bot: %v", err)
	}
}
