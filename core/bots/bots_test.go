package bots

import (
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
