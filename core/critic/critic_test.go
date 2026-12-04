package critic

import (
	"strings"
	"testing"

	"github.com/yangguangdijia/warden/core/policy"
)

func TestReviewSelectorsLimitsAndEscalation(t *testing.T) {
	for _, tc := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"namespace": "dev"}, "annotate"},
		{map[string]any{"nested": []any{map[string]any{"namespace": "prod"}}}, "deny"},
		{map[string]any{"namespace": "*"}, "deny"},
		{map[string]any{"body": strings.Repeat("x", 131073)}, "deny"},
		{map[string]any{"replicas": 0}, "escalate"},
	} {
		r := Review("k8s.scale", "change", "scale", "pods", "restore", policy.Target{Namespace: "dev"}, tc.args)
		if r.Decision != tc.want {
			t.Fatalf("want %s, got %+v", tc.want, r)
		}
	}
}

func TestReviewRejectsMissingEvidence(t *testing.T) {
	r := Review("k8s.scale", policy.RiskChange, "", "", "", policy.Target{Cluster: "lab", Namespace: "dev"}, nil)
	if r.Decision != "deny" || len(r.Reasons) != 3 {
		t.Fatalf("%+v", r)
	}
}
func TestReviewRejectsRedLineArguments(t *testing.T) {
	r := Review("k8s.scale", policy.RiskChange, "scale", "pods", "restore", policy.Target{Cluster: "lab", Namespace: "dev"}, map[string]any{"operation": "delete namespace"})
	if r.Decision != "deny" {
		t.Fatalf("%+v", r)
	}
}
func TestReviewEscalatesHighRisk(t *testing.T) {
	r := Review("k8s.scale", policy.RiskHigh, "scale", "pods", "restore", policy.Target{Cluster: "lab", Namespace: "dev"}, map[string]any{"cluster": "lab", "namespace": "dev"})
	if r.Decision != "escalate" {
		t.Fatalf("%+v", r)
	}
}
