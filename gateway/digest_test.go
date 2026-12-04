package gateway

import "testing"

func TestDigestBindsTargetAndPrecondition(t *testing.T) {
	args := map[string]any{"cluster": "lab", "namespace": "order", "deployment": "order-api"}
	pre := map[string]any{"resourceVersion": "101"}
	d := Digest("t1", "b1", 1, "k8s.restart", args, pre)
	if d != Digest("t1", "b1", 1, "k8s.restart", map[string]any{"deployment": "order-api", "namespace": "order", "cluster": "lab"}, pre) {
		t.Fatal("digest must not depend on map order")
	}
	for name, other := range map[string]string{
		"other target":   Digest("t1", "b1", 1, "k8s.restart", map[string]any{"cluster": "lab", "namespace": "order", "deployment": "payment"}, pre),
		"changed object": Digest("t1", "b1", 1, "k8s.restart", args, map[string]any{"resourceVersion": "102"}),
		"other version":  Digest("t1", "b1", 2, "k8s.restart", args, pre),
		"other task":     Digest("t2", "b1", 1, "k8s.restart", args, pre),
	} {
		if other == d {
			t.Errorf("%s: approval digest must change", name)
		}
	}
}
