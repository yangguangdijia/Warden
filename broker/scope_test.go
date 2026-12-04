package broker

import "testing"

func TestCheckPath(t *testing.T) {
	k8s := Scope{Namespaces: []string{"order"}, Methods: []string{"GET"}}
	git := Scope{Repos: []string{"org/repo"}, Methods: []string{"GET", "POST"}}
	cases := []struct {
		kind, method, path string
		s                  Scope
		ok                 bool
	}{
		{"k8s", "GET", "/api/v1/namespaces/order/pods", k8s, true},
		{"k8s", "GET", "/apis/apps/v1/namespaces/order/deployments/x", k8s, true},
		{"k8s", "GET", "/api/v1/namespaces/payment/pods", k8s, false},
		{"k8s", "GET", "/api/v1/namespaces/order/secrets", k8s, false},
		{"k8s", "GET", "/api/v1/nodes", k8s, false},
		{"k8s", "PATCH", "/apis/apps/v1/namespaces/order/deployments/x", k8s, false},
		{"k8s", "GET", "/api/v1/namespaces/order/../kube-system/pods", k8s, false},
		{"prometheus", "GET", "/api/v1/query", Scope{Methods: []string{"GET"}}, true},
		{"prometheus", "GET", "/api/v1/admin/tsdb/delete_series", Scope{Methods: []string{"GET"}}, false},
		{"git", "POST", "/repos/org/repo/issues/1/comments", git, true},
		{"git", "POST", "/repos/org/other/issues/1/comments", git, false},
	}
	for _, c := range cases {
		err := checkPath(c.kind, c.s, c.method, c.path)
		if (err == nil) != c.ok {
			t.Errorf("%s %s %s: err=%v want ok=%v", c.kind, c.method, c.path, err, c.ok)
		}
	}
}
