package envdisc

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// httpGetter turns an httptest server into a Getter and records every path requested.
type httpGetter struct {
	base string
	mu   sync.Mutex
	hits []string
}

func (g *httpGetter) get(ctx context.Context, path, query string) (int, []byte, error) {
	g.mu.Lock()
	g.hits = append(g.hits, path)
	g.mu.Unlock()
	u := g.base + path
	if query != "" {
		u += "?" + query
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b, nil
}

// fakeFetcher adapts a Getter (plus a source's allow-list) to the Fetcher interface.
type fakeFetcher struct {
	g     *httpGetter
	allow func(string) bool
	t     *testing.T
}

func (f fakeFetcher) Get(ctx context.Context, path, query string) (int, []byte, error) {
	if f.allow != nil && !f.allow(path) {
		f.t.Errorf("source requested undeclared path %s", path)
		return 403, nil, nil
	}
	return f.g.get(ctx, path, query)
}
func (fakeFetcher) Checkout(context.Context, string) (string, func(), error) {
	return "", nil, fmt.Errorf("no checkout")
}

func serveJSON(t *testing.T, routes map[string]any) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("non-GET request %s %s", r.Method, r.URL.Path)
		}
		body, ok := routes[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if st, isInt := body.(int); isInt {
			w.WriteHeader(st)
			return
		}
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func findRes(r Result, typ, name string) *Resource {
	for i := range r.Resources {
		if r.Resources[i].Type == typ && r.Resources[i].Name == name {
			return &r.Resources[i]
		}
	}
	return nil
}

func hasRel(r Result, fromExt, toExt, typ string) *Relation {
	for i := range r.Relations {
		x := r.Relations[i]
		if x.Type == typ && x.From.ExternalID == fromExt && (x.To.ExternalID == toExt || x.To.Name == toExt) {
			return &r.Relations[i]
		}
	}
	return nil
}

func TestDiscoverK8s(t *testing.T) {
	labels := map[string]string{"app": "orders"}
	srv := serveJSON(t, map[string]any{
		"/api/v1/namespaces": map[string]any{"items": []any{map[string]any{"metadata": map[string]any{"name": "shop"}}}},
		"/apis/apps/v1/namespaces/shop/deployments": map[string]any{"items": []any{map[string]any{
			"metadata": map[string]any{"name": "orders"},
			"spec": map[string]any{"replicas": 3, "template": map[string]any{"metadata": map[string]any{"labels": labels},
				"spec": map[string]any{"containers": []any{map[string]any{"name": "app", "image": "reg/orders:1",
					"env": []any{map[string]any{"name": "DB_URL", "value": "postgres://orders-db.shop.svc:5432/x"}, map[string]any{"name": "SELF", "value": "http://orders"}}}}}}}}}},
		"/apis/apps/v1/namespaces/shop/statefulsets": map[string]any{"items": []any{map[string]any{
			"metadata": map[string]any{"name": "orders-db"},
			"spec": map[string]any{"template": map[string]any{"metadata": map[string]any{"labels": map[string]string{"app": "orders-db"}},
				"spec": map[string]any{"containers": []any{map[string]any{"name": "pg", "image": "docker.io/library/postgres:16"}}}}}}}},
		"/apis/apps/v1/namespaces/shop/daemonsets": 403,
		"/api/v1/namespaces/shop/services": map[string]any{"items": []any{
			map[string]any{"metadata": map[string]any{"name": "orders"}, "spec": map[string]any{"selector": labels, "ports": []any{map[string]any{"port": 80}}}},
			map[string]any{"metadata": map[string]any{"name": "orders-db"}, "spec": map[string]any{"selector": map[string]string{"app": "orders-db"}}},
		}},
		"/apis/networking.k8s.io/v1/namespaces/shop/ingresses": map[string]any{"items": []any{map[string]any{
			"metadata": map[string]any{"name": "web"},
			"spec": map[string]any{"rules": []any{map[string]any{"host": "shop.example.com", "http": map[string]any{"paths": []any{
				map[string]any{"path": "/", "backend": map[string]any{"service": map[string]any{"name": "orders"}}}}}}}}}}},
	})
	g := &httpGetter{base: srv.URL}
	res := DiscoverK8s(context.Background(), g.get, "prod-a", []string{"*"})
	for _, h := range g.hits {
		if strings.Contains(h, "secret") || !(k8sSource{}).ReadPath(h) {
			t.Fatalf("path outside allow-list: %s", h)
		}
	}
	if c := findRes(res, TypeCluster, "prod-a"); c == nil {
		t.Fatal("cluster missing")
	}
	orders := findRes(res, TypeWorkload, "orders")
	if orders == nil || orders.Cluster != "prod-a" || orders.Attributes["replicas"] != 3 {
		t.Fatalf("orders workload: %+v", orders)
	}
	if db := findRes(res, TypeDatabase, "orders-db"); db == nil {
		t.Fatal("postgres statefulset should be classified as database")
	}
	if hasRel(res, "ns/shop/service/orders", "ns/shop/deployment/orders", RelExposes) == nil {
		t.Fatalf("service→workload exposes missing: %+v", res.Relations)
	}
	dep := hasRel(res, "ns/shop/deployment/orders", "ns/shop/service/orders-db", RelDependsOn)
	if dep == nil || !dep.Inferred || !strings.Contains(dep.Evidence, "DB_URL") {
		t.Fatalf("env-var depends_on missing: %+v", res.Relations)
	}
	if hasRel(res, "ns/shop/deployment/orders", "ns/shop/service/orders", RelDependsOn) != nil {
		t.Fatal("workload must not depend on the service exposing it")
	}
	if hasRel(res, "ns/shop/ingress/web", "ns/shop/service/orders", RelExposes) == nil {
		t.Fatal("ingress→service missing")
	}
	if len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "daemonsets") {
		t.Fatalf("expected one daemonsets permission error, got %v", res.Errors)
	}
	// Explicit scope never lists namespaces.
	g2 := &httpGetter{base: srv.URL}
	DiscoverK8s(context.Background(), g2.get, "prod-a", []string{"shop", "BAD NAME"})
	for _, h := range g2.hits {
		if h == "/api/v1/namespaces" || strings.Contains(h, "BAD") {
			t.Fatalf("unexpected request %s", h)
		}
	}
}

func TestDiscoverPrometheus(t *testing.T) {
	srv := serveJSON(t, map[string]any{
		"/api/v1/targets": map[string]any{"data": map[string]any{"activeTargets": []any{
			map[string]any{"labels": map[string]string{"job": "orders", "instance": "10.0.0.1:9090", "namespace": "shop", "service": "orders"}, "health": "up"},
			map[string]any{"labels": map[string]string{"job": "orders", "instance": "10.0.0.1:9090", "namespace": "shop", "service": "orders"}, "health": "up"},
			map[string]any{"labels": map[string]string{"job": "node", "instance": "n1"}, "health": "down"},
		}}},
		"/api/v1/rules": map[string]any{"data": map[string]any{"groups": []any{map[string]any{"name": "shop", "rules": []any{
			map[string]any{"type": "alerting", "name": "OrdersDown", "query": `up{job="orders",namespace="shop",service="orders"} == 0`, "labels": map[string]string{"severity": "critical"}},
			map[string]any{"type": "recording", "name": "ignored", "query": "x"},
		}}}}},
	})
	g := &httpGetter{base: srv.URL}
	res := DiscoverPrometheus(context.Background(), g.get)
	if len(res.Errors) != 0 {
		t.Fatal(res.Errors)
	}
	targets, rules := 0, 0
	for _, r := range res.Resources {
		switch r.Type {
		case TypeAlertTarget:
			targets++
		case TypeAlertRule:
			rules++
			if r.Attributes["severity"] != "critical" {
				t.Fatalf("severity: %v", r.Attributes)
			}
		}
	}
	if targets != 2 || rules != 1 {
		t.Fatalf("targets=%d rules=%d", targets, rules)
	}
	tid := "target/orders/10.0.0.1:9090"
	if rel := hasRel(res, tid, "orders", RelMonitors); rel == nil || rel.To.Type != TypeService || rel.To.Namespace != "shop" || rel.Inferred {
		t.Fatalf("target→service monitors: %+v", res.Relations)
	}
	if hasRel(res, "rule/shop/OrdersDown", tid, RelMonitors) == nil {
		t.Fatal("rule→target via job matcher missing")
	}
	if hasRel(res, "rule/shop/OrdersDown", "orders", RelMonitors) == nil {
		t.Fatal("rule→service via service matcher missing")
	}
}

func TestDiscoverPrometheusErrors(t *testing.T) {
	srv := serveJSON(t, map[string]any{"/api/v1/targets": 401})
	g := &httpGetter{base: srv.URL}
	res := DiscoverPrometheus(context.Background(), g.get)
	if len(res.Errors) != 2 || !strings.Contains(res.Errors[0], "无权限") {
		t.Fatalf("errors: %v", res.Errors)
	}
}

func writeFile(t *testing.T, dir, rel, body string) {
	t.Helper()
	p := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDiscoverGitDir(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "k8s/app.yaml", "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: orders\n  namespace: shop\n---\napiVersion: v1\nkind: Service\nmetadata:\n  name: orders\n  namespace: shop\n---\nkind: ConfigMap\nmetadata:\n  name: ignored\n")
	writeFile(t, dir, "charts/payments/Chart.yaml", "apiVersion: v2\nname: payments\n")
	writeFile(t, dir, "charts/payments/values.yaml", "image:\n  repository: reg/payments\n")
	writeFile(t, dir, "charts/payments/templates/deploy.yaml", "kind: Deployment\nmetadata:\n  name: {{ .Release.Name }}\n")
	writeFile(t, dir, "docker-compose.yml", "services:\n  redis:\n    image: redis\n")
	writeFile(t, dir, "node_modules/x/evil.yaml", "kind: Deployment\nmetadata:\n  name: evil\n")
	writeFile(t, dir, ".git/config.yaml", "kind: Deployment\nmetadata:\n  name: gitinternal\n")
	outside := t.TempDir()
	writeFile(t, outside, "secret.yaml", "kind: Deployment\nmetadata:\n  name: outside\n")
	if err := os.Symlink(filepath.Join(outside, "secret.yaml"), filepath.Join(dir, "link.yaml")); err != nil {
		t.Fatal(err)
	}
	res := DiscoverGitDir(dir, "acme/shop")
	repo := findRes(res, TypeRepo, "acme/shop")
	if repo == nil {
		t.Fatal("repo resource missing")
	}
	if m := repo.Attributes["manifests"].([]string); len(m) != 1 || m[0] != "k8s/app.yaml" {
		t.Fatalf("manifests: %v", m)
	}
	got := map[string]Relation{}
	for _, r := range res.Relations {
		if r.Type != RelDeploys || r.From.ExternalID != "repo/acme/shop" {
			t.Fatalf("unexpected relation %+v", r)
		}
		got[r.To.Type+"/"+r.To.Name] = r
	}
	for _, want := range []string{"workload/orders", "service/orders", "workload/payments", "workload/redis"} {
		if _, ok := got[want]; !ok {
			t.Fatalf("missing deploys %s in %v", want, got)
		}
	}
	if got["workload/orders"].Inferred || got["workload/orders"].To.Namespace != "shop" {
		t.Fatalf("manifest relation should be exact: %+v", got["workload/orders"])
	}
	if !got["workload/payments"].Inferred {
		t.Fatal("helm relation should be inferred")
	}
	for _, bad := range []string{"workload/evil", "workload/gitinternal", "workload/outside", "workload/ignored"} {
		if _, ok := got[bad]; ok {
			t.Fatalf("should not include %s", bad)
		}
	}
}

func TestGitScopeValidation(t *testing.T) {
	s := gitSource{}
	for _, bad := range [][]string{nil, {"../etc"}, {"a/.."}, {"noslash"}, {"a/b/c"}} {
		if s.ValidateScope(Scope{Repos: bad}) == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
	if err := s.ValidateScope(Scope{Repos: []string{"acme/shop.web"}}); err != nil {
		t.Fatal(err)
	}
	if (k8sSource{}).ValidateScope(Scope{}) == nil || (k8sSource{}).ValidateScope(Scope{Namespaces: []string{"Bad_NS"}}) == nil {
		t.Fatal("k8s scope validation too loose")
	}
}

// xsEnv wraps data in 星枢's {code,message,data} envelope.
func xsEnv(data any) map[string]any { return map[string]any{"code": 0, "message": "ok", "data": data} }

func TestDiscoverXingshu(t *testing.T) {
	parent := int64(1)
	node2 := int64(2)
	srv := serveJSON(t, map[string]any{
		"/api/v1/clusters":                          xsEnv(map[string]any{"items": []any{map[string]any{"id": 7, "name": "prod-a", "env": "prod", "version": "v1.29"}, map[string]any{"id": 8, "name": "other"}}, "total": 2}),
		"/api/v1/clusters/7/namespaces":             xsEnv([]any{map[string]any{"name": "shop"}, map[string]any{"name": "kube-system"}}),
		"/api/v1/clusters/7/workloads/deployments":  xsEnv([]any{map[string]any{"namespace": "shop", "name": "orders", "replicas": 2, "images": []string{"reg/orders:1"}, "labels": map[string]string{"app": "orders"}}}),
		"/api/v1/clusters/7/workloads/statefulsets": xsEnv([]any{}),
		"/api/v1/clusters/7/workloads/daemonsets":   xsEnv([]any{map[string]any{"namespace": "kube-system", "name": "proxy"}}),
		"/api/v1/clusters/7/network/services":       xsEnv([]any{map[string]any{"namespace": "shop", "name": "orders", "selector": map[string]string{"app": "orders"}}}),
		"/api/v1/hosts":                             xsEnv(map[string]any{"items": []any{map[string]any{"id": 3, "name": "db-01", "ip": "10.1.1.5", "env": "生产", "online": true}}, "total": 1}),
		"/api/v1/bastion/nodes":                     xsEnv([]any{map[string]any{"id": 1, "name": "生产"}, map[string]any{"id": 2, "parent_id": parent, "name": "交易系统"}}),
		"/api/v1/bastion/assets":                    xsEnv([]any{map[string]any{"id": 11, "name": "db-01", "host": "10.1.1.5", "port": 22, "protocol": "ssh", "node_id": node2}, map[string]any{"id": 12, "name": "orders-mysql", "host": "10.1.1.9", "port": 3306, "protocol": "mysql", "node_id": node2, "options": map[string]any{"database": "orders"}}}),
		"/api/v1/observability/datasources":         xsEnv([]any{map[string]any{"id": 5, "name": "prom-prod", "env": "prod"}}),
		"/api/v1/observability/prometheus/5/query":  xsEnv(map[string]any{"result": []any{map[string]any{"metric": map[string]string{"job": "orders", "instance": "i1", "namespace": "shop", "service": "orders"}, "value": []any{1.0, "1"}}}}),
		"/api/v1/observability/prometheus/5/rules":  xsEnv(map[string]any{"groups": []any{map[string]any{"name": "g", "rules": []any{map[string]any{"type": "alerting", "name": "OrdersDown", "query": `up{job="orders"}==0`}}}}}),
		"/api/v1/oncall/current":                    xsEnv(map[string]any{"items": []any{map[string]any{"schedule": "交易系统", "env": "prod", "username": "alice"}}}),
	})
	g := &httpGetter{base: srv.URL}
	src := xingshuSource{}
	res := src.Discover(context.Background(), fakeFetcher{g: g, allow: src.ReadPath, t: t}, Conn{Name: "xs", Scope: Scope{Clusters: []string{"prod-a"}, Namespaces: []string{"shop"}}})
	if len(res.Errors) != 0 {
		t.Fatalf("errors: %v", res.Errors)
	}
	for _, h := range g.hits {
		if strings.HasPrefix(h, "/api/v1/clusters/8") {
			t.Fatal("cluster outside scope was read")
		}
	}
	cl := findRes(res, TypeCluster, "prod-a")
	if cl == nil || cl.Hints["env"] != "prod" || cl.Link == "" || cl.Cluster != "prod-a" {
		t.Fatalf("cluster: %+v", cl)
	}
	if findRes(res, TypeNamespace, "kube-system") != nil || findRes(res, TypeWorkload, "proxy") != nil {
		t.Fatal("namespace scope not honoured")
	}
	orders := findRes(res, TypeWorkload, "orders")
	if orders == nil || orders.Cluster != "prod-a" || orders.Namespace != "shop" {
		t.Fatalf("orders: %+v", orders)
	}
	// Merge identity matches a direct K8s scan of the same cluster.
	direct := Resource{Type: TypeWorkload, Name: "orders", Namespace: "shop", Cluster: "prod-a", ExternalID: "ns/shop/deployment/orders"}
	if MergeKey("xs", *orders) != MergeKey("k8s-prod-a", direct) {
		t.Fatalf("merge keys differ: %s vs %s", MergeKey("xs", *orders), MergeKey("k8s-prod-a", direct))
	}
	hosts := 0
	for _, r := range res.Resources {
		if r.Type == TypeHost {
			hosts++
		}
	}
	host := findRes(res, TypeHost, "db-01")
	if hosts != 1 || host == nil {
		t.Fatalf("bastion ssh asset should enrich the host, not duplicate (hosts=%d)", hosts)
	}
	if host.Hints["group"] != "交易系统" || host.Hints["env"] != "prod" || host.Attributes["oncall"] != "alice" || host.Attributes["bastionAssetId"] == nil {
		t.Fatalf("host enrichment: hints=%v attrs=%v", host.Hints, host.Attributes)
	}
	db := findRes(res, TypeDatabase, "orders-mysql")
	if db == nil || db.Attributes["address"] != "10.1.1.9:3306" || db.Attributes["database"] != "orders" {
		t.Fatalf("db asset: %+v", db)
	}
	var target, rule *Resource
	for i := range res.Resources {
		r := &res.Resources[i]
		if r.Type == TypeAlertTarget {
			target = r
		}
		if r.Type == TypeAlertRule {
			rule = r
		}
	}
	if target == nil || !strings.HasPrefix(target.ExternalID, "prom/5/") || target.Attributes["health"] != "up" || target.Hints["env"] != "prod" {
		t.Fatalf("prom target: %+v", target)
	}
	if rule == nil || hasRel(res, rule.ExternalID, target.ExternalID, RelMonitors) == nil {
		t.Fatalf("rule→target relation should use rewritten ids: %+v", res.Relations)
	}
}

func TestXingshuErrorsAndAllowList(t *testing.T) {
	srv := serveJSON(t, map[string]any{
		"/api/v1/clusters": map[string]any{"code": 40301, "message": "forbidden"},
	})
	g := &httpGetter{base: srv.URL}
	src := xingshuSource{}
	res := src.Discover(context.Background(), fakeFetcher{g: g, allow: src.ReadPath, t: t}, Conn{Name: "xs"})
	if len(res.Errors) == 0 || !strings.Contains(strings.Join(res.Errors, ";"), "读取星枢 /api/v1/clusters 失败：forbidden") {
		t.Fatalf("errors: %v", res.Errors)
	}
	for _, p := range []string{"/api/v1/secrets", "/api/v1/clusters/1/secrets", "/api/v1/bastion/exec", "/api/v1/clusters/x/namespaces"} {
		if src.ReadPath(p) {
			t.Fatalf("allow-list admits %s", p)
		}
	}
	if src.ValidateScope(Scope{Clusters: []string{"a/b"}}) == nil {
		t.Fatal("cluster name with slash accepted")
	}
	if envFromName("预发布") != "staging" || envFromName("线上") != "prod" || envFromName("xx") != "" {
		t.Fatal("envFromName mapping")
	}
}

func TestMergeKey(t *testing.T) {
	cases := []struct {
		r    Resource
		want string
	}{
		{Resource{Type: TypeDatabase, Cluster: "c", Namespace: "n", Name: "pg"}, "k8s|c|workload|n|pg"},
		{Resource{Type: TypeHost, ExternalID: "host/1", Attributes: map[string]any{"ip": "1.2.3.4"}}, "host|1.2.3.4"},
		{Resource{Type: TypeDatabase, ExternalID: "x", Attributes: map[string]any{"address": "h:1"}}, "db|h:1"},
		{Resource{Type: TypeRepo, ExternalID: "repo/a/b"}, "src|conn|repo/a/b"},
	}
	for _, c := range cases {
		if got := MergeKey("conn", c.r); got != c.want {
			t.Fatalf("%+v: got %s want %s", c.r, got, c.want)
		}
	}
	if AttrHash(map[string]any{"a": 1, "b": 2}) != AttrHash(map[string]any{"b": 2, "a": 1}) {
		t.Fatal("hash must not depend on key order")
	}
}
