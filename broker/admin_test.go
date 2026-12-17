package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/yangguangdijia/warden/internal/envdisc"
	"github.com/yangguangdijia/warden/internal/testdb"
)

type adminClient struct {
	t     *testing.T
	base  string
	token string
}

func (c adminClient) post(path string, body any) (int, []byte) {
	c.t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", c.base+path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

// Requires WARDEN_TEST_DATABASE_URL.
func TestAdminAPIDiscoveryAndCheck(t *testing.T) {
	pool := testdb.Open(t)
	ctx := context.Background()
	const stored = "long-lived-admin-token"
	var mu sync.Mutex
	var seen []string // method path auth
	k8s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		mu.Unlock()
		switch {
		case r.Method == "POST" && r.URL.Path == "/api/v1/namespaces/warden/serviceaccounts/reader/token":
			if r.Header.Get("Authorization") != "Bearer "+stored {
				w.WriteHeader(401)
				return
			}
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"status":{"token":"short-lived","expirationTimestamp":"2099-01-01T00:00:00Z"}}`))
		case r.Header.Get("Authorization") != "Bearer short-lived":
			w.WriteHeader(401)
		case r.Method == "POST" && r.URL.Path == "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews":
			var in struct {
				Spec struct {
					ResourceAttributes struct {
						Verb string `json:"verb"`
					} `json:"resourceAttributes"`
				} `json:"spec"`
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"status":{"allowed":` + map[bool]string{true: "true", false: "false"}[in.Spec.ResourceAttributes.Verb == "patch"] + `}}`))
		case r.Method != "GET":
			t.Errorf("mutating request reached upstream: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(405)
		case r.URL.Path == "/version":
			_, _ = w.Write([]byte(`{"gitVersion":"v1.29.0"}`))
		case r.URL.Path == "/apis/apps/v1/namespaces/shop/deployments":
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"orders"},"spec":{"template":{"metadata":{"labels":{"app":"orders"}},"spec":{"containers":[{"image":"reg/orders:1"}]}}}}]}`))
		case strings.HasSuffix(r.URL.Path, "/secrets"):
			t.Errorf("secrets read during discovery")
			_, _ = w.Write([]byte(`{"items":[]}`))
		default:
			_, _ = w.Write([]byte(`{"items":[]}`))
		}
	}))
	defer k8s.Close()

	b, err := New(pool, strings.Repeat("k", 40))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(b.Mount("svc-token", "admin-token"))
	defer srv.Close()
	adm := adminClient{t: t, base: srv.URL, token: "admin-token"}

	// The lease token (held by the tool gateway) cannot reach the admin API, and vice versa.
	if code, _ := (adminClient{t: t, base: srv.URL, token: "svc-token"}).post("/v1/admin/discover", map[string]any{"actor": "user:root", "name": "x"}); code != http.StatusUnauthorized {
		t.Fatalf("service token reached admin API: %d", code)
	}
	if code, _ := adm.post("/v1/leases", map[string]any{}); code != http.StatusUnauthorized {
		t.Fatalf("admin token reached lease API: %d", code)
	}
	// Admin API disabled when no admin token is configured.
	off := httptest.NewServer(b.Mount("svc-token", ""))
	defer off.Close()
	if code, _ := (adminClient{t: t, base: off.URL, token: ""}).post("/v1/admin/discover", map[string]any{}); code != http.StatusNotFound {
		t.Fatalf("admin API should be off: %d", code)
	}

	cfg := map[string]any{"scope": map[string]any{"namespaces": []string{"shop"}}, "tokenRequest": map[string]any{"namespace": "warden", "serviceAccount": "reader"}}
	put := map[string]any{"actor": "user:root", "name": "prod-a", "kind": "k8s", "endpoint": k8s.URL, "config": cfg, "secret": stored}
	for _, bad := range []map[string]any{
		{"actor": "", "name": "prod-a", "kind": "k8s", "endpoint": k8s.URL, "config": cfg},
		{"actor": "user:root", "name": "Prod A", "kind": "k8s", "endpoint": k8s.URL, "config": cfg},
		{"actor": "user:root", "name": "prod-a", "kind": "ftp", "endpoint": k8s.URL, "config": cfg},
		{"actor": "user:root", "name": "prod-a", "kind": "k8s", "endpoint": "file:///etc", "config": cfg},
		{"actor": "user:root", "name": "prod-a", "kind": "k8s", "endpoint": k8s.URL, "config": map[string]any{}},
	} {
		if code, raw := adm.post("/v1/admin/connections", bad); code != http.StatusBadRequest {
			t.Fatalf("bad put accepted %v: %d %s", bad, code, raw)
		}
	}
	if code, raw := adm.post("/v1/admin/connections", put); code != http.StatusOK || strings.Contains(string(raw), stored) {
		t.Fatalf("put: %d %s", code, raw)
	}
	// Editing without a secret keeps the stored credential.
	put["secret"], put["keepSecret"] = "", true
	if code, raw := adm.post("/v1/admin/connections", put); code != http.StatusOK {
		t.Fatalf("edit: %d %s", code, raw)
	}
	if c, err := b.connection(ctx, "prod-a"); err != nil || c.Secret != stored {
		t.Fatalf("secret not kept: %v", err)
	}

	code, raw := adm.post("/v1/admin/discover", map[string]any{"actor": "user:root", "name": "prod-a"})
	if code != http.StatusOK || strings.Contains(string(raw), stored) || strings.Contains(string(raw), "short-lived") {
		t.Fatalf("discover: %d %s", code, raw)
	}
	var res envdisc.Result
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range res.Resources {
		found = found || (r.Type == "workload" && r.Name == "orders" && r.Cluster == "prod-a")
	}
	if !found || len(res.Errors) != 0 {
		t.Fatalf("discover result: %+v", res)
	}
	mu.Lock()
	for _, s := range seen {
		if strings.HasPrefix(s, "GET ") && !strings.HasSuffix(s, "Bearer short-lived") {
			t.Fatalf("GET without minted token: %s", s)
		}
	}
	seen = nil
	mu.Unlock()

	code, raw = adm.post("/v1/admin/connections/check", map[string]any{"actor": "user:root", "name": "prod-a"})
	if code != http.StatusOK {
		t.Fatalf("check: %d %s", code, raw)
	}
	var chk CheckResult
	_ = json.Unmarshal(raw, &chk)
	if !chk.Reachable || !chk.ReadOK || chk.WriteCapable == nil || !*chk.WriteCapable || len(chk.Warnings) != 1 || !strings.Contains(chk.Warnings[0], "修改工作负载") {
		t.Fatalf("check result: %+v", chk)
	}

	// Discovery of an unknown connection, and audit of what happened.
	if code, _ := adm.post("/v1/admin/discover", map[string]any{"actor": "user:root", "name": "nope"}); code != http.StatusNotFound {
		t.Fatalf("unknown connection: %d", code)
	}
	for _, action := range []string{"connection.put", "discovery.fetch", "connection.check"} {
		var n int
		_ = pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action=$1 AND (actor='user:root' OR on_behalf_of='user:root')`, action).Scan(&n)
		if n == 0 {
			t.Fatalf("no audit entry for %s", action)
		}
	}
}

func TestFetcherAllowList(t *testing.T) {
	src, _ := envdisc.Lookup("k8s")
	f := fetcher{c: &Connection{Kind: "k8s"}, src: src}
	for _, p := range []string{"/api/v1/namespaces/shop/secrets", "/api/v1/namespaces/shop/../kube-system/services", "/apis/apps/v1/namespaces/shop/deployments/x/scale"} {
		if _, _, err := f.Get(context.Background(), p, ""); err == nil {
			t.Fatalf("fetcher allowed %s", p)
		}
	}
	if _, _, err := f.Checkout(context.Background(), "a/b"); err == nil {
		t.Fatal("checkout on a k8s connection")
	}
	b := &Broker{}
	if _, _, err := b.upstream(context.Background(), &Connection{Kind: "k8s", Endpoint: "http://x"}, "DELETE", "/api/v1/namespaces/a", "", nil); err == nil {
		t.Fatal("upstream allowed a mutating method")
	}
	if _, _, err := b.upstream(context.Background(), &Connection{Kind: "prometheus", Endpoint: "http://x"}, "POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", "", nil); err == nil {
		t.Fatal("SSAR exemption must be k8s only")
	}
	if got := promAuth(&Connection{Secret: "s", Config: map[string]any{"username": "u"}}); !strings.HasPrefix(got, "Basic ") {
		t.Fatalf("promAuth basic: %s", got)
	}
	if got := promAuth(&Connection{Secret: "s", Config: map[string]any{}}); got != "Bearer s" {
		t.Fatalf("promAuth bearer: %s", got)
	}
}
