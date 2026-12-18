package envmap

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/envdisc"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/testdb"
)

// fakeBroker answers /v1/admin/discover from canned results (credentials never reach core).
type fakeBroker struct {
	results map[string]envdisc.Result
	calls   []map[string]any
	fail    error
}

func (f *fakeBroker) Do(_ context.Context, method, path string, in, out any) error {
	raw, _ := json.Marshal(in)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	f.calls = append(f.calls, map[string]any{"method": method, "path": path, "in": m})
	if f.fail != nil {
		return f.fail
	}
	if path != "/v1/admin/discover" {
		return nil
	}
	b, _ := json.Marshal(f.results[m["name"].(string)])
	return json.Unmarshal(b, out)
}

var admin = Viewer{Name: "root", Privileged: true}

func mustExec(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

func count(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func xsResult(ordersImage string, withHost bool) envdisc.Result {
	hints := map[string]string{"env": "prod", "group": "交易系统"}
	res := envdisc.Result{Kind: "xingshu", Resources: []envdisc.Resource{
		{Type: "cluster", Name: "prod-a", Cluster: "prod-a", ExternalID: "cluster/7", Link: "#/cluster/list/prod-a", Hints: hints, Attributes: map[string]any{"xingshuId": 7}},
		{Type: "namespace", Name: "shop", Namespace: "shop", Cluster: "prod-a", ExternalID: "cluster/7/ns/shop", Hints: hints, Attributes: map[string]any{}},
		{Type: "workload", Name: "orders", Namespace: "shop", Cluster: "prod-a", ExternalID: "cluster/7/ns/shop/deployment/orders", Link: "#/cluster/workloads/prod-a", Hints: hints,
			Attributes: map[string]any{"kind": "deployment", "images": []string{ordersImage}, "replicas": 2}},
		{Type: "service", Name: "orders", Namespace: "shop", Cluster: "prod-a", ExternalID: "cluster/7/ns/shop/service/orders", Hints: hints, Attributes: map[string]any{"serviceType": "ClusterIP"}},
	}, Relations: []envdisc.Relation{
		{From: envdisc.Ref{ExternalID: "cluster/7/ns/shop"}, To: envdisc.Ref{ExternalID: "cluster/7"}, Type: "runs_in"},
		{From: envdisc.Ref{ExternalID: "cluster/7/ns/shop/deployment/orders"}, To: envdisc.Ref{ExternalID: "cluster/7/ns/shop"}, Type: "runs_in"},
		{From: envdisc.Ref{ExternalID: "cluster/7/ns/shop/service/orders"}, To: envdisc.Ref{ExternalID: "cluster/7/ns/shop/deployment/orders"}, Type: "exposes", Inferred: true},
	}}
	if withHost {
		res.Resources = append(res.Resources, envdisc.Resource{Type: "host", Name: "db-01", ExternalID: "host/3", Hints: hints, Attributes: map[string]any{"ip": "10.1.1.5"}})
	}
	return res
}

func k8sResult() envdisc.Result {
	return envdisc.Result{Kind: "k8s", Resources: []envdisc.Resource{
		{Type: "cluster", Name: "prod-a", Cluster: "prod-a", ExternalID: "cluster", Attributes: map[string]any{}},
		{Type: "namespace", Name: "shop", Namespace: "shop", Cluster: "prod-a", ExternalID: "ns/shop", Attributes: map[string]any{}},
		{Type: "workload", Name: "orders", Namespace: "shop", Cluster: "prod-a", ExternalID: "ns/shop/deployment/orders",
			Attributes: map[string]any{"kind": "deployment", "images": []string{"reg/orders:1"}, "replicas": 3, "labels": map[string]string{"app": "orders"}}},
		{Type: "workload", Name: "payments", Namespace: "shop", Cluster: "prod-a", ExternalID: "ns/shop/deployment/payments", Attributes: map[string]any{"kind": "deployment"}},
	}, Relations: []envdisc.Relation{
		{From: envdisc.Ref{ExternalID: "ns/shop/deployment/orders"}, To: envdisc.Ref{Type: "workload", Namespace: "shop", Name: "payments"}, Type: "depends_on", Inferred: true, Evidence: "环境变量 PAY_URL"},
		{From: envdisc.Ref{ExternalID: "ns/shop/deployment/orders"}, To: envdisc.Ref{Type: "service", Name: "nowhere"}, Type: "depends_on"},
	}}
}

func TestEnvMapIntegration(t *testing.T) {
	pool := testdb.Open(t)
	ctx := context.Background()
	mustExec(t, pool, `INSERT INTO connections(name, kind, endpoint, config) VALUES ('xs','xingshu','https://xs.example','{"scope":{}}'), ('prod-a','k8s','https://k8s.example','{"scope":{"namespaces":["shop"]}}')`)
	fb := &fakeBroker{results: map[string]envdisc.Result{"xs": xsResult("reg/orders:1", true), "prod-a": k8sResult()}}
	s := &Service{Pool: pool}

	// Without the broker admin API the map is read-only.
	if _, _, err := s.Scan(ctx, "user:root", "xs", "manual"); !isStatus(err, http.StatusServiceUnavailable) {
		t.Fatalf("scan without broker: %v", err)
	}
	s.Broker = fb

	// 1) First 星枢 scan: drafts + pending "added", env/system hints applied once.
	sysID, err := s.PutSystem(ctx, admin, System{Name: "交易系统", Team: "trade"})
	if err != nil {
		t.Fatal(err)
	}
	run, st, err := s.Scan(ctx, "user:root", "xs", "onboarding")
	if err != nil {
		t.Fatal(err)
	}
	if st.Added != 5 || st.Relations != 3 || run == "" {
		t.Fatalf("first scan stats: %+v", st)
	}
	if n := count(t, pool, `SELECT count(*) FROM resource_changes WHERE status='pending' AND kind='added'`); n != 5 {
		t.Fatalf("pending added = %d", n)
	}
	var env, sys string
	if err := pool.QueryRow(ctx, `SELECT env, coalesce(business_system::text,'') FROM resources WHERE type='workload' AND name='orders'`).Scan(&env, &sys); err != nil || env != "prod" || sys != sysID {
		t.Fatalf("hints: env=%q sys=%q err=%v", env, sys, err)
	}

	// 2) Direct K8s scan of the same cluster merges, never duplicates.
	_, st, err = s.Scan(ctx, "user:root", "prod-a", "manual")
	if err != nil {
		t.Fatal(err)
	}
	if n := count(t, pool, `SELECT count(*) FROM resources WHERE type='workload' AND name='orders'`); n != 1 {
		t.Fatalf("orders duplicated: %d rows", n)
	}
	if n := count(t, pool, `SELECT count(*) FROM resources WHERE type='cluster'`); n != 1 {
		t.Fatalf("cluster duplicated: %d", n)
	}
	if st.Merged != 3 || st.Added != 1 || st.Relations != 1 || st.Unresolved != 1 {
		t.Fatalf("merge stats: %+v", st)
	}
	var srcCount int
	var replicas float64
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM jsonb_object_keys(sources))::int, (attributes->>'replicas')::float FROM resources WHERE type='workload' AND name='orders'`).Scan(&srcCount, &replicas); err != nil {
		t.Fatal(err)
	}
	if srcCount != 2 || replicas != 2 { // first source (星枢) stays primary for merged attributes
		t.Fatalf("sources=%d replicas=%v", srcCount, replicas)
	}

	// 3) Non-admins cannot decide; admins confirm everything.
	member := Viewer{Name: "bob", Team: "sre", Scopes: charter.Scope{Clusters: []string{"prod-a"}, Namespaces: []string{"shop"}}}
	if _, err := s.DecideResources(ctx, member, []string{"x"}, true); !isStatus(err, http.StatusForbidden) {
		t.Fatalf("member decide: %v", err)
	}
	if list, _ := s.List(ctx, member, Filter{}); len(list) != 0 {
		t.Fatalf("drafts visible to member: %d", len(list))
	}
	all, err := s.List(ctx, admin, Filter{})
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, len(all))
	for i, r := range all {
		ids[i] = r.ID
	}
	if n, err := s.DecideResources(ctx, admin, ids, true); err != nil || n != 6 {
		t.Fatalf("confirm: %d %v", n, err)
	}
	if n := count(t, pool, `SELECT count(*) FROM resource_changes WHERE status='pending'`); n != 0 {
		t.Fatalf("pending after confirm: %d", n)
	}

	// 4) Human-maintained fields.
	var ordersID, hostID string
	_ = pool.QueryRow(ctx, `SELECT id::text FROM resources WHERE type='workload' AND name='orders'`).Scan(&ordersID)
	_ = pool.QueryRow(ctx, `SELECT id::text FROM resources WHERE type='host'`).Scan(&hostID)
	prod, team, crit, none := "staging", "web", "critical", ""
	if err := s.EditResources(ctx, admin, []string{ordersID}, Edit{Env: &prod, OwnerTeam: &team, Criticality: &crit, BusinessSystem: &none}); err != nil {
		t.Fatal(err)
	}
	bad := "galaxy"
	if err := s.EditResources(ctx, admin, []string{ordersID}, Edit{Env: &bad}); !isStatus(err, http.StatusBadRequest) {
		t.Fatalf("bad env accepted: %v", err)
	}
	// A person-entered edge (connection '') survives re-scans.
	var nsID string
	_ = pool.QueryRow(ctx, `SELECT id::text FROM resources WHERE type='namespace'`).Scan(&nsID)
	mustExec(t, pool, `INSERT INTO resource_relations(from_id, to_id, type, connection, evidence) VALUES ($1,$2,'depends_on','','人工')`, ordersID, hostID)

	// 5) Re-scan with a changed image and a vanished host: differences wait for confirmation;
	// human fields and confirmed attributes are untouched.
	fb.results["xs"] = xsResult("reg/orders:2", false)
	_, st, err = s.Scan(ctx, "system:scheduler", "xs", "schedule")
	if err != nil {
		t.Fatal(err)
	}
	if st.Modified != 1 || st.Removed != 1 || st.Unchanged != 3 {
		t.Fatalf("re-scan stats: %+v", st)
	}
	r, err := s.Get(ctx, admin, ordersID)
	if err != nil {
		t.Fatal(err)
	}
	if r.Env != "staging" || r.OwnerTeam != "web" || r.Criticality != "critical" || r.BusinessSystem != "" {
		t.Fatalf("human fields overwritten: %+v", r)
	}
	if img := r.Sources["xs"].Attributes["images"].([]any)[0]; img != "reg/orders:1" {
		t.Fatalf("confirmed attributes changed before confirmation: %v", img)
	}
	if n := count(t, pool, `SELECT count(*) FROM resource_relations WHERE connection='' AND type='depends_on'`); n != 1 {
		t.Fatal("manual relation dropped by re-scan")
	}
	// Running the same scan again keeps one pending change per resource and source.
	if _, _, err := s.Scan(ctx, "system:scheduler", "xs", "schedule"); err != nil {
		t.Fatal(err)
	}
	changes, err := s.Changes(ctx, admin, "", "")
	if err != nil || len(changes) != 2 {
		t.Fatalf("pending changes: %d %v", len(changes), err)
	}
	if c, _ := s.Changes(ctx, member, "", ""); len(c) != 0 {
		t.Fatal("members must not list changes")
	}
	cids := []string{changes[0].ID, changes[1].ID}
	if _, err := s.DecideChanges(ctx, member, cids, true); !isStatus(err, http.StatusForbidden) {
		t.Fatalf("member accept: %v", err)
	}
	if n, err := s.DecideChanges(ctx, admin, cids, true); err != nil || n != 2 {
		t.Fatalf("accept: %d %v", n, err)
	}
	r, _ = s.Get(ctx, admin, ordersID)
	if img := r.Sources["xs"].Attributes["images"].([]any)[0]; img != "reg/orders:2" || r.Env != "staging" || r.OwnerTeam != "web" {
		t.Fatalf("after accept: img=%v env=%s team=%s", img, r.Env, r.OwnerTeam)
	}
	var hostStatus string
	_ = pool.QueryRow(ctx, `SELECT status FROM resources WHERE id=$1`, hostID).Scan(&hostStatus)
	if hostStatus != "retired" {
		t.Fatalf("host only seen by 星枢 should retire on accepted removal, got %s", hostStatus)
	}

	// 6) Visibility: personal scope, team ownership, outsiders.
	vis := func(v Viewer) map[string]bool {
		list, err := s.List(ctx, v, Filter{})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, x := range list {
			out[x.Type+"/"+x.Name] = true
		}
		return out
	}
	if m := vis(member); !m["workload/orders"] || !m["workload/payments"] || m["host/db-01"] {
		t.Fatalf("member visibility: %v", m)
	}
	webUser := Viewer{Name: "eve", Team: "web", Scopes: charter.Scope{Namespaces: []string{"web"}}}
	if m := vis(webUser); len(m) != 1 || !m["workload/orders"] {
		t.Fatalf("team visibility: %v", m)
	}
	if _, err := s.Get(ctx, Viewer{Name: "x", Team: "none"}, ordersID); !isStatus(err, http.StatusNotFound) {
		t.Fatalf("outsider get: %v", err)
	}
	// Merged with a direct K8s source, the target is executable on that connection.
	r, _ = s.Get(ctx, member, ordersID)
	if r.Target == nil || !r.Target.Executable || r.Target.Label != "prod-a/shop" {
		t.Fatalf("target: %+v", r.Target)
	}

	// 7) A failed broker call records a failed run.
	fb.fail = errors.New("boom")
	if _, _, err := s.Scan(ctx, "user:root", "prod-a", "manual"); err == nil {
		t.Fatal("expected failure")
	}
	if n := count(t, pool, `SELECT count(*) FROM discovery_runs WHERE status='failed'`); n != 1 {
		t.Fatalf("failed runs: %d", n)
	}
	fb.fail = nil

	// 8) Audit: every step recorded and the chain verifies.
	for _, action := range []string{"discovery.start", "discovery.finish", "envmap.resource.confirm", "envmap.resource.edit", "envmap.change.accept", "envmap.system.put"} {
		if n := count(t, pool, `SELECT count(*) FROM audit_log WHERE action=$1`, action); n == 0 {
			t.Fatalf("no audit entry for %s", action)
		}
	}
	if n := count(t, pool, `SELECT count(*) FROM audit_log WHERE action='envmap.change.accept' AND actor='user:bob'`); n != 0 {
		t.Fatal("forbidden attempt must not be audited as an accept")
	}
	if res, err := audit.Verify(ctx, pool); err != nil || !res.OK {
		t.Fatalf("audit chain: %+v %v", res, err)
	}
	for _, c := range fb.calls {
		if _, leaked := c["in"].(map[string]any)["secret"]; leaked {
			t.Fatal("discover call must not carry a secret")
		}
	}
}

func TestPartialScanPreservesMapUntilComplete(t *testing.T) {
	pool := testdb.Open(t)
	ctx := context.Background()
	mustExec(t, pool, `INSERT INTO connections(name,kind,endpoint) VALUES ('xs','xingshu','https://xs.example'), ('prod-a','k8s','https://k8s.example')`)
	fb := &fakeBroker{results: map[string]envdisc.Result{"xs": xsResult("orders:1", true), "prod-a": k8sResult()}}
	s := &Service{Pool: pool, Broker: fb}
	scan := func(conn string) Stats {
		t.Helper()
		_, st, err := s.Scan(ctx, "user:root", conn, "manual")
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	scan("xs")
	scan("prod-a")
	mustExec(t, pool, `UPDATE resources SET status='confirmed',owner_team='ops' WHERE type='host'`)
	mustExec(t, pool, `UPDATE resource_changes SET status='accepted' WHERE resource_id IN (SELECT id FROM resources WHERE type='host')`)
	fb.results["xs"] = envdisc.Result{Kind: "xingshu", Errors: []string{"hosts HTTP 503"}}
	if st := scan("xs"); !st.Partial || st.Removed != 0 {
		t.Fatalf("partial stats: %+v", st)
	}
	check := func(query string, want int) {
		t.Helper()
		if n := count(t, pool, query); n != want {
			t.Fatalf("%s: got %d, want %d", query, n, want)
		}
	}
	check(`SELECT count(*) FROM resources WHERE status='draft' AND sources ? 'xs'`, 4)
	check(`SELECT count(*) FROM resources WHERE sources ? 'xs' AND sources ? 'prod-a'`, 3)
	check(`SELECT count(*) FROM resources WHERE status='confirmed' AND type='host' AND owner_team='ops'`, 1)
	check(`SELECT count(*) FROM resource_changes WHERE connection='xs' AND status='pending' AND kind='added'`, 4)
	check(`SELECT count(*) FROM resource_changes WHERE kind='removed'`, 0)
	check(`SELECT count(*) FROM resource_relations WHERE connection='xs'`, 3)
	check(`SELECT count(*) FROM discovery_runs WHERE stats->>'partial'='true' AND errors->>0='hosts HTTP 503'`, 1)

	fb.results["xs"] = envdisc.Result{Kind: "xingshu"}
	if st := scan("xs"); st.Partial || st.Removed != 2 {
		t.Fatalf("complete stats: %+v", st)
	}
	check(`SELECT count(*) FROM resources WHERE type='service' AND status='retired'`, 1)
	check(`SELECT count(*) FROM resources WHERE sources ? 'xs' AND sources ? 'prod-a'`, 0)
	check(`SELECT count(*) FROM resource_changes WHERE kind='removed' AND status='pending'`, 1)
	check(`SELECT count(*) FROM resource_relations WHERE connection='xs'`, 0)
	check(`SELECT count(*) FROM resource_relations WHERE connection='prod-a'`, 1)
}

func TestScheduleTick(t *testing.T) {
	pool := testdb.Open(t)
	ctx := context.Background()
	mustExec(t, pool, `INSERT INTO connections(name, kind, endpoint, config) VALUES ('prod-a','k8s','https://k8s.example','{"scope":{"namespaces":["shop"]}}')`)
	fb := &fakeBroker{results: map[string]envdisc.Result{"prod-a": k8sResult()}}
	s := &Service{Pool: pool, Broker: fb}
	if err := s.SetSchedule(ctx, admin, "prod-a", 30); !isStatus(err, http.StatusBadRequest) {
		t.Fatalf("too short schedule: %v", err)
	}
	if err := s.SetSchedule(ctx, admin, "missing", 60); !isStatus(err, http.StatusNotFound) {
		t.Fatalf("missing connection: %v", err)
	}
	if err := s.SetSchedule(ctx, admin, "prod-a", 60); err != nil {
		t.Fatal(err)
	}
	mustExec(t, pool, `UPDATE discovery_schedules SET next_at=now()-interval '5 hours'`) // several missed slots
	if err := s.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, pool, `SELECT count(*) FROM discovery_runs WHERE trigger='schedule' AND status='completed'`); n != 1 {
		t.Fatalf("missed slots should coalesce into one run, got %d", n)
	}
	if n := count(t, pool, `SELECT count(*) FROM discovery_schedules WHERE next_at > now() AND last_run IS NOT NULL`); n != 1 {
		t.Fatal("schedule not advanced")
	}
}

func isStatus(err error, status int) bool {
	var he *httpx.Error
	return errors.As(err, &he) && he.Status == status
}
