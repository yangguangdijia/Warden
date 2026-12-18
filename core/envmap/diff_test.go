package envmap

import (
	"testing"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/internal/envdisc"
)

func wlRes(name string, attrs map[string]any) envdisc.Resource {
	return envdisc.Resource{Type: envdisc.TypeWorkload, Name: name, Namespace: "shop", Cluster: "prod-a",
		ExternalID: "ns/shop/deployment/" + name, Attributes: attrs}
}

func opsByKind(ops []Op) map[string][]Op {
	out := map[string][]Op{}
	for _, o := range ops {
		out[o.Kind] = append(out[o.Kind], o)
	}
	return out
}

func TestDiffRules(t *testing.T) {
	a := map[string]any{"images": []string{"reg/a:1"}, "replicas": 2}
	key := func(n string) string { return envdisc.MergeKey("k8s", wlRes(n, nil)) }
	h := stableHash(a)
	existing := []Existing{
		{ID: "1", MergeKey: key("draft"), Status: "draft", Sources: map[string]SourceEntry{"k8s": {Hash: "old"}}},
		{ID: "2", MergeKey: key("same"), Status: "confirmed", Sources: map[string]SourceEntry{"k8s": {Hash: h}}},
		{ID: "3", MergeKey: key("changed"), Status: "confirmed", Sources: map[string]SourceEntry{"k8s": {Hash: "old"}}},
		{ID: "4", MergeKey: key("back"), Status: "retired", Sources: map[string]SourceEntry{}},
		{ID: "5", MergeKey: key("ignored"), Status: "retired", Sources: map[string]SourceEntry{}, IgnoredHash: h},
		{ID: "6", MergeKey: key("gone-shared"), Status: "confirmed", Sources: map[string]SourceEntry{"k8s": {}, "xs": {}}},
		{ID: "7", MergeKey: key("gone-draft"), Status: "draft", Sources: map[string]SourceEntry{"k8s": {}}},
		{ID: "8", MergeKey: key("gone-confirmed"), Status: "confirmed", Sources: map[string]SourceEntry{"k8s": {}}},
		{ID: "9", MergeKey: key("other-source"), Status: "confirmed", Sources: map[string]SourceEntry{"xs": {}}},
		{ID: "10", MergeKey: key("merged"), Status: "confirmed", Sources: map[string]SourceEntry{"xs": {Hash: h}}},
	}
	// Volatile attributes alone never count as a change.
	sameVolatile := map[string]any{"images": []string{"reg/a:1"}, "replicas": 9, "health": "down"}
	disc := []envdisc.Resource{wlRes("new", a), wlRes("draft", a), wlRes("same", sameVolatile), wlRes("changed", a),
		wlRes("back", a), wlRes("ignored", a), wlRes("merged", a), wlRes("new", map[string]any{"extra": true})}
	ops := opsByKind(Diff("k8s", disc, existing))
	expect := map[string][]string{
		OpInsert: {""}, OpRefreshDraft: {"1"}, OpTouch: {"2"}, OpModified: {"3", "10"}, OpReappeared: {"4"}, OpSkip: {"5"},
		OpDropSource: {"6"}, OpRetireDraft: {"7"}, OpRemoved: {"8"},
	}
	for kind, ids := range expect {
		if len(ops[kind]) != len(ids) {
			t.Fatalf("%s: got %d ops, want %d (%+v)", kind, len(ops[kind]), len(ids), ops)
		}
		for i, id := range ids {
			if id == "" {
				if ops[kind][i].Existing != nil {
					t.Fatalf("%s should have no existing row", kind)
				}
				continue
			}
			if ops[kind][i].Existing.ID != id {
				t.Fatalf("%s[%d]: got %s want %s", kind, i, ops[kind][i].Existing.ID, id)
			}
		}
	}
	// "new" was listed twice: deduplicated, attributes filled from the second copy.
	if ins := ops[OpInsert][0]; ins.Res.Attributes["extra"] != true || ins.Res.Attributes["replicas"] != 2 {
		t.Fatalf("dedup: %+v", ins.Res.Attributes)
	}
	for _, o := range Diff("k8s", disc, existing) {
		if o.Existing != nil && o.Existing.ID == "9" {
			t.Fatal("resource seen only by another source must be untouched")
		}
	}
}

func TestMergedAttributesAndLink(t *testing.T) {
	src := map[string]SourceEntry{
		"xs":  {Attributes: map[string]any{"replicas": 1, "env": "prod"}, Link: "#/xs"},
		"k8s": {Attributes: map[string]any{"replicas": 3}},
	}
	m := mergedAttributes("k8s", src)
	if m["replicas"] != 3 || m["env"] != "prod" {
		t.Fatalf("primary source should win, others fill: %v", m)
	}
	if primaryLink("k8s", src) != "#/xs" {
		t.Fatal("fallback link")
	}
}

func TestPartialScanKeepsExistingResources(t *testing.T) {
	existing := []Existing{
		{ID: "draft", MergeKey: "host|192.0.2.1", Status: "draft", Pending: "added", Sources: map[string]SourceEntry{"xs": {}}},
		{ID: "single", MergeKey: "host|192.0.2.2", Status: "confirmed", Sources: map[string]SourceEntry{"xs": {}}},
		{ID: "shared", MergeKey: "host|192.0.2.3", Status: "confirmed", Sources: map[string]SourceEntry{"xs": {}, "other": {}}},
		{ID: "fallback", MergeKey: "host|192.0.2.4", Status: "confirmed", Pending: "modified", Sources: map[string]SourceEntry{"xs": {ExternalID: "host/4"}}},
	}
	observed := []envdisc.Resource{
		{Type: "host", ExternalID: "bastion/asset/11", Attributes: map[string]any{"ip": "192.0.2.4"}},
		{Type: "host", ExternalID: "bastion/asset/12", Attributes: map[string]any{"ip": "192.0.2.5"}},
	}
	partial := diffResources("xs", observed, existing, false)
	if len(partial) != 2 || partial[0].Kind != OpSkip || partial[0].Existing.ID != "fallback" || partial[1].Kind != OpInsert {
		t.Fatalf("partial scan must only add the new draft: %+v", partial)
	}
	full := opsByKind(Diff("xs", observed, existing))
	for _, kind := range []string{OpRetireDraft, OpRemoved, OpDropSource, OpModified, OpInsert} {
		if len(full[kind]) != 1 {
			t.Fatalf("complete scan must resume %s: %+v", kind, full)
		}
	}
}

func TestTargetOfAndVisible(t *testing.T) {
	kinds := map[string]string{"prod-a": "k8s", "xs": "xingshu", "gh": "git", "prod-a-prometheus": "prometheus"}
	r := Resource{Type: "workload", Name: "orders", Namespace: "shop", Cluster: "prod-a", Connection: "xs",
		Sources: map[string]SourceEntry{"xs": {}}, Status: "confirmed"}
	tg := TargetOf(r, kinds)
	if tg == nil || tg.Executable || tg.Label != "prod-a/shop" {
		t.Fatalf("xingshu-only target should not be executable: %+v", tg)
	}
	r.Sources["prod-a"] = SourceEntry{}
	if tg = TargetOf(r, kinds); !tg.Executable || tg.Scope.Clusters[0] != "prod-a" {
		t.Fatalf("with a direct k8s source it is executable: %+v", tg)
	}
	r.Target = tg
	if repo := TargetOf(Resource{Type: "repo", Name: "acme/shop", Connection: "gh"}, kinds); repo == nil || repo.Label != "repo:acme/shop" || !repo.Executable {
		t.Fatalf("repo target: %+v", repo)
	}
	if mon := TargetOf(Resource{Type: "alert_rule", Connection: "prod-a-prometheus"}, kinds); mon == nil || mon.Scope.Clusters[0] != "prod-a" {
		t.Fatalf("monitor target: %+v", mon)
	}
	if TargetOf(Resource{Type: "host", Connection: "xs"}, kinds) != nil {
		t.Fatal("hosts have no target scope")
	}

	member := Viewer{Name: "bob", Team: "sre", Scopes: charter.Scope{Clusters: []string{"prod-a"}, Namespaces: []string{"shop"}}}
	if !Visible(member, r) {
		t.Fatal("in-scope confirmed resource should be visible")
	}
	draft := r
	draft.Status = "draft"
	if Visible(member, draft) || !Visible(Viewer{Auditor: true}, draft) || !Visible(Viewer{Privileged: true}, draft) {
		t.Fatal("drafts are for admins and auditors only")
	}
	outside := Viewer{Name: "eve", Team: "web", Scopes: charter.Scope{Clusters: []string{"prod-a"}, Namespaces: []string{"web"}}}
	if Visible(outside, r) {
		t.Fatal("out-of-scope resource visible")
	}
	owned := r
	owned.OwnerTeam, owned.Target = "web", nil
	if !Visible(outside, owned) {
		t.Fatal("team-owned resource should be visible to the team")
	}
}
