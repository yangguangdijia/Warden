// Package envmap keeps Warden's map of the company environment: resources discovered
// read-only through the broker from pluggable data sources (K8s, Prometheus, Git, 星枢),
// the relations between them, and the re-scan differences people confirm. Discovery never
// overwrites a confirmed resource or the human-maintained fields (business system,
// environment, owning team, criticality).
package envmap

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/internal/envdisc"
)

// volatile attributes change on their own (on-call shift, health, autoscaling); they are
// refreshed in place and never raise a difference to confirm.
var volatile = map[string]bool{"oncall": true, "oncallSchedule": true, "health": true, "status": true, "online": true, "replicas": true}

// stableHash hashes the non-volatile attributes.
func stableHash(attrs map[string]any) string {
	m := map[string]any{}
	for k, v := range attrs {
		if !volatile[k] {
			m[k] = v
		}
	}
	return envdisc.AttrHash(m)
}

// SourceEntry is one data source's view of a resource.
type SourceEntry struct {
	ExternalID string         `json:"externalId"`
	Link       string         `json:"link,omitempty"`
	Attributes map[string]any `json:"attributes"`
	Hash       string         `json:"hash"`
	SeenAt     time.Time      `json:"seenAt"`
}

// Existing is the stored state the diff needs.
type Existing struct {
	ID       string
	MergeKey string
	Status   string
	Sources  map[string]SourceEntry
	// Pending is the kind of this connection's pending change, if any.
	Pending string
	// Ignored: the last decided change for this connection was a rejected "added" with this hash.
	IgnoredHash string
}

// Op kinds produced by Diff.
const (
	OpInsert       = "insert"        // new draft resource + pending "added"
	OpRefreshDraft = "refresh_draft" // draft: source attributes replaced directly
	OpTouch        = "touch"         // unchanged (volatile attributes / seen time refreshed)
	OpModified     = "modified"      // confirmed: pending "modified" with before/after
	OpReappeared   = "reappeared"    // retired → draft + pending "added"
	OpDropSource   = "drop_source"   // this source no longer sees it, others still do (or it is a draft)
	OpRemoved      = "removed"       // confirmed and its only source lost it: pending "removed"
	OpRetireDraft  = "retire_draft"  // draft lost by its only source: retired, pending changes superseded
	OpSkip         = "skip"          // keep an existing row unchanged, but resolve its references
)

// Op is one planned write.
type Op struct {
	Kind     string
	Existing *Existing
	Res      envdisc.Resource
	MergeKey string
	Hash     string
}

// Diff plans the writes for one complete scan of connection conn. existing holds every stored
// resource whose merge key is among the discovered ones or that conn is a source of.
// It is pure so the rules can be tested without a database.
func Diff(conn string, discovered []envdisc.Resource, existing []Existing) []Op {
	return diffResources(conn, Dedup(conn, discovered), existing, true)
}

// diffResources takes deduplicated observations. Partial scans may introduce new drafts,
// but even a matching key may be missing data (e.g. only the bastion half of a host).
func diffResources(conn string, resources []envdisc.Resource, existing []Existing, complete bool) []Op {
	byKey := map[string]*Existing{}
	for i := range existing {
		byKey[existing[i].MergeKey] = &existing[i]
	}
	var ops []Op
	seen := map[string]bool{}
	for _, r := range resources {
		key := envdisc.MergeKey(conn, r)
		seen[key] = true
		h := stableHash(r.Attributes)
		ex := byKey[key]
		op := Op{Existing: ex, Res: r, MergeKey: key, Hash: h}
		switch {
		case ex == nil:
			op.Kind = OpInsert
		case !complete:
			op.Kind = OpSkip
		case ex.Status == "retired":
			if ex.IgnoredHash == h {
				op.Kind = OpSkip
			} else {
				op.Kind = OpReappeared
			}
		case ex.Status == "draft":
			op.Kind = OpRefreshDraft
		default: // confirmed
			src, has := ex.Sources[conn]
			if has && src.Hash == h {
				op.Kind = OpTouch
			} else {
				op.Kind = OpModified
			}
		}
		ops = append(ops, op)
	}
	if !complete {
		return ops
	}
	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		ex := byKey[k]
		if seen[k] || ex.Status == "retired" {
			continue
		}
		if _, has := ex.Sources[conn]; !has {
			continue
		}
		others := len(ex.Sources) - 1
		switch {
		case others > 0:
			ops = append(ops, Op{Kind: OpDropSource, Existing: ex, MergeKey: k})
		case ex.Status == "draft":
			ops = append(ops, Op{Kind: OpRetireDraft, Existing: ex, MergeKey: k})
		default:
			ops = append(ops, Op{Kind: OpRemoved, Existing: ex, MergeKey: k})
		}
	}
	return ops
}

// Dedup folds resources of one scan that share a merge key (e.g. the same host listed by
// two 星枢 modules), keeping the first and filling in missing attributes from the rest.
func Dedup(conn string, in []envdisc.Resource) []envdisc.Resource {
	idx := map[string]int{}
	var out []envdisc.Resource
	for _, r := range in {
		if r.Attributes == nil {
			r.Attributes = map[string]any{}
		}
		key := envdisc.MergeKey(conn, r)
		if i, ok := idx[key]; ok {
			for k, v := range r.Attributes {
				if _, set := out[i].Attributes[k]; !set {
					out[i].Attributes[k] = v
				}
			}
			continue
		}
		idx[key] = len(out)
		r.Attributes = maps.Clone(r.Attributes)
		out = append(out, r)
	}
	return out
}

// mergedAttributes is the resource's combined view: the primary source first, then the
// others (sorted) filling keys it does not have.
func mergedAttributes(primary string, sources map[string]SourceEntry) map[string]any {
	out := map[string]any{}
	order := []string{}
	for k := range sources {
		if k != primary {
			order = append(order, k)
		}
	}
	slices.Sort(order)
	if _, ok := sources[primary]; ok {
		order = append([]string{primary}, order...)
	}
	for _, conn := range order {
		for k, v := range sources[conn].Attributes {
			if _, set := out[k]; !set {
				out[k] = v
			}
		}
	}
	return out
}

func primaryLink(primary string, sources map[string]SourceEntry) string {
	if s, ok := sources[primary]; ok && s.Link != "" {
		return s.Link
	}
	keys := slices.Sorted(maps.Keys(sources))
	for _, k := range keys {
		if sources[k].Link != "" {
			return sources[k].Link
		}
	}
	return ""
}

// loadExisting reads the rows Diff needs, locked for the scan transaction.
func loadExisting(ctx context.Context, tx pgx.Tx, conn string, keys []string) ([]Existing, error) {
	rows, err := tx.Query(ctx, `SELECT r.id::text, r.merge_key, r.status, r.sources,
		coalesce((SELECT c.kind FROM resource_changes c WHERE c.resource_id=r.id AND c.connection=$2 AND c.status='pending' LIMIT 1), ''),
		coalesce((SELECT CASE WHEN c.kind='added' AND c.status='rejected' THEN coalesce(c.after->>'hash', '') ELSE '' END
			FROM resource_changes c WHERE c.resource_id=r.id AND c.connection=$2 AND c.status IN ('accepted','rejected')
			ORDER BY c.decided_at DESC NULLS LAST LIMIT 1), '')
		FROM resources r WHERE r.merge_key = ANY($1) OR r.sources ? $2 FOR UPDATE OF r`, keys, conn)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Existing
	for rows.Next() {
		var e Existing
		var raw []byte
		if err := rows.Scan(&e.ID, &e.MergeKey, &e.Status, &raw, &e.Pending, &e.IgnoredHash); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(raw, &e.Sources)
		if e.Sources == nil {
			e.Sources = map[string]SourceEntry{}
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
