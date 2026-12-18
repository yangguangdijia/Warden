package envmap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/envdisc"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// Broker is the slice of the broker admin API envmap uses. Credentials stay in the broker:
// core sends a connection name and receives normalized resources.
type Broker interface {
	Do(ctx context.Context, method, path string, in, out any) error
}

// Service is the environment map.
type Service struct {
	Pool   *pgxpool.Pool
	Broker Broker // nil = broker admin API not configured
}

func (s *Service) broker() (Broker, error) {
	if s.Broker == nil {
		return nil, httpx.Errf(http.StatusServiceUnavailable, "broker_admin_unconfigured", "凭据代理的管理接口未配置（WARDEN_BROKER_ADMIN_TOKEN），无法登记连接或扫描")
	}
	return s.Broker, nil
}

// Stats summarises one scan.
type Stats struct {
	Partial    bool `json:"partial,omitempty"`
	Discovered int  `json:"discovered"`
	Added      int  `json:"added"`
	Updated    int  `json:"updatedDrafts"`
	Unchanged  int  `json:"unchanged"`
	Modified   int  `json:"modified"`
	Removed    int  `json:"removed"`
	Reappeared int  `json:"reappeared"`
	Merged     int  `json:"merged"`
	Relations  int  `json:"relations"`
	Unresolved int  `json:"unresolvedRelations"`
}

// Scan runs discovery for one connection through the broker and records the outcome.
// actor is "user:<name>" or "system:scheduler"; trigger is manual|schedule|onboarding.
func (s *Service) Scan(ctx context.Context, actor, conn, trigger string) (string, Stats, error) {
	b, err := s.broker()
	if err != nil {
		return "", Stats{}, err
	}
	var runID string
	var scope []byte
	if err := s.Pool.QueryRow(ctx, `SELECT coalesce(config->'scope', '{}'::jsonb) FROM connections WHERE name=$1`, conn).Scan(&scope); err != nil {
		return "", Stats{}, httpx.Errf(http.StatusNotFound, "connection_not_found", "连接 %s 不存在", conn)
	}
	err = pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO discovery_runs(triggered_by, trigger, connection, scope) VALUES ($1,$2,$3,$4) RETURNING id::text`,
			actor, trigger, conn, scope).Scan(&runID); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: actor, Action: "discovery.start", Target: "connection:" + conn,
			Detail: map[string]any{"run": runID, "trigger": trigger, "scope": json.RawMessage(scope)}})
	})
	if err != nil {
		return "", Stats{}, err
	}
	var res envdisc.Result
	if err := b.Do(ctx, "POST", "/v1/admin/discover", map[string]any{"actor": actor, "name": conn}, &res); err != nil {
		s.finish(context.WithoutCancel(ctx), runID, actor, conn, "failed", Stats{}, []string{err.Error()})
		return runID, Stats{}, err
	}
	var stats Stats
	err = pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var e error
		stats, e = Apply(ctx, tx, conn, runID, res)
		return e
	})
	if err != nil {
		s.finish(context.WithoutCancel(ctx), runID, actor, conn, "failed", stats, append(res.Errors, err.Error()))
		return runID, stats, err
	}
	s.finish(ctx, runID, actor, conn, "completed", stats, res.Errors)
	return runID, stats, nil
}

func (s *Service) finish(ctx context.Context, runID, actor, conn, status string, stats Stats, errs []string) {
	if errs == nil {
		errs = []string{}
	}
	st, _ := json.Marshal(stats)
	er, _ := json.Marshal(errs)
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE discovery_runs SET status=$2, finished_at=now(), stats=$3, errors=$4 WHERE id=$1`, runID, status, st, er); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: actor, Action: "discovery.finish", Target: "connection:" + conn,
			Detail: map[string]any{"run": runID, "status": status, "stats": stats, "errors": len(errs)}})
	})
	if err != nil {
		slog.Error("记录扫描结果失败", "run", runID, "err", err)
	}
}

// Apply writes one discovery result for conn inside tx. Exposed for tests.
func Apply(ctx context.Context, tx pgx.Tx, conn, runID string, res envdisc.Result) (Stats, error) {
	stats := Stats{Partial: len(res.Errors) > 0}
	resources := Dedup(conn, res.Resources)
	stats.Discovered = len(resources)
	keys := make([]string, 0, len(resources))
	for _, r := range resources {
		keys = append(keys, envdisc.MergeKey(conn, r))
	}
	existing, err := loadExisting(ctx, tx, conn, keys)
	if err != nil {
		return stats, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	idByExt := map[string]string{} // this scan's external id -> resource id
	var run any
	if runID != "" {
		run = runID
	}
	for _, op := range diffResources(conn, resources, existing, !stats.Partial) {
		entry := SourceEntry{ExternalID: op.Res.ExternalID, Link: op.Res.Link, Attributes: op.Res.Attributes, Hash: op.Hash, SeenAt: now}
		switch op.Kind {
		case OpInsert:
			id, err := insertResource(ctx, tx, conn, op, entry)
			if err != nil {
				return stats, err
			}
			idByExt[op.Res.ExternalID] = id
			if err := pendingChange(ctx, tx, id, conn, run, "added", map[string]any{}, changeAfter(op)); err != nil {
				return stats, err
			}
			stats.Added++
		case OpReappeared:
			ex := op.Existing
			idByExt[op.Res.ExternalID] = ex.ID
			ex.Sources[conn] = entry
			if err := saveSources(ctx, tx, ex.ID, ex.Sources, "draft"); err != nil {
				return stats, err
			}
			if err := pendingChange(ctx, tx, ex.ID, conn, run, "added", map[string]any{}, changeAfter(op)); err != nil {
				return stats, err
			}
			stats.Reappeared++
		case OpSkip:
			if op.Existing.Status != "retired" {
				idByExt[op.Res.ExternalID] = op.Existing.ID
			}
		case OpRefreshDraft:
			ex := op.Existing
			idByExt[op.Res.ExternalID] = ex.ID
			if _, had := ex.Sources[conn]; !had {
				stats.Merged++
			}
			ex.Sources[conn] = entry
			if err := saveSources(ctx, tx, ex.ID, ex.Sources, ""); err != nil {
				return stats, err
			}
			if ex.Pending == "added" { // keep the pending "added" showing the latest attributes
				if _, err := tx.Exec(ctx, `UPDATE resource_changes SET after=$3, run_id=coalesce($4, run_id) WHERE resource_id=$1 AND connection=$2 AND status='pending'`,
					ex.ID, conn, changeAfter(op), run); err != nil {
					return stats, err
				}
			}
			stats.Updated++
		case OpTouch:
			ex := op.Existing
			idByExt[op.Res.ExternalID] = ex.ID
			old := ex.Sources[conn]
			attrs := old.Attributes
			if attrs == nil {
				attrs = map[string]any{}
			}
			for k, v := range op.Res.Attributes { // volatile values only differ here
				if volatile[k] {
					attrs[k] = v
				}
			}
			ex.Sources[conn] = SourceEntry{ExternalID: entry.ExternalID, Link: entry.Link, Attributes: attrs, Hash: old.Hash, SeenAt: now}
			if err := saveSources(ctx, tx, ex.ID, ex.Sources, ""); err != nil {
				return stats, err
			}
			stats.Unchanged++
		case OpModified:
			ex := op.Existing
			idByExt[op.Res.ExternalID] = ex.ID
			old, had := ex.Sources[conn]
			if !had {
				stats.Merged++
				old = SourceEntry{Attributes: map[string]any{}}
			}
			// Record the source and seen time; the attributes wait for confirmation.
			ex.Sources[conn] = SourceEntry{ExternalID: entry.ExternalID, Link: entry.Link, Attributes: old.Attributes, Hash: old.Hash, SeenAt: now}
			if err := saveSources(ctx, tx, ex.ID, ex.Sources, ""); err != nil {
				return stats, err
			}
			if err := pendingChange(ctx, tx, ex.ID, conn, run, "modified", map[string]any{"attributes": old.Attributes, "hash": old.Hash}, changeAfter(op)); err != nil {
				return stats, err
			}
			stats.Modified++
		case OpDropSource:
			ex := op.Existing
			delete(ex.Sources, conn)
			if err := saveSources(ctx, tx, ex.ID, ex.Sources, ""); err != nil {
				return stats, err
			}
			if _, err := tx.Exec(ctx, `UPDATE resource_changes SET status='superseded' WHERE resource_id=$1 AND connection=$2 AND status='pending'`, ex.ID, conn); err != nil {
				return stats, err
			}
		case OpRetireDraft:
			ex := op.Existing
			if _, err := tx.Exec(ctx, `UPDATE resources SET status='retired', updated_at=now() WHERE id=$1`, ex.ID); err != nil {
				return stats, err
			}
			if _, err := tx.Exec(ctx, `UPDATE resource_changes SET status='superseded' WHERE resource_id=$1 AND status='pending'`, ex.ID); err != nil {
				return stats, err
			}
			stats.Removed++
		case OpRemoved:
			ex := op.Existing
			src := ex.Sources[conn]
			if err := pendingChange(ctx, tx, ex.ID, conn, run, "removed", map[string]any{"attributes": src.Attributes, "hash": src.Hash}, map[string]any{}); err != nil {
				return stats, err
			}
			stats.Removed++
		}
	}
	n, unresolved, err := applyRelations(ctx, tx, conn, res.Relations, idByExt, !stats.Partial)
	if err != nil {
		return stats, err
	}
	stats.Relations, stats.Unresolved = n, unresolved
	return stats, nil
}

func changeAfter(op Op) map[string]any {
	return map[string]any{"attributes": op.Res.Attributes, "hash": op.Hash, "externalId": op.Res.ExternalID, "link": op.Res.Link}
}

func insertResource(ctx context.Context, tx pgx.Tx, conn string, op Op, entry SourceEntry) (string, error) {
	r := op.Res
	env := r.Hints["env"]
	if env == "" {
		env = envFromNamespace(r.Namespace)
	}
	sources, _ := json.Marshal(map[string]SourceEntry{conn: entry})
	attrs := r.Attributes
	if g := r.Hints["group"]; g != "" {
		attrs["suggestedSystem"] = g
	}
	attrJSON, _ := json.Marshal(attrs)
	var id string
	err := tx.QueryRow(ctx, `INSERT INTO resources(type, name, namespace, cluster, merge_key, connection, external_id, link, sources, attributes,
		business_system, env, owner_team, source)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,(SELECT id FROM business_systems WHERE name=$11),$12,$13,'discovery') RETURNING id::text`,
		r.Type, truncate(r.Name, 253), r.Namespace, r.Cluster, op.MergeKey, conn, r.ExternalID, r.Link, sources, attrJSON,
		r.Hints["group"], env, r.Hints["team"]).Scan(&id)
	return id, err
}

func envFromNamespace(ns string) string {
	switch {
	case ns == "":
		return ""
	case containsAny(ns, "prod", "prd"):
		return "prod"
	case containsAny(ns, "staging", "stage", "pre", "uat"):
		return "staging"
	case containsAny(ns, "test", "dev", "qa"):
		return "test"
	}
	return ""
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
	}
	return false
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// saveSources writes the per-source map and recomputes the merged attributes and link.
// status "" keeps the current status.
func saveSources(ctx context.Context, tx pgx.Tx, id string, sources map[string]SourceEntry, status string) error {
	var primary string
	if err := tx.QueryRow(ctx, `SELECT connection FROM resources WHERE id=$1`, id).Scan(&primary); err != nil {
		return err
	}
	attrs := mergedAttributes(primary, sources)
	var suggested any
	_ = tx.QueryRow(ctx, `SELECT attributes->'suggestedSystem' FROM resources WHERE id=$1`, id).Scan(&suggested)
	if suggested != nil {
		attrs["suggestedSystem"] = suggested
	}
	raw, _ := json.Marshal(sources)
	attrJSON, _ := json.Marshal(attrs)
	_, err := tx.Exec(ctx, `UPDATE resources SET sources=$2, attributes=$3, link=$4, last_seen_at=now(), updated_at=now(),
		status=CASE WHEN $5='' THEN status ELSE $5 END WHERE id=$1`, id, raw, attrJSON, primaryLink(primary, sources), status)
	return err
}

// pendingChange creates or refreshes this connection's single pending change for a resource.
func pendingChange(ctx context.Context, tx pgx.Tx, id, conn string, run any, kind string, before, after map[string]any) error {
	b, _ := json.Marshal(before)
	a, _ := json.Marshal(after)
	_, err := tx.Exec(ctx, `INSERT INTO resource_changes(resource_id, connection, run_id, kind, before, after) VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (resource_id, connection) WHERE status='pending' DO UPDATE SET kind=$4, after=$6, run_id=coalesce($3, resource_changes.run_id),
		before=CASE WHEN resource_changes.kind=$4 THEN resource_changes.before ELSE $5 END, created_at=now()`, id, conn, run, kind, b, a)
	return err
}

// Only a complete scan can establish that an existing edge disappeared.
func applyRelations(ctx context.Context, tx pgx.Tx, conn string, rels []envdisc.Relation, idByExt map[string]string, complete bool) (int, int, error) {
	if complete {
		if _, err := tx.Exec(ctx, `DELETE FROM resource_relations WHERE connection=$1`, conn); err != nil {
			return 0, 0, err
		}
	}
	n, unresolved := 0, 0
	cache := map[envdisc.Ref]string{}
	resolve := func(ref envdisc.Ref) (string, error) {
		if ref.ExternalID != "" {
			return idByExt[ref.ExternalID], nil
		}
		if id, ok := cache[ref]; ok {
			return id, nil
		}
		types := []string{ref.Type}
		if ref.Type == envdisc.TypeWorkload {
			types = append(types, envdisc.TypeDatabase)
		}
		rows, err := tx.Query(ctx, `SELECT id::text FROM resources WHERE type = ANY($1) AND name=$2 AND ($3='' OR namespace=$3) AND status<>'retired' LIMIT 2`,
			types, ref.Name, ref.Namespace)
		if err != nil {
			return "", err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return "", err
		}
		id := ""
		if len(ids) == 1 { // ambiguous names are left unresolved rather than guessed
			id = ids[0]
		}
		cache[ref] = id
		return id, nil
	}
	for _, rel := range rels {
		from, err := resolve(rel.From)
		if err != nil {
			return n, unresolved, err
		}
		to, err := resolve(rel.To)
		if err != nil {
			return n, unresolved, err
		}
		if from == "" || to == "" || from == to {
			unresolved++
			continue
		}
		tag, err := tx.Exec(ctx, `INSERT INTO resource_relations(from_id, to_id, type, inferred, connection, evidence) VALUES ($1,$2,$3,$4,$5,$6)
			ON CONFLICT DO NOTHING`, from, to, rel.Type, rel.Inferred, conn, truncate(rel.Evidence, 300))
		if err != nil {
			return n, unresolved, fmt.Errorf("relation %s: %w", rel.Type, err)
		}
		n += int(tag.RowsAffected())
	}
	return n, unresolved, nil
}

var errNotFound = errors.New("not found")
