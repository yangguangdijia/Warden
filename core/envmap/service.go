package envmap

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// Resource is the API view of a resource.
type Resource struct {
	ID             string                 `json:"id"`
	Type           string                 `json:"type"`
	Name           string                 `json:"name"`
	Namespace      string                 `json:"namespace"`
	Cluster        string                 `json:"cluster"`
	Connection     string                 `json:"connection"`
	ExternalID     string                 `json:"externalId"`
	Link           string                 `json:"link"`
	Sources        map[string]SourceEntry `json:"sources"`
	Attributes     map[string]any         `json:"attributes"`
	BusinessSystem string                 `json:"businessSystemId"`
	SystemName     string                 `json:"businessSystem"`
	Env            string                 `json:"env"`
	OwnerTeam      string                 `json:"ownerTeam"`
	Criticality    string                 `json:"criticality"`
	Status         string                 `json:"status"`
	Source         string                 `json:"source"`
	FirstSeen      time.Time              `json:"firstSeenAt"`
	LastSeen       time.Time              `json:"lastSeenAt"`
	PendingChanges int                    `json:"pendingChanges"`
	RecentChange   bool                   `json:"recentChange"`
	Target         *Target                `json:"target,omitempty"`
}

// Target is how a resource is addressed in a task's targetScope.
type Target struct {
	// Scope is a fragment with exactly the targetScope syntax ({clusters,namespaces,repos,metrics}).
	Scope charter.Scope `json:"scope"`
	// Label is the normalized target string, e.g. "prod-a/payments" or "repo:acme/shop".
	Label string `json:"label"`
	// Executable is false when no direct Warden connection can reach it (e.g. a cluster
	// known only through 星枢): it can be picked, but tools have no connection to use.
	Executable bool `json:"executable"`
}

// Viewer is the caller as envmap sees it.
type Viewer struct {
	Name       string
	Team       string
	Privileged bool // admin/security: everything, all states
	Auditor    bool // read everything, all states
	Scopes     charter.Scope
}

const selectResource = `SELECT r.id::text, r.type, r.name, r.namespace, r.cluster, r.connection, r.external_id, r.link, r.sources, r.attributes,
	coalesce(r.business_system::text, ''), coalesce(bs.name, ''), r.env, r.owner_team, r.criticality, r.status, r.source, r.first_seen_at, r.last_seen_at,
	(SELECT count(*) FROM resource_changes c WHERE c.resource_id=r.id AND c.status='pending'),
	EXISTS (SELECT 1 FROM resource_changes c WHERE c.resource_id=r.id AND (c.status='pending' OR c.decided_at > now() - interval '7 days'))
	FROM resources r LEFT JOIN business_systems bs ON bs.id=r.business_system`

func scanResources(rows pgx.Rows) ([]Resource, error) {
	defer rows.Close()
	out := []Resource{}
	for rows.Next() {
		var r Resource
		var src, attrs []byte
		if err := rows.Scan(&r.ID, &r.Type, &r.Name, &r.Namespace, &r.Cluster, &r.Connection, &r.ExternalID, &r.Link, &src, &attrs,
			&r.BusinessSystem, &r.SystemName, &r.Env, &r.OwnerTeam, &r.Criticality, &r.Status, &r.Source, &r.FirstSeen, &r.LastSeen,
			&r.PendingChanges, &r.RecentChange); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(src, &r.Sources)
		_ = json.Unmarshal(attrs, &r.Attributes)
		out = append(out, r)
	}
	return out, rows.Err()
}

// Filter narrows resource listings.
type Filter struct {
	Query, Env, Type, System, Namespace, Status string
	Limit                                       int
}

// connKinds maps connection name -> kind (no secrets).
func (s *Service) connKinds(ctx context.Context) (map[string]string, error) {
	rows, err := s.Pool.Query(ctx, `SELECT name, kind FROM connections`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var n, k string
		if err := rows.Scan(&n, &k); err != nil {
			return nil, err
		}
		out[n] = k
	}
	return out, rows.Err()
}

// TargetOf derives the targetScope fragment for a resource.
func TargetOf(r Resource, kinds map[string]string) *Target {
	k8sConn := ""
	for _, conn := range sortedKeys(r.Sources) {
		if kinds[conn] == "k8s" {
			k8sConn = conn
			break
		}
	}
	if k8sConn == "" && kinds[r.Connection] == "k8s" {
		k8sConn = r.Connection
	}
	cluster := k8sConn
	if cluster == "" {
		cluster = r.Cluster
	}
	switch r.Type {
	case "cluster":
		if cluster == "" {
			return nil
		}
		return &Target{Scope: charter.Scope{Clusters: []string{cluster}}, Label: cluster, Executable: k8sConn != ""}
	case "namespace", "workload", "service", "ingress", "database":
		if r.Namespace == "" || cluster == "" {
			return nil
		}
		return &Target{Scope: charter.Scope{Clusters: []string{cluster}, Namespaces: []string{r.Namespace}}, Label: cluster + "/" + r.Namespace, Executable: k8sConn != ""}
	case "repo":
		return &Target{Scope: charter.Scope{Repos: []string{r.Name}}, Label: "repo:" + r.Name, Executable: kinds[r.Connection] == "git"}
	case "alert_target", "alert_rule":
		if kinds[r.Connection] == "prometheus" && strings.HasSuffix(r.Connection, "-prometheus") {
			c := strings.TrimSuffix(r.Connection, "-prometheus")
			return &Target{Scope: charter.Scope{Clusters: []string{c}}, Label: c + "（监控）", Executable: true}
		}
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// Visible applies team visibility: privileged and auditors see all; others see confirmed
// resources owned by their team, or whose target lies within their personal scopes.
func Visible(v Viewer, r Resource) bool {
	if v.Privileged || v.Auditor {
		return true
	}
	if r.Status != "confirmed" {
		return false
	}
	if v.Team != "" && r.OwnerTeam == v.Team {
		return true
	}
	if r.Target == nil {
		return false
	}
	return within(v.Scopes, r.Target.Scope)
}

func within(user, t charter.Scope) bool {
	nonEmpty := false
	for _, pair := range [][2][]string{{user.Clusters, t.Clusters}, {user.Namespaces, t.Namespaces}, {user.Repos, t.Repos}, {user.Metrics, t.Metrics}} {
		for _, v := range pair[1] {
			nonEmpty = true
			if !charter.MatchAny(pair[0], v) {
				return false
			}
		}
	}
	return nonEmpty
}

// List returns visible resources matching f.
func (s *Service) List(ctx context.Context, v Viewer, f Filter) ([]Resource, error) {
	if f.Limit <= 0 || f.Limit > 5000 {
		f.Limit = 2000
	}
	q := selectResource + ` WHERE ($1='' OR r.name ILIKE '%'||$1||'%' OR r.namespace ILIKE '%'||$1||'%' OR r.cluster ILIKE '%'||$1||'%' OR coalesce(bs.name,'') ILIKE '%'||$1||'%')
		AND ($2='' OR r.env=$2) AND ($3='' OR r.type=$3) AND ($4='' OR r.business_system::text=$4 OR ($4='none' AND r.business_system IS NULL))
		AND ($5='' OR r.namespace=$5) AND (($6='' AND r.status<>'retired') OR r.status=$6)
		ORDER BY r.type, r.cluster, r.namespace, r.name LIMIT $7`
	rows, err := s.Pool.Query(ctx, q, strings.TrimSpace(f.Query), f.Env, f.Type, f.System, f.Namespace, f.Status, f.Limit)
	if err != nil {
		return nil, err
	}
	all, err := scanResources(rows)
	if err != nil {
		return nil, err
	}
	kinds, err := s.connKinds(ctx)
	if err != nil {
		return nil, err
	}
	out := []Resource{}
	for _, r := range all {
		r.Target = TargetOf(r, kinds)
		if Visible(v, r) {
			out = append(out, r)
		}
	}
	return out, nil
}

// Get returns one visible resource.
func (s *Service) Get(ctx context.Context, v Viewer, id string) (*Resource, error) {
	rows, err := s.Pool.Query(ctx, selectResource+` WHERE r.id::text=$1`, id)
	if err != nil {
		return nil, err
	}
	list, err := scanResources(rows)
	if err != nil {
		return nil, err
	}
	kinds, err := s.connKinds(ctx)
	if err != nil {
		return nil, err
	}
	if len(list) == 1 {
		list[0].Target = TargetOf(list[0], kinds)
		if Visible(v, list[0]) {
			return &list[0], nil
		}
	}
	return nil, httpx.Errf(http.StatusNotFound, "resource_not_found", "资源不存在或无权查看")
}

// Relation is an edge in the API.
type Relation struct {
	ID       string `json:"id"`
	From     string `json:"from"`
	To       string `json:"to"`
	Type     string `json:"type"`
	Inferred bool   `json:"inferred"`
	Source   string `json:"connection"`
	Evidence string `json:"evidence"`
}

// Relations returns edges among the given resource ids.
func (s *Service) Relations(ctx context.Context, ids []string) ([]Relation, error) {
	rows, err := s.Pool.Query(ctx, `SELECT id::text, from_id::text, to_id::text, type, inferred, connection, evidence FROM resource_relations
		WHERE from_id::text = ANY($1) AND to_id::text = ANY($1) ORDER BY type, from_id, to_id`, ids)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Relation])
	if out == nil {
		out = []Relation{}
	}
	return out, err
}

func requireAdmin(v Viewer) error {
	if !v.Privileged {
		return httpx.Errf(http.StatusForbidden, "forbidden", "需要管理员或安全角色")
	}
	return nil
}

// DecideChanges accepts or rejects pending changes.
func (s *Service) DecideChanges(ctx context.Context, v Viewer, ids []string, accept bool) (int, error) {
	if err := requireAdmin(v); err != nil {
		return 0, err
	}
	if len(ids) == 0 || len(ids) > 1000 {
		return 0, httpx.Errf(http.StatusBadRequest, "bad_request", "请选择 1–1000 条变化")
	}
	n := 0
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		for _, id := range ids {
			var resID, conn, kind string
			var after []byte
			err := tx.QueryRow(ctx, `SELECT resource_id::text, connection, kind, after FROM resource_changes WHERE id::text=$1 AND status='pending' FOR UPDATE`, id).
				Scan(&resID, &conn, &kind, &after)
			if errors.Is(err, pgx.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			status := "rejected"
			if accept {
				status = "accepted"
				if err := applyChange(ctx, tx, resID, conn, kind, after, v.Name); err != nil {
					return err
				}
			} else if kind == "added" {
				if _, err := tx.Exec(ctx, `UPDATE resources SET status='retired', updated_at=now() WHERE id=$1 AND status='draft'`, resID); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(ctx, `UPDATE resource_changes SET status=$2, decided_by=$3, decided_at=now() WHERE id::text=$1`, id, status, v.Name); err != nil {
				return err
			}
			n++
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "user:" + v.Name, Action: "envmap.change." + map[bool]string{true: "accept", false: "reject"}[accept],
			Target: "envmap", Detail: map[string]any{"changes": ids, "decided": n}})
	})
	return n, err
}

func applyChange(ctx context.Context, tx pgx.Tx, resID, conn, kind string, after []byte, by string) error {
	switch kind {
	case "added":
		_, err := tx.Exec(ctx, `UPDATE resources SET status='confirmed', confirmed_by=$2, confirmed_at=now(), updated_at=now() WHERE id=$1`, resID, by)
		return err
	case "removed":
		var raw []byte
		if err := tx.QueryRow(ctx, `SELECT sources FROM resources WHERE id=$1 FOR UPDATE`, resID).Scan(&raw); err != nil {
			return err
		}
		sources := map[string]SourceEntry{}
		_ = json.Unmarshal(raw, &sources)
		delete(sources, conn)
		status := ""
		if len(sources) == 0 {
			status = "retired"
		}
		return saveSources(ctx, tx, resID, sources, status)
	case "modified":
		var a struct {
			Attributes map[string]any `json:"attributes"`
			Hash       string         `json:"hash"`
		}
		_ = json.Unmarshal(after, &a)
		var raw []byte
		if err := tx.QueryRow(ctx, `SELECT sources FROM resources WHERE id=$1 FOR UPDATE`, resID).Scan(&raw); err != nil {
			return err
		}
		sources := map[string]SourceEntry{}
		_ = json.Unmarshal(raw, &sources)
		e := sources[conn]
		e.Attributes, e.Hash = a.Attributes, a.Hash
		sources[conn] = e
		return saveSources(ctx, tx, resID, sources, "")
	}
	return nil
}

// DecideResources confirms or rejects draft resources directly (their pending "added"
// changes are settled with them).
func (s *Service) DecideResources(ctx context.Context, v Viewer, ids []string, confirm bool) (int, error) {
	if err := requireAdmin(v); err != nil {
		return 0, err
	}
	if len(ids) == 0 || len(ids) > 1000 {
		return 0, httpx.Errf(http.StatusBadRequest, "bad_request", "请选择 1–1000 个资源")
	}
	n := 0
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		status, change := "retired", "rejected"
		if confirm {
			status, change = "confirmed", "accepted"
		}
		tag, err := tx.Exec(ctx, `UPDATE resources SET status=$2, confirmed_by=CASE WHEN $2='confirmed' THEN $3 ELSE confirmed_by END,
			confirmed_at=CASE WHEN $2='confirmed' THEN now() ELSE confirmed_at END, updated_at=now()
			WHERE id::text = ANY($1) AND status='draft'`, ids, status, v.Name)
		if err != nil {
			return err
		}
		n = int(tag.RowsAffected())
		if _, err := tx.Exec(ctx, `UPDATE resource_changes SET status=$2, decided_by=$3, decided_at=now()
			WHERE resource_id::text = ANY($1) AND status='pending' AND kind='added'`, ids, change, v.Name); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "user:" + v.Name, Action: "envmap.resource." + map[bool]string{true: "confirm", false: "reject"}[confirm],
			Target: "envmap", Detail: map[string]any{"resources": ids, "decided": n}})
	})
	return n, err
}

// Edit holds the human-maintained fields; nil = unchanged.
type Edit struct {
	BusinessSystem *string `json:"businessSystemId"`
	Env            *string `json:"env"`
	OwnerTeam      *string `json:"ownerTeam"`
	Criticality    *string `json:"criticality"`
}

// EditResources updates human-maintained fields on one or more resources.
func (s *Service) EditResources(ctx context.Context, v Viewer, ids []string, e Edit) error {
	if err := requireAdmin(v); err != nil {
		return err
	}
	if len(ids) == 0 || len(ids) > 1000 {
		return httpx.Errf(http.StatusBadRequest, "bad_request", "请选择 1–1000 个资源")
	}
	if e.Env != nil && !slices.Contains([]string{"", "prod", "staging", "test"}, *e.Env) {
		return httpx.Errf(http.StatusBadRequest, "bad_env", "环境只能是 生产/预发/测试")
	}
	if e.Criticality != nil && !slices.Contains([]string{"", "low", "medium", "high", "critical"}, *e.Criticality) {
		return httpx.Errf(http.StatusBadRequest, "bad_criticality", "重要级别无效")
	}
	if e.OwnerTeam != nil && len(*e.OwnerTeam) > 64 {
		return httpx.Errf(http.StatusBadRequest, "bad_team", "团队名过长")
	}
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if e.BusinessSystem != nil && *e.BusinessSystem != "" {
			var ok bool
			_ = tx.QueryRow(ctx, `SELECT true FROM business_systems WHERE id::text=$1`, *e.BusinessSystem).Scan(&ok)
			if !ok {
				return httpx.Errf(http.StatusBadRequest, "bad_system", "业务系统不存在")
			}
		}
		tag, err := tx.Exec(ctx, `UPDATE resources SET
			business_system=CASE WHEN $2 THEN nullif($3,'')::uuid ELSE business_system END,
			env=CASE WHEN $4 THEN $5 ELSE env END,
			owner_team=CASE WHEN $6 THEN $7 ELSE owner_team END,
			criticality=CASE WHEN $8 THEN $9 ELSE criticality END, updated_at=now()
			WHERE id::text = ANY($1)`, ids,
			e.BusinessSystem != nil, deref(e.BusinessSystem), e.Env != nil, deref(e.Env), e.OwnerTeam != nil, strings.TrimSpace(deref(e.OwnerTeam)),
			e.Criticality != nil, deref(e.Criticality))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return httpx.Errf(http.StatusNotFound, "resource_not_found", "资源不存在")
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "user:" + v.Name, Action: "envmap.resource.edit", Target: "envmap",
			Detail: map[string]any{"resources": ids, "edit": e}})
	})
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// Change is a pending/decided difference.
type Change struct {
	ID         string          `json:"id"`
	ResourceID string          `json:"resourceId"`
	Name       string          `json:"name"`
	Type       string          `json:"type"`
	Namespace  string          `json:"namespace"`
	Cluster    string          `json:"cluster"`
	Connection string          `json:"connection"`
	Kind       string          `json:"kind"`
	Before     json.RawMessage `json:"before"`
	After      json.RawMessage `json:"after"`
	Status     string          `json:"status"`
	DecidedBy  string          `json:"decidedBy"`
	CreatedAt  time.Time       `json:"createdAt"`
}

// Changes lists changes (pending by default). Visible to privileged and auditors.
func (s *Service) Changes(ctx context.Context, v Viewer, status, resourceID string) ([]Change, error) {
	if !v.Privileged && !v.Auditor {
		return []Change{}, nil
	}
	if status == "" {
		status = "pending"
	}
	rows, err := s.Pool.Query(ctx, `SELECT c.id::text, r.id::text, r.name, r.type, r.namespace, r.cluster, c.connection, c.kind, c.before, c.after, c.status, c.decided_by, c.created_at
		FROM resource_changes c JOIN resources r ON r.id=c.resource_id WHERE ($1='all' OR c.status=$1) AND ($2='' OR r.id::text=$2)
		ORDER BY c.created_at DESC LIMIT 1000`, status, resourceID)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Change])
	if out == nil {
		out = []Change{}
	}
	return out, err
}
