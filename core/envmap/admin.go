package envmap

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/envdisc"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// ---------- business systems ----------

// System is a business system.
type System struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Owner       string `json:"owner"`
	Team        string `json:"team"`
	Resources   int    `json:"resources"`
}

// Systems lists business systems (names are not sensitive; everyone may read them).
func (s *Service) Systems(ctx context.Context) ([]System, error) {
	rows, err := s.Pool.Query(ctx, `SELECT b.id::text, b.name, b.description, b.owner, b.team,
		(SELECT count(*)::int FROM resources r WHERE r.business_system=b.id AND r.status<>'retired') FROM business_systems b ORDER BY b.name`)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[System])
	if out == nil {
		out = []System{}
	}
	return out, err
}

// PutSystem creates (empty id) or updates a business system.
func (s *Service) PutSystem(ctx context.Context, v Viewer, in System) (string, error) {
	if err := requireAdmin(v); err != nil {
		return "", err
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len([]rune(in.Name)) > 128 || len([]rune(in.Description)) > 2000 || len(in.Owner) > 128 || len(in.Team) > 64 {
		return "", httpx.Errf(http.StatusBadRequest, "bad_system", "名称 1–128 字，描述不超过 2000 字")
	}
	id := in.ID
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var err error
		if id == "" {
			err = tx.QueryRow(ctx, `INSERT INTO business_systems(name, description, owner, team) VALUES ($1,$2,$3,$4) RETURNING id::text`,
				in.Name, in.Description, in.Owner, in.Team).Scan(&id)
		} else {
			var tag interface{ RowsAffected() int64 }
			tag, err = tx.Exec(ctx, `UPDATE business_systems SET name=$2, description=$3, owner=$4, team=$5, updated_at=now() WHERE id::text=$1`,
				id, in.Name, in.Description, in.Owner, in.Team)
			if err == nil && tag.RowsAffected() == 0 {
				return httpx.Errf(http.StatusNotFound, "not_found", "业务系统不存在")
			}
		}
		if err != nil {
			if strings.Contains(err.Error(), "unique") || strings.Contains(err.Error(), "duplicate") {
				return httpx.Errf(http.StatusConflict, "duplicate", "已有同名业务系统")
			}
			return err
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "user:" + v.Name, Action: "envmap.system.put", Target: "business_system:" + id,
			Detail: map[string]any{"name": in.Name, "owner": in.Owner, "team": in.Team}})
	})
	return id, err
}

// DeleteSystem removes a business system (resources keep existing, unassigned).
func (s *Service) DeleteSystem(ctx context.Context, v Viewer, id string) error {
	if err := requireAdmin(v); err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM business_systems WHERE id::text=$1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return httpx.Errf(http.StatusNotFound, "not_found", "业务系统不存在")
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "user:" + v.Name, Action: "envmap.system.delete", Target: "business_system:" + id})
	})
}

// ---------- connections ----------

// Connection is the public view of a registered connection (never its credential).
type Connection struct {
	Name      string          `json:"name"`
	Kind      string          `json:"kind"`
	Label     string          `json:"label"`
	Endpoint  string          `json:"endpoint"`
	Scope     json.RawMessage `json:"scope"`
	HasSecret bool            `json:"hasSecret"`
	UpdatedAt time.Time       `json:"updatedAt"`
	LastRun   *Run            `json:"lastRun,omitempty"`
	Schedule  *Schedule       `json:"schedule,omitempty"`
}

// Connections lists connections with their last scan and schedule.
func (s *Service) Connections(ctx context.Context) ([]Connection, error) {
	rows, err := s.Pool.Query(ctx, `SELECT name, kind, endpoint, coalesce(config->'scope','{}'::jsonb), secret IS NOT NULL AND length(secret)>0, updated_at FROM connections ORDER BY name`)
	if err != nil {
		return nil, err
	}
	out := []Connection{}
	for rows.Next() {
		var c Connection
		if err := rows.Scan(&c.Name, &c.Kind, &c.Endpoint, &c.Scope, &c.HasSecret, &c.UpdatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		if src, ok := envdisc.Lookup(c.Kind); ok {
			c.Label = src.Label()
		}
		out = append(out, c)
	}
	rows.Close()
	runs, err := s.Runs(ctx, "", 500)
	if err != nil {
		return nil, err
	}
	scheds, err := s.Schedules(ctx)
	if err != nil {
		return nil, err
	}
	for i := range out {
		for j := range runs {
			if runs[j].Connection == out[i].Name {
				out[i].LastRun = &runs[j]
				break
			}
		}
		for j := range scheds {
			if scheds[j].Connection == out[i].Name {
				out[i].Schedule = &scheds[j]
			}
		}
	}
	return out, nil
}

// ConnectionInput registers a connection. Secret goes to the broker only.
type ConnectionInput struct {
	Name     string         `json:"name"`
	Kind     string         `json:"kind"`
	Endpoint string         `json:"endpoint"`
	Scope    envdisc.Scope  `json:"scope"`
	Config   map[string]any `json:"config"`
	Secret   string         `json:"secret"`
}

var allowedConfig = map[string]bool{"clusterName": true, "insecureSkipTLSVerify": true, "caCert": true, "username": true, "cloneBase": true, "apiBase": true}

// PutConnection forwards a connection to the broker (which stores the credential
// encrypted and never returns it). An empty secret keeps the stored one.
func (s *Service) PutConnection(ctx context.Context, v Viewer, in ConnectionInput) error {
	if err := requireAdmin(v); err != nil {
		return err
	}
	b, err := s.broker()
	if err != nil {
		return err
	}
	src, ok := envdisc.Lookup(in.Kind)
	if !ok {
		return httpx.Errf(http.StatusBadRequest, "bad_kind", "不支持的连接类型")
	}
	if err := src.ValidateScope(in.Scope); err != nil {
		return httpx.Errf(http.StatusBadRequest, "bad_scope", "%v", err)
	}
	cfg := map[string]any{}
	for k, val := range in.Config {
		if !allowedConfig[k] {
			return httpx.Errf(http.StatusBadRequest, "bad_config", "不支持的配置项 %s", k)
		}
		cfg[k] = val
	}
	// Keep fields the console does not edit (e.g. tokenRequest set by the CLI).
	var old map[string]any
	if s.Pool.QueryRow(ctx, `SELECT config FROM connections WHERE name=$1`, in.Name).Scan(&old) == nil {
		for k, val := range old {
			if _, set := cfg[k]; !set && !allowedConfig[k] && k != "scope" {
				cfg[k] = val
			}
		}
	}
	cfg["scope"] = in.Scope
	return b.Do(ctx, "POST", "/v1/admin/connections", map[string]any{"actor": "user:" + v.Name, "name": in.Name, "kind": in.Kind,
		"endpoint": strings.TrimSpace(in.Endpoint), "config": cfg, "secret": in.Secret, "keepSecret": true}, nil)
}

// Check asks the broker for a connectivity and read-only check.
func (s *Service) Check(ctx context.Context, v Viewer, name string) (map[string]any, error) {
	if err := requireAdmin(v); err != nil {
		return nil, err
	}
	b, err := s.broker()
	if err != nil {
		return nil, err
	}
	var out map[string]any
	err = b.Do(ctx, "POST", "/v1/admin/connections/check", map[string]any{"actor": "user:" + v.Name, "name": name}, &out)
	return out, err
}

// ---------- runs ----------

// Run is a discovery run.
type Run struct {
	ID          string          `json:"id"`
	TriggeredBy string          `json:"triggeredBy"`
	Trigger     string          `json:"trigger"`
	Connection  string          `json:"connection"`
	Scope       json.RawMessage `json:"scope"`
	Status      string          `json:"status"`
	StartedAt   time.Time       `json:"startedAt"`
	FinishedAt  *time.Time      `json:"finishedAt"`
	Stats       json.RawMessage `json:"stats"`
	Errors      json.RawMessage `json:"errors"`
}

// Runs lists recent discovery runs.
func (s *Service) Runs(ctx context.Context, conn string, limit int) ([]Run, error) {
	rows, err := s.Pool.Query(ctx, `SELECT id::text, triggered_by, trigger, connection, scope, status, started_at, finished_at, stats, errors
		FROM discovery_runs WHERE ($1='' OR connection=$1) ORDER BY started_at DESC LIMIT $2`, conn, limit)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Run])
	if out == nil {
		out = []Run{}
	}
	return out, err
}

// ---------- scheduled re-scans (same coalescing loop as core/schedules) ----------

// Schedule is a periodic re-scan of one connection.
type Schedule struct {
	Connection string    `json:"connection"`
	Minutes    int       `json:"minutes"`
	Enabled    bool      `json:"enabled"`
	NextAt     time.Time `json:"nextAt"`
	CreatedBy  string    `json:"createdBy"`
	LastReason string    `json:"lastReason"`
}

// Schedules lists re-scan schedules.
func (s *Service) Schedules(ctx context.Context) ([]Schedule, error) {
	rows, err := s.Pool.Query(ctx, `SELECT connection, minutes, enabled, next_at, created_by, last_reason FROM discovery_schedules ORDER BY connection`)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Schedule])
	if out == nil {
		out = []Schedule{}
	}
	return out, err
}

// SetSchedule sets (minutes ≥ 60) or removes (minutes = 0) a connection's re-scan.
func (s *Service) SetSchedule(ctx context.Context, v Viewer, conn string, minutes int) error {
	if err := requireAdmin(v); err != nil {
		return err
	}
	if minutes != 0 && (minutes < 60 || minutes > 10080) {
		return httpx.Errf(http.StatusBadRequest, "bad_schedule", "重扫间隔需为 60–10080 分钟")
	}
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var err error
		if minutes == 0 {
			_, err = tx.Exec(ctx, `DELETE FROM discovery_schedules WHERE connection=$1`, conn)
		} else {
			_, err = tx.Exec(ctx, `INSERT INTO discovery_schedules(connection, minutes, next_at, created_by) VALUES ($1,$2,now()+make_interval(mins=>$2),$3)
				ON CONFLICT (connection) DO UPDATE SET minutes=$2, enabled=true, next_at=now()+make_interval(mins=>$2), created_by=$3, last_reason=''`, conn, minutes, v.Name)
		}
		if err != nil {
			if strings.Contains(err.Error(), "foreign key") {
				return httpx.Errf(http.StatusNotFound, "connection_not_found", "连接不存在")
			}
			return err
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "user:" + v.Name, Action: "envmap.schedule.set", Target: "connection:" + conn, Detail: map[string]any{"minutes": minutes}})
	})
}

// Tick runs due re-scans. Missed slots coalesce into one run.
func (s *Service) Tick(ctx context.Context) error {
	for range 8 {
		var conn, by string
		err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
			err := tx.QueryRow(ctx, `SELECT connection, created_by FROM discovery_schedules WHERE enabled AND next_at<=now() ORDER BY next_at LIMIT 1 FOR UPDATE SKIP LOCKED`).Scan(&conn, &by)
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `UPDATE discovery_schedules SET next_at=clock_timestamp()+make_interval(mins=>minutes) WHERE connection=$1`, conn)
			return err
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		runID, _, scanErr := s.Scan(ctx, "system:scheduler", conn, "schedule")
		reason := ""
		if scanErr != nil {
			reason = truncate(scanErr.Error(), 300)
		}
		if _, err := s.Pool.Exec(ctx, `UPDATE discovery_schedules SET last_run=nullif($2,'')::uuid, last_reason=$3 WHERE connection=$1`, conn, runID, reason); err != nil {
			return err
		}
	}
	return nil
}

// Run loops Tick until ctx ends.
func (s *Service) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := s.Tick(ctx); err != nil && ctx.Err() == nil {
			slog.Error("环境重扫调度失败", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

var connNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9\-]{0,62}$`)

// ValidConnName reports whether name is a valid connection name.
func ValidConnName(name string) bool { return connNameRe.MatchString(name) }

// RelatedTasks lists recent tasks whose execution grant covers the resource's target.
func (s *Service) RelatedTasks(ctx context.Context, r *Resource, visibleBot func(botID, requester string) bool) ([]map[string]any, error) {
	if r.Target == nil {
		return []map[string]any{}, nil
	}
	ns, repo := first(r.Target.Scope.Namespaces), first(r.Target.Scope.Repos)
	if ns == "" && repo == "" {
		return []map[string]any{}, nil
	}
	rows, err := s.Pool.Query(ctx, `SELECT t.id::text, t.title, t.status, t.created_at, t.bot_id::text, t.requested_by::text FROM tasks t JOIN execution_grants g ON g.id=t.grant_id
		WHERE ($1<>'' AND g.target_scope->'namespaces' ? $1) OR ($2<>'' AND g.target_scope->'repos' ? $2) ORDER BY t.created_at DESC LIMIT 50`, ns, repo)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, title, status, bot, req string
		var at time.Time
		if err := rows.Scan(&id, &title, &status, &at, &bot, &req); err != nil {
			return nil, err
		}
		if visibleBot(bot, req) && len(out) < 10 {
			out = append(out, map[string]any{"id": id, "title": title, "status": status, "createdAt": at})
		}
	}
	return out, rows.Err()
}

func first(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[0]
}
