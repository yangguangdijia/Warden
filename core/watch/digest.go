// core/watch/digest.go
package watch

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/inbox"
)

type Digest struct {
	Hours      int              `json:"hours"`
	Counts     []map[string]any `json:"counts"`
	Attention  []Signal         `json:"attention"`
	Tasks      []map[string]any `json:"tasks"`
	Approvals  []map[string]any `json:"approvals"`
	NeedsHuman []map[string]any `json:"needsHuman"`
	Unread     int              `json:"unread"`
}

// Digest summarises the last hours for the watchers the user can see (spec 10.4).
func (s *Service) Digest(ctx context.Context, u *bots.User, hours int) (*Digest, error) {
	if hours <= 0 || hours > 168 {
		hours = 24
	}
	d := &Digest{Hours: hours}
	var err error
	d.Counts, err = s.maps(ctx, `SELECT sg.status, count(*) AS n FROM signals sg JOIN watches w ON w.id=sg.watch_id JOIN bots b ON b.id=w.bot_id
		WHERE sg.received_at > now()-make_interval(hours => $3) AND `+visibleRule+`
		GROUP BY sg.status ORDER BY sg.status`, append(ruleVis(u), hours)...)
	if err != nil {
		return nil, err
	}
	if d.Attention, err = s.signals(ctx, `SELECT sg.id::text, sg.external_id, sg.fingerprint, sg.severity, sg.title, sg.status, sg.reason,
		coalesce(sg.task_id::text,''), sg.occurrences, sg.received_at, sg.last_seen_at
		FROM signals sg JOIN watches w ON w.id=sg.watch_id JOIN bots b ON b.id=w.bot_id
		WHERE sg.received_at > now()-make_interval(hours => $3) AND sg.status IN ('rate_limited','notified','digested')
		AND `+visibleRule+` ORDER BY sg.received_at DESC LIMIT 50`, append(ruleVis(u), hours)...); err != nil {
		return nil, err
	}
	if d.Tasks, err = s.maps(ctx, `SELECT t.id::text AS id, t.title, t.status, t.result->>'conclusion' AS conclusion, t.error, t.created_at, t.finished_at, b.name AS bot
		FROM tasks t JOIN bots b ON b.id=t.bot_id WHERE t.source='watch' AND t.created_at > now()-make_interval(hours => $4)
		AND (t.requested_by=$1::uuid OR $3 OR `+visibleBot+`) ORDER BY t.created_at DESC LIMIT 50`, append(vis(u), hours)...); err != nil {
		return nil, err
	}
	if d.Approvals, err = s.maps(ctx, `SELECT a.id::text AS id, a.title, a.kind, a.required, a.created_at FROM approvals a LEFT JOIN bots b ON b.id=a.bot_id
		WHERE a.status='pending' AND ($1 OR b.owner_id=$2::uuid OR a.requested_by=$3) ORDER BY a.created_at DESC LIMIT 20`,
		u.Has("admin") || u.Has("security"), u.ID, u.Username); err != nil {
		return nil, err
	}
	if d.NeedsHuman, err = s.maps(ctx, `SELECT t.id::text AS id, t.title, t.error, t.created_at, b.name AS bot FROM tasks t JOIN bots b ON b.id=t.bot_id
		WHERE t.status='needs_human' AND (t.requested_by=$1::uuid OR $3 OR `+visibleBot+`) ORDER BY t.created_at DESC LIMIT 20`, vis(u)...); err != nil {
		return nil, err
	}
	d.Unread, err = inbox.Unread(ctx, s.Pool, u.ID)
	return d, err
}

// signals runs a signal query and scans it.
func (s *Service) signals(ctx context.Context, sql string, args ...any) ([]Signal, error) {
	rows, err := s.Pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Signal{}
	for rows.Next() {
		var g Signal
		if err := rows.Scan(&g.ID, &g.ExternalID, &g.Fingerprint, &g.Severity, &g.Title, &g.Status, &g.Reason, &g.TaskID, &g.Occurrences, &g.ReceivedAt, &g.LastSeenAt); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// maps runs a query and returns JSON-friendly rows (uuid columns are cast in SQL).
func (s *Service) maps(ctx context.Context, sql string, args ...any) ([]map[string]any, error) {
	rows, err := s.Pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, pgx.RowToMap)
	if out == nil {
		out = []map[string]any{}
	}
	return out, err
}
