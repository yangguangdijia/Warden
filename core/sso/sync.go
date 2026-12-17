package sso

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/core/users"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// Directory is the extension point for pulling leavers from an IdP or HR
// system (SCIM, Feishu/WeCom directory APIs, LDAP). No implementation ships
// yet: Warden cannot reach a real IdP in this build. An implementation returns
// the (issuer, subject) pairs that have left; Sync marks them departed.
type Directory interface {
	Departed(ctx context.Context) ([]DirectoryUser, error)
}

// DirectoryUser identifies an IdP account.
type DirectoryUser struct{ Issuer, Subject string }

// Candidate is an enabled account that Sync would disable.
type Candidate struct {
	ID          string     `json:"id"`
	Username    string     `json:"username"`
	DisplayName string     `json:"displayName"`
	AuthSource  string     `json:"authSource"`
	LastLoginAt *time.Time `json:"lastLoginAt,omitempty"`
	DepartedAt  *time.Time `json:"departedAt,omitempty"`
	Reason      string     `json:"reason"` // departed | inactive
}

// Candidates lists enabled accounts marked departed, plus SSO accounts not
// signed in for inactiveDays (0 = skip the inactivity rule). Break-glass
// accounts are never candidates.
func Candidates(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}, inactiveDays int) ([]Candidate, error) {
	cfg, err := LoadConfig(ctx, q)
	if err != nil {
		return nil, err
	}
	rows, err := q.Query(ctx, `SELECT id, username, display_name, auth_source, last_login_at, departed_at,
		CASE WHEN departed_at IS NOT NULL THEN 'departed' ELSE 'inactive' END
		FROM users WHERE NOT disabled AND NOT (lower(username)=ANY($1::text[]))
		AND (departed_at IS NOT NULL OR ($2 > 0 AND auth_source='sso' AND coalesce(last_login_at, created_at) < now() - make_interval(days => $2)))
		ORDER BY username`, cfg.BreakGlassUsers, inactiveDays)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Candidate{}
	for rows.Next() {
		var c Candidate
		if err := rows.Scan(&c.ID, &c.Username, &c.DisplayName, &c.AuthSource, &c.LastLoginAt, &c.DepartedAt, &c.Reason); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SyncResult reports one run.
type SyncResult struct {
	Disabled []Candidate      `json:"disabled"`
	Skipped  []map[string]any `json:"skipped"`
}

// Sync marks directory leavers departed (when dir is set) and disables every
// candidate through users.Service.SetDisabled, which revokes sessions, tokens
// and the execution grants they requested, and keeps the last admin.
func (s *Service) Sync(ctx context.Context, actorID, actor string, inactiveDays int, dir Directory) (*SyncResult, error) {
	if dir != nil {
		left, err := dir.Departed(ctx)
		if err != nil {
			return nil, err
		}
		for _, l := range left {
			if _, err := s.Pool.Exec(ctx, `UPDATE users SET departed_at=coalesce(departed_at, now()) FROM user_identities i
				WHERE i.user_id=users.id AND i.issuer=$1 AND i.subject=$2`, l.Issuer, l.Subject); err != nil {
				return nil, err
			}
		}
	}
	list, err := Candidates(ctx, s.Pool, inactiveDays)
	if err != nil {
		return nil, err
	}
	res := &SyncResult{Disabled: []Candidate{}, Skipped: []map[string]any{}}
	svc := users.Service{Pool: s.Pool}
	for _, c := range list {
		if err := svc.SetDisabled(ctx, actorID, actor, c.ID, true); err != nil {
			res.Skipped = append(res.Skipped, map[string]any{"username": c.Username, "reason": err.Error()})
			continue
		}
		res.Disabled = append(res.Disabled, c)
	}
	return res, audit.Append(ctx, s.Pool, audit.Entry{Actor: actor, Action: "sso.sync", Target: "sso:sync",
		Detail: map[string]any{"inactiveDays": inactiveDays, "disabled": len(res.Disabled), "skipped": res.Skipped}})
}

// SetDeparted marks or clears an account's departure. Marking also disables
// the account at once (revoking sessions, tokens and grants).
func (s *Service) SetDeparted(ctx context.Context, actorID, actor, userID string, departed bool) error {
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE users SET departed_at=CASE WHEN $2 THEN coalesce(departed_at, now()) ELSE NULL END, updated_at=now() WHERE id::text=$1`, userID, departed)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return httpx.Errf(http.StatusNotFound, "user_not_found", "用户不存在")
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: actor, Action: map[bool]string{true: "user.departed", false: "user.departed_clear"}[departed], Target: "user:" + userID})
	})
	if err != nil || !departed {
		return err
	}
	return users.Service{Pool: s.Pool}.SetDisabled(ctx, actorID, actor, userID, true)
}

// RunSyncLoop is the scheduled-job framework: every interval it disables
// candidates when the admin turned on automatic disabling. It returns when ctx ends.
func (s *Service) RunSyncLoop(ctx context.Context, interval time.Duration, dir Directory) {
	if interval <= 0 {
		return
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		cfg, err := LoadConfig(ctx, s.Pool)
		if err != nil || !cfg.AutoDisable {
			continue
		}
		if res, err := s.Sync(ctx, "", "system:sso-sync", cfg.InactiveDays, dir); err != nil {
			slog.Warn("sso sync failed", "err", err)
		} else if len(res.Disabled) > 0 {
			slog.Info("sso sync disabled accounts", "count", len(res.Disabled))
		}
	}
}
