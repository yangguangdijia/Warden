// Package inbox stores in-app notifications; IM connectors (P4) will deliver from here.
package inbox

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/internal/db"
)

// Note is one notification.
type Note struct {
	ID        string     `json:"id"`
	Kind      string     `json:"kind"`
	Title     string     `json:"title"`
	Body      string     `json:"body"`
	Link      string     `json:"link"`
	CreatedAt time.Time  `json:"createdAt"`
	ReadAt    *time.Time `json:"readAt,omitempty"`
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// Add stores a notification for userID.
func Add(ctx context.Context, q db.Querier, userID, kind, title, body, link string) error {
	// clock_timestamp() keeps insertion order even inside one transaction.
	_, err := q.Exec(ctx, `INSERT INTO notifications(user_id, kind, title, body, link, created_at) VALUES ($1,$2,$3,$4,$5, clock_timestamp())`,
		userID, kind, clip(title, 200), clip(body, 2000), link)
	return err
}

// List returns the newest notifications of userID.
func List(ctx context.Context, q db.Querier, userID string, unreadOnly bool, limit int) ([]Note, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := q.Query(ctx, `SELECT id::text, kind, title, body, link, created_at, read_at FROM notifications
		WHERE user_id=$1 AND (NOT $2 OR read_at IS NULL) ORDER BY created_at DESC, id DESC LIMIT $3`, userID, unreadOnly, limit)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Note, error) {
		var n Note
		err := r.Scan(&n.ID, &n.Kind, &n.Title, &n.Body, &n.Link, &n.CreatedAt, &n.ReadAt)
		return n, err
	})
	if out == nil {
		out = []Note{}
	}
	return out, err
}

// MarkRead marks the given (or all) unread notifications of userID as read.
func MarkRead(ctx context.Context, q db.Querier, userID string, ids []string, all bool) (int64, error) {
	if ids == nil {
		ids = []string{}
	}
	tag, err := q.Exec(ctx, `UPDATE notifications SET read_at=now() WHERE user_id=$1 AND read_at IS NULL
		AND ($2 OR id::text = ANY($3::text[]))`, userID, all, ids)
	return tag.RowsAffected(), err
}

// Unread counts unread notifications of userID.
func Unread(ctx context.Context, q db.Querier, userID string) (int, error) {
	var n int
	err := q.QueryRow(ctx, `SELECT count(*) FROM notifications WHERE user_id=$1 AND read_at IS NULL`, userID).Scan(&n)
	return n, err
}
