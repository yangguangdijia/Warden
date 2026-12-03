package bots

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/yangguangdijia/warden/internal/audit"
)

// Called in the same transaction as creation or a change of executable version.
// Never reuse previous observations, even when rolling back to a known version.
func startShadow(ctx context.Context, tx pgx.Tx, bot string, version int, actor string) error {
	if _, err := tx.Exec(ctx, `UPDATE shadow_periods SET superseded_at=now() WHERE bot_id=$1 AND superseded_at IS NULL`, bot); err != nil {
		return err
	}
	var period string
	if err := tx.QueryRow(ctx, `INSERT INTO shadow_periods(bot_id,version) VALUES ($1,$2) RETURNING id`, bot, version).Scan(&period); err != nil {
		return err
	}
	return audit.Append(ctx, tx, audit.Entry{Actor: actor, Action: "shadow.start", Target: "bot:" + bot, Detail: map[string]any{"period": period, "version": version, "hours": 168}})
}
