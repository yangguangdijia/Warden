package gateway

import (
	"context"
	"github.com/jackc/pgx/v5"
	"github.com/yangguangdijia/warden/internal/audit"
)

// recordVerification runs only after a real change reached Verify. A successful
// verification breaks the streak; a failed verification counts even if compensated.
func (g *Gateway) recordVerification(ctx context.Context, t *taskCtx, call string, passed bool) error {
	return pgx.BeginFunc(ctx, g.pool, func(tx pgx.Tx) error {
		var version, level int
		if err := tx.QueryRow(ctx, `SELECT current_version,trust_level FROM bots WHERE id=$1 FOR UPDATE`, t.BotID).Scan(&version, &level); err != nil {
			return err
		}
		if version != t.BotVersion {
			return nil
		}
		var failures int
		var last string
		err := tx.QueryRow(ctx, `SELECT failures,last_call FROM verification_streaks WHERE bot_id=$1 AND version=$2`, t.BotID, version).Scan(&failures, &last)
		if err != nil && err != pgx.ErrNoRows {
			return err
		}
		if last == call {
			return nil
		}
		prior := last
		if passed {
			failures = 0
		} else {
			failures++
		}
		demote := failures == 2 && level >= 2
		if failures == 2 {
			failures = 0
		}
		if _, err := tx.Exec(ctx, `INSERT INTO verification_streaks(bot_id,version,failures,last_call) VALUES ($1,$2,$3,$4) ON CONFLICT(bot_id,version) DO UPDATE SET failures=excluded.failures,last_call=excluded.last_call`, t.BotID, version, failures, call); err != nil {
			return err
		}
		if !demote {
			return nil
		}
		const reason = "同版本连续两次变更验证失败，降为仅建议（L1）"
		if _, err := tx.Exec(ctx, `UPDATE bots SET trust_level=1,updated_at=now() WHERE id=$1`, t.BotID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO trust_changes(bot_id,from_level,to_level,reason,actor) VALUES ($1,$2,1,$3,'system:gateway')`, t.BotID, level, reason); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "system:gateway", Action: "bot.trust", Target: "bot:" + t.BotID, Detail: map[string]any{"version": version, "from": level, "to": 1, "reason": reason, "toolCalls": []string{prior, call}}})
	})
}
