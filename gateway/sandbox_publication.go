package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/yangguangdijia/warden/core/sandbox"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/ids"
)

type sandboxPublicationDB interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

func publishSandbox(ctx context.Context, db sandboxPublicationDB, provider sandbox.SandboxProvider, t *taskCtx) (sandbox.ClaimResult, error) {
	id := "sbx-" + ids.UUID()[:13]
	tag, err := db.Exec(ctx, `INSERT INTO sandboxes(id, task_id, bot_id, level, image, status, limits)
 SELECT $1,$2,$3,'S1',$4,'claiming',$5 FROM tasks WHERE id=$2 AND finished_at IS NULL`, id, t.ID, t.BotID, t.Image, sandbox.Limits{})
	if err != nil {
		return sandbox.ClaimResult{}, err
	}
	if tag.RowsAffected() != 1 {
		return sandbox.ClaimResult{}, errors.New("task is missing or terminal; sandbox claim refused")
	}
	return claimPublishedSandbox(ctx, db, provider, t, id, false)
}

func claimPublishedSandbox(ctx context.Context, db sandboxPublicationDB, provider sandbox.SandboxProvider, t *taskCtx, id string, retry bool) (sandbox.ClaimResult, error) {
	out, err := provider.Claim(ctx, sandbox.ClaimRequest{SandboxID: id, TaskID: t.ID, BotID: t.BotID, Image: t.Image})
	if err != nil || out.ID != id {
		if err == nil {
			err = fmt.Errorf("sandbox provider returned ID %q, expected %q", out.ID, id)
		}
		var rejection *httpx.Error
		if errors.As(err, &rejection) && rejection.Code == "sandbox_quarantined" {
			// The workspace volume failed identity verification and is held
			// for review; the task must not silently continue on a new one.
			if _, markErr := db.Exec(ctx, `UPDATE sandboxes SET status='failed', destroy_reason='quarantined', destroyed_at=now() WHERE id=$1 AND destroyed_at IS NULL`, id); markErr != nil {
				slog.Error("mark sandbox quarantined", "sandbox", id, "err", markErr)
			}
		}
		if !retry && errors.As(err, &rejection) && rejection.Status >= 400 && rejection.Status < 500 && (rejection.Code == "image_not_allowed" || rejection.Code == "bad_request" || rejection.Code == "unauthorized") {
			if _, markErr := db.Exec(ctx, `UPDATE sandboxes SET status='failed', destroy_reason='claim_rejected', destroyed_at=now() WHERE id=$1 AND status='claiming' AND destroyed_at IS NULL`, id); markErr != nil {
				slog.Error("mark sandbox claim rejected", "sandbox", id, "err", markErr)
			}
		}
		return sandbox.ClaimResult{}, fmt.Errorf("创建沙箱失败: %w", err)
	}
	tag, err := db.Exec(ctx, `UPDATE sandboxes SET status='running', limits=$2 WHERE id=$1 AND status='claiming' AND destroyed_at IS NULL AND EXISTS (SELECT 1 FROM tasks WHERE id=$3 AND finished_at IS NULL)`, id, out.Limits, t.ID)
	if err == nil && tag.RowsAffected() != 1 {
		err = errors.New("sandbox publication refused: claim or task is terminal")
	}
	if err != nil {
		if _, finishErr := provider.Finish(ctx, id); finishErr != nil {
			slog.Error("rollback sandbox claim", "sandbox", id, "err", finishErr)
		}
		return sandbox.ClaimResult{}, err
	}
	return out, nil
}
