// gateway/locks.go
package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/core/policy"
)

const lockPoll = 250 * time.Millisecond

// resourceKey names the resource a change mutates (B5).
func resourceKey(tool *Tool, a Args, target policy.Target) string {
	if tool.Resource != nil {
		if k := tool.Resource(a); k != "" {
			return k
		}
	}
	return fmt.Sprintf("%s:%s/%s/%s", tool.Name, target.Cluster, target.Namespace, target.Repo)
}

// acquire takes the resource lock for one tool call, waiting up to g.lockWait. ok is false
// when another task holds an unexpired lock; owner then names that task.
func (g *Gateway) acquire(ctx context.Context, resource, taskID, holder string) (release func(), owner string, ok bool, err error) {
	ttl := (g.verifyTimeout + 2*time.Minute).Seconds()
	deadline := time.Now().Add(g.lockWait)
	for {
		var got string
		err = g.pool.QueryRow(ctx, `INSERT INTO resource_locks(resource, task_id, holder, expires_at)
			VALUES ($1, $2, $3, now() + make_interval(secs => $4))
			ON CONFLICT (resource) DO UPDATE SET task_id=EXCLUDED.task_id, holder=EXCLUDED.holder, acquired_at=now(), expires_at=EXCLUDED.expires_at
			WHERE resource_locks.expires_at < now()
			RETURNING holder`, resource, taskID, holder, ttl).Scan(&got)
		if err == nil {
			return func() {
				rctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if _, err := g.pool.Exec(rctx, `DELETE FROM resource_locks WHERE resource=$1 AND holder=$2`, resource, holder); err != nil {
					slog.Warn("release resource lock", "resource", resource, "err", err)
				}
			}, "", true, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return nil, "", false, err
		}
		_ = g.pool.QueryRow(ctx, `SELECT task_id::text FROM resource_locks WHERE resource=$1`, resource).Scan(&owner)
		if time.Now().After(deadline) {
			return nil, owner, false, nil
		}
		select {
		case <-ctx.Done():
			return nil, owner, false, ctx.Err()
		case <-time.After(min(lockPoll, time.Until(deadline))):
		}
	}
}
