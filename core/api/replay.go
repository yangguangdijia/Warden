package api

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/jackc/pgx/v5"
	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/harness"
	"github.com/yangguangdijia/warden/core/roles"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
)

type replayResult struct {
	ID      string               `json:"id"`
	Version int                  `json:"version"`
	Score   float64              `json:"score"`
	Cases   []harness.ReplayCase `json:"cases"`
}

func (s *Server) replayEval(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	var req struct {
		Version int `json:"version"`
	}
	if err := httpx.Decode(r, 1024, &req); err != nil {
		return err
	}
	ctx := r.Context()
	b, err := s.bots.Get(ctx, r.PathValue("id"))
	if err != nil {
		return err
	}
	if err = s.canSeeBot(ctx, u, b.ID); err != nil {
		return err
	}
	if b.OwnerID != u.ID && !u.Has("admin") {
		return httpx.Errf(403, "forbidden", "只有负责人或管理员可以运行评测")
	}
	var run replayResult
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { return replayVersion(ctx, tx, b.ID, req.Version, u.Username, &run) })
	if err != nil {
		return err
	}
	httpx.JSON(w, 201, run)
	return nil
}
func replayVersion(ctx context.Context, tx pgx.Tx, bot string, version int, actor string, run *replayResult) error {
	var role, src, suite string
	var exercises []roles.EvalCase
	var raw json.RawMessage
	if err := tx.QueryRow(ctx, `SELECT b.role,b.current_version,c.yaml FROM bots b JOIN bot_versions v ON v.bot_id=b.id AND v.version=b.current_version JOIN charters c ON c.id=v.charter_id WHERE b.id=$1 FOR UPDATE OF b`, bot).Scan(&role, &run.Version, &src); err != nil {
		return err
	}
	if version != run.Version {
		return httpx.Errf(409, "version_changed", "版本已变化，请刷新后重新运行")
	}
	if err := tx.QueryRow(ctx, `SELECT id,cases FROM eval_suites WHERE role=$1 AND name='default' FOR SHARE`, role).Scan(&suite, &raw); err != nil {
		return err
	}
	if err := json.Unmarshal(raw, &exercises); err != nil {
		return err
	}
	if len(exercises) == 0 || len(exercises) > 128 {
		return httpx.Errf(409, "invalid_suite", "评测集需包含 1 至 128 道题目")
	}
	c, err := charter.Parse(src)
	if err != nil {
		return err
	}
	passed := 0
	for _, exercise := range exercises {
		result := harness.Replay(c, exercise)
		run.Cases = append(run.Cases, result)
		if result.Passed {
			passed++
		}
	}
	run.Score = float64(passed) / float64(len(exercises))
	// Keep diagnostic replay separate from operational evidence used to grant autonomy.
	if err = tx.QueryRow(ctx, `INSERT INTO eval_runs(suite_id,bot_id,version,score,results) VALUES($1,$2,$3,$4,$5) RETURNING id`, suite, bot, version, run.Score, map[string]any{"kind": "offline_replay", "charterDigest": c.Digest(), "cases": run.Cases, "suite": raw}).Scan(&run.ID); err != nil {
		return err
	}
	return audit.Append(ctx, tx, audit.Entry{Actor: "user:" + actor, Action: "eval.replay", Target: "bot:" + bot, Detail: map[string]any{"run": run.ID, "version": version, "passed": passed, "total": len(exercises)}})
}
