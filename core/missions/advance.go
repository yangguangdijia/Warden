// core/missions/advance.go
package missions

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/inbox"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
)

var unsuccessful = []string{"failed", "needs_human", "stopped", "cancelled"}

// Run advances missions until ctx ends; one failing mission never stops the loop.
func (s *Service) Run(ctx context.Context, every time.Duration) {
	for {
		if err := s.Advance(ctx); err != nil && ctx.Err() == nil {
			slog.Error("推进任务网络失败", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// Advance processes every running mission once.
func (s *Service) Advance(ctx context.Context) error {
	rows, err := s.Pool.Query(ctx, `SELECT id::text FROM missions WHERE status='running' ORDER BY created_at,id`)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error { return advanceOne(ctx, tx, id) }); err != nil && ctx.Err() == nil {
			slog.Error("推进任务网络失败", "mission", id, "err", err)
		}
	}
	return nil
}

type member struct {
	ID, Status, Control, Bot string
	DependsOn                []string
	Result, Notes            []byte
	Context                  []tasks.Ref
}

func lockMembers(ctx context.Context, tx pgx.Tx, mission string) ([]member, error) {
	rows, err := tx.Query(ctx, `SELECT t.id::text, t.status, t.control, b.name, t.depends_on::text[], coalesce(t.result,'null'::jsonb), t.notes, t.context
		FROM tasks t JOIN bots b ON b.id=t.bot_id WHERE t.mission_id=$1 ORDER BY t.created_at, t.id FOR UPDATE OF t`, mission)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []member
	for rows.Next() {
		var m member
		if err := rows.Scan(&m.ID, &m.Status, &m.Control, &m.Bot, &m.DependsOn, &m.Result, &m.Notes, &m.Context); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func setFinal(ctx context.Context, tx pgx.Tx, id, status, msg string) error {
	if _, err := tx.Exec(ctx, `UPDATE tasks SET status=$2, error=$3, lease_owner='', lease_until=NULL, updated_at=now(), finished_at=now() WHERE id=$1`, id, status, msg); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO task_events(task_id, kind, data) VALUES ($1,'status',$2)`, id, map[string]any{"status": status, "error": msg}); err != nil {
		return err
	}
	_, err := tasks.Delivery(ctx, tx, id, status)
	return err
}

func conclusion(result []byte) string {
	var r struct {
		Conclusion string `json:"conclusion"`
	}
	_ = json.Unmarshal(result, &r)
	return r.Conclusion
}

// upstreamRef passes an upstream conclusion as untrusted reference material (B9). The text
// is redacted and clipped by tasks.Insert's rules; here it is clipped and redacted again
// because the row is updated directly.
func upstreamRef(m member) tasks.Ref {
	var notes struct {
		Vars map[string]any `json:"vars"`
	}
	_ = json.Unmarshal(m.Notes, &notes)
	raw := map[string]any{}
	for k, v := range notes.Vars {
		switch k {
		case "unhealthy_deployment":
			raw["deployment"] = v
		case "unhealthy_pod":
			raw["pod"] = v
		default:
			raw[k] = v
		}
	}
	return tasks.CleanRef(tasks.Ref{Kind: "upstream", Source: "task:" + m.ID, Bot: m.Bot, Text: conclusion(m.Result), Params: tasks.SanitizeParams(raw)})
}

func advanceOne(ctx context.Context, tx pgx.Tx, id string) error {
	var status, title, requester string
	if err := tx.QueryRow(ctx, `SELECT status, title, requested_by::text FROM missions WHERE id=$1 FOR UPDATE`, id).Scan(&status, &title, &requester); err != nil {
		return err
	}
	if status != "running" {
		return nil
	}
	// Lock order shared with Stop: mission → approvals → tasks → audit. Approval decisions
	// lock approval → audit → task, so approvals are always locked before task rows.
	if _, err := tx.Exec(ctx, `UPDATE approvals SET status='cancelled', decided_at=now() WHERE status='pending'
		AND task_id IN (SELECT id FROM tasks WHERE mission_id=$1 AND control='stop')`, id); err != nil {
		return err
	}
	list, err := lockMembers(ctx, tx, id)
	if err != nil {
		return err
	}
	byID := map[string]*member{}
	for i := range list {
		byID[list[i].ID] = &list[i]
	}
	// 依赖只指向更早创建的任务，按创建顺序一次遍历即可传播取消。
	for i := range list {
		m := &list[i]
		// Harness 不会再认领这些状态的任务；被要求终止时在这里结束，任务网络才能收尾。
		if m.Control == "stop" && (m.Status == "blocked" || m.Status == "waiting_approval" || m.Status == "paused") {
			if err := setFinal(ctx, tx, m.ID, "stopped", "人工终止"); err != nil {
				return err
			}
			m.Status = "stopped"
			continue
		}
		if m.Status != "blocked" {
			continue
		}
		ready, failed := true, false
		var refs []tasks.Ref
		for _, d := range m.DependsOn {
			dep := byID[d]
			switch {
			case dep == nil || slices.Contains(unsuccessful, dep.Status):
				failed = true
			case dep.Status != "completed":
				ready = false
			default:
				refs = append(refs, upstreamRef(*dep))
			}
		}
		switch {
		case failed:
			if err := setFinal(ctx, tx, m.ID, "cancelled", "上游任务未成功完成"); err != nil {
				return err
			}
			m.Status = "cancelled"
		case ready:
			if _, err := tx.Exec(ctx, `UPDATE tasks SET status='queued', context=$2, updated_at=now() WHERE id=$1 AND status='blocked'`,
				m.ID, append(slices.Clone(m.Context), refs...)); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO task_events(task_id, kind, data) VALUES ($1,'status',$2)`, m.ID, map[string]any{"status": "queued", "upstream": len(refs)}); err != nil {
				return err
			}
			m.Status = "queued"
		}
	}
	counts := map[string]int{}
	for _, m := range list {
		if slices.Contains(Active, m.Status) {
			return nil
		}
		counts[m.Status]++
	}
	final := "cancelled"
	switch {
	case len(list) > 0 && counts["completed"] == len(list):
		final = "completed"
	case counts["needs_human"] > 0:
		final = "needs_human"
	case counts["failed"] > 0:
		final = "failed"
	case counts["stopped"] > 0:
		final = "stopped"
	}
	summary := make([]SummaryItem, 0, len(list))
	for _, m := range list {
		summary = append(summary, SummaryItem{Task: m.ID, Bot: m.Bot, Status: m.Status, Conclusion: tasks.Clip(conclusion(m.Result), 500)})
	}
	if _, err := tx.Exec(ctx, `UPDATE missions SET status=$2, summary=$3, updated_at=now(), finished_at=now() WHERE id=$1`, id, final, summary); err != nil {
		return err
	}
	label := map[string]string{"completed": "已完成", "needs_human": "需要人工处理", "failed": "失败", "stopped": "已终止", "cancelled": "已取消"}[final]
	if err := inbox.Add(ctx, tx, requester, "mission", "任务网络"+label+"："+tasks.Clip(title, 40), "共 "+strconv.Itoa(len(list))+" 个任务", "#/missions/"+id); err != nil {
		return err
	}
	return audit.Append(ctx, tx, audit.Entry{Actor: "system:missions", Action: "mission.finish", Target: "mission:" + id,
		Detail: map[string]any{"status": final, "tasks": len(list)}})
}

// Stop: the requester or an admin may stop a running mission (spec 9.5). Blocked,
// queued, paused and waiting tasks stop at once; planning/running tasks get a stop request
// that the Harness honours between steps (the same handling as single-task stop). It
// returns the tasks stopped at once so the caller can release them in the gateway.
func (s *Service) Stop(ctx context.Context, u *bots.User, id string) ([]string, error) {
	var stopped []string
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var status, requester string
		if err := tx.QueryRow(ctx, `SELECT status, requested_by::text FROM missions WHERE id::text=$1 FOR UPDATE`, id).Scan(&status, &requester); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return httpx.Errf(http.StatusNotFound, "mission_not_found", "任务网络不存在")
			}
			return err
		}
		if requester != u.ID && !u.Has("admin") {
			return httpx.Errf(http.StatusForbidden, "forbidden", "只有发起人或管理员能终止任务网络")
		}
		if status != "running" {
			return httpx.Errf(http.StatusConflict, "mission_finished", "任务网络状态为 %s，不能终止", status)
		}
		// Approvals before task rows (see advanceOne): a concurrent approval decision either
		// commits first (the task is then running and gets a stop request) or finds the
		// approval cancelled.
		if _, err := tx.Exec(ctx, `UPDATE approvals SET status='cancelled', decided_at=now() WHERE status='pending'
			AND task_id IN (SELECT id FROM tasks WHERE mission_id=$1)`, id); err != nil {
			return err
		}
		list, err := lockMembers(ctx, tx, id)
		if err != nil {
			return err
		}
		for _, m := range list {
			switch m.Status {
			case "blocked", "queued", "paused", "waiting_approval":
				if err := setFinal(ctx, tx, m.ID, "stopped", "人工终止"); err != nil {
					return err
				}
				stopped = append(stopped, m.ID)
			case "planning", "running":
				if _, err := tx.Exec(ctx, `UPDATE tasks SET control='stop', updated_at=now() WHERE id=$1`, m.ID); err != nil {
					return err
				}
			}
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "user:" + u.Username, Action: "mission.stop", Target: "mission:" + id,
			Detail: map[string]any{"stopped": len(stopped)}})
	})
	if err != nil {
		return nil, err
	}
	// Finish the mission at once when nothing is left running; otherwise Advance does it.
	return stopped, pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error { return advanceOne(ctx, tx, id) })
}
