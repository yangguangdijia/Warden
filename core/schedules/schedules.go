// Package schedules creates proposal-only tasks on a fixed interval. Missed slots coalesce.
package schedules

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
)

type Service struct {
	Pool *pgxpool.Pool
	// Jobs run after every scheduler tick (review reminders/escalation, notification delivery). Each job
	// must be idempotent and safe on several instances.
	Jobs []func(context.Context) error
}
type Input struct {
	Bot         string `json:"bot"`
	Instruction string `json:"instruction"`
	Minutes     int    `json:"minutes"`
}
type Rule struct {
	ID          string    `json:"id"`
	Bot         string    `json:"bot"`
	Instruction string    `json:"instruction"`
	Minutes     int       `json:"minutes"`
	Enabled     bool      `json:"enabled"`
	Next        time.Time `json:"nextAt"`
	LastTask    string    `json:"lastTask"`
	Reason      string    `json:"reason"`
}

const usable = `NOT u.disabled AND b.status='running' AND (u.id=b.owner_id OR (u.team<>'' AND u.team=b.team) OR u.roles && ARRAY['admin','security'])`

func (s Service) Create(ctx context.Context, uid string, in Input) (string, error) {
	in.Instruction = strings.TrimSpace(in.Instruction)
	if in.Minutes < 5 || in.Minutes > 10080 || len([]rune(in.Instruction)) > tasks.MaxInput || in.Instruction == "" {
		return "", httpx.Errf(400, "bad_schedule", "周期需为 5–10080 分钟，任务内容需为 1–4000 字")
	}
	var id string
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var owner string
		if err := tx.QueryRow(ctx, `SELECT username FROM users WHERE id=$1 AND NOT disabled FOR UPDATE`, uid).Scan(&owner); err != nil {
			return err
		}
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM schedules WHERE owner_id=$1`, uid).Scan(&count); err != nil {
			return err
		}
		if count >= 100 {
			return httpx.Errf(409, "schedule_limit", "每人最多保存 100 个周期任务，请移除不再使用的规则")
		}
		err := tx.QueryRow(ctx, `INSERT INTO schedules(owner_id,bot_id,instruction,minutes,next_at) SELECT u.id,b.id,$3,$4,now()+make_interval(mins=>$4) FROM users u,bots b WHERE u.id=$1 AND b.name=$2 AND `+usable+` RETURNING id`, uid, in.Bot, in.Instruction, in.Minutes).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.Errf(404, "not_found", "没有可用的目标 Bot")
		}
		if err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "user:" + owner, Action: "schedule.create", Target: "schedule:" + id, Detail: map[string]any{"minutes": in.Minutes, "bot": in.Bot}})
	})
	return id, err
}
func (s Service) List(ctx context.Context, uid string) ([]Rule, error) {
	rows, err := s.Pool.Query(ctx, `SELECT s.id,b.name,s.instruction,s.minutes,s.enabled,s.next_at,coalesce(s.last_task::text,''),s.last_reason FROM schedules s JOIN bots b ON b.id=s.bot_id WHERE s.owner_id=$1 ORDER BY s.created_at DESC`, uid)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Rule])
	if out == nil {
		out = []Rule{}
	}
	return out, err
}
func (s Service) Control(ctx context.Context, uid, user, id, action string) error {
	queries := map[string]string{"pause": `UPDATE schedules SET enabled=false,last_reason='手动停用' WHERE owner_id=$1 AND id::text=$2`, "resume": `UPDATE schedules SET next_at=CASE WHEN enabled THEN next_at ELSE now()+make_interval(mins=>minutes) END,enabled=true,last_reason='' WHERE owner_id=$1 AND id::text=$2`, "delete": `DELETE FROM schedules WHERE owner_id=$1 AND id::text=$2`}
	sql, ok := queries[action]
	if !ok {
		return httpx.Errf(400, "bad_action", "未知周期任务操作")
	}
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, sql, uid, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return httpx.Errf(404, "not_found", "周期任务不存在")
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "user:" + user, Action: "schedule." + action, Target: "schedule:" + id})
	})
}
func (s Service) Tick(ctx context.Context) error {
	for range 32 {
		found := false
		err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
			var id, uid, bot, in, user string
			var allowed bool
			err := tx.QueryRow(ctx, `SELECT s.id,s.owner_id,s.bot_id,s.instruction,u.username,(`+usable+`) FROM schedules s JOIN users u ON u.id=s.owner_id JOIN bots b ON b.id=s.bot_id WHERE s.enabled AND s.next_at<=now() ORDER BY s.next_at,s.id LIMIT 1 FOR UPDATE OF s SKIP LOCKED`).Scan(&id, &uid, &bot, &in, &user, &allowed)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			found = true
			if !allowed {
				if _, err = tx.Exec(ctx, `UPDATE schedules SET enabled=false,last_reason='目标或负责人不再可用' WHERE id=$1`, id); err != nil {
					return err
				}
				return audit.Append(ctx, tx, audit.Entry{Actor: "system:scheduler", Action: "schedule.suspend", Target: "schedule:" + id})
			}
			// P0 bypass closure: scheduled runs cannot enqueue ungranted tasks directly.
			_ = bot
			_ = in
			const blockedReason = "直接派发已关闭：周期任务需经由计划审批与 ExecutionGrant 授权"
			if _, err = tx.Exec(ctx, `UPDATE schedules SET last_reason=$2,next_at=clock_timestamp()+make_interval(mins=>minutes) WHERE id=$1`, id, blockedReason); err != nil {
				return err
			}
			return audit.Append(ctx, tx, audit.Entry{Actor: "system:scheduler", OnBehalfOf: user, Action: "schedule.dispatch.blocked", Target: "schedule:" + id, Detail: map[string]any{"reason": blockedReason, "code": "direct_dispatch_blocked"}})
		})
		if err != nil {
			return err
		}
		if !found {
			return nil
		}
	}
	return nil
}

// CheckDirectDispatch returns the P0 bypass-closure error for direct schedule task dispatch.
func CheckDirectDispatch() error {
	return grants.DirectDispatchBlockedError("schedules.Tick")
}

func (s Service) Run(ctx context.Context) {
	timer := time.NewTicker(15 * time.Second)
	defer timer.Stop()
	for {
		if err := s.Tick(ctx); err != nil && ctx.Err() == nil {
			slog.Error("周期调度失败", "err", err)
		}
		for _, job := range s.Jobs {
			if err := job(ctx); err != nil && ctx.Err() == nil {
				slog.Error("周期作业失败", "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}
}
