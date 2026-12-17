// Package schedules turns due rules into requirements (plan drafts) for normal review. Missed slots coalesce.
package schedules

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"fmt"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"strconv"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/inbox"
	"github.com/yangguangdijia/warden/core/plans"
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
	// Preset fixes tools and targets in advance; requirements from a preset rule go straight to review.
	Preset *plans.Preset `json:"preset,omitempty"`
}
type Rule struct {
	ID          string        `json:"id"`
	LastPlan    string        `json:"lastPlan"`
	Bot         string        `json:"bot"`
	Instruction string        `json:"instruction"`
	Minutes     int           `json:"minutes"`
	Enabled     bool          `json:"enabled"`
	Next        time.Time     `json:"nextAt"`
	LastTask    string        `json:"lastTask"`
	Reason      string        `json:"reason"`
	Preset      *plans.Preset `json:"preset"`
}

const usable = `NOT u.disabled AND b.status='running' AND (u.id=b.owner_id OR (b.team<>'' AND EXISTS (SELECT 1 FROM user_teams ut WHERE ut.user_id=u.id AND ut.team=b.team)) OR u.roles && ARRAY['admin','security'])`

func (s Service) Create(ctx context.Context, uid string, in Input) (string, error) {
	in.Instruction = strings.TrimSpace(in.Instruction)
	if in.Minutes < 5 || in.Minutes > 10080 || len([]rune(in.Instruction)) > tasks.MaxInput || in.Instruction == "" {
		return "", httpx.Errf(400, "bad_schedule", "周期需为 5–10080 分钟，任务内容需为 1–4000 字")
	}
	preset, err := plans.NormalizePreset(in.Preset)
	if err != nil {
		return "", err
	}
	var id string
	err = pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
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
		err := tx.QueryRow(ctx, `INSERT INTO schedules(owner_id,bot_id,instruction,minutes,next_at,preset) SELECT u.id,b.id,$3,$4,now()+make_interval(mins=>$4),$5 FROM users u,bots b WHERE u.id=$1 AND b.name=$2 AND `+usable+` RETURNING id`, uid, in.Bot, in.Instruction, in.Minutes, preset).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.Errf(404, "not_found", "没有可用的目标 Bot")
		}
		if err != nil {
			return err
		}
		var botID string
		if err := tx.QueryRow(ctx, `SELECT bot_id::text FROM schedules WHERE id=$1`, id).Scan(&botID); err != nil {
			return err
		}
		if err := plans.CheckPresetForBot(ctx, tx, botID, preset); err != nil {
			return err
		}
		detail := map[string]any{"minutes": in.Minutes, "bot": in.Bot}
		if preset != nil {
			detail["presetSteps"], detail["presetScope"] = preset.Steps, preset.TargetScope
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "user:" + owner, Action: "schedule.create", Target: "schedule:" + id, Detail: detail})
	})
	return id, err
}
func (s Service) List(ctx context.Context, uid string) ([]Rule, error) {
	rows, err := s.Pool.Query(ctx, `SELECT s.id,coalesce(s.last_plan::text,''),b.name,s.instruction,s.minutes,s.enabled,s.next_at,coalesce(s.last_task::text,''),s.last_reason,s.preset FROM schedules s JOIN bots b ON b.id=s.bot_id WHERE s.owner_id=$1 ORDER BY s.created_at DESC`, uid)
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
			var next time.Time
			var preset *plans.Preset
			err := tx.QueryRow(ctx, `SELECT s.id,s.owner_id,s.bot_id,s.instruction,u.username,(`+usable+`),s.next_at,s.preset FROM schedules s JOIN users u ON u.id=s.owner_id JOIN bots b ON b.id=s.bot_id WHERE s.enabled AND s.next_at<=now() ORDER BY s.next_at,s.id LIMIT 1 FOR UPDATE OF s SKIP LOCKED`).Scan(&id, &uid, &bot, &in, &user, &allowed, &next, &preset)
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
			// C4: a due schedule never enqueues a task. It generates a requirement on behalf of
			// the rule creator, which then goes through normal plan review and grant issuance.
			// With a preset it enters review directly; without one it waits for the creator.
			plan, rejected, perr := generateRequest(ctx, tx, id, uid, user, bot, in, next, preset)
			if perr != nil {
				reason := "生成需求失败：" + errMessage(perr)
				if _, err = tx.Exec(ctx, `UPDATE schedules SET last_reason=$2,next_at=clock_timestamp()+make_interval(mins=>minutes) WHERE id=$1`, id, tasks.Clip(reason, 200)); err != nil {
					return err
				}
				return audit.Append(ctx, tx, audit.Entry{Actor: "system:scheduler", OnBehalfOf: user, Action: "schedule.request.failed", Target: "schedule:" + id, Detail: map[string]any{"reason": reason}})
			}
			reason := requestedReason(plan.Status)
			detail := map[string]any{"planId": plan.PlanID, "revision": plan.Revision, "status": plan.Status}
			if rejected != "" {
				reason, detail["presetRejected"] = rejected, rejected
			}
			if _, err = tx.Exec(ctx, `UPDATE schedules SET last_plan=$2,last_reason=$3,next_at=clock_timestamp()+make_interval(mins=>minutes) WHERE id=$1`, id, plan.PlanID, tasks.Clip(reason, 200)); err != nil {
				return err
			}
			return audit.Append(ctx, tx, audit.Entry{Actor: "system:scheduler", OnBehalfOf: user, Action: "schedule.request.create", Target: "schedule:" + id,
				Detail: detail})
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

// requestedReason is the rule's last outcome as the creator sees it.
func requestedReason(status string) string {
	if status == "needs_clarification" {
		return "已生成需求，等待补全目标与工具后评审"
	}
	return "已按预设生成需求，等待评审"
}

// generateRequest submits the schedule's instruction as a requirement inside a savepoint, so a
// rejected submission (Bot no longer visible, reviewer missing...) never aborts the tick.
// The preset is checked again against the Bot's current Charter; one that no longer fits is dropped
// (the requirement waits for the creator) and the returned reason says why.
func generateRequest(ctx context.Context, tx pgx.Tx, id, uid, user, bot, instruction string, slot time.Time, preset *plans.Preset) (*plans.Plan, string, error) {
	sp, err := tx.Begin(ctx)
	if err != nil {
		return nil, "", err
	}
	defer sp.Rollback(ctx)
	preset, rejected, err := plans.RecheckPreset(ctx, sp, bot, preset)
	if err != nil {
		return nil, "", err
	}
	actor := &bots.User{ID: uid, Username: user}
	submission := plans.Submission{
		Details:        plans.Details{Input: instruction},
		Bot:            bot,
		IdempotencyKey: "schedule:" + id + ":" + strconv.FormatInt(slot.UnixMicro(), 10),
		Source:         &plans.Source{Kind: "schedule", Ref: id, Label: "周期任务"},
	}
	preset.Apply(&submission)
	plan, err := plans.SubmitTx(ctx, sp, actor, submission)
	if err != nil {
		return nil, "", err
	}
	link := fmt.Sprintf("/api/v3/plans/%s?revision=%d", plan.PlanID, plan.Revision)
	title, body := "周期任务已生成需求，请补全后提交评审", instruction
	if rejected != "" {
		title, body = "周期任务的预设已失效，需求退回待补充", rejected+"。"+instruction
	} else if plan.Status != "needs_clarification" {
		title = "周期任务已按预设生成需求，等待评审"
	}
	if err := inbox.Add(ctx, sp, uid, "plan", title, tasks.Clip(body, 120), link); err != nil {
		return nil, "", err
	}
	return plan, rejected, sp.Commit(ctx)
}

func errMessage(err error) string {
	var he *httpx.Error
	if errors.As(err, &he) {
		return he.Message
	}
	return "内部错误"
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
