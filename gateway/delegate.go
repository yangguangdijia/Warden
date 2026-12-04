// gateway/delegate.go
package gateway

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/policy"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/internal/audit"
)

// MaxMissionTasks bounds a mission including delegated tasks (B6).
const MaxMissionTasks = 16

const safeParam = `{"type":"string","pattern":"^[A-Za-z0-9._:/-]{1,63}$"}`

func delegateTool() *Tool {
	return &Tool{
		Name: "bot.delegate", Risk: policy.RiskRead,
		Description: "把后续工作移交给 Charter 中登记的协作 Bot；被委派任务的权限不超过委派方，且不能再委派",
		Schema: `{"type":"object","additionalProperties":false,"required":["bot"],"properties":{
			"bot":{"type":"string","pattern":"^[a-z][a-z0-9-]{2,40}$"},
			"note":{"type":"string","maxLength":2000},
			"params":{"type":"object","additionalProperties":false,"properties":{
				"cluster":` + safeParam + `,"namespace":` + safeParam + `,"deployment":` + safeParam + `,"pod":` + safeParam + `,
				"repo":{"type":"string","pattern":"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$"},
				"ref":{"type":"string","pattern":"^[A-Za-z0-9._/-]{1,63}$"},
				"pr":{"type":"integer","minimum":1}}}}}`,
		Target: func(Args) policy.Target { return policy.Target{} },
		Run:    func(e *Env, a Args, _ *Plan) (any, error) { return e.g.delegate(e.Ctx, e.task, a) },
	}
}

// delegate creates a follow-up task for a registered collaborator (spec section 7.2).
// The child keeps the requester's trusted instruction; the note and params are untrusted
// references. Its trust and scope never exceed the delegating task's.
func (g *Gateway) delegate(ctx context.Context, t *taskCtx, a Args) (any, error) {
	to := a.S("bot")
	switch {
	case t.Depth >= 1:
		return nil, errors.New("被委派的任务不能再委派")
	case !t.Charter.CanDelegateTo(to):
		return nil, fmt.Errorf("协作对象 %s 不在 Charter 中", to)
	case to == t.BotName:
		return nil, errors.New("不能委派给自己")
	}
	var out map[string]any
	err := pgx.BeginFunc(ctx, g.pool, func(tx pgx.Tx) error {
		var botID, status string
		if err := tx.QueryRow(ctx, `SELECT id::text, status FROM bots WHERE name=$1`, to).Scan(&botID, &status); err != nil {
			return fmt.Errorf("协作 Bot %s 不存在", to)
		}
		if status != "running" {
			return fmt.Errorf("协作 Bot %s 当前状态为 %s，不能接收任务", to, status)
		}
		// 锁顺序与 core/missions 的推进一致：任务网络行 → 父任务行 → 审计。
		// 父任务已有网络时先锁网络行，两个父任务并发委派到同一网络时因此串行，
		// 任务总数不会超过 MaxMissionTasks。网络只会在委派时从空变为非空，且那一步
		// 必须持有父任务行锁，所以锁定父任务后重新读取即可发现并发变化。
		var mission string
		if err := tx.QueryRow(ctx, `SELECT coalesce(mission_id::text,'') FROM tasks WHERE id=$1`, t.ID).Scan(&mission); err != nil {
			return err
		}
		if mission != "" {
			var held string
			if err := tx.QueryRow(ctx, `SELECT status FROM missions WHERE id=$1 FOR UPDATE`, mission).Scan(&held); err != nil {
				return err
			}
			if held != "running" {
				return fmt.Errorf("任务网络状态为 %s，不能再委派", held)
			}
		}
		var lockedMission, parentStatus, control string
		if err := tx.QueryRow(ctx, `SELECT coalesce(mission_id::text,''),status,control FROM tasks WHERE id=$1 FOR UPDATE`, t.ID).Scan(&lockedMission, &parentStatus, &control); err != nil {
			return err
		}
		if lockedMission != mission {
			return errors.New("任务网络在委派期间发生变化，请重试")
		}
		if parentStatus != "running" || control == "stop" || control == "pause" {
			return errors.New("父任务不在运行，不能委派")
		}
		var children int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM tasks WHERE delegated_by=$1`, t.ID).Scan(&children); err != nil {
			return err
		}
		if limit := t.Charter.DelegateLimit(); children >= limit {
			return fmt.Errorf("已达到委派上限（每个任务最多 %d 个）", limit)
		}
		if mission == "" {
			if err := tx.QueryRow(ctx, `INSERT INTO missions(title, input, requested_by, source) VALUES ($1,$2,$3,'delegation') RETURNING id::text`,
				t.Title, t.Input, t.Requester.ID).Scan(&mission); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE tasks SET mission_id=$2 WHERE id=$1`, t.ID, mission); err != nil {
				return err
			}
		}
		var total int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM tasks WHERE mission_id=$1`, mission).Scan(&total); err != nil {
			return err
		}
		if total >= MaxMissionTasks {
			return fmt.Errorf("任务网络已达到 %d 个任务的上限", MaxMissionTasks)
		}
		trust := t.Trust
		if t.TrustCap != nil && *t.TrustCap < trust {
			trust = *t.TrustCap
		}
		scope := charter.Intersect(t.Charter.Spec.Scope, t.Owner.Scopes)
		scope = charter.Intersect(scope, t.Requester.Scopes)
		if t.ScopeCap != nil {
			scope = charter.Intersect(scope, *t.ScopeCap)
		}
		params, _ := a["params"].(map[string]any)
		refs := append(slices.Clone(t.Context), tasks.Ref{Kind: "delegation", Source: "task:" + t.ID, Bot: t.BotName,
			Text: a.S("note"), Params: tasks.SanitizeParams(params)})
		child, err := tasks.Insert(ctx, tx, tasks.Spec{BotID: botID, RequestedBy: t.Requester.ID, Source: "delegation", Input: t.Input,
			Title: tasks.Clip("协作："+t.Title, 80), MissionID: mission, DelegatedBy: t.ID, SignalID: t.SignalID, Depth: t.Depth + 1,
			TrustCap: &trust, ScopeCap: &scope, Context: refs, IntentInput: t.IntentInput, Actor: "bot:" + t.BotName, OnBehalfOf: t.Requester.Name})
		if err != nil {
			return err
		}
		out = map[string]any{"taskId": child, "bot": to, "missionId": mission, "trustCap": trust, "depth": t.Depth + 1}
		return audit.Append(ctx, tx, audit.Entry{Actor: "bot:" + t.BotName, OnBehalfOf: t.Requester.Name, Action: "task.delegate",
			Target: "task:" + t.ID, Detail: out})
	})
	return out, err
}
