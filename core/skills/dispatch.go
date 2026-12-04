package skills

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/policy"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/internal/httpx"
)

type Dispatch struct {
	Version    int    `json:"version"`
	RequestKey string `json:"requestKey"`
	Params     Params `json:"params"`
}
type Receipt struct {
	TaskID   string `json:"taskId"`
	Existing bool   `json:"existing"`
}

var keyRE = regexp.MustCompile(`^[A-Za-z0-9_-]{8,80}$`)

// preflight improves error feedback only. The worker must still send each call
// through gateway policy against live state; an approval never grants a capability.
func preflight(ctx context.Context, tx pgx.Tx, b botState, u *bots.User, p Params, w Workflow) error {
	var yaml, stop string
	var owner, requester policy.Subject
	var trust int
	err := tx.QueryRow(ctx, `SELECT c.yaml,o.username,o.scopes,r.username,r.scopes,b.trust_level,coalesce((SELECT '已触发急停' FROM estops e WHERE e.active AND (e.scope='global' OR (e.scope='bot' AND e.target=b.id::text) OR (e.scope='team' AND b.team<>'' AND e.target=b.team)) LIMIT 1),'') FROM bots b JOIN bot_versions v ON v.bot_id=b.id AND v.version=b.current_version JOIN charters c ON c.id=v.charter_id JOIN users o ON o.id=b.owner_id JOIN users r ON r.id=$2 AND NOT r.disabled WHERE b.id=$1 AND NOT o.disabled`, b.ID, u.ID).Scan(&yaml, &owner.Name, &owner.Scopes, &requester.Name, &requester.Scopes, &trust, &stop)
	if errors.Is(err, pgx.ErrNoRows) {
		return forbidden()
	}
	if err != nil {
		return err
	}
	c, err := charter.Parse(yaml)
	if err != nil {
		return err
	}
	for _, t := range w.Tools {
		d := policy.Evaluate(policy.Input{Charter: c, BotStatus: b.Status, TrustLevel: trust, Tool: policy.Tool{Name: t, Risk: policy.RiskRead}, Target: policy.Target{Cluster: p.Cluster, Namespace: p.Namespace}, Owner: owner, Requester: requester, EStop: stop, Now: time.Now()})
		if d.Decision != policy.Allow {
			return httpx.Errf(403, "policy_denied", "%s", strings.Join(d.Reasons, "；"))
		}
	}
	return nil
}

func (s Service) Dispatch(ctx context.Context, u *bots.User, bot, id string, r Dispatch) (Receipt, error) {
	var out Receipt
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		b, err := loadBot(ctx, tx, u, bot, true)
		if err != nil {
			return err
		}
		if !keyRE.MatchString(r.RequestKey) || !r.Params.valid() {
			return httpx.Errf(400, "invalid_dispatch", "需提供有效的集群、命名空间和幂等键")
		}
		v, err := selection(ctx, tx, bot, id, r.Version)
		if err != nil {
			return err
		}
		var prior Params
		var ver int
		err = tx.QueryRow(ctx, `SELECT task_id,version,params FROM learned_skill_dispatches WHERE skill_id=$1 AND requested_by=$2 AND request_key=$3`, id, u.ID, r.RequestKey).Scan(&out.TaskID, &ver, &prior)
		if err == nil {
			if ver != r.Version || prior != r.Params {
				return conflict()
			}
			out.Existing = true
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if v.active != r.Version || v.status != "approved" || b.Status != "running" || v.botVersion != b.Version || !v.evaluated(bot) {
			return conflict()
		}
		calls, err := v.w.bind(r.Params)
		if err != nil {
			return err
		}
		if err = preflight(ctx, tx, b, u, r.Params, v.w); err != nil {
			return err
		}
		intent := "只读检查"
		cap := 1
		scope := charter.Scope{Clusters: []string{r.Params.Cluster}, Namespaces: []string{r.Params.Namespace}}
		out.TaskID, err = tasks.Insert(ctx, tx, tasks.Spec{BotID: b.ID, BotVersion: b.Version, RequestedBy: u.ID, Source: "skill", Input: intent + "：" + r.Params.Cluster + " / " + r.Params.Namespace, IntentInput: &intent, TrustCap: &cap, ScopeCap: &scope})
		if err != nil {
			return err
		}
		// A non-null plan skips planning. The harness's persisted queue/resume path
		// drains 'queued' transcript entries without invoking either step generator.
		// No evidence result, verifier verdict, prior approval or attempt is replayed.
		for i, call := range calls {
			criterion := map[string]string{"type": "tool_succeeded", "tool": call.Tool}
			queue := []map[string]any{{"kind": "queued", "tool": call.Tool, "args": call.Args}}
			if _, err = tx.Exec(ctx, `INSERT INTO task_steps(task_id,idx,title,objective,tools,criteria,status,transcript) VALUES ($1,$2,$3,'执行已批准的只读步骤并验证结果',$4,$5,'waiting',$6)`, out.TaskID, i, call.Tool, []string{call.Tool}, criterion, queue); err != nil {
				return err
			}
		}
		plan := map[string]any{"source": "skill", "skillId": id, "version": r.Version, "digest": v.digest, "steps": calls}
		if _, err = tx.Exec(ctx, `UPDATE tasks SET plan=$2 WHERE id=$1`, out.TaskID, plan); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO learned_skill_dispatches(task_id,skill_id,version,requested_by,request_key,params) VALUES ($1,$2,$3,$4,$5,$6)`, out.TaskID, id, r.Version, u.ID, r.RequestKey, r.Params); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO task_events(task_id,kind,data) VALUES ($1,'skill.plan',$2)`, out.TaskID, plan); err != nil {
			return err
		}
		return record(ctx, tx, u, id, "dispatch", map[string]any{"taskId": out.TaskID, "version": r.Version, "digest": v.digest, "params": r.Params})
	})
	return out, err
}
