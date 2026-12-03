// core/watch/process.go
package watch

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/core/inbox"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
)

type ruleCtx struct {
	watchID, ownerID, botID, botName, botStatus string
	action, template                            string
	match                                       Match
	maxLevel, dedup, maxPerHour                 int
}

type existing struct {
	id, status, reason, taskID string
}

// process handles one signal in its own transaction, serialised per rule by the watch row lock.
func unauthorized() error {
	return httpx.Errf(http.StatusUnauthorized, "unauthorized", "无效的接收地址或令牌")
}

func (s *Service) process(ctx context.Context, id, tokenHash, source string, p parsed) (*Outcome, error) {
	out := &Outcome{}
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		// Reload the rule under its lock: an update or rotation must take effect before dispatch.
		rc := ruleCtx{watchID: id}
		err := tx.QueryRow(ctx, `SELECT w.owner_id::text,b.id::text,b.name,b.status,w.action,w.template,w.match,w.max_level,w.dedup_seconds,w.max_per_hour FROM watches w JOIN bots b ON b.id=w.bot_id WHERE w.id=$1 AND w.enabled AND w.token_hash=$2 AND w.source=$3 FOR UPDATE OF w`, id, tokenHash, source).Scan(&rc.ownerID, &rc.botID, &rc.botName, &rc.botStatus, &rc.action, &rc.template, &rc.match, &rc.maxLevel, &rc.dedup, &rc.maxPerHour)
		if errors.Is(err, pgx.ErrNoRows) {
			return unauthorized()
		}
		if err != nil {
			return err
		}
		var prev existing
		var occurrences int
		err = tx.QueryRow(ctx, `INSERT INTO signals(watch_id, external_id, fingerprint, severity, title, labels, body, status)
			VALUES ($1,$2,$3,$4,$5,$6,$7,'received')
			ON CONFLICT (watch_id, external_id) DO UPDATE SET occurrences=signals.occurrences+1, last_seen_at=now()
			RETURNING id::text, status, reason, coalesce(task_id::text,''), occurrences`,
			rc.watchID, p.externalID, p.fingerprint, p.severity, tasks.Clip(p.title, 500), p.labels, tasks.Clip(p.body, tasks.MaxInput)).Scan(&prev.id, &prev.status, &prev.reason, &prev.taskID, &occurrences)
		if err != nil {
			return err
		}
		out.SignalID, out.Duplicate = prev.id, occurrences > 1
		if occurrences > 1 {
			out.Status, out.Reason, out.TaskID = prev.status, prev.reason, prev.taskID
			return nil
		}
		set := func(status, reason, taskID string) error {
			out.Status, out.Reason, out.TaskID = status, reason, taskID
			_, err := tx.Exec(ctx, `UPDATE signals SET status=$2, reason=$3, task_id=NULLIF($4,'')::uuid, last_seen_at=now() WHERE id=$1`,
				prev.id, status, reason, taskID)
			return err
		}
		if p.resolved {
			return set("resolved", "", "")
		}
		if ok, reason := matches(rc.match, p.labels, p.severity); !ok {
			return set("ignored", reason, "")
		}
		if rc.action == "ignore" {
			return set("ignored", "处置为忽略", "")
		}
		var dupSignal, dupTask string
		err = tx.QueryRow(ctx, `SELECT id::text, coalesce(task_id::text,'') FROM signals WHERE watch_id=$1 AND fingerprint=$2 AND id<>$3
			AND status IN ('dispatched','notified','digested') AND received_at > now() - make_interval(secs => $4)
			ORDER BY received_at DESC LIMIT 1`, rc.watchID, p.fingerprint, prev.id, rc.dedup).Scan(&dupSignal, &dupTask)
		if err == nil {
			if err := set("deduplicated", "去重窗口内已有同类信号", dupTask); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `UPDATE signals SET duplicate_of=$2 WHERE id=$1`, prev.id, dupSignal)
			return err
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		switch rc.action {
		case "digest":
			return set("digested", "", "")
		case "notify":
			for _, uid := range s.recipients(ctx, tx, rc) {
				if err := inbox.Add(ctx, tx, uid, "signal", "值守告警："+tasks.Clip(p.title, 60), tasks.Clip(p.body, 500), "#/admin/watches/"+rc.watchID); err != nil {
					return err
				}
			}
			if err := set("notified", "", ""); err != nil {
				return err
			}
			return audit.Append(ctx, tx, audit.Entry{Actor: "system:watch", Action: "signal.notified", Target: "signal:" + prev.id,
				Detail: map[string]any{"watch": rc.watchID, "title": p.title, "severity": p.severity}})
		case "task":
		}
		var recent int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM signals WHERE watch_id=$1 AND status='dispatched' AND received_at > now()-interval '1 hour'`, rc.watchID).Scan(&recent); err != nil {
			return err
		}
		if recent >= rc.maxPerHour {
			if err := set("rate_limited", fmt.Sprintf("最近一小时已派工 %d 次，超过上限 %d", recent, rc.maxPerHour), ""); err != nil {
				return err
			}
			return audit.Append(ctx, tx, audit.Entry{Actor: "system:watch", Action: "signal.rate_limited", Target: "signal:" + prev.id,
				Detail: map[string]any{"watch": rc.watchID, "recent": recent}})
		}
		if rc.botStatus != "running" {
			return set("ignored", "目标 Bot 不可用", "")
		}
		var active bool
		if err := tx.QueryRow(ctx, `SELECT coalesce(disabled,false)=false FROM users WHERE id=$1`, rc.ownerID).Scan(&active); err != nil || !active {
			return set("ignored", "规则负责人已停用", "")
		}
		if !s.canUseBot(ctx, tx, rc.ownerID, rc.botID) {
			return set("ignored", "规则负责人已无权使用目标 Bot", "")
		}
		instruction := render(rc.template, p.labels)
		intent := trustedIntent(rc.template)
		if len([]rune(instruction)) > tasks.MaxInput {
			instruction = tasks.Clip(instruction, tasks.MaxInput-1)
		}
		cap := rc.maxLevel
		taskID, err := tasks.Insert(ctx, tx, tasks.Spec{BotID: rc.botID, RequestedBy: rc.ownerID, Source: "watch", Input: instruction,
			Title: tasks.Clip("值守："+p.title, 80), TrustCap: &cap, SignalID: prev.id,
			Context:     []tasks.Ref{{Kind: "signal", Source: "signal:" + prev.id, Text: p.title + "\n" + p.body, Params: tasks.SanitizeParams(labelMap(p.labels))}},
			IntentInput: &intent, Actor: "system:watch", OnBehalfOf: "watch:" + rc.watchID})
		if err != nil {
			return err
		}
		if err := set("dispatched", "", taskID); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "system:watch", Action: "signal.dispatched", Target: "signal:" + prev.id,
			Detail: map[string]any{"watch": rc.watchID, "task": taskID, "bot": rc.botName, "title": p.title, "severity": p.severity}})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func labelMap(labels map[string]string) map[string]any {
	out := map[string]any{}
	for k, v := range labels {
		out[k] = v
	}
	return out
}

// recipients: rule owner and Bot owner, each once.
func (s *Service) recipients(ctx context.Context, tx pgx.Tx, rc ruleCtx) []string {
	seen := []string{rc.ownerID}
	var botOwner string
	_ = tx.QueryRow(ctx, `SELECT owner_id::text FROM bots WHERE id=$1`, rc.botID).Scan(&botOwner)
	if botOwner != "" && botOwner != rc.ownerID {
		seen = append(seen, botOwner)
	}
	return seen
}

// canUseBot re-checks the rule owner's visibility at dispatch time.
func (s *Service) canUseBot(ctx context.Context, tx pgx.Tx, ownerID, botID string) bool {
	var ok bool
	_ = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM bots b JOIN users u ON u.id=$2
		WHERE b.id=$1 AND (b.owner_id=u.id OR (b.team<>'' AND b.team=u.team) OR u.roles && ARRAY['admin','security']))`, botID, ownerID).Scan(&ok)
	return ok
}
