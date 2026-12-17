// core/watch/process.go
package watch

import (
	"context"
	"errors"
	"net/http"

	"fmt"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/inbox"
	"github.com/yangguangdijia/warden/core/plans"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
)

type ruleCtx struct {
	watchID, ownerID, botID, botName, botStatus string
	action, template                            string
	match                                       Match
	maxLevel, dedup, maxPerHour                 int
	preset                                      *plans.Preset
}

type existing struct {
	id, status, reason, taskID, planID string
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
		err := tx.QueryRow(ctx, `SELECT w.owner_id::text,b.id::text,b.name,b.status,w.action,w.template,w.match,w.max_level,w.dedup_seconds,w.max_per_hour,w.preset FROM watches w JOIN bots b ON b.id=w.bot_id WHERE w.id=$1 AND w.enabled AND w.token_hash=$2 AND w.source=$3 FOR UPDATE OF w`, id, tokenHash, source).Scan(&rc.ownerID, &rc.botID, &rc.botName, &rc.botStatus, &rc.action, &rc.template, &rc.match, &rc.maxLevel, &rc.dedup, &rc.maxPerHour, &rc.preset)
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
			RETURNING id::text, status, reason, coalesce(task_id::text,''), coalesce(plan_id::text,''), occurrences`,
			rc.watchID, p.externalID, p.fingerprint, p.severity, tasks.Clip(p.title, 500), p.labels, tasks.Clip(p.body, tasks.MaxInput)).Scan(&prev.id, &prev.status, &prev.reason, &prev.taskID, &prev.planID, &occurrences)
		if err != nil {
			return err
		}
		out.SignalID, out.Duplicate = prev.id, occurrences > 1
		if occurrences > 1 {
			out.Status, out.Reason, out.TaskID, out.PlanID = prev.status, prev.reason, prev.taskID, prev.planID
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
			AND status IN ('dispatched','notified','digested','requested') AND received_at > now() - make_interval(secs => $4)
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
			// C4: a watch rule never enqueues a task. It generates a requirement on behalf of the
			// rule creator; the signal content is shown to reviewers but never read as intent.
			plan, rejected, perr := s.generateRequest(ctx, tx, rc, prev.id, p)
			if perr != nil {
				reason := "生成需求失败：" + errMessage(perr)
				if err := set("blocked", tasks.Clip(reason, 200), ""); err != nil {
					return err
				}
				return audit.Append(ctx, tx, audit.Entry{Actor: "system:watch", Action: "signal.request.failed", Target: "signal:" + prev.id,
					Detail: map[string]any{"watch": rc.watchID, "bot": rc.botName, "reason": reason}})
			}
			reason := "已生成需求，等待补全后评审"
			if rejected != "" {
				reason = rejected
			} else if plan.Status != "needs_clarification" {
				reason = "已按预设生成需求，等待评审"
			}
			if err := set("requested", reason, ""); err != nil {
				return err
			}
			out.PlanID = plan.PlanID
			if _, err := tx.Exec(ctx, `UPDATE signals SET plan_id=$2 WHERE id=$1`, prev.id, plan.PlanID); err != nil {
				return err
			}
			return audit.Append(ctx, tx, audit.Entry{Actor: "system:watch", Action: "signal.request.create", Target: "signal:" + prev.id,
				Detail: map[string]any{"watch": rc.watchID, "bot": rc.botName, "planId": plan.PlanID, "status": plan.Status, "severity": p.severity, "presetRejected": rejected}})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

var placeholder = regexp.MustCompile(`\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}`)

// generateRequest submits a requirement for a signal inside a savepoint (so a rejected
// submission never aborts signal processing). Input carries the rendered template plus the
// signal for reviewers; IntentInput is the template with every placeholder removed.
func (s *Service) generateRequest(ctx context.Context, tx pgx.Tx, rc ruleCtx, signalID string, p parsed) (*plans.Plan, string, error) {
	var username string
	if err := tx.QueryRow(ctx, `SELECT username FROM users WHERE id=$1 AND NOT disabled`, rc.ownerID).Scan(&username); err != nil {
		return nil, "", httpx.Errf(409, "owner_unavailable", "规则创建者不可用")
	}
	rendered := placeholder.ReplaceAllStringFunc(rc.template, func(m string) string {
		return p.labels[placeholder.FindStringSubmatch(m)[1]]
	})
	intent := strings.TrimSpace(placeholder.ReplaceAllString(rc.template, ""))
	input := strings.TrimSpace(rendered)
	if input == "" {
		input = "处理值守告警"
	}
	input = tasks.Clip(input+"\n\n告警："+p.title+"（"+p.severity+"）\n"+p.body, tasks.MaxInput)
	if intent == "" {
		intent = "处理值守告警"
	}
	sp, err := tx.Begin(ctx)
	if err != nil {
		return nil, "", err
	}
	defer sp.Rollback(ctx)
	// The preset is checked again against the Bot's current Charter; one that no longer fits is
	// dropped and the requirement waits for the rule creator.
	preset, rejected, err := plans.RecheckPreset(ctx, sp, rc.botID, rc.preset)
	if err != nil {
		return nil, "", err
	}
	submission := plans.Submission{
		Details:        plans.Details{Input: input},
		Bot:            rc.botID,
		IdempotencyKey: "signal:" + signalID,
		Source:         &plans.Source{Kind: "watch", Ref: rc.watchID, Label: "值守规则"},
		IntentInput:    intent,
	}
	// The preset comes from the rule owner, never from the signal: label values cannot widen it.
	preset.Apply(&submission)
	plan, err := plans.SubmitTx(ctx, sp, &bots.User{ID: rc.ownerID, Username: username}, submission)
	if err != nil {
		return nil, "", err
	}
	link := fmt.Sprintf("/api/v3/plans/%s?revision=%d", plan.PlanID, plan.Revision)
	title, body := "值守告警已生成需求，请补全后提交评审", p.title
	if rejected != "" {
		title, body = "值守规则的预设已失效，需求退回待补充", rejected+"。"+p.title
	} else if plan.Status != "needs_clarification" {
		title = "值守告警已按预设生成需求，等待评审"
	}
	if err := inbox.Add(ctx, sp, rc.ownerID, "plan", title, tasks.Clip(body, 120), link); err != nil {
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

// CheckDirectDispatch returns the P0 bypass-closure error for direct watch task dispatch.
func CheckDirectDispatch() error {
	return grants.DirectDispatchBlockedError("watch.process")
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
		WHERE b.id=$1 AND (b.owner_id=u.id OR (b.team<>'' AND EXISTS (SELECT 1 FROM user_teams ut WHERE ut.user_id=u.id AND ut.team=b.team)) OR u.roles && ARRAY['admin','security']))`, botID, ownerID).Scan(&ok)
	return ok
}
