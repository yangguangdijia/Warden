package im

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/core/plans"
	"github.com/yangguangdijia/warden/internal/audit"
)

// ErrUnbound is returned when the sender has no active identity binding.
var ErrUnbound = errors.New("im sender is not bound to a user")

// TaskMessage is an inbound IM text message normalized by an authenticated SDK boundary.
type TaskMessage struct {
	Tenant, EventID, OpenID, ChatID, ChatType, MessageID, Text string
	MentionedBot                                               bool
}

var taskCommands = []string{"/任务", "／任务", "/task"}

// ParseTaskCommand extracts the description from "/任务 描述" (also "/task"). Leading
// @-mention residue is ignored. ok is false when the text is not a task command; an empty
// description with ok=true means the command was used without a description.
func ParseTaskCommand(text string) (string, bool) {
	text = strings.TrimSpace(text)
	for strings.HasPrefix(text, "@") {
		// Drop a leading "@名字 " left by clients that inline mentions as text.
		i := strings.IndexAny(text, " \u3000\t\n")
		if i < 0 {
			return "", false
		}
		text = strings.TrimSpace(text[i:])
	}
	for _, cmd := range taskCommands {
		if len(text) < len(cmd) || !strings.EqualFold(text[:len(cmd)], cmd) {
			continue
		}
		rest := text[len(cmd):]
		if rest != "" {
			r, _ := utf8.DecodeRuneInString(rest)
			if !strings.ContainsRune(" \u3000\t\n:：", r) {
				return "", false // e.g. "/任务列表" is not this command
			}
		}
		return strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(rest), ":：")), true
	}
	return "", false
}

// TaskIntake turns "/任务 描述" messages from bound users into requirement drafts and replies
// with a card linking to the Web form. It never issues a grant or submits a requirement:
// the user completes and submits it in an authenticated Web session.
type TaskIntake struct {
	Store       Store
	Adapter     IMAdapter
	Origin      string
	Tenant      string
	SendTimeout time.Duration
	Enabled     bool
}

func (t TaskIntake) origin() (string, error) { return Service{Origin: t.Origin}.origin() }

// HandleMessage returns the draft ID when a draft was created, "" when the message was not a
// task command (or a group message that does not mention the app), ErrUnbound for senders
// without an active binding, and ErrUnavailable for a replayed event.
func (t TaskIntake) HandleMessage(ctx context.Context, m TaskMessage) (string, error) {
	if !t.Enabled {
		return "", nil
	}
	if t.Store.Pool == nil || !nonempty(t.Tenant, m.Tenant, m.EventID, m.OpenID, m.ChatID, m.MessageID) || m.Tenant != t.Tenant {
		return "", ErrInvalid
	}
	if m.ChatType != "p2p" && !m.MentionedBot {
		return "", nil
	}
	desc, ok := ParseTaskCommand(m.Text)
	if !ok {
		return "", nil
	}
	origin, err := t.origin()
	if err != nil {
		return "", err
	}
	fresh, err := t.Store.RecordInbound(ctx, m.Tenant, "msg:"+m.EventID)
	if err != nil {
		return "", err
	}
	if !fresh {
		return "", ErrUnavailable
	}
	var draftID string
	var card json.RawMessage
	unbound := false
	err = pgx.BeginFunc(ctx, t.Store.Pool, func(tx pgx.Tx) error {
		var userID, username string
		err := tx.QueryRow(ctx, `SELECT b.user_id::text, u.username FROM im_bindings b JOIN users u ON u.id=b.user_id AND NOT u.disabled
			WHERE b.tenant_id=$1 AND b.open_id=$2 AND b.revoked_at IS NULL FOR SHARE OF b`, m.Tenant, m.OpenID).Scan(&userID, &username)
		if errors.Is(err, pgx.ErrNoRows) {
			card = textCard("你的飞书账号尚未与 Warden 账号绑定，不能下发任务。请联系管理员完成身份绑定后再试。")
			if err := audit.Append(ctx, tx, audit.Entry{Actor: "system:im", Action: "request.draft.rejected", Target: "im:" + m.Tenant,
				Detail: map[string]any{"reason": "unbound", "chatType": m.ChatType}}); err != nil {
				return err
			}
			unbound = true
			return nil
		}
		if err != nil {
			return err
		}
		if desc == "" {
			card = textCard("请在 /任务 后写上任务描述，例如：/任务 排查订单服务 5xx 升高")
			return nil
		}
		draftID, err = plans.CreateDraftTx(ctx, tx, userID, username, desc, plans.Source{Kind: "im", Ref: m.MessageID, Label: "飞书"})
		if err != nil {
			card = textCard("任务描述须为 1–4000 字，请精简后重新发送。")
			return nil
		}
		card = linkCard(desc, origin+"/#/requests/new?draft="+draftID)
		return nil
	})
	if err != nil {
		return "", err
	}
	sendErr := t.reply(ctx, m, card)
	if unbound {
		return "", ErrUnbound
	}
	return draftID, sendErr
}

// reply records the card in the outbox as uncertain before sending; it is never resent
// automatically (same reconciliation rule as the notification outbox).
func (t TaskIntake) reply(ctx context.Context, m TaskMessage, card json.RawMessage) error {
	if card == nil || t.Adapter == nil {
		return nil
	}
	var id string
	err := t.Store.Pool.QueryRow(ctx, `INSERT INTO im_outbox(tenant_id,dedup_key,chat_id,payload,state) VALUES ($1,$2,$3,$4::jsonb,'uncertain')
		ON CONFLICT (tenant_id,dedup_key) DO NOTHING RETURNING id::text`, m.Tenant, "task-draft:"+m.EventID, m.ChatID, string(card)).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	timeout := t.SendTimeout
	if timeout <= 0 || timeout > 10*time.Second {
		timeout = 10 * time.Second
	}
	sendCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	messageID, err := t.Adapter.SendCard(sendCtx, m.ChatID, card, id)
	if err != nil {
		return err
	}
	if !nonempty(messageID) {
		return ErrUnavailable
	}
	_, err = t.Store.Pool.Exec(ctx, `UPDATE im_outbox SET state='sent',message_id=$2 WHERE id=$1 AND state='uncertain'`, id, messageID)
	return err
}

func textCard(text string) json.RawMessage {
	card, _ := json.Marshal(map[string]any{
		"config":   map[string]any{"wide_screen_mode": true},
		"elements": []any{map[string]any{"tag": "div", "text": map[string]string{"tag": "plain_text", "content": text}}},
	})
	return card
}

func linkCard(desc, link string) json.RawMessage {
	summary := []rune(plans.Redact(desc))
	if len(summary) > 200 {
		summary = append(summary[:200], '…')
	}
	card, _ := json.Marshal(map[string]any{
		"config": map[string]any{"wide_screen_mode": true},
		"header": map[string]any{"title": map[string]string{"tag": "plain_text", "content": "需求草稿已生成"}},
		"elements": []any{
			map[string]any{"tag": "div", "text": map[string]string{"tag": "plain_text", "content": string(summary)}},
			map[string]any{"tag": "div", "text": map[string]string{"tag": "plain_text", "content": "请在 Web 中选择 Bot、目标范围和工具后提交评审。草稿 24 小时内有效，仅你本人登录后可打开；飞书中不会签发执行授权。"}},
			map[string]any{"tag": "action", "actions": []any{
				map[string]any{"tag": "button", "text": map[string]string{"tag": "plain_text", "content": "在 Web 中补全并提交"}, "type": "primary", "url": link},
			}},
		},
	})
	return card
}
