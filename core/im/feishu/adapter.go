// Package feishu provides an unwired Feishu transport adapter. Authorization,
// identity binding and replay protection remain the caller's responsibility.
package feishu

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	lark "github.com/larksuite/oapi-sdk-go/v3"
	larkcore "github.com/larksuite/oapi-sdk-go/v3/core"
	"github.com/larksuite/oapi-sdk-go/v3/event/dispatcher"
	"github.com/larksuite/oapi-sdk-go/v3/event/dispatcher/callback"
	im "github.com/larksuite/oapi-sdk-go/v3/service/im/v1"
	"github.com/larksuite/oapi-sdk-go/v3/ws"
)

var ErrInvalid = errors.New("invalid feishu input")

type Action struct {
	EventID, AppID, TenantKey, OpenID, UserID, ChatID, MessageID string
	Value                                                        map[string]interface{}
}

type Handler func(context.Context, Action) error

// Message is a normalized inbound text message from a trusted SDK long connection.
type Message struct {
	EventID, AppID, TenantKey, OpenID, ChatID, ChatType, MessageID, Text string
	// MentionedBot is true when the message @-mentions a bot (the app itself in practice:
	// Feishu only delivers group messages that mention the app unless granted otherwise).
	MentionedBot bool
}

// MessageHandler receives normalized inbound messages.
type MessageHandler func(context.Context, Message) error

var mentionKey = regexp.MustCompile(`@_user_\d+`)

// HandleMessage normalizes an im.message.receive_v1 event and passes text messages from users
// to h. Non-text messages and messages sent by bots are ignored.
func (a *Adapter) HandleMessage(ctx context.Context, e *im.P2MessageReceiveV1, h MessageHandler) error {
	if a == nil || h == nil || e == nil || e.EventV2Base == nil || e.EventV2Base.Header == nil || e.Event == nil || e.Event.Message == nil || e.Event.Sender == nil || e.Event.Sender.SenderId == nil {
		return ErrInvalid
	}
	hd, msg, sender := e.EventV2Base.Header, e.Event.Message, e.Event.Sender
	str := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	if hd.EventType != "im.message.receive_v1" || hd.AppID != a.appID || blank(hd.EventID) || blank(hd.TenantKey) {
		return ErrInvalid
	}
	if str(sender.SenderType) != "user" || str(msg.MessageType) != "text" {
		return nil
	}
	if sender.TenantKey != nil && *sender.TenantKey != hd.TenantKey {
		return ErrInvalid
	}
	var content struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal([]byte(str(msg.Content)), &content); err != nil {
		return nil
	}
	m := Message{EventID: hd.EventID, AppID: hd.AppID, TenantKey: hd.TenantKey, OpenID: str(sender.SenderId.OpenId), ChatID: str(msg.ChatId),
		ChatType: str(msg.ChatType), MessageID: str(msg.MessageId), Text: strings.TrimSpace(mentionKey.ReplaceAllString(content.Text, ""))}
	for _, mention := range msg.Mentions {
		if mention != nil && (str(mention.MentionedType) == "bot" || (mention.Id != nil && str(mention.Id.OpenId) == "" && str(mention.Id.UserId) == "")) {
			m.MentionedBot = true
		}
	}
	if blank(m.OpenID) || blank(m.ChatID) || blank(m.MessageID) {
		return ErrInvalid
	}
	return h(ctx, m)
}

type messageClient interface {
	Create(context.Context, *im.CreateMessageReq, ...larkcore.RequestOptionFunc) (*im.CreateMessageResp, error)
}

type Adapter struct {
	appID, secret string
	handler       Handler
	messages      messageClient
}

func New(appID, secret string, handler Handler) (*Adapter, error) {
	if blank(appID) || blank(secret) || handler == nil {
		return nil, ErrInvalid
	}
	client := lark.NewClient(appID, secret)
	return &Adapter{appID: appID, secret: secret, handler: handler, messages: client.Im.V1.Message}, nil
}

func blank(s string) bool { return strings.TrimSpace(s) == "" }

// HandleEvent accepts only events delivered by a trusted SDK long connection;
// it does not authenticate arbitrary caller-supplied event objects.
func (a *Adapter) HandleEvent(ctx context.Context, e *callback.CardActionTriggerEvent) (*callback.CardActionTriggerResponse, error) {
	if a == nil || a.handler == nil || e == nil || e.EventV2Base == nil || e.EventV2Base.Header == nil || e.Event == nil || e.Event.Operator == nil || e.Event.Context == nil || e.Event.Action == nil {
		return nil, ErrInvalid
	}
	h, op, c := e.EventV2Base.Header, e.Event.Operator, e.Event.Context
	if h.EventType != "card.action.trigger" || h.AppID != a.appID || blank(h.EventID) || blank(h.TenantKey) || blank(op.OpenID) || blank(c.OpenChatID) || blank(c.OpenMessageID) || op.TenantKey == nil || *op.TenantKey != h.TenantKey || e.Event.Host != "im_message" || e.Event.Action.Value == nil {
		return nil, ErrInvalid
	}
	userID := ""
	if op.UserID != nil {
		userID = *op.UserID
	}
	action := Action{EventID: h.EventID, AppID: h.AppID, TenantKey: h.TenantKey, OpenID: op.OpenID, UserID: userID, ChatID: c.OpenChatID, MessageID: c.OpenMessageID, Value: e.Event.Action.Value}
	if err := a.handler(ctx, action); err != nil {
		return nil, err
	}
	return &callback.CardActionTriggerResponse{}, nil
}

// Start blocks while the SDK long connection runs; construction does not connect.
func (a *Adapter) Start(ctx context.Context) error {
	if a == nil || a.handler == nil || blank(a.appID) || blank(a.secret) {
		return ErrInvalid
	}
	d := dispatcher.NewEventDispatcher("", "").OnP2CardActionTrigger(a.HandleEvent)
	return ws.NewClient(a.appID, a.secret, ws.WithEventHandler(d)).Start(ctx)
}

// SendCard sends an interactive card to a chat. A failed or ambiguous send must
// be reconciled by the caller rather than automatically retried.
func (a *Adapter) SendCard(ctx context.Context, chatID string, card json.RawMessage, uuid string) (string, error) {
	var obj map[string]json.RawMessage
	if a == nil || a.messages == nil || blank(chatID) || blank(uuid) || json.Unmarshal(card, &obj) != nil || obj == nil {
		return "", ErrInvalid
	}
	body := im.NewCreateMessageReqBodyBuilder().ReceiveId(chatID).MsgType("interactive").Content(string(card)).Uuid(uuid).Build()
	req := im.NewCreateMessageReqBuilder().ReceiveIdType("chat_id").Body(body).Build()
	resp, err := a.messages.Create(ctx, req)
	if err != nil {
		return "", err
	}
	if resp == nil {
		return "", errors.New("feishu: empty response")
	}
	if !resp.Success() {
		return "", fmt.Errorf("feishu: send failed: code %d", resp.Code)
	}
	if resp.Data == nil || resp.Data.MessageId == nil || blank(*resp.Data.MessageId) {
		return "", errors.New("feishu: missing message ID")
	}
	return *resp.Data.MessageId, nil
}
