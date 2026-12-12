package im

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// IMAdapter is implemented by the Feishu adapter without importing it here.
type IMAdapter interface {
	SendCard(context.Context, string, json.RawMessage, string) (string, error)
}

// ServiceStore is the durable portion of the service; Store implements it.
type ServiceStore interface {
	Prepare(context.Context, string, string, string) (string, error)
	IssueNonce(context.Context, Action) (string, error)
	SetPayload(context.Context, string, json.RawMessage) error
	Claim(context.Context) (*OutboxMessage, error)
	MarkSent(context.Context, string, string) error
	RecordInbound(context.Context, string, string) (bool, error)
	LookupNonce(context.Context, string, Callback) (Action, error)
	ConsumeNonce(context.Context, string, Action) (string, error)
}

type Service struct {
	Store   ServiceStore
	Adapter IMAdapter
	// Origin must be a trusted configured HTTPS origin, not a request header.
	Origin string
}

// Callback contains only fields normalized by an authenticated SDK boundary.
type Callback struct{ Tenant, EventID, OpenID, ChatID, MessageID, Nonce string }

func (s Service) origin() (string, error) {
	u, err := url.Parse(s.Origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(s.Origin, "\r\n\t\\") {
		return "", ErrInvalid
	}
	return u.String(), nil
}

// PrepareCard creates a draft first; failed preparation leaves it unsendable.
// a contains trusted server-side reviewer and plan data, never callback values.
func (s Service) PrepareCard(ctx context.Context, key string, a Action) (string, error) {
	if s.Store == nil {
		return "", ErrInvalid
	}
	origin, err := s.origin()
	if err != nil {
		return "", err
	}
	if !nonempty(key, a.Tenant, a.OpenID, a.ChatID, a.UserID, a.PlanID) || a.Revision < 1 || a.Action != "open_web" || a.ExpiresAt.IsZero() {
		return "", ErrInvalid
	}
	id, err := s.Store.Prepare(ctx, a.Tenant, key, a.ChatID)
	if err != nil {
		return "", err
	}
	a.OutboxID = id
	nonce, err := s.Store.IssueNonce(ctx, a)
	if err != nil {
		return "", err
	}
	webURL := fmt.Sprintf("%s/#/plans/%s?revision=%d", origin, url.PathEscape(a.PlanID), a.Revision)
	card, err := json.Marshal(map[string]interface{}{
		"config": map[string]interface{}{"wide_screen_mode": true},
		"elements": []interface{}{
			map[string]interface{}{"tag": "div", "text": map[string]string{"tag": "plain_text", "content": fmt.Sprintf("Review plan revision %d in the Web application. A Web session is required. Acknowledgement does not control access to the link.", a.Revision)}},
			map[string]interface{}{"tag": "action", "actions": []interface{}{
				map[string]interface{}{"tag": "button", "text": map[string]string{"tag": "plain_text", "content": "Open in Web"}, "type": "default", "url": webURL},
				map[string]interface{}{"tag": "button", "text": map[string]string{"tag": "plain_text", "content": "Acknowledge"}, "type": "default", "value": map[string]string{"nonce": nonce}},
			}},
		},
	})
	if err != nil {
		return "", err
	}
	if err = s.Store.SetPayload(ctx, id, card); err != nil {
		return "", err
	}
	return id, nil
}

// HandleCallback must only be called from a trusted authenticated SDK handler.
// Duplicate or failed events are not retried; reconciliation is required.
func (s Service) HandleCallback(ctx context.Context, c Callback) (string, error) {
	if s.Store == nil || !nonempty(c.Tenant, c.EventID, c.OpenID, c.ChatID, c.MessageID, c.Nonce) {
		return "", ErrInvalid
	}
	origin, err := s.origin()
	if err != nil {
		return "", err
	}
	fresh, err := s.Store.RecordInbound(ctx, c.Tenant, c.EventID)
	if err != nil {
		return "", err
	}
	if !fresh {
		return "", ErrUnavailable
	}
	a, err := s.Store.LookupNonce(ctx, c.Nonce, c)
	if err != nil {
		return "", err
	}
	path, err := s.Store.ConsumeNonce(ctx, c.Nonce, a)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(path, "/#/plans/") {
		return "", ErrUnavailable
	}
	return origin + path, nil
}
