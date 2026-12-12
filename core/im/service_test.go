package im

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/yangguangdijia/warden/core/im/feishu"
)

func (s Service) dispatchOneForTest(ctx context.Context) (bool, error) {
	if s.Store == nil || s.Adapter == nil {
		return false, ErrInvalid
	}
	m, err := s.Store.Claim(ctx)
	if err != nil || m == nil {
		return false, err
	}
	id, err := s.Adapter.SendCard(ctx, m.ChatID, m.Payload, m.ID)
	if err != nil {
		return true, err
	}
	if !nonempty(id) {
		return true, ErrUnavailable
	}
	return true, s.Store.MarkSent(ctx, m.ID, id)
}

type serviceSender struct {
	card           json.RawMessage
	chat, uuid, id string
	err            error
	calls          int
}

func (f *serviceSender) SendCard(_ context.Context, chat string, card json.RawMessage, uuid string) (string, error) {
	f.calls++
	f.chat = chat
	f.card = card
	f.uuid = uuid
	return f.id, f.err
}

func TestServiceEndToEnd(t *testing.T) {
	ctx := context.Background()
	store, a := fixture(t)
	sender := &serviceSender{id: "provider-message"}
	s := Service{Store: store, Adapter: sender, Origin: "https://warden.example"}
	id, err := s.PrepareCard(ctx, "service-card", a)
	if err != nil {
		t.Fatal(err)
	}
	sent, err := s.dispatchOneForTest(ctx)
	if err != nil || !sent || sender.uuid != id || sender.chat != a.ChatID {
		t.Fatalf("dispatch %v %v %+v", sent, err, sender)
	}
	var card struct {
		Elements []struct {
			Text struct {
				Content string `json:"content"`
			} `json:"text"`
			Actions []struct {
				URL   string            `json:"url"`
				Value map[string]string `json:"value"`
			} `json:"actions"`
		} `json:"elements"`
	}
	if err = json.Unmarshal(sender.card, &card); err != nil {
		t.Fatal(err)
	}
	if len(card.Elements) != 2 || len(card.Elements[1].Actions) != 2 {
		t.Fatal("unexpected card actions")
	}
	wantURL := fmt.Sprintf("https://warden.example/#/plans/%s?revision=%d", a.PlanID, a.Revision)
	if card.Elements[1].Actions[0].URL != wantURL || !strings.Contains(card.Elements[0].Text.Content, "Web session is required") {
		t.Fatalf("incorrect direct link or session notice: %+v", card.Elements)
	}
	nonce := card.Elements[1].Actions[1].Value["nonce"]
	if len(nonce) < 32 {
		t.Fatal("missing nonce")
	}
	// The integration boundary maps only SDK-authenticated fields and the opaque value.
	event := feishu.Action{EventID: "event", TenantKey: a.Tenant, OpenID: a.OpenID, ChatID: a.ChatID, MessageID: sender.id, UserID: "untrusted", Value: map[string]interface{}{"nonce": nonce, "plan_id": "attacker", "user_id": "attacker"}}
	c := Callback{Tenant: event.TenantKey, EventID: event.EventID, OpenID: event.OpenID, ChatID: event.ChatID, MessageID: event.MessageID, Nonce: event.Value["nonce"].(string)}
	bad := c
	bad.EventID = "wrong-chat"
	bad.ChatID = "wrong"
	if _, err = s.HandleCallback(ctx, bad); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("wrong chat: %v", err)
	}
	route, err := s.HandleCallback(ctx, c)
	if err != nil || route != fmt.Sprintf("https://warden.example/#/plans/%s?revision=%d", a.PlanID, a.Revision) {
		t.Fatalf("route %q: %v", route, err)
	}
	if _, err = s.HandleCallback(ctx, c); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("duplicate: %v", err)
	}
	c.EventID = "replay"
	if _, err = s.HandleCallback(ctx, c); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("replay: %v", err)
	}
	var decisions int
	if err := store.Pool.QueryRow(ctx, `SELECT count(*) FROM plan_decisions WHERE plan_id=$1`, a.PlanID).Scan(&decisions); err != nil || decisions != 0 {
		t.Fatalf("unexpected decisions: %d, %v", decisions, err)
	}
}

func TestServiceAmbiguousSend(t *testing.T) {
	ctx := context.Background()
	store, a := fixture(t)
	sender := &serviceSender{err: errors.New("timeout")}
	s := Service{Store: store, Adapter: sender, Origin: "https://warden.example"}
	if _, err := s.PrepareCard(ctx, "ambiguous", a); err != nil {
		t.Fatal(err)
	}
	if sent, err := s.dispatchOneForTest(ctx); !sent || err == nil {
		t.Fatalf("send: %v %v", sent, err)
	}
	if sent, err := s.dispatchOneForTest(ctx); sent || err != nil || sender.calls != 1 {
		t.Fatalf("retried: %v %v %d", sent, err, sender.calls)
	}
}

func TestServiceOrigin(t *testing.T) {
	for _, origin := range []string{"http://example.com", "https://example.com/path", "https://user@example.com", "https://example.com?x=1", "https://example.com/#x", "https://example.com\\evil"} {
		if _, err := (Service{Origin: origin}).origin(); err == nil {
			t.Errorf("accepted %q", origin)
		}
	}
	origin, err := (Service{Origin: "https://example.com:8443"}).origin()
	if err != nil || !strings.HasPrefix(origin, "https://") {
		t.Fatal(origin, err)
	}
}
