package feishu

import (
	"context"
	"errors"
	"testing"

	larkcore "github.com/larksuite/oapi-sdk-go/v3/core"
	event "github.com/larksuite/oapi-sdk-go/v3/event"
	"github.com/larksuite/oapi-sdk-go/v3/event/dispatcher/callback"
	im "github.com/larksuite/oapi-sdk-go/v3/service/im/v1"
)

type fakeMessages struct {
	req  *im.CreateMessageReq
	resp *im.CreateMessageResp
	err  error
}

func (f *fakeMessages) Create(_ context.Context, r *im.CreateMessageReq, _ ...larkcore.RequestOptionFunc) (*im.CreateMessageResp, error) {
	f.req = r
	return f.resp, f.err
}
func ptr(s string) *string { return &s }
func sample() *callback.CardActionTriggerEvent {
	return &callback.CardActionTriggerEvent{EventV2Base: &event.EventV2Base{Header: &event.EventHeader{EventType: "card.action.trigger", EventID: "event", AppID: "app", TenantKey: "tenant"}}, Event: &callback.CardActionTriggerRequest{Host: "im_message", Operator: &callback.Operator{TenantKey: ptr("tenant"), OpenID: "open", UserID: ptr("user")}, Context: &callback.Context{OpenChatID: "chat", OpenMessageID: "message"}, Action: &callback.CallBackAction{Value: map[string]interface{}{"nonce": "opaque"}}}}
}
func TestHandleEvent(t *testing.T) {
	var got Action
	calls := 0
	a := &Adapter{appID: "app", handler: func(_ context.Context, v Action) error { calls++; got = v; return nil }}
	if _, err := a.HandleEvent(context.Background(), sample()); err != nil {
		t.Fatal(err)
	}
	if got.EventID != "event" || got.TenantKey != "tenant" || got.OpenID != "open" || got.UserID != "user" || got.ChatID != "chat" || got.MessageID != "message" || got.Value["nonce"] != "opaque" {
		t.Fatalf("bad action: %#v", got)
	}
	cases := []func(*callback.CardActionTriggerEvent){func(e *callback.CardActionTriggerEvent) { e.EventV2Base.Header.AppID = "wrong" }, func(e *callback.CardActionTriggerEvent) { e.Event.Operator.TenantKey = ptr("wrong") }, func(e *callback.CardActionTriggerEvent) { e.Event.Context.OpenMessageID = "" }, func(e *callback.CardActionTriggerEvent) { e.Event.Host = "url_preview" }, func(e *callback.CardActionTriggerEvent) { e.Event.Action = nil }, func(e *callback.CardActionTriggerEvent) { e.EventV2Base.Header.EventType = "other" }}
	for _, mutate := range cases {
		e := sample()
		mutate(e)
		if _, err := a.HandleEvent(context.Background(), e); !errors.Is(err, ErrInvalid) {
			t.Fatalf("expected invalid, got %v", err)
		}
	}
	if _, err := a.HandleEvent(context.Background(), nil); !errors.Is(err, ErrInvalid) || calls != 1 {
		t.Fatal("invalid event invoked handler")
	}
	expected := errors.New("reject")
	a.handler = func(context.Context, Action) error { return expected }
	if _, err := a.HandleEvent(context.Background(), sample()); !errors.Is(err, expected) {
		t.Fatal(err)
	}
}
func TestSendCard(t *testing.T) {
	f := &fakeMessages{resp: &im.CreateMessageResp{Data: &im.CreateMessageRespData{MessageId: ptr("mid")}}}
	a := &Adapter{messages: f}
	id, err := a.SendCard(context.Background(), "chat", []byte(`{"elements":[]}`), "uuid")
	if err != nil || id != "mid" {
		t.Fatalf("%s %v", id, err)
	}
	if f.req == nil {
		t.Fatal("incorrect request")
	}
	for _, data := range []string{"null", "[]", "bad"} {
		if _, err = a.SendCard(context.Background(), "chat", []byte(data), "uuid"); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: %v", data, err)
		}
	}
	f.resp = &im.CreateMessageResp{}
	if _, err = a.SendCard(context.Background(), "chat", []byte(`{}`), "uuid"); err == nil {
		t.Fatal("missing ID accepted")
	}
	f.resp = &im.CreateMessageResp{CodeError: larkcore.CodeError{Code: 1}}
	if _, err = a.SendCard(context.Background(), "chat", []byte(`{}`), "uuid"); err == nil {
		t.Fatal("provider error accepted")
	}
	f.err = errors.New("network")
	if _, err = a.SendCard(context.Background(), "chat", []byte(`{}`), "uuid"); err != f.err {
		t.Fatal(err)
	}
}
func TestNewValidation(t *testing.T) {
	if _, err := New("", "secret", func(context.Context, Action) error { return nil }); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := New("app", "secret", nil); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}
