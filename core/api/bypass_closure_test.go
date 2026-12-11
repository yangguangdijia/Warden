package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/missions"
	"github.com/yangguangdijia/warden/core/schedules"
	"github.com/yangguangdijia/warden/core/skills"
	"github.com/yangguangdijia/warden/core/watch"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/ids"
)

func assertDirectDispatchBlocked(t *testing.T, label string, err error) {
	t.Helper()
	var he *httpx.Error
	if !errors.As(err, &he) {
		t.Fatalf("%s: expected *httpx.Error, got %T (%v)", label, err, err)
	}
	if he.Status != http.StatusConflict || he.Code != "direct_dispatch_blocked" {
		t.Fatalf("%s: expected 409 direct_dispatch_blocked, got %d %s (%s)", label, he.Status, he.Code, he.Message)
	}
}

func TestServerDefaultGateIsFailClosed(t *testing.T) {
	s := New(nil, nil, nil, nil, false)
	if s.gate == nil || s.gate.Enabled() {
		t.Fatalf("expected Server.New to default to fail-closed execution gate")
	}
	s.WithExecutionGate(nil)
	if s.gate == nil || s.gate.Enabled() {
		t.Fatalf("expected WithExecutionGate(nil) to remain fail-closed")
	}
}

func TestAllDirectDispatchBypassPathsBlocked(t *testing.T) {
	ctx := context.Background()
	u := &bots.User{ID: ids.UUID(), Username: "alice", Team: "sre", Roles: []string{"member"}}
	srv := New(nil, nil, nil, nil, false)

	// 1. Direct API CreateTask
	if _, err := srv.CreateTask(ctx, u, "order-sre", "", "check pods", "api"); err == nil {
		t.Fatalf("api.CreateTask must be blocked")
	} else {
		assertDirectDispatchBlocked(t, "api.CreateTask", err)
	}

	// 2. Direct Chat postMessage
	req := httptest.NewRequest(http.MethodPost, "/api/conversations/"+ids.UUID()+"/messages", strings.NewReader(`{"content":"restart api"}`))
	rec := httptest.NewRecorder()
	if err := srv.postMessage(rec, req, u); err == nil {
		t.Fatalf("api.postMessage must be blocked")
	} else {
		assertDirectDispatchBlocked(t, "api.postMessage", err)
	}

	// 3. Missions direct Create
	ms := &missions.Service{}
	if _, err := ms.Create(ctx, u, missions.Request{Input: "run mission"}, "api"); err == nil {
		t.Fatalf("missions.Create must be blocked")
	} else {
		assertDirectDispatchBlocked(t, "missions.Create", err)
	}

	// 4. Skills direct Dispatch
	ss := skills.Service{}
	if _, err := ss.Dispatch(ctx, u, "order-sre", ids.UUID(), skills.Dispatch{Version: 1}); err == nil {
		t.Fatalf("skills.Dispatch must be blocked")
	} else {
		assertDirectDispatchBlocked(t, "skills.Dispatch", err)
	}

	// 5. Schedules direct dispatch sentinel
	assertDirectDispatchBlocked(t, "schedules.CheckDirectDispatch", schedules.CheckDirectDispatch())

	// 6. Watch direct dispatch sentinel
	assertDirectDispatchBlocked(t, "watch.CheckDirectDispatch", watch.CheckDirectDispatch())

}
