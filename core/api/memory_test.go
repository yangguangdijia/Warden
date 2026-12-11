package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/memory"
	"github.com/yangguangdijia/warden/internal/httpx"
)

func TestMem0RecallACLAndDegradedResponse(t *testing.T) {
	s := New(nil, nil, nil, nil, false)
	calls := 0
	s.SetMemoryRecall(func(_ context.Context, scope memory.Scope, query string, limit int) ([]memory.Memory, bool, string, error) {
		calls++
		if scope != (memory.Scope{Type: "user", ID: "alice"}) || query != "needle" || limit != 3 {
			t.Fatalf("unexpected recall request: %+v %q %d", scope, query, limit)
		}
		return []memory.Memory{}, true, "unavailable", nil
	})
	mux := http.NewServeMux()
	s.memoryRoutes(mux)
	request := func(scope string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/api/memory/recall?scope_type=user&scope_id="+scope+"&q=needle&limit=3", nil)
		r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, &bots.User{ID: "alice"}))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	if w := request("bob"); w.Code != http.StatusForbidden || calls != 0 {
		t.Fatalf("ACL failed: status=%d calls=%d", w.Code, calls)
	}
	w := request("alice")
	var got struct {
		Memories []memory.Memory `json:"memories"`
		Source   string          `json:"source"`
		Disabled bool            `json:"recallDisabled"`
		Reason   string          `json:"degradedReason"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 || got.Memories == nil || len(got.Memories) != 0 || got.Source != "mem0" || !got.Disabled || got.Reason != "unavailable" || calls != 1 {
		t.Fatalf("unexpected response: status=%d body=%s err=%v", w.Code, w.Body.String(), err)
	}
}

func TestMemoryScopeAuthorization(t *testing.T) {
	user := &bots.User{ID: "alice"}
	admin := &bots.User{ID: "admin", Roles: []string{"admin"}}
	security := &bots.User{ID: "security", Roles: []string{"security"}}
	checkBot := func(_ context.Context, _ *bots.User, id string) error {
		if id == "visible" {
			return nil
		}
		return httpx.Errf(http.StatusNotFound, "bot_not_found", "not found")
	}
	cases := []struct {
		name   string
		user   *bots.User
		scope  memoryScope
		submit bool
		status int
	}{
		{"missing user", nil, memoryScope{Type: "global", ID: "global"}, false, 401},
		{"global read", user, memoryScope{Type: "global", ID: "global"}, false, 0},
		{"global submit denied", user, memoryScope{Type: "global", ID: "global"}, true, 403},
		{"global admin submit", admin, memoryScope{Type: "global", ID: "global"}, true, 0},
		{"global bad id", admin, memoryScope{Type: "global", ID: "x"}, false, 400},
		{"own user", user, memoryScope{Type: "user", ID: "alice"}, true, 0},
		{"other user", user, memoryScope{Type: "user", ID: "bob"}, false, 403},
		{"security other user", security, memoryScope{Type: "user", ID: "bob"}, false, 0},
		{"project denied", user, memoryScope{Type: "project", ID: "p"}, false, 403},
		{"admin project", admin, memoryScope{Type: "project", ID: "p"}, false, 0},
		{"visible bot", user, memoryScope{Type: "bot", ID: "visible"}, false, 0},
		{"invisible bot", user, memoryScope{Type: "bot", ID: "other"}, false, 404},
		{"missing id", admin, memoryScope{Type: "user", ID: ""}, false, 400},
		{"unknown", admin, memoryScope{Type: "other", ID: "x"}, false, 400},
		{"whitespace", admin, memoryScope{Type: "project", ID: " x "}, false, 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := authorizeMemoryScope(context.Background(), tc.user, tc.scope, tc.submit, checkBot)
			if tc.status == 0 {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			var he *httpx.Error
			if !errors.As(err, &he) || he.Status != tc.status {
				t.Fatalf("got %v, want %d", err, tc.status)
			}
		})
	}
	if err := authorizeMemoryScope(context.Background(), user, memoryScope{Type: "bot", ID: "visible"}, false, nil); err == nil {
		t.Fatal("missing bot checker must deny")
	}
}
