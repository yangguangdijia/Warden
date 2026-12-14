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
	user := &bots.User{ID: "alice", Team: "sre"}
	other := &bots.User{ID: "dave", Team: "other"}
	noTeam := &bots.User{ID: "erin"}
	admin := &bots.User{ID: "admin", Roles: []string{"admin"}}
	security := &bots.User{ID: "security", Roles: []string{"security"}}
	auditor := &bots.User{ID: "aud", Roles: []string{"auditor"}}
	lead := &bots.User{ID: "lena", Team: "sre", Roles: []string{"lead"}}
	otherLead := &bots.User{ID: "olaf", Team: "other", Roles: []string{"lead"}}
	teamlessLead := &bots.User{ID: "tom", Roles: []string{"lead"}}
	acl := memoryBotACL{
		see: func(_ context.Context, u *bots.User, id string) error {
			if id == "visible" || id == "owned" || u.Has("admin") || u.Has("security") {
				return nil
			}
			return httpx.Errf(http.StatusNotFound, "bot_not_found", "not found")
		},
		own: func(_ context.Context, u *bots.User, id string) error {
			if id == "owned" && u.ID == "alice" {
				return nil
			}
			return httpx.Errf(http.StatusForbidden, "forbidden", "not owner")
		},
	}
	cases := []struct {
		name   string
		user   *bots.User
		scope  memoryScope
		access memoryAccess
		status int
	}{
		{"missing user", nil, memoryScope{Type: "global", ID: "global"}, memoryRead, 401},
		{"global read", user, memoryScope{Type: "global", ID: "global"}, memoryRead, 0},
		{"global submit denied", user, memoryScope{Type: "global", ID: "global"}, memorySubmit, 403},
		{"global review denied", user, memoryScope{Type: "global", ID: "global"}, memoryReview, 403},
		{"global admin submit", admin, memoryScope{Type: "global", ID: "global"}, memorySubmit, 0},
		{"global bad id", admin, memoryScope{Type: "global", ID: "x"}, memoryRead, 400},
		{"own user", user, memoryScope{Type: "user", ID: "alice"}, memorySubmit, 0},
		{"own user review denied", user, memoryScope{Type: "user", ID: "alice"}, memoryReview, 403},
		{"other user", user, memoryScope{Type: "user", ID: "bob"}, memoryRead, 403},
		{"security other user", security, memoryScope{Type: "user", ID: "bob"}, memoryReview, 0},
		{"team member reads project", user, memoryScope{Type: "project", ID: "sre"}, memoryRead, 0},
		{"team member submits project", user, memoryScope{Type: "project", ID: "sre"}, memorySubmit, 0},
		{"team member cannot review project", user, memoryScope{Type: "project", ID: "sre"}, memoryReview, 403},
		{"cross team project hidden", other, memoryScope{Type: "project", ID: "sre"}, memoryRead, 404},
		{"no team never matches", noTeam, memoryScope{Type: "project", ID: "sre"}, memoryRead, 404},
		{"auditor has no project read", auditor, memoryScope{Type: "project", ID: "sre"}, memoryRead, 404},
		{"team lead reviews own team project", lead, memoryScope{Type: "project", ID: "sre"}, memoryReview, 0},
		{"team lead reads own team project", lead, memoryScope{Type: "project", ID: "sre"}, memoryRead, 0},
		{"other team lead cannot see project", otherLead, memoryScope{Type: "project", ID: "sre"}, memoryReview, 404},
		{"teamless lead has no project access", teamlessLead, memoryScope{Type: "project", ID: "sre"}, memoryReview, 404},
		{"team lead cannot review global", lead, memoryScope{Type: "global", ID: "global"}, memoryReview, 403},
		{"team lead cannot review other user", lead, memoryScope{Type: "user", ID: "alice"}, memoryReview, 403},
		{"team lead cannot review unowned bot", lead, memoryScope{Type: "bot", ID: "visible"}, memoryReview, 403},
		{"admin project review", admin, memoryScope{Type: "project", ID: "p"}, memoryReview, 0},
		{"security project review", security, memoryScope{Type: "project", ID: "p"}, memoryReview, 0},
		{"visible bot read", user, memoryScope{Type: "bot", ID: "visible"}, memoryRead, 0},
		{"visible bot review needs owner", user, memoryScope{Type: "bot", ID: "visible"}, memoryReview, 403},
		{"owner reviews bot", user, memoryScope{Type: "bot", ID: "owned"}, memoryReview, 0},
		{"admin reviews bot", admin, memoryScope{Type: "bot", ID: "other"}, memoryReview, 0},
		{"invisible bot", other, memoryScope{Type: "bot", ID: "other"}, memoryRead, 404},
		{"invisible bot review", other, memoryScope{Type: "bot", ID: "other"}, memoryReview, 404},
		{"missing id", admin, memoryScope{Type: "user", ID: ""}, memoryRead, 400},
		{"unknown", admin, memoryScope{Type: "other", ID: "x"}, memoryRead, 400},
		{"whitespace", admin, memoryScope{Type: "project", ID: " x "}, memoryRead, 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := authorizeMemoryScope(context.Background(), tc.user, tc.scope, tc.access, acl)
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
	if err := authorizeMemoryScope(context.Background(), user, memoryScope{Type: "bot", ID: "visible"}, memoryRead, memoryBotACL{}); err == nil {
		t.Fatal("missing bot checker must deny")
	}
	if err := authorizeMemoryScope(context.Background(), user, memoryScope{Type: "bot", ID: "owned"}, memoryReview, memoryBotACL{see: acl.see}); err == nil {
		t.Fatal("missing owner checker must deny review")
	}
}

// Mem0 recall must never be consulted for a scope the caller cannot read.
func TestMem0RecallCrossTeamDenied(t *testing.T) {
	s := New(nil, nil, nil, nil, false)
	calls := 0
	s.SetMemoryRecall(func(context.Context, memory.Scope, string, int) ([]memory.Memory, bool, string, error) {
		calls++
		return []memory.Memory{}, false, "", nil
	})
	mux := http.NewServeMux()
	s.memoryRoutes(mux)
	for _, u := range []*bots.User{{ID: "dave", Team: "other"}, {ID: "erin"}} {
		r := httptest.NewRequest("GET", "/api/memory/recall?scope_type=project&scope_id=sre&q=needle", nil)
		r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, u))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != http.StatusNotFound || calls != 0 {
			t.Fatalf("cross-team recall leaked: user=%s status=%d calls=%d", u.ID, w.Code, calls)
		}
	}
	r := httptest.NewRequest("GET", "/api/memory/recall?scope_type=project&scope_id=sre&q=needle", nil)
	r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, &bots.User{ID: "alice", Team: "sre"}))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != http.StatusOK || calls != 1 {
		t.Fatalf("team member recall: status=%d calls=%d body=%s", w.Code, calls, w.Body.String())
	}
}
