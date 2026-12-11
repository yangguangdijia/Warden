package api

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/internal/httpx"
)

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
