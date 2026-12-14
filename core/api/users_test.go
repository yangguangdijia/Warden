package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/users"
	"github.com/yangguangdijia/warden/internal/ids"
	"github.com/yangguangdijia/warden/internal/testdb"
)

func TestUserAdminAndForcedPasswordChange(t *testing.T) {
	pool := testdb.Open(t)
	ctx := context.Background()
	srv := New(pool, nil, nil, nil, false)
	handler := srv.Handler()
	adminID := testdb.User(t, pool, "root", "", []string{"admin"}, charter.Scope{})
	session := func(userID string) string {
		token := ids.Secret(32)
		if _, err := pool.Exec(ctx, `INSERT INTO user_sessions(token_hash,user_id,expires_at) VALUES ($1,$2,now()+interval '1 hour')`, ids.SHA256(token), userID); err != nil {
			t.Fatal(err)
		}
		return token
	}
	do := func(method, path, cookie, body string, origin bool) (int, map[string]any) {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Host = "warden.test"
		if origin {
			req.Header.Set("Origin", "http://warden.test")
		}
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: cookieName, Value: cookie})
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		out := map[string]any{}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	admin := session(adminID)
	if code, _ := do("POST", "/api/admin/users", admin, `{"username":"bob"}`, false); code != http.StatusForbidden {
		t.Fatalf("cookie write without Origin must be refused, got %d", code)
	}
	if code, _ := do("POST", "/api/admin/users", admin, `{"username":"bob"}`, true); code != http.StatusCreated {
		t.Fatalf("create user: %d", code)
	}
	bobID, err := users.Service{Pool: pool}.FindID(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}
	bob := session(bobID)
	if code, out := do("GET", "/api/admin/users", bob, "", false); code != http.StatusForbidden {
		t.Fatalf("non-admin listed users: %d %v", code, out)
	}
	code, out := do("GET", "/api/overview", bob, "", false)
	if code != http.StatusForbidden || out["error"].(map[string]any)["code"] != "password_change_required" {
		t.Fatalf("forced change not enforced: %d %v", code, out)
	}
	if code, out := do("GET", "/api/me", bob, "", false); code != http.StatusOK || out["mustChangePassword"] != true {
		t.Fatalf("me: %d %v", code, out)
	}
	if code, _ := do("POST", "/api/admin/users/"+adminID+"/disable", admin, "", true); code != http.StatusConflict {
		t.Fatalf("self-disable via API: %d", code)
	}
	if code, _ := do("POST", "/api/admin/users/"+bobID+"/disable", admin, "", true); code != http.StatusOK {
		t.Fatalf("disable: %d", code)
	}
	if code, _ := do("GET", "/api/me", bob, "", false); code != http.StatusUnauthorized {
		t.Fatalf("disabled user still signed in: %d", code)
	}
}
