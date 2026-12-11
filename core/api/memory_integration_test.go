package api_test

import (
	"context"
	"testing"
	"time"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/memory"
	"github.com/yangguangdijia/warden/internal/testdb"
)

func TestMemoryGovernanceAPIIntegration(t *testing.T) {
	e, token := newAPI(t)
	testdb.User(t, e.pool, "memory-admin", "", []string{"admin"}, charter.Scope{})
	testdb.User(t, e.pool, "memory-security", "", []string{"security"}, charter.Scope{})
	testdb.User(t, e.pool, "memory-auditor", "", []string{"auditor"}, charter.Scope{})
	alice, carol, dave, admin, security, auditor := token("alice"), token("carol"), token("dave"), token("memory-admin"), token("memory-security"), token("memory-auditor")
	var aliceID, botID string
	if err := e.pool.QueryRow(context.Background(), `SELECT id::text FROM users WHERE username='alice'`).Scan(&aliceID); err != nil {
		t.Fatal(err)
	}
	if err := e.pool.QueryRow(context.Background(), `SELECT id::text FROM bots WHERE name='order-sre'`).Scan(&botID); err != nil {
		t.Fatal(err)
	}
	call := func(tok, method, path string, body, out any, want int) {
		t.Helper()
		if got := e.call(t, tok, method, path, body, out); got != want {
			t.Fatalf("%s %s: got %d want %d", method, path, got, want)
		}
	}
	scope := map[string]string{"type": "user", "id": aliceID}
	candidate := func(key, content string) string {
		t.Helper()
		var out struct {
			Candidate memory.Candidate `json:"candidate"`
		}
		call(alice, "POST", "/api/memory/candidates", map[string]any{"scope": scope, "key": key, "content": content}, &out, 201)
		return out.Candidate.ID
	}
	recall := func(tok string, n int) {
		t.Helper()
		var out struct {
			Memories []memory.Memory `json:"memories"`
		}
		call(tok, "GET", "/api/memory/recall?scope_type=user&scope_id="+aliceID, nil, &out, 200)
		if len(out.Memories) != n {
			t.Fatalf("recall got %+v", out.Memories)
		}
	}
	call(dave, "GET", "/api/memory/recall?scope_type=user&scope_id="+aliceID, nil, nil, 403)
	call(alice, "GET", "/api/memory/candidates", nil, nil, 403)
	call(auditor, "GET", "/api/memory/candidates", nil, nil, 200)
	call(alice, "POST", "/api/memory/candidates", map[string]any{"scope": map[string]string{"type": "global", "id": "global"}, "key": "x", "content": "x"}, nil, 403)
	call(dave, "GET", "/api/memory/recall?scope_type=bot&scope_id="+botID, nil, nil, 404)
	call(carol, "GET", "/api/memory/recall?scope_type=bot&scope_id="+botID, nil, nil, 200)
	call(alice, "GET", "/api/memory/recall?scope_type=project&scope_id=one", nil, nil, 403)
	id := candidate("key", "secret one")
	recall(alice, 0)
	call(alice, "POST", "/api/memory/candidates/"+id+"/approve", map[string]any{}, nil, 403)
	var approved struct {
		Memory memory.Memory `json:"memory"`
	}
	call(security, "POST", "/api/memory/candidates/"+id+"/approve", map[string]any{}, &approved, 200)
	recall(alice, 1)
	id2 := candidate("key", "secret two")
	var conflict struct {
		Error struct {
			MemoryID string `json:"memoryId"`
		} `json:"error"`
	}
	call(admin, "POST", "/api/memory/candidates/"+id2+"/approve", map[string]any{}, &conflict, 409)
	if conflict.Error.MemoryID != approved.Memory.ID {
		t.Fatalf("conflict %+v", conflict)
	}
	var replaced struct {
		Memory memory.Memory `json:"memory"`
	}
	call(admin, "POST", "/api/memory/candidates/"+id2+"/approve", map[string]any{"replaceExisting": true}, &replaced, 200)
	if replaced.Memory.SupersedesID == nil || *replaced.Memory.SupersedesID != approved.Memory.ID {
		t.Fatalf("replacement %+v", replaced)
	}
	reject := candidate("reject", "rejected")
	call(admin, "POST", "/api/memory/candidates/"+reject+"/reject", map[string]any{"note": "no"}, nil, 200)
	expires := candidate("expires", "temporary")
	deadline := time.Now().Add(time.Hour)
	var exp struct {
		Memory memory.Memory `json:"memory"`
	}
	call(admin, "POST", "/api/memory/candidates/"+expires+"/approve", map[string]any{"expiresAt": deadline}, &exp, 200)
	if _, err := e.pool.Exec(context.Background(), `UPDATE memories SET expires_at=now()-interval '1 second' WHERE id=$1`, exp.Memory.ID); err != nil {
		t.Fatal(err)
	}
	recall(alice, 1)
	call(security, "POST", "/api/memory/sweep-expired", nil, nil, 403)
	var swept struct {
		Expired int `json:"expired"`
	}
	call(admin, "POST", "/api/memory/sweep-expired", nil, &swept, 200)
	if swept.Expired != 1 {
		t.Fatal(swept)
	}
	call(admin, "POST", "/api/memory/"+replaced.Memory.ID+"/forget", map[string]any{"reason": "remove"}, nil, 200)
	recall(alice, 0)
	call(alice, "POST", "/api/memory/candidates", map[string]any{"scope": scope, "key": "again", "content": "secret two"}, nil, 409)
	var exported struct {
		Tombstones []memory.Tombstone `json:"tombstones"`
	}
	call(admin, "GET", "/api/memory/tombstones", nil, &exported, 200)
	if len(exported.Tombstones) != 1 {
		t.Fatalf("unexpected tombstones: %+v", exported)
	}
	call(security, "POST", "/api/memory/tombstones/apply", exported, nil, 200)
}
