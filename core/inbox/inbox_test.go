package inbox_test

import (
	"context"
	"testing"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/inbox"
	"github.com/yangguangdijia/warden/internal/testdb"
)

func TestInbox(t *testing.T) {
	pool := testdb.Open(t)
	ctx := context.Background()
	alice := testdb.User(t, pool, "alice", "", nil, charter.Scope{})
	bob := testdb.User(t, pool, "bob", "", nil, charter.Scope{})
	for _, title := range []string{"a", "b"} {
		if err := inbox.Add(ctx, pool, alice, "mission", title, "body", "#/missions/1"); err != nil {
			t.Fatal(err)
		}
	}
	if err := inbox.Add(ctx, pool, bob, "task", "c", "", ""); err != nil {
		t.Fatal(err)
	}
	list, err := inbox.List(ctx, pool, alice, true, 10)
	if err != nil || len(list) != 2 || list[0].Title != "b" {
		t.Fatalf("list: %v %+v", err, list)
	}
	if n, err := inbox.MarkRead(ctx, pool, bob, []string{list[0].ID}, false); err != nil || n != 0 {
		t.Fatalf("bob must not mark alice's notes: n=%d err=%v", n, err)
	}
	if n, _ := inbox.MarkRead(ctx, pool, alice, []string{list[0].ID}, false); n != 1 {
		t.Fatalf("mark one: %d", n)
	}
	if n, _ := inbox.Unread(ctx, pool, alice); n != 1 {
		t.Fatalf("unread after one: %d", n)
	}
	if n, _ := inbox.MarkRead(ctx, pool, alice, nil, true); n != 1 {
		t.Fatalf("mark all: %d", n)
	}
	if n, _ := inbox.Unread(ctx, pool, bob); n != 1 {
		t.Fatalf("bob unread: %d", n)
	}
}
