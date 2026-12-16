package im

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/internal/testdb"
)

func TestParseTaskCommand(t *testing.T) {
	cases := []struct {
		text, desc string
		ok         bool
	}{
		{"/任务 排查订单服务 5xx", "排查订单服务 5xx", true},
		{"@Warden /任务：重启 order-api", "重启 order-api", true},
		{"／任务 看看日志", "看看日志", true},
		{"/TASK check pods", "check pods", true},
		{"/任务", "", true},
		{"/任务列表", "", false},
		{"帮我看看", "", false},
		{"@Warden", "", false},
	}
	for _, c := range cases {
		desc, ok := ParseTaskCommand(c.text)
		if desc != c.desc || ok != c.ok {
			t.Errorf("ParseTaskCommand(%q) = %q,%v want %q,%v", c.text, desc, ok, c.desc, c.ok)
		}
	}
}

// IM "/任务" only creates a draft for a bound user; it never submits a requirement,
// issues a grant or starts a task, and replays are dropped.
func TestTaskIntakeDrafts(t *testing.T) {
	pool := testdb.Open(t)
	ctx := context.Background()
	user := testdb.User(t, pool, "im-task-user", "sre", nil, charter.Scope{Clusters: []string{"lab"}})
	store := Store{pool}
	if err := store.Bind(ctx, "tenant", "ou_bound", user); err != nil {
		t.Fatal(err)
	}
	adapter := &fakeReceiptAdapter{}
	intake := TaskIntake{Store: store, Adapter: adapter, Origin: "https://warden.example", Tenant: "tenant", Enabled: true}
	msg := func(event, open, chatType string, mentioned bool, text string) TaskMessage {
		return TaskMessage{Tenant: "tenant", EventID: event, OpenID: open, ChatID: "oc_" + event, ChatType: chatType, MessageID: "om_" + event, Text: text, MentionedBot: mentioned}
	}
	count := func(query string, args ...any) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Bound user, direct message: a draft owned by the user plus a link card.
	id, err := intake.HandleMessage(ctx, msg("e1", "ou_bound", "p2p", false, "/任务 排查 order-api password=hunter2"))
	if err != nil || id == "" {
		t.Fatalf("bound: %q %v", id, err)
	}
	var owner, input, kind string
	if err := pool.QueryRow(ctx, `SELECT user_id::text,input,source->>'kind' FROM request_drafts WHERE id=$1`, id).Scan(&owner, &input, &kind); err != nil ||
		owner != user || kind != "im" || !strings.Contains(input, "order-api") {
		t.Fatalf("draft: %s %q %s %v", owner, input, kind, err)
	}
	if adapter.calls != 1 || adapter.chat != "oc_e1" || !strings.Contains(string(adapter.card), "/#/requests/new?draft="+id) ||
		strings.Contains(string(adapter.card), "hunter2") {
		t.Fatalf("card: calls=%d chat=%s card=%s", adapter.calls, adapter.chat, adapter.card)
	}
	if n := count(`SELECT count(*) FROM audit_log WHERE action='request.draft.create' AND target=$1`, "request_draft:"+id); n != 1 {
		t.Fatalf("draft audit: %d", n)
	}

	// Replayed event: no second draft, no second card.
	if again, err := intake.HandleMessage(ctx, msg("e1", "ou_bound", "p2p", false, "/任务 排查 order-api password=hunter2")); !errors.Is(err, ErrUnavailable) || again != "" {
		t.Fatalf("replay: %q %v", again, err)
	}
	if n := count(`SELECT count(*) FROM request_drafts`); n != 1 || adapter.calls != 1 {
		t.Fatalf("replay created drafts=%d calls=%d", n, adapter.calls)
	}

	// Group message without @: ignored entirely (not even recorded as inbound).
	if id, err := intake.HandleMessage(ctx, msg("e2", "ou_bound", "group", false, "/任务 群里没@")); err != nil || id != "" {
		t.Fatalf("group without mention: %q %v", id, err)
	}
	if n := count(`SELECT count(*) FROM request_drafts`); n != 1 || adapter.calls != 1 {
		t.Fatalf("group created drafts=%d calls=%d", n, adapter.calls)
	}
	// Group message with @: drafted.
	if id, err := intake.HandleMessage(ctx, msg("e3", "ou_bound", "group", true, "@Warden /任务 群里@了")); err != nil || id == "" {
		t.Fatalf("group with mention: %q %v", id, err)
	}

	// Not a command: ignored.
	if id, err := intake.HandleMessage(ctx, msg("e4", "ou_bound", "p2p", false, "你好")); err != nil || id != "" {
		t.Fatalf("plain text: %q %v", id, err)
	}

	// Unbound sender: refused with a card, audited, no draft.
	before := adapter.calls
	if id, err := intake.HandleMessage(ctx, msg("e5", "ou_stranger", "p2p", false, "/任务 我没绑定")); !errors.Is(err, ErrUnbound) || id != "" {
		t.Fatalf("unbound: %q %v", id, err)
	}
	if adapter.calls != before+1 || !strings.Contains(string(adapter.card), "尚未与 Warden 账号绑定") {
		t.Fatalf("unbound card: %d %s", adapter.calls, adapter.card)
	}
	if n := count(`SELECT count(*) FROM audit_log WHERE action='request.draft.rejected' AND detail->>'reason'='unbound'`); n != 1 {
		t.Fatalf("unbound audit: %d", n)
	}

	// Revoked binding behaves as unbound.
	if _, err := pool.Exec(ctx, `UPDATE im_bindings SET revoked_at=clock_timestamp() WHERE open_id='ou_bound'`); err != nil {
		t.Fatal(err)
	}
	if id, err := intake.HandleMessage(ctx, msg("e6", "ou_bound", "p2p", false, "/任务 绑定已撤销")); !errors.Is(err, ErrUnbound) || id != "" {
		t.Fatalf("revoked: %q %v", id, err)
	}

	// Wrong tenant and disabled intake.
	if _, err := intake.HandleMessage(ctx, TaskMessage{Tenant: "other", EventID: "e7", OpenID: "ou_bound", ChatID: "c", ChatType: "p2p", MessageID: "m", Text: "/任务 x"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("tenant: %v", err)
	}
	off := intake
	off.Enabled = false
	if id, err := off.HandleMessage(ctx, msg("e8", "ou_bound", "p2p", false, "/任务 关闭")); err != nil || id != "" {
		t.Fatalf("disabled: %q %v", id, err)
	}

	if n := count(`SELECT (SELECT count(*) FROM plan_requests)+(SELECT count(*) FROM execution_grants)+(SELECT count(*) FROM tasks)`); n != 0 {
		t.Fatalf("IM intake must not submit, grant or execute: %d rows", n)
	}
}
