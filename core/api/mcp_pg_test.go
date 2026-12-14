package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/internal/testdb"
)

func mcpPGServer(t *testing.T, pool *pgxpool.Pool, u *bots.User) *httptest.Server {
	t.Helper()
	handler := New(pool, nil, nil, nil, false).mcpHandler()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, u)))
	}))
	t.Cleanup(ts.Close)
	return ts
}

// TestMCPCancellationAbortsPostgresQuery proves the tool handler runs its SQL on the
// request context: a client-side cancel aborts a query that is blocked in Postgres.
func TestMCPCancellationAbortsPostgresQuery(t *testing.T) {
	pool := testdb.Open(t)
	ctx, cancelAll := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelAll()
	id := testdb.User(t, pool, "mcp-cancel", "sre", nil, charter.Scope{})
	session := mcpTestConnect(t, mcpPGServer(t, pool, &bots.User{ID: id, Username: "mcp-cancel", Roles: []string{"member"}}).URL)

	locker, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer locker.Rollback(context.Background())
	if _, err := locker.Exec(ctx, `LOCK TABLE bots IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	callCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := session.CallTool(callCtx, &mcp.CallToolParams{Name: "list_bots", Arguments: map[string]any{}})
		result <- err
	}()
	waiting := func() (int, error) {
		var n int
		err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE relation='bots'::regclass AND NOT granted`).Scan(&n)
		return n, err
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		n, err := waiting()
		if err != nil {
			t.Fatal(err)
		}
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("list_bots query never blocked on the table lock")
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("client error = %v, want context canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("client call did not return after cancel")
	}
	// The lock is still held, so the waiter can only disappear if Postgres cancelled it.
	deadline = time.Now().Add(10 * time.Second)
	for {
		n, err := waiting()
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("database query kept waiting after MCP cancellation")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := locker.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := session.ListTools(ctx, nil); err != nil {
		t.Fatalf("session unusable after cancellation: %v", err)
	}
}

func TestMCPListApprovalsMatchesWebVisibility(t *testing.T) {
	pool := testdb.Open(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	carol := testdb.User(t, pool, "carol", "sre", nil, charter.Scope{})
	testdb.User(t, pool, "dave", "sre", nil, charter.Scope{})
	insert := `INSERT INTO approvals(kind,target_id,title,summary,digest,required,status,requested_by) VALUES ('change',gen_random_uuid(),$1,'{}','d','{}','pending',$2)`
	for _, row := range [][2]string{{"mine", "carol"}, {"theirs", "dave"}} {
		if _, err := pool.Exec(ctx, insert, row[0], row[1]); err != nil {
			t.Fatal(err)
		}
	}
	session := mcpTestConnect(t, mcpPGServer(t, pool, &bots.User{ID: carol, Username: "carol", Roles: []string{"member"}}).URL)
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "list_approvals", Arguments: map[string]any{}})
	if err != nil || res.IsError {
		t.Fatalf("list_approvals: %v %#v", err, res)
	}
	var rows []map[string]any
	if err := json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0]["title"] != "mine" {
		t.Fatalf("visible approvals = %v, want only the one carol requested", rows)
	}
}
