package audit

import (
	"context"
	"os"
	"testing"

	"github.com/yangguangdijia/warden/internal/db"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// Requires WARDEN_TEST_DATABASE_URL pointing at a disposable database.
func TestChain(t *testing.T) {
	url := os.Getenv("WARDEN_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("WARDEN_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	before, err := Verify(ctx, pool)
	if err != nil || !before.OK {
		t.Fatalf("chain broken before test: %+v %v", before, err)
	}
	for i := 0; i < 3; i++ {
		if err := Record(ctx, pool, Entry{Actor: "test", Action: "test.append", Target: "test:chain", Detail: map[string]any{"i": i}}); err != nil {
			t.Fatal(err)
		}
	}
	traceCtx := httpx.WithTraceID(ctx, "audit-test-trace")
	detail := map[string]any{"test": true}
	if err := Record(traceCtx, pool, Entry{Actor: "test", Action: "test.trace", Detail: detail}); err != nil {
		t.Fatal(err)
	}
	if _, ok := detail["trace_id"]; ok {
		t.Fatal("Record mutated caller detail")
	}
	var trace string
	if err := pool.QueryRow(ctx, `SELECT detail->>'trace_id' FROM audit_log WHERE action='test.trace' ORDER BY seq DESC LIMIT 1`).Scan(&trace); err != nil || trace != "audit-test-trace" {
		t.Fatalf("trace = %q, err = %v", trace, err)
	}
	if err := Record(traceCtx, pool, Entry{Actor: "test", Action: "test.trace.override", Detail: map[string]any{"trace_id": "explicit"}}); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT detail->>'trace_id' FROM audit_log WHERE action='test.trace.override' ORDER BY seq DESC LIMIT 1`).Scan(&trace); err != nil || trace != "explicit" {
		t.Fatalf("explicit trace = %q, err = %v", trace, err)
	}
	after, err := Verify(ctx, pool)
	if err != nil || !after.OK || after.Count != before.Count+5 || after.Head == before.Head {
		t.Fatalf("unexpected verify result %+v %v", after, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE audit_log SET actor='evil' WHERE seq=$1`, after.Count); err == nil {
		t.Fatal("audit_log must reject UPDATE")
	}
	if _, err := pool.Exec(ctx, `DELETE FROM audit_log WHERE seq=$1`, after.Count); err == nil {
		t.Fatal("audit_log must reject DELETE")
	}
}
