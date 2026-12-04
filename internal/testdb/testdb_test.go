package testdb_test

import (
	"context"
	"testing"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/internal/testdb"
)

func TestOpenAppliesP1Schema(t *testing.T) {
	pool := testdb.Open(t)
	ctx := context.Background()
	for _, table := range []string{"missions", "resource_locks", "watches", "signals", "notifications"} {
		var ok bool
		if err := pool.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, table).Scan(&ok); err != nil || !ok {
			t.Fatalf("table %s missing (err=%v)", table, err)
		}
	}
	for _, col := range []string{"mission_id", "depends_on", "delegated_by", "depth", "trust_cap", "scope_cap", "context", "signal_id", "intent_input"} {
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = 'tasks' AND column_name = $1`, col).Scan(&n); err != nil || n != 1 {
			t.Errorf("tasks.%s missing (n=%d err=%v)", col, n, err)
		}
	}
	var roles int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM roles`).Scan(&roles); err != nil || roles < 2 {
		t.Fatalf("roles not synced: %d %v", roles, err)
	}
}

func TestSchemasAreIsolated(t *testing.T) {
	a, b := testdb.Open(t), testdb.Open(t)
	testdb.User(t, a, "alice", "", nil, charter.Scope{})
	var n int
	if err := b.QueryRow(context.Background(), `SELECT count(*) FROM users`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("schema b sees %d users from schema a (err=%v)", n, err)
	}
}

func TestBotFixture(t *testing.T) {
	pool := testdb.Open(t)
	scope := charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}}
	owner := testdb.User(t, pool, "alice", "sre", nil, scope)
	c := testdb.NewCharter("order-sre", "alice", "k8s-troubleshooter", scope, []string{"k8s.read.*"})
	id := testdb.Bot(t, pool, testdb.BotSpec{Name: "order-sre", Role: "k8s-troubleshooter", OwnerID: owner, Trust: 2, Charter: c})
	var status, yaml string
	var trust, version int
	err := pool.QueryRow(context.Background(), `SELECT b.status, b.trust_level, b.current_version, c.yaml
		FROM bots b JOIN bot_versions v ON v.bot_id=b.id AND v.version=b.current_version JOIN charters c ON c.id=v.charter_id
		WHERE b.id=$1`, id).Scan(&status, &trust, &version, &yaml)
	if err != nil || status != "running" || trust != 2 || version != 1 {
		t.Fatalf("bot fixture: status=%s trust=%d version=%d err=%v", status, trust, version, err)
	}
	if _, err := charter.Parse(yaml); err != nil {
		t.Fatalf("stored charter invalid: %v", err)
	}
}
