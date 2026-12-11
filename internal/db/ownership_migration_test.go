package db

import (
	"strings"
	"testing"
)

func TestSandboxOwnershipMigrationEmbedded(t *testing.T) {
	b, err := migrations.ReadFile("migrations/010_sandbox_ownership.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(b)
	for _, fragment := range []string{
		"CREATE TABLE sandbox_containers", "container_uid       text PRIMARY KEY", "engine_id           text NOT NULL", "owner_daemon_id     text NOT NULL",
		"delete_retryable    boolean NOT NULL DEFAULT false", "delete_audit        jsonb", "state IN ('creating','pooled','claimed','destroying','destroyed')", "sandbox_id          text UNIQUE", "claimed_at          timestamptz,",
		"CREATE INDEX sandbox_containers_engine_state ON sandbox_containers(engine_id, state, owner_daemon_id, image)",
		"CREATE INDEX sandbox_containers_task ON sandbox_containers(task_id) WHERE task_id IS NOT NULL",
	} {
		if !strings.Contains(sql, fragment) {
			t.Errorf("migration missing %q", fragment)
		}
	}
	for _, forbidden := range []string{"sandbox_daemons", "fencing_epoch", "lease_expires_at"} {
		if strings.Contains(sql, forbidden) {
			t.Errorf("v1 field %q remains", forbidden)
		}
	}
}
