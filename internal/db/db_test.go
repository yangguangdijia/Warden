package db

import (
	"fmt"
	"strings"
	"testing"
)

func TestExecutionGrantsMigrationEmbedded(t *testing.T) {
	raw, err := migrations.ReadFile("migrations/009_execution_grants.sql")
	if err != nil {
		t.Fatalf("missing embedded 009_execution_grants.sql: %v", err)
	}
	sql := string(raw)
	required := []string{
		"CREATE TABLE execution_grants",
		"CREATE TABLE execution_grant_uses",
		"CHECK (decision IN ('return', 'reject', 'approve'))",
		"UNIQUE (plan_id, revision)",
		"UNIQUE (plan_id, issued_by_user_id, idempotency_key)",
		"CHECK (issued_by_user_id <> requested_by)",
		"ADD COLUMN IF NOT EXISTS grant_id uuid UNIQUE REFERENCES execution_grants(id)",
		"CREATE FUNCTION protect_execution_grants()",
		"CREATE TRIGGER protect_execution_grants_trigger",
	}
	for _, needle := range required {
		if !strings.Contains(sql, needle) {
			t.Errorf("009_execution_grants.sql missing required clause: %q", needle)
		}
	}
}

// Migration files are numbered 001, 002, ... with no gaps and no two files sharing a number:
// they apply in file-name order, so a duplicated number would make the order depend on the suffix.
func TestMigrationNumbersAreUniqueAndContiguous(t *testing.T) {
	names, err := EmbeddedMigrationNames()
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range names {
		want := fmt.Sprintf("%03d_", i+1)
		if !strings.HasPrefix(name, want) {
			t.Fatalf("migration %d is %s, want prefix %s (duplicate or missing number)", i+1, name, want)
		}
	}
}
