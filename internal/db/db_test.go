package db

import (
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
