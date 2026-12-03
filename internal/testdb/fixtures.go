package testdb

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/core/charter"
)

// User inserts a local account and returns its id.
func User(t testing.TB, pool *pgxpool.Pool, username, team string, platformRoles []string, scopes charter.Scope) string {
	t.Helper()
	if platformRoles == nil {
		platformRoles = []string{}
	}
	sc, _ := json.Marshal(scopes)
	var id string
	if err := pool.QueryRow(context.Background(), `INSERT INTO users(username, display_name, team, roles, scopes)
		VALUES ($1,$1,$2,$3,$4) RETURNING id`, username, team, platformRoles, sc).Scan(&id); err != nil {
		t.Fatalf("user %s: %v", username, err)
	}
	return id
}

// NewCharter returns a valid Charter that callers may adjust before calling Bot.
func NewCharter(name, owner, role string, scope charter.Scope, allow []string) *charter.Charter {
	return &charter.Charter{APIVersion: "warden/v1", Kind: "Charter",
		Metadata: charter.Metadata{Name: name, Owner: owner},
		Spec: charter.Spec{Role: role, Scope: scope,
			Autonomy: charter.Autonomy{Level: "L2", MaxLevel: "L3"},
			Tools:    charter.Tools{Allow: allow},
			Risk:     charter.Risk{Change: "require_approval", High: "require_approval"},
			Sandbox:  charter.Sandbox{MaxLevel: "S1"},
			Output:   charter.Output{Language: "zh-CN", Format: "结论-证据-方案-风险"},
			Expires:  "2099-01-01"}}
}

// BotSpec describes a Bot fixture.
type BotSpec struct {
	Name, Role, OwnerID, Team, Status string
	Trust                             int
	Charter                           *charter.Charter
}

// Bot inserts a Bot with an active version 1 and returns its id.
func Bot(t testing.TB, pool *pgxpool.Pool, s BotSpec) string {
	t.Helper()
	if s.Status == "" {
		s.Status = "running"
	}
	if err := s.Charter.Validate(); err != nil {
		t.Fatalf("bot %s charter: %v", s.Name, err)
	}
	ctx := context.Background()
	var botID, charterID string
	if err := pool.QueryRow(ctx, `INSERT INTO bots(name, display_name, owner_id, team, role, status, trust_level, current_version)
		VALUES ($1,$1,$2,$3,$4,$5,$6,1) RETURNING id`, s.Name, s.OwnerID, s.Team, s.Role, s.Status, s.Trust).Scan(&botID); err != nil {
		t.Fatalf("bot %s: %v", s.Name, err)
	}
	spec, _ := json.Marshal(s.Charter.Spec)
	if err := pool.QueryRow(ctx, `INSERT INTO charters(bot_id, version, yaml, spec, digest) VALUES ($1,1,$2,$3,$4) RETURNING id`,
		botID, s.Charter.YAML(), spec, s.Charter.Digest()).Scan(&charterID); err != nil {
		t.Fatalf("charter %s: %v", s.Name, err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO bot_versions(bot_id, version, charter_id, prompt, status) VALUES ($1,1,$2,'test prompt','active')`,
		botID, charterID); err != nil {
		t.Fatalf("version %s: %v", s.Name, err)
	}
	return botID
}
