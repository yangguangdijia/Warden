package users_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/users"
	"github.com/yangguangdijia/warden/internal/testdb"
)

func TestPasswordPolicy(t *testing.T) {
	for _, p := range []string{"", "short", strings.Repeat("x", 11), strings.Repeat("x", 73)} {
		if users.ValidatePassword(p) == nil {
			t.Fatalf("accepted %d-byte password", len(p))
		}
	}
	if err := users.ValidatePassword(users.TemporaryPassword()); err != nil {
		t.Fatalf("temporary password violates policy: %v", err)
	}
}

func TestBootstrapCreatesOneAdminWithPasswordFile(t *testing.T) {
	pool := testdb.Open(t)
	ctx := context.Background()
	dir := t.TempDir()
	svc := users.Service{Pool: pool}
	cfg := users.BootstrapConfig{Enabled: true, Username: "admin", DataDir: dir}
	res, err := svc.Bootstrap(ctx, cfg)
	if err != nil || !res.Created || res.PasswordFile == "" {
		t.Fatalf("bootstrap: %+v %v", res, err)
	}
	info, err := os.Stat(res.PasswordFile)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("password file: %v %v", info, err)
	}
	b, _ := os.ReadFile(res.PasswordFile)
	var hash string
	var must bool
	if err := pool.QueryRow(ctx, `SELECT password_hash, must_change_password FROM users WHERE username='admin' AND 'admin'=ANY(roles)`).Scan(&hash, &must); err != nil {
		t.Fatal(err)
	}
	if !must || bcrypt.CompareHashAndPassword([]byte(hash), []byte(strings.TrimSpace(string(b)))) != nil {
		t.Fatal("bootstrap admin must use the written password and be forced to change it")
	}
	again, err := svc.Bootstrap(ctx, cfg)
	if err != nil || again.Created {
		t.Fatalf("second bootstrap must be a no-op: %+v %v", again, err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".initial-admin-*")); len(left) != 0 {
		t.Fatalf("temporary files left behind: %v", left)
	}
	if err := cfg.RemoveInitialPassword(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(res.PasswordFile); !os.IsNotExist(err) {
		t.Fatal("initial password file not removed")
	}
}

func TestBootstrapSkipsWhenUsersExist(t *testing.T) {
	pool := testdb.Open(t)
	testdb.User(t, pool, "someone", "sre", nil, charter.Scope{})
	res, err := users.Service{Pool: pool}.Bootstrap(context.Background(), users.BootstrapConfig{Enabled: true, Username: "admin", DataDir: t.TempDir()})
	if err != nil || res.Created {
		t.Fatalf("bootstrap must not run on a populated database: %+v %v", res, err)
	}
}

func TestAccountLifecycle(t *testing.T) {
	pool := testdb.Open(t)
	ctx := context.Background()
	svc := users.Service{Pool: pool}
	adminID := testdb.User(t, pool, "root", "", []string{"admin"}, charter.Scope{})
	roles := []string{"security", "bogus"}
	if _, _, err := svc.Create(ctx, "user:root", users.Spec{Username: "alice", Roles: &roles}); err == nil {
		t.Fatal("unknown role accepted")
	}
	roles = []string{"security"}
	a, temp, err := svc.Create(ctx, "user:root", users.Spec{Username: "Alice", Roles: &roles})
	if err != nil || a.Username != "alice" || !a.MustChangePassword || temp == "" {
		t.Fatalf("create: %+v %v", a, err)
	}
	if _, _, err := svc.Create(ctx, "user:root", users.Spec{Username: "ALICE"}); err == nil {
		t.Fatal("duplicate username accepted")
	}
	// Sessions and tokens die when rights change, the password is reset, or the account is disabled.
	seed := func() {
		t.Helper()
		if _, err := pool.Exec(ctx, `INSERT INTO user_sessions(token_hash,user_id,expires_at) VALUES (gen_random_uuid()::text,$1,now()+interval '1 hour')`, a.ID); err != nil {
			t.Fatal(err)
		}
	}
	sessions := func() (n int) {
		_ = pool.QueryRow(ctx, `SELECT count(*) FROM user_sessions WHERE user_id=$1`, a.ID).Scan(&n)
		return
	}
	seed()
	team := "sre"
	if _, err := svc.Update(ctx, adminID, "user:root", a.ID, users.Spec{Team: &team}); err != nil || sessions() != 0 {
		t.Fatalf("team change must revoke sessions: %v %d", err, sessions())
	}
	seed()
	if err := svc.ChangeOwnPassword(ctx, a.ID, "", temp, "a-brand-new-password"); err != nil || sessions() != 0 {
		t.Fatalf("change own password: %v", err)
	}
	if err := svc.ChangeOwnPassword(ctx, a.ID, "", "wrong-password-x", "another-new-password"); err == nil {
		t.Fatal("wrong current password accepted")
	}
	seed()
	if _, err := svc.ResetPassword(ctx, "user:root", a.ID); err != nil || sessions() != 0 {
		t.Fatalf("reset: %v", err)
	}
	seed()
	if err := svc.SetDisabled(ctx, adminID, "user:root", a.ID, true); err != nil || sessions() != 0 {
		t.Fatalf("disable: %v", err)
	}
	// The last enabled admin cannot be removed, by others or by themselves.
	if err := svc.SetDisabled(ctx, adminID, "user:root", adminID, true); err == nil {
		t.Fatal("self-disable accepted")
	}
	none := []string{}
	if _, err := svc.Update(ctx, adminID, "user:root", adminID, users.Spec{Roles: &none}); err == nil {
		t.Fatal("self-demotion accepted")
	}
	other := testdb.User(t, pool, "ops", "", nil, charter.Scope{})
	if _, err := svc.Update(ctx, other, "user:ops", adminID, users.Spec{Roles: &none}); err == nil {
		t.Fatal("last admin demoted")
	}
	var ok bool
	if err := pool.QueryRow(ctx, `SELECT count(*)=5 FROM audit_log WHERE action LIKE 'user.%'`).Scan(&ok); err != nil || !ok {
		var n int
		_ = pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action LIKE 'user.%'`).Scan(&n)
		t.Fatalf("expected 5 user audit entries, got %d", n)
	}
}

func TestTeamLeadRequiresTeam(t *testing.T) {
	pool := testdb.Open(t)
	ctx := context.Background()
	svc := users.Service{Pool: pool}
	adminID := testdb.User(t, pool, "root", "", []string{"admin"}, charter.Scope{})
	lead := []string{"lead"}
	if _, _, err := svc.Create(ctx, "user:root", users.Spec{Username: "lena", Roles: &lead}); err == nil || !strings.Contains(err.Error(), "lead_requires_team") {
		t.Fatalf("lead without team accepted: %v", err)
	}
	team := "sre"
	a, _, err := svc.Create(ctx, "user:root", users.Spec{Username: "lena", Team: &team, Roles: &lead})
	if err != nil || len(a.Roles) != 1 || a.Roles[0] != "lead" || a.Team != "sre" {
		t.Fatalf("create lead: %+v %v", a, err)
	}
	empty := ""
	if _, err := svc.Update(ctx, adminID, "user:root", a.ID, users.Spec{Team: &empty}); err == nil || !strings.Contains(err.Error(), "lead_requires_team") {
		t.Fatalf("clearing a lead's team accepted: %v", err)
	}
	none := []string{}
	if b, err := svc.Update(ctx, adminID, "user:root", a.ID, users.Spec{Team: &empty, Roles: &none}); err != nil || b.Team != "" || len(b.Roles) != 0 {
		t.Fatalf("drop lead and team together: %+v %v", b, err)
	}
	if err := svc.UpsertCLI(ctx, "cli-lead", "", "a-long-enough-password", "", []string{"lead"}, charter.Scope{}, false); err == nil {
		t.Fatal("CLI accepted lead without team")
	}
	if err := svc.UpsertCLI(ctx, "cli-lead", "", "a-long-enough-password", "orders", []string{"lead"}, charter.Scope{}, false); err != nil {
		t.Fatalf("CLI lead with team: %v", err)
	}
}
