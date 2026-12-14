package doctor_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/yangguangdijia/warden/core/doctor"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/db"
	"github.com/yangguangdijia/warden/internal/testdb"
)

func TestDoctorAndSupportBundlePostgres(t *testing.T) {
	pool := testdb.Open(t)
	ctx := context.Background()
	var schema string
	if err := pool.QueryRow(ctx, "SELECT current_schema()").Scan(&schema); err != nil {
		t.Fatal(err)
	}
	var migrations int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM schema_migrations").Scan(&migrations); err != nil || migrations == 0 {
		t.Fatalf("migrations: count=%d error=%v", migrations, err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO users(username, display_name, roles) VALUES ('doctor-admin','doctor-admin','{admin}')`); err != nil {
		t.Fatal(err)
	}
	const auditSecret = "warden_audit_secret_97fe70cd"
	const envSecret = "q7V4mP2xN9cR6tY3bH8wD5kF1sJ0zL4a"
	const dsnPassword = "syntheticDsnPass93Xq"
	const bearerToken = "syntheticBearer74Kp9zToken"
	const aesKey = "syntheticAESkey39Rm6Qv2Tx8Wb4Nc1"
	const privateKeyFragment = "syntheticPrivateKeyBody82Jv5Lm9"
	detail := map[string]any{
		"token":         auditSecret,
		"dsn":           "postgres://synthetic:" + dsnPassword + "@example.invalid/db",
		"authorization": "Bearer " + bearerToken,
		"aes_key":       aesKey,
		"private_key":   "-----BEGIN PRIVATE KEY-----\n" + privateKeyFragment + "\n-----END PRIVATE KEY-----",
	}
	if err := audit.Record(ctx, pool, audit.Entry{Actor: "test:doctor", Action: "test.doctor", Detail: detail}); err != nil {
		t.Fatal(err)
	}
	verified, err := audit.Verify(ctx, pool)
	if err != nil || !verified.OK || verified.Count < 1 {
		t.Fatalf("audit: %+v %v", verified, err)
	}
	dbURL := os.Getenv("WARDEN_TEST_DATABASE_URL")
	if strings.Contains(dbURL, "://") {
		u, err := url.Parse(dbURL)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		q.Set("search_path", schema)
		u.RawQuery = q.Encode()
		dbURL = u.String()
	} else {
		dbURL += " search_path=" + schema
	}
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	binary := filepath.Join(t.TempDir(), "warden")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	build := exec.Command("go", "build", "-o", binary, "./cmd/warden")
	build.Dir = root
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v\n%s", err, output)
	}
	run := func(args ...string) ([]byte, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, args...)
		cmd.Dir = root
		for _, e := range os.Environ() {
			key, _, _ := strings.Cut(e, "=")
			if strings.HasPrefix(strings.ToUpper(key), "WARDEN_") {
				continue
			}
			cmd.Env = append(cmd.Env, e)
		}
		cmd.Env = append(cmd.Env, "WARDEN_DATABASE_URL="+dbURL, "WARDEN_BROKER_KEY="+envSecret, "WARDEN_GATEWAY_TOKEN="+bearerToken)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		if ctx.Err() != nil {
			t.Fatalf("CLI timed out: %v", ctx.Err())
		}
		if err != nil {
			t.Logf("CLI %v: %v; stderr: %s", args, err, stderr.String())
		}
		return stdout.Bytes(), err
	}
	output, runErr := run("doctor", "-json")
	var report any
	if err := json.Unmarshal(output, &report); err != nil {
		t.Fatalf("doctor JSON: %v; output=%s", err, output)
	}
	checks := collectChecks(report)
	if len(checks) == 0 {
		t.Fatalf("doctor report contains no checks: %s", output)
	}
	found := map[string]bool{}
	failed := false
	for _, c := range checks {
		name, _ := field(c, "name").(string)
		status, _ := field(c, "status").(string)
		if name == "" || field(c, "summary") == nil {
			t.Errorf("invalid check: %v", c)
		}
		switch strings.ToLower(status) {
		case "ok", "warn", "skip":
		case "fail":
			failed = true
		default:
			t.Errorf("invalid status in check %v", c)
		}
		if found[name] {
			t.Errorf("duplicate check %s", name)
		}
		found[name] = true
		if (name == "database" || name == "migrations" || name == "audit_chain" || name == "admin_account" || name == "broker_key") && status != "ok" {
			t.Errorf("%s check is not ok: %v", name, c)
		}
	}
	for _, target := range []string{"database", "migrations", "audit_chain", "admin_account", "broker_key", "docker_socket", "model_gateway", "im_channel"} {
		if !found[target] {
			t.Errorf("missing %s check in %s", target, output)
		}
	}
	if failed != (runErr != nil) {
		t.Errorf("doctor exit and failure statuses disagree: error=%v failed=%v", runErr, failed)
	}
	bundle := filepath.Join(t.TempDir(), "support.tar.gz")
	if out, err := run("support-bundle", "-out", bundle, "-audit-limit", "200"); err != nil {
		t.Fatalf("support-bundle: %v; output=%s", err, out)
	}
	f, err := os.Open(bundle)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	entries := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		if hdr.Size > 16<<20 {
			t.Fatalf("unexpectedly large bundle entry %s", hdr.Name)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		name := strings.ToLower(filepath.Base(strings.ReplaceAll(hdr.Name, "\\", "/")))
		entries[name] = true
		if name == "doctor.json" {
			var bundled any
			if err := json.Unmarshal(data, &bundled); err != nil {
				t.Fatalf("bundle doctor JSON: %v", err)
			}
			seen := map[string]bool{}
			for _, c := range collectChecks(bundled) {
				n, _ := field(c, "name").(string)
				if seen[n] {
					t.Errorf("duplicate bundle check %s", n)
				}
				seen[n] = true
				if s, ok := field(c, "summary").(string); !ok || s == "" {
					t.Errorf("bundle check missing summary: %v", c)
				}
				if status, _ := field(c, "status").(string); status != "ok" && status != "warn" && status != "fail" && status != "skip" {
					t.Errorf("bundle check invalid status: %v", c)
				}
			}
			for _, n := range []string{"database", "migrations", "audit_chain", "admin_account", "broker_key", "docker_socket", "model_gateway", "im_channel"} {
				if !seen[n] {
					t.Errorf("bundle missing check %s", n)
				}
			}
		}
		for _, secret := range []string{auditSecret, envSecret, dbURL, dsnPassword, bearerToken, aesKey, privateKeyFragment} {
			if bytes.Contains(data, []byte(secret)) {
				t.Errorf("bundle entry %s contains injected secret", hdr.Name)
			}
		}
	}
	if !entries["doctor.json"] {
		t.Errorf("bundle missing doctor.json: %v", entries)
	}
	for _, category := range []string{"env", "migration", "audit"} {
		present := false
		for name := range entries {
			if strings.Contains(name, category) {
				present = true
			}
		}
		if !present {
			t.Errorf("bundle missing %s entry: %v", category, entries)
		}
	}
}

func field(m map[string]any, name string) any {
	for k, v := range m {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return nil
}

func collectChecks(v any) []map[string]any {
	var out []map[string]any
	switch x := v.(type) {
	case map[string]any:
		if field(x, "name") != nil && field(x, "status") != nil {
			return []map[string]any{x}
		}
		for _, child := range x {
			out = append(out, collectChecks(child)...)
		}
	case []any:
		for _, child := range x {
			out = append(out, collectChecks(child)...)
		}
	}
	return out
}

func TestDoctorAdminAndMigrationChecksPostgres(t *testing.T) {
	pool := testdb.Open(t)
	ctx := context.Background()
	pdb := doctor.PoolDB{Pool: pool}
	embedded, err := db.EmbeddedMigrationNames()
	if err != nil {
		t.Fatal(err)
	}
	check := func(o doctor.Options, name string) doctor.Check {
		t.Helper()
		o.DB = pdb
		for _, c := range doctor.Run(ctx, o).Checks {
			if c.Name == name {
				return c
			}
		}
		t.Fatalf("missing %s", name)
		return doctor.Check{}
	}
	if _, err := pool.Exec(ctx, `DELETE FROM users`); err != nil {
		t.Fatal(err)
	}
	if c := check(doctor.Options{BootstrapAdmin: true}, "admin_account"); c.Status != doctor.Warning {
		t.Fatalf("empty users with bootstrap: %+v", c)
	}
	if c := check(doctor.Options{}, "admin_account"); c.Status != doctor.Failed || !strings.Contains(c.Detail, "-roles admin") {
		t.Fatalf("empty users without bootstrap: %+v", c)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO users(username, display_name, roles, disabled) VALUES ('off-admin','off-admin','{admin}',true), ('plain','plain','{security}',false)`); err != nil {
		t.Fatal(err)
	}
	if c := check(doctor.Options{BootstrapAdmin: true}, "admin_account"); c.Status != doctor.Failed {
		t.Fatalf("disabled admin only: %+v", c)
	}
	if _, err := pool.Exec(ctx, `UPDATE users SET disabled=false WHERE username='off-admin'`); err != nil {
		t.Fatal(err)
	}
	if c := check(doctor.Options{}, "admin_account"); c.Status != doctor.OK {
		t.Fatalf("enabled admin: %+v", c)
	}

	if c := check(doctor.Options{ExpectedMigrations: embedded}, "migrations"); c.Status != doctor.OK {
		t.Fatalf("embedded migrations: %+v", c)
	}
	withFuture := append(append([]string{}, embedded...), "999_not_applied.sql")
	if c := check(doctor.Options{ExpectedMigrations: withFuture}, "migrations"); c.Status != doctor.Failed || c.Detail != "missing: 999_not_applied.sql" {
		t.Fatalf("missing migration: %+v", c)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO schema_migrations(name) VALUES ('998_from_newer_binary.sql')`); err != nil {
		t.Fatal(err)
	}
	if c := check(doctor.Options{ExpectedMigrations: embedded}, "migrations"); c.Status != doctor.Failed || c.Detail != "unknown (not in this binary): 998_from_newer_binary.sql" {
		t.Fatalf("unknown migration: %+v", c)
	}
}
