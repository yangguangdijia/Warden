package deploy_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/db"
	"gopkg.in/yaml.v3"
)

func repo(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test source")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}
func read(t *testing.T, parts ...string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(append([]string{repo(t)}, parts...)...))
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasSuffix(parts[len(parts)-1], ".sh") && bytes.Contains(b, []byte("\r")) {
		t.Errorf("%s must use LF line endings", filepath.Join(parts...))
	}
	return string(b)
}
func requireStrings(t *testing.T, s string, values ...string) {
	t.Helper()
	for _, v := range values {
		if !strings.Contains(s, v) {
			t.Errorf("missing %q", v)
		}
	}
}
func command(t *testing.T, name string, args ...string) []byte {
	t.Helper()
	c := exec.Command(name, args...)
	c.Dir = repo(t)
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return out
}

func checkNoPassword(t *testing.T, value any) {
	t.Helper()
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			if strings.Contains(strings.ToLower(key), "password") && child != nil && child != "" {
				t.Errorf("chart contains populated password field %q", key)
			}
			checkNoPassword(t, child)
		}
	case []any:
		for _, child := range v {
			checkNoPassword(t, child)
		}
	case string:
		if u, err := url.Parse(v); err == nil && u.User != nil {
			if _, ok := u.User.Password(); ok {
				t.Error("chart contains URL with embedded password")
			}
		}
	}
}

func TestStaticDeploymentAssets(t *testing.T) {
	for _, component := range []string{"core", "gateway", "broker", "sandboxd"} {
		t.Run("systemd/"+component, func(t *testing.T) {
			s := read(t, "deploy", "systemd", "warden-"+component+".service")
			requireStrings(t, s, "[Service]", "ExecStart=", "User=warden\n", "NoNewPrivileges=yes", "ProtectSystem=strict", "PrivateTmp=yes", "ProtectHome=yes", "CapabilityBoundingSet=")
		})
	}
	t.Run("systemd/environment", func(t *testing.T) { read(t, "deploy", "systemd", "warden.env.example") })
	t.Run("chart", func(t *testing.T) {
		for _, file := range []string{"Chart.yaml", "values.yaml", "templates/NOTES.txt"} {
			s := read(t, "deploy", "helm", "warden", filepath.FromSlash(file))
			if strings.TrimSpace(s) == "" {
				t.Errorf("%s is empty", file)
			}
			if strings.HasSuffix(file, ".yaml") {
				var data map[string]any
				if err := yaml.Unmarshal([]byte(s), &data); err != nil || len(data) == 0 {
					t.Errorf("invalid chart YAML %s: %v", file, err)
				}
				checkNoPassword(t, data)
			}
		}
		requireStrings(t, read(t, "deploy", "helm", "warden", "templates", "workloads.yaml"), "runAsNonRoot: true", "automountServiceAccountToken: false", "allowPrivilegeEscalation: false", "readOnlyRootFilesystem: true", "drop: [ALL]")
		requireStrings(t, read(t, "deploy", "helm", "warden", "templates", "networkpolicy.yaml"), "kind: NetworkPolicy", "policyTypes: [Ingress, Egress]")
	})
	for _, script := range []string{"backup.sh", "restore.sh", "rollback.sh"} {
		t.Run("scripts/"+script, func(t *testing.T) {
			s := read(t, "deploy", "scripts", script)
			requireStrings(t, s, "#!/", "set -euo pipefail")
			switch script {
			case "backup.sh":
				requireStrings(t, s, "pg_dump", "sha256sum", "umask 077")
			case "restore.sh":
				requireStrings(t, s, "sha256sum -c", "pg_restore", "--confirm", "--single-transaction")
			case "rollback.sh":
				requireStrings(t, s, "--execute", "--confirm", "Dry run only")
			}
		})
	}
}

func TestShellSyntax(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("bash execution is only exercised on Linux")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	for _, s := range []string{"backup.sh", "restore.sh", "rollback.sh"} {
		t.Run(s, func(t *testing.T) { command(t, "bash", "-n", filepath.Join("deploy", "scripts", s)) })
	}
}

func TestHelmRender(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm not installed; lint and rendered security checks not run")
	}
	chart := filepath.Join("deploy", "helm", "warden")
	command(t, "helm", "lint", chart)
	output := command(t, "helm", "template", "test", chart, "--set", "sandboxd.enabled=true")
	dec := yaml.NewDecoder(bytes.NewReader(output))
	kinds := map[string]int{}
	for {
		var doc map[string]any
		if err := dec.Decode(&doc); err != nil {
			if err == io.EOF {
				break
			}
			t.Fatal(err)
		}
		if doc == nil {
			continue
		}
		kind, _ := doc["kind"].(string)
		kinds[kind]++
		if kind == "Deployment" {
			spec := nestedMap(t, doc, "spec", "template", "spec")
			if spec["automountServiceAccountToken"] != false || nestedMap(t, spec, "securityContext")["runAsNonRoot"] != true {
				t.Error("deployment lacks non-root or service account token protection")
			}
			containers, ok := spec["containers"].([]any)
			if !ok || len(containers) == 0 {
				t.Fatal("deployment has no containers")
			}
			for _, c := range containers {
				cm, ok := c.(map[string]any)
				if !ok {
					t.Fatal("invalid container")
				}
				sc := nestedMap(t, cm, "securityContext")
				if sc["allowPrivilegeEscalation"] != false || sc["readOnlyRootFilesystem"] != true {
					t.Errorf("container %v lacks hardened security context: %v", cm["name"], sc)
				}
				caps := nestedMap(t, sc, "capabilities")
				if !strings.Contains(fmt.Sprint(caps["drop"]), "ALL") {
					t.Errorf("container %v does not drop ALL capabilities", cm["name"])
				}
			}
		}
		if kind == "NetworkPolicy" {
			spec := nestedMap(t, doc, "spec")
			types := fmt.Sprint(spec["policyTypes"])
			if !strings.Contains(types, "Ingress") || !strings.Contains(types, "Egress") {
				t.Errorf("network policy lacks ingress/egress isolation: %v", types)
			}
			nestedMap(t, spec, "podSelector", "matchLabels")
		}
	}
	if kinds["Deployment"] < 4 || kinds["Service"] < 4 || kinds["NetworkPolicy"] < 3 {
		t.Errorf("missing rendered workload or policy: %v", kinds)
	}
}

func TestRollbackDryRun(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("rollback shell execution is only exercised on Linux")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	dir := t.TempDir()
	for _, name := range []string{"compose.yml", "env"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("test"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{
		{"systemd", "warden-core.service"},
		{"compose", filepath.Join(dir, "compose.yml"), filepath.Join(dir, "env"), "core", "warden@sha256:" + strings.Repeat("a", 64)},
		{"helm", "warden", "warden", "1"},
	} {
		t.Run(args[0], func(t *testing.T) {
			out := command(t, "bash", append([]string{filepath.Join("deploy", "scripts", "rollback.sh")}, args...)...)
			requireStrings(t, string(out), "Dry run only", "does not undo database migrations", "Command:")
		})
	}
}

func TestPostgresBackupRestore(t *testing.T) {
	raw := os.Getenv("WARDEN_TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("WARDEN_TEST_DATABASE_URL not set; PG17 drill not run")
	}
	if runtime.GOOS != "linux" {
		t.Skip("PG17 shell drill requires Linux")
	}
	for _, tool := range []string{"bash", "pg_dump", "pg_restore", "psql", "sha256sum"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed; PG17 drill not run", tool)
		}
	}
	ctx := context.Background()
	config, err := pgx.ParseConfig(raw)
	if err != nil {
		t.Fatalf("invalid database URL: %v", err)
	}
	if config.Host == "" || config.User == "" {
		t.Fatal("database URL must specify host and user")
	}
	admin, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatalf("connect test server: %v", err)
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	var version int
	if err := admin.QueryRow(ctx, "SELECT current_setting('server_version_num')::integer").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version/10000 != 17 {
		t.Fatalf("PG17 required; server_version_num=%d", version)
	}
	dumpVersion := strings.TrimSpace(string(command(t, "pg_dump", "--version")))
	fields := strings.Fields(dumpVersion)
	if len(fields) == 0 {
		t.Fatalf("unrecognized pg_dump version: %q", dumpVersion)
	}
	majorText := strings.Split(fields[len(fields)-1], ".")[0]
	major, err := strconv.Atoi(majorText)
	if err != nil || major < version/10000 {
		t.Fatalf("pg_dump version %q is incompatible with PostgreSQL %d; install matching or newer client", dumpVersion, version/10000)
	}
	t.Logf("PostgreSQL server %d; %s", version, dumpVersion)
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		t.Fatal(err)
	}
	source, target := "warden_src_"+hex.EncodeToString(suffix), "warden_dst_"+hex.EncodeToString(suffix)
	for _, name := range []string{source, target} {
		if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
			t.Fatalf("create temporary database (CREATEDB privilege required): %v", err)
		}
		name := name
		t.Cleanup(func() {
			if _, err := admin.Exec(context.Background(), "DROP DATABASE "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)"); err != nil {
				t.Errorf("drop temporary database %s: %v", name, err)
			}
		})
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		t.Fatal("WARDEN_TEST_DATABASE_URL must be a postgres URL")
	}
	makeURL := func(name string) string { c := *u; c.Path = "/" + name; return c.String() }
	src, err := db.Open(ctx, makeURL(source))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(ctx, src); err != nil {
		src.Close()
		t.Fatal(err)
	}
	if _, err := src.Exec(ctx, "INSERT INTO users(username, display_name) VALUES ('deploy-drill', 'Backup drill')"); err != nil {
		src.Close()
		t.Fatal(err)
	}
	var usersBefore, migrationsBefore int
	if err := src.QueryRow(ctx, "SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM schema_migrations)").Scan(&usersBefore, &migrationsBefore); err != nil {
		src.Close()
		t.Fatal(err)
	}
	if usersBefore != 1 || migrationsBefore == 0 {
		src.Close()
		t.Fatal("source data or migrations missing")
	}
	for i := 0; i < 3; i++ {
		if err := audit.Record(ctx, src, audit.Entry{Actor: "test:deploy", Action: "backup.drill", Detail: map[string]any{"index": i}}); err != nil {
			src.Close()
			t.Fatal(err)
		}
	}
	before, err := audit.Verify(ctx, src)
	if err != nil || !before.OK || before.Count != 3 {
		src.Close()
		t.Fatalf("source audit: %+v %v", before, err)
	}
	src.Close()
	env := append(os.Environ(), "WARDEN_DATABASE_URL="+makeURL(source), "TARGET_DATABASE_URL="+makeURL(target))
	run := func(expectSuccess bool, script string, args ...string) {
		t.Helper()
		c := exec.Command("bash", append([]string{filepath.Join(repo(t), "deploy", "scripts", script)}, args...)...)
		c.Env = env
		out, err := c.CombinedOutput()
		if config.Password != "" && (bytes.Contains(out, []byte(config.Password)) || bytes.Contains(out, []byte(url.QueryEscape(config.Password))) || bytes.Contains(out, []byte(url.PathEscape(config.Password)))) {
			t.Fatalf("%s output exposed database password (output suppressed)", script)
		}
		if (err == nil) != expectSuccess {
			t.Fatalf("%s success=%t: %v (output suppressed)", script, expectSuccess, err)
		}
	}
	output := t.TempDir()
	run(true, "backup.sh", "--output", output)
	entries, err := os.ReadDir(output)
	if err != nil || len(entries) != 1 || !entries[0].IsDir() || !strings.HasPrefix(entries[0].Name(), "warden-") {
		t.Fatalf("expected one timestamped backup directory, got %v: %v", entries, err)
	}
	backup := filepath.Join(output, entries[0].Name())
	run(true, "restore.sh", "--backup", backup, "--verify-only")
	manifest := filepath.Join(backup, "SHA256SUMS")
	original, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifest, []byte(strings.Repeat("0", 64)+"  backup.dump\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run(false, "restore.sh", "--backup", backup, "--confirm", target)
	dst, err := db.Open(ctx, makeURL(target))
	if err != nil {
		t.Fatal(err)
	}
	var relations int
	if err := dst.QueryRow(ctx, "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind IN ('r','p','v','m','S','f')").Scan(&relations); err != nil {
		dst.Close()
		t.Fatal(err)
	}
	dst.Close()
	if relations != 0 {
		t.Fatalf("bad checksum modified target: %d relations", relations)
	}
	if err := os.WriteFile(manifest, original, 0600); err != nil {
		t.Fatal(err)
	}
	run(true, "restore.sh", "--backup", backup, "--confirm", target)
	dst, err = db.Open(ctx, makeURL(target))
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	var usersAfter, migrationsAfter int
	var display string
	if err := dst.QueryRow(ctx, "SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM schema_migrations), (SELECT display_name FROM users WHERE username='deploy-drill')").Scan(&usersAfter, &migrationsAfter, &display); err != nil {
		t.Fatal(err)
	}
	if usersAfter != usersBefore || migrationsAfter != migrationsBefore || display != "Backup drill" {
		t.Fatalf("restored data mismatch: users %d/%d migrations %d/%d display %q", usersAfter, usersBefore, migrationsAfter, migrationsBefore, display)
	}
	if err := db.Migrate(ctx, dst); err != nil {
		t.Fatalf("migrate restored database: %v", err)
	}
	if err := dst.QueryRow(ctx, "SELECT count(*) FROM schema_migrations").Scan(&migrationsAfter); err != nil {
		t.Fatal(err)
	}
	if migrationsAfter != migrationsBefore {
		t.Fatalf("migration count changed after reapplying: got %d want %d", migrationsAfter, migrationsBefore)
	}
	after, err := audit.Verify(ctx, dst)
	if err != nil || !after.OK || after.Count != before.Count || after.Head != before.Head {
		t.Fatalf("restored audit mismatch: before=%+v after=%+v error=%v", before, after, err)
	}
	run(false, "restore.sh", "--backup", backup, "--confirm", target)
}

func nestedMap(t *testing.T, m map[string]any, path ...string) map[string]any {
	t.Helper()
	for _, p := range path {
		next, ok := m[p].(map[string]any)
		if !ok {
			t.Fatalf("missing object %q in %v", p, m)
		}
		m = next
	}
	return m
}
