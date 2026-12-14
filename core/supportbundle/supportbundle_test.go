package supportbundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/yangguangdijia/warden/core/doctor"
)

func TestWriteSafety(t *testing.T) {
	secret := "unrecognizable-sensitive-value"
	in := Input{
		Report:      map[string]any{"ok": true, "checks": []any{map[string]any{"name": "database", "status": "fail", "summary": "database ping failed"}, map[string]any{"name": "model_gateway", "status": "ok", "summary": secret}, map[string]any{"name": secret, "status": "failed", "message": secret}}, "status": secret, "extra": secret},
		Environment: []string{"WARDEN_DATABASE_URL=postgres://user:pass@host/db", "WARDEN_GATEWAY_TOKEN=" + secret, "WARDEN_" + secret + "=x", "WARDEN_CUSTOM=", "OTHER_KEY=" + secret},
		Migrations:  []string{"001_init.sql", "002", "003_" + secret + ".sql", "../secret.sql"},
		Audit:       map[string]any{"ok": false, "count": 3, "reason": secret, "head": secret},
		Diagnostics: []any{map[string]any{"seq": 42, "at": "2025-01-02T03:04:05Z", "actor": secret, "detail": secret, "token": "short", "message": "Authorization: Bearer abcdefghijklmnopqrstuvwxyz"}, map[string]any{"seq": 43, "at": "invalid-" + secret}, map[string]any{"seq": "42", "at": secret}},
	}
	var buf bytes.Buffer
	if err := Write(&buf, in); err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	files := map[string]json.RawMessage{}
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			t.Fatal(e)
		}
		if h.Mode != 0600 {
			t.Fatalf("unsafe mode: %o", h.Mode)
		}
		b, e := io.ReadAll(tr)
		if e != nil {
			t.Fatal(e)
		}
		if !json.Valid(b) {
			t.Fatalf("invalid JSON %s: %s", h.Name, b)
		}
		for _, s := range []string{secret, "postgres://", "short", "abcdefghijklmnopqrstuvwxyz", "OTHER_KEY", "../secret"} {
			if bytes.Contains(b, []byte(s)) {
				t.Fatalf("%s leaked %q: %s", h.Name, s, b)
			}
		}
		files[h.Name] = b
	}
	if len(files) != 5 {
		t.Fatalf("files: %v", files)
	}
	for _, name := range []string{"doctor.json", "environment.json", "migrations.json", "audit.json", "diagnostics.json"} {
		if _, ok := files[name]; !ok {
			t.Fatalf("missing %s", name)
		}
	}
	if !strings.Contains(string(files["environment.json"]), `"WARDEN_DATABASE_URL": true`) {
		t.Fatalf("missing presence: %s", files["environment.json"])
	}
	for _, want := range []string{`"WARDEN_CUSTOM": true`, `"WARDEN_BROKER_KEY": false`} {
		if !strings.Contains(string(files["environment.json"]), want) {
			t.Fatalf("missing environment presence %s: %s", want, files["environment.json"])
		}
	}
	for _, want := range []string{`"name": "database"`, `"summary": "database ping failed"`, `"name": "model_gateway"`, `"summary": "model_gateway: ok"`} {
		if !strings.Contains(string(files["doctor.json"]), want) {
			t.Fatalf("missing check detail %s: %s", want, files["doctor.json"])
		}
	}
	for _, want := range []string{`"seq": 42`, `"seq": 43`, `"at": "2025-01-02T03:04:05Z"`} {
		if !strings.Contains(string(files["diagnostics.json"]), want) {
			t.Fatalf("missing audit detail %s: %s", want, files["diagnostics.json"])
		}
	}
	if string(files["migrations.json"]) != `[
  "001",
  "002"
]
` {
		t.Fatalf("versions: %s", files["migrations.json"])
	}
	if !strings.Contains(string(files["audit.json"]), `"count": 3`) {
		t.Fatalf("missing audit count: %s", files["audit.json"])
	}
}

func TestDoctorReport(t *testing.T) {
	const secret = "sensitive-arbitrary-detail"
	report := doctor.Report{Checks: []doctor.Check{
		{Name: "database", Status: doctor.Failed, Summary: "database ping failed", Detail: secret},
		{Name: "migrations", Status: doctor.Skipped, Summary: "database unavailable", Detail: secret},
		{Name: "audit_chain", Status: doctor.Skipped, Summary: "database unavailable", Detail: secret},
		{Name: "broker_key", Status: doctor.Failed, Summary: "broker key fails low-entropy heuristic", Detail: secret},
		{Name: "docker_socket", Status: doctor.Warning, Summary: "Docker socket not configured", Detail: secret},
		{Name: "model_gateway", Status: doctor.OK, Summary: secret, Detail: secret},
		{Name: "im_channel", Status: doctor.Skipped, Summary: "IM channel not configured", Detail: secret},
		{Name: "admin_account", Status: doctor.Failed, Summary: "no enabled admin account", Detail: secret},
	}}
	var buf bytes.Buffer
	if err := Write(&buf, Input{Report: report}); err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err != nil {
			t.Fatalf("doctor.json not found: %v", err)
		}
		if h.Name != "doctor.json" {
			continue
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte(secret)) {
			t.Fatalf("sensitive data leaked: %s", b)
		}
		var got doctor.Report
		if err = json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if len(got.Checks) != len(report.Checks) {
			t.Fatalf("checks: %+v", got.Checks)
		}
		for i, c := range got.Checks {
			want := report.Checks[i]
			if c.Name != want.Name || c.Status != want.Status || c.Summary == "" || c.Detail != "" {
				t.Errorf("check %d: %+v", i, c)
			}
			if i != 5 && c.Summary != want.Summary {
				t.Errorf("check %d summary: %q", i, c.Summary)
			}
		}
		if got.Checks[5].Summary != "model_gateway: ok" {
			t.Fatalf("unsafe summary fallback: %+v", got.Checks[5])
		}
		break
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }
func TestErrors(t *testing.T) {
	var b bytes.Buffer
	if err := Write(&b, Input{Report: make(chan int)}); err == nil || b.Len() != 0 {
		t.Fatalf("marshal error: %v; bytes: %d", err, b.Len())
	}
	if err := Write(failingWriter{}, Input{}); err == nil {
		t.Fatal("expected write failure")
	}
}
