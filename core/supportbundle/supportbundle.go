// Package supportbundle writes a deliberately minimal, redacted diagnostic archive.
package supportbundle

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/yangguangdijia/warden/internal/redact"
)

// Input contains caller-collected data. No environment or database is read by this package.
// Environment entries use the form KEY=value; values are never included in the archive.
// Report checks retain only recognized names and safe summaries. Diagnostics must be
// a caller-limited slice of recent audit entries; only integer seq and RFC3339 at
// fields are retained. The package does not impose its own audit record limit.
// Environment key names themselves are exposed; callers must not put secrets in names.
type Input struct {
	Report      any
	Environment []string
	Migrations  []string
	Audit       any
	Diagnostics any
}

var envKeys = map[string]bool{
	"WARDEN_DATABASE_URL": true, "WARDEN_MODELS": true, "WARDEN_GATEWAY_URL": true,
	"WARDEN_GATEWAY_TOKEN": true, "WARDEN_BROKER_URL": true, "WARDEN_BROKER_TOKEN": true,
	"WARDEN_BROKER_KEY": true, "WARDEN_SANDBOXD_URL": true, "WARDEN_SANDBOXD_TOKEN": true,
	"WARDEN_WORKERS": true, "WARDEN_SECURE_COOKIE": true, "WARDEN_CORE_ADDR": true,
	"WARDEN_GATEWAY_ADDR": true, "WARDEN_BROKER_ADDR": true, "WARDEN_SANDBOXD_ADDR": true,
	"WARDEN_SANDBOX_POOL": true, "WARDEN_DOCKER_SOCKET": true, "WARDEN_SANDBOX_IMAGES": true,
	"WARDEN_ROLES_DIR": true, "WARDEN_LAB_ADDR": true, "WARDEN_LAB_TOKEN": true,
}

// Only structural fields and bounded status vocabulary are retained. In particular,
// free-form messages, identifiers, URLs, paths, hashes, and unknown fields are omitted.
var fields = map[string]bool{
	"ok": true, "healthy": true, "ready": true, "success": true, "passed": true,
	"status": true, "state": true, "severity": true, "level": true,
	"checks": true, "results": true, "components": true, "services": true,
	"database": true, "gateway": true, "broker": true, "sandboxd": true, "core": true,
	"audit": true, "migrations": true, "diagnostics": true, "recent": true,
	"count": true, "total": true, "failed": true, "warnings": true, "errors": true,
	"brokeAt": true, "durationMs": true, "version": true,
}
var statuses = map[string]bool{"ok": true, "pass": true, "passed": true, "healthy": true, "ready": true, "success": true, "warn": true, "warning": true, "error": true, "fail": true, "failed": true, "unhealthy": true, "unavailable": true, "unknown": true, "skipped": true, "skip": true, "degraded": true}
var migrationVersion = regexp.MustCompile(`^([0-9]{1,12})(?:_[A-Za-z0-9_]+\.sql)?$`)
var environmentName = regexp.MustCompile(`^WARDEN_[A-Z][A-Z0-9_]*$`)

var checkNames = map[string]bool{"database": true, "migrations": true, "audit_chain": true, "admin_account": true, "broker_key": true, "docker_socket": true, "model_gateway": true, "model_config_key": true, "im_channel": true}

var checkMessages = map[string]bool{
	"database unavailable": true, "database ping failed": true, "database version query failed": true,
	"cannot read embedded migrations": true, "cannot read applied migrations": true,
	"audit verification failed": true, "cannot read user accounts": true, "no enabled admin account": true,
	"no users yet; first-run admin will be created on next start": true, "broker key must be at least 32 bytes": true,
	"broker key fails low-entropy heuristic": true, "broker key passes length and low-entropy heuristic; randomness not verified": true, "Docker socket not configured": true, "Docker socket unreachable": true,
	"Docker socket reachable": true, "invalid WARDEN_MODELS configuration": true,
	"no model providers configured (offline mode)": true, "IM channel not configured": true,
	"WARDEN_MODEL_CONFIG_KEY must be a base64 encoded 32-byte key": true, "model credential storage check failed": true,
	"stored model credentials unusable; core will refuse to start":                                    true,
	"WARDEN_MODELS contains API keys but WARDEN_MODEL_CONFIG_KEY is unset; core will refuse to start": true,
	"WARDEN_MODEL_CONFIG_KEY unset; saving model configs with API keys will be refused":               true,
	"model config key format valid; stored credentials not checked":                                   true, "model config key valid and stored credentials decrypt": true,
	"IM status check failed": true, "IM disconnected": true, "IM connected": true,
}

func safeCheck(v any) any {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	name, ok := m["name"].(string)
	if !ok || !checkNames[name] {
		return nil
	}
	out := map[string]any{"name": name}
	if status, ok := m["status"].(string); ok && statuses[status] {
		out["status"] = status
		// A fixed summary preserves meaning without copying dynamic database or provider text.
		out["summary"] = name + ": " + status
	}
	if summary, ok := m["summary"].(string); ok && checkMessages[summary] {
		out["summary"] = summary
	}
	return out
}

func safeDiagnostics(v any) any {
	entries, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]any, 0, len(entries))
	for _, entry := range entries {
		m, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		item := map[string]any{}
		if n, ok := m["seq"].(json.Number); ok {
			if i, err := n.Int64(); err == nil && i >= 0 {
				item["seq"] = i
			}
		}
		if s, ok := m["at"].(string); ok {
			if at, err := time.Parse(time.RFC3339Nano, s); err == nil {
				item["at"] = at.UTC().Format(time.RFC3339Nano)
			}
		}
		if len(item) > 0 {
			out = append(out, item)
		}
	}
	return out
}

func safe(v any) any {
	switch x := v.(type) {
	case map[string]any:
		m := map[string]any{}
		for k, val := range x {
			if k == "checks" {
				if checks, ok := val.([]any); ok {
					out := make([]any, 0, len(checks))
					for _, check := range checks {
						if s := safeCheck(check); s != nil {
							out = append(out, s)
						}
					}
					m[k] = out
				}
			} else if fields[k] {
				if s := safe(val); s != nil {
					m[k] = s
				}
			}
		}
		return m
	case []any:
		out := make([]any, 0, len(x))
		for _, val := range x {
			if s := safe(val); s != nil {
				out = append(out, s)
			}
		}
		return out
	case bool, json.Number:
		return x
	case string:
		if statuses[x] {
			return x
		}
		return nil
	default:
		return nil
	}
}

func filtered(v any, diagnostics bool) (any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("encode input: %w", err)
	}
	var normalized any
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.UseNumber()
	if err = d.Decode(&normalized); err != nil {
		return nil, fmt.Errorf("decode input: %w", err)
	}
	if diagnostics {
		return safeDiagnostics(normalized), nil
	}
	return safe(normalized), nil
}

// Write writes a gzip-compressed tar archive to w. On error the output may be partial;
// callers writing to disk should use a private temporary file and remove it on failure.
func Write(w io.Writer, in Input) error {
	report, err := filtered(in.Report, false)
	if err != nil {
		return err
	}
	audit, err := filtered(in.Audit, false)
	if err != nil {
		return err
	}
	diagnostics, err := filtered(in.Diagnostics, true)
	if err != nil {
		return err
	}
	presence := map[string]bool{}
	for k := range envKeys {
		presence[k] = false
	}
	for _, entry := range in.Environment {
		k, _, ok := strings.Cut(entry, "=")
		if ok && environmentName.MatchString(k) {
			presence[k] = true
		}
	}
	versions := []string{}
	for _, m := range in.Migrations {
		if match := migrationVersion.FindStringSubmatch(m); match != nil {
			versions = append(versions, match[1])
		}
	}
	sort.Strings(versions)
	files := []struct {
		name  string
		value any
	}{
		{"doctor.json", report}, {"environment.json", presence}, {"migrations.json", versions}, {"audit.json", audit}, {"diagnostics.json", diagnostics},
	}
	// Marshal all members before writing so invalid inputs fail before an archive is emitted.
	data := make([][]byte, len(files))
	for i, f := range files {
		b, e := json.MarshalIndent(f.value, "", "  ")
		if e != nil {
			return fmt.Errorf("encode %s: %w", f.name, e)
		}
		redacted, _ := redact.String(string(b))
		data[i] = []byte(redacted + "\n")
		if !json.Valid(data[i]) {
			return fmt.Errorf("redaction produced invalid JSON for %s", f.name)
		}
	}
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	for i, f := range files {
		if err = tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0600, Size: int64(len(data[i]))}); err != nil {
			return err
		}
		if _, err = tw.Write(data[i]); err != nil {
			return err
		}
	}
	if err = tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}
