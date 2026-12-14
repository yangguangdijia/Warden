// Package doctor performs read-only operational checks.
package doctor

import (
	"context"
	"encoding/base64"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yangguangdijia/warden/core/modelgw"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/db"
)

type Status string

const (
	OK      Status = "ok"
	Warning Status = "warn"
	Failed  Status = "fail"
	Skipped Status = "skip"
)

type CheckResult struct {
	Name    string `json:"name"`
	Status  Status `json:"status"`
	Summary string `json:"summary"`
	Detail  string `json:"detail,omitempty"`
}
type Check = CheckResult
type Report struct {
	Checks []Check `json:"checks"`
}

func (r Report) HasFailures() bool {
	for _, c := range r.Checks {
		if c.Status == Failed {
			return true
		}
	}
	return false
}

type Database interface {
	Ping(context.Context) error
	Version(context.Context) (string, error)
	Migrations(context.Context) ([]string, error)
	VerifyAudit(context.Context) (audit.Result, error)
	// AdminAccounts returns how many enabled admin accounts exist and how many
	// user rows exist in total.
	AdminAccounts(context.Context) (enabledAdmins, users int, err error)
}
type PoolDB struct{ Pool *pgxpool.Pool }

func (d PoolDB) Ping(ctx context.Context) error { return d.Pool.Ping(ctx) }
func (d PoolDB) Version(ctx context.Context) (string, error) {
	var s string
	err := d.Pool.QueryRow(ctx, "SHOW server_version").Scan(&s)
	return s, err
}
func (d PoolDB) Migrations(ctx context.Context) ([]string, error) {
	rows, err := d.Pool.Query(ctx, "SELECT name FROM schema_migrations ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var s string
		if err = rows.Scan(&s); err != nil {
			return nil, err
		}
		names = append(names, s)
	}
	return names, rows.Err()
}
func (d PoolDB) VerifyAudit(ctx context.Context) (audit.Result, error) {
	return audit.Verify(ctx, d.Pool)
}

func (d PoolDB) AdminAccounts(ctx context.Context) (int, int, error) {
	var admins, users int
	err := d.Pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE 'admin'=ANY(roles) AND NOT disabled), count(*) FROM users`).Scan(&admins, &users)
	return admins, users, err
}

type Options struct {
	DB                 Database
	ExpectedMigrations []string
	BrokerKey          string
	DockerSocket       string
	Models             string
	ProbeModels        bool
	Timeout            time.Duration
	DockerProbe        func(context.Context, string) error
	ModelProbe         func(context.Context, modelgw.Provider) error
	IMProbe            func(context.Context) (bool, error)
	// ModelConfigKey is the raw WARDEN_MODEL_CONFIG_KEY value; only its format is inspected.
	ModelConfigKey string
	// ModelCredentials inspects stored model credentials read-only (nil skips the database part).
	ModelCredentials func(context.Context) (modelgw.CredentialStatus, error)
	// BootstrapAdmin reports whether first-run admin creation is enabled
	// (WARDEN_BOOTSTRAP_ADMIN is not "false").
	BootstrapAdmin bool
}

// adminHint tells operators how to restore an administrator.
const adminHint = "run `warden user add -username <name> -roles admin` (or `warden user enable` for a disabled admin), or enable first-run admin (WARDEN_BOOTSTRAP_ADMIN=true on an empty users table)"

// Run never mutates the database or sends model requests unless probing is enabled.
func Run(ctx context.Context, o Options) Report {
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	run := func(fn func(context.Context) Check) Check {
		c, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return fn(c)
	}
	var r Report
	add := func(name string, status Status, message string) {
		r.Checks = append(r.Checks, Check{name, status, message, ""})
	}
	reachable := false
	r.Checks = append(r.Checks, run(func(ctx context.Context) Check {
		if o.DB == nil {
			return Check{"database", Failed, "database unavailable", ""}
		}
		if o.DB.Ping(ctx) != nil {
			return Check{"database", Failed, "database ping failed", ""}
		}
		version, err := o.DB.Version(ctx)
		if err != nil {
			return Check{"database", Failed, "database version query failed", ""}
		}
		reachable = true
		return Check{"database", OK, "PostgreSQL " + version, ""}
	}))
	if !reachable {
		add("migrations", Skipped, "database unavailable")
		add("audit_chain", Skipped, "database unavailable")
		add("admin_account", Skipped, "database unavailable")
	} else {
		r.Checks = append(r.Checks, run(func(ctx context.Context) Check {
			if o.ExpectedMigrations == nil {
				names, err := db.EmbeddedMigrationNames()
				if err != nil {
					return Check{"migrations", Failed, "cannot read embedded migrations", ""}
				}
				o.ExpectedMigrations = names
			}
			applied, err := o.DB.Migrations(ctx)
			if err != nil {
				return Check{"migrations", Failed, "cannot read applied migrations", ""}
			}
			expected := map[string]bool{}
			actual := map[string]bool{}
			for _, s := range o.ExpectedMigrations {
				expected[s] = true
			}
			for _, s := range applied {
				actual[s] = true
			}
			var missing, unknown []string
			for s := range expected {
				if !actual[s] {
					missing = append(missing, s)
				}
			}
			for s := range actual {
				if !expected[s] {
					unknown = append(unknown, s)
				}
			}
			sort.Strings(missing)
			sort.Strings(unknown)
			if len(missing) > 0 || len(unknown) > 0 {
				var detail []string
				if len(missing) > 0 {
					detail = append(detail, "missing: "+strings.Join(missing, ","))
				}
				if len(unknown) > 0 {
					detail = append(detail, "unknown (not in this binary): "+strings.Join(unknown, ","))
				}
				return Check{"migrations", Failed, fmt.Sprintf("migration mismatch: %d missing, %d unknown", len(missing), len(unknown)), strings.Join(detail, "; ")}
			}
			return Check{"migrations", OK, fmt.Sprintf("%d migrations applied", len(expected)), ""}
		}))
		r.Checks = append(r.Checks, run(func(ctx context.Context) Check {
			result, err := o.DB.VerifyAudit(ctx)
			if err != nil {
				return Check{"audit_chain", Failed, "audit verification failed", ""}
			}
			if !result.OK {
				return Check{"audit_chain", Failed, fmt.Sprintf("audit chain broken at sequence %d", result.BrokeAt), ""}
			}
			return Check{"audit_chain", OK, fmt.Sprintf("%d entries verified", result.Count), ""}
		}))
		r.Checks = append(r.Checks, run(func(ctx context.Context) Check {
			admins, users, err := o.DB.AdminAccounts(ctx)
			switch {
			case err != nil:
				return Check{"admin_account", Failed, "cannot read user accounts", ""}
			case admins > 0:
				return Check{"admin_account", OK, fmt.Sprintf("%d enabled admin account(s)", admins), ""}
			case users == 0 && o.BootstrapAdmin:
				return Check{"admin_account", Warning, "no users yet; first-run admin will be created on next start", ""}
			default:
				return Check{"admin_account", Failed, "no enabled admin account", adminHint}
			}
		}))
	}
	if len(o.BrokerKey) < 32 {
		add("broker_key", Failed, "broker key must be at least 32 bytes")
	} else if weakKey(o.BrokerKey) {
		add("broker_key", Failed, "broker key fails low-entropy heuristic")
	} else {
		add("broker_key", OK, "broker key passes length and low-entropy heuristic; randomness not verified")
	}
	socket := o.DockerSocket
	if socket == "" {
		add("docker_socket", Warning, "Docker socket not configured")
	} else {
		probe := o.DockerProbe
		if probe == nil {
			probe = probeDocker
		}
		r.Checks = append(r.Checks, run(func(ctx context.Context) Check {
			if probe(ctx, socket) != nil {
				return Check{"docker_socket", Failed, "Docker socket unreachable", ""}
			}
			return Check{"docker_socket", OK, "Docker socket reachable", ""}
		}))
	}
	providers, err := modelgw.ParseProviders(o.Models)
	switch {
	case err != nil:
		add("model_gateway", Failed, "invalid WARDEN_MODELS configuration")
	case len(providers) == 0:
		add("model_gateway", Warning, "no model providers configured (offline mode)")
	case !o.ProbeModels:
		add("model_gateway", OK, fmt.Sprintf("%d provider(s) configured; connectivity not tested", len(providers)))
	default:
		p := o.ModelProbe
		if p == nil {
			p = probeModel
		}
		failures := 0
		for _, provider := range providers {
			c, cancel := context.WithTimeout(ctx, timeout)
			if p(c, provider) != nil {
				failures++
			}
			cancel()
		}
		if failures > 0 {
			add("model_gateway", Failed, fmt.Sprintf("%d of %d provider probes failed", failures, len(providers)))
		} else {
			add("model_gateway", OK, fmt.Sprintf("%d provider probes succeeded", len(providers)))
		}
	}
	r.Checks = append(r.Checks, run(func(ctx context.Context) Check {
		return modelKeyCheck(ctx, o, reachable, err == nil && hasProviderKey(providers))
	}))
	if o.IMProbe == nil {
		add("im_channel", Skipped, "IM channel not configured")
	} else {
		r.Checks = append(r.Checks, run(func(ctx context.Context) Check {
			connected, err := o.IMProbe(ctx)
			if err != nil {
				return Check{"im_channel", Failed, "IM status check failed", ""}
			}
			if !connected {
				return Check{"im_channel", Failed, "IM disconnected", ""}
			}
			return Check{"im_channel", OK, "IM connected", ""}
		}))
	}
	return r
}
func probeDocker(ctx context.Context, socket string) error {
	c, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
	if err == nil {
		c.Close()
	}
	return err
}
func probeModel(ctx context.Context, p modelgw.Provider) error {
	u, err := url.Parse(p.BaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return fmt.Errorf("invalid provider URL")
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/models"
	u.RawQuery = ""
	u.Fragment = ""
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	if p.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+p.APIKey)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("provider returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func weakKey(key string) bool {
	counts := [256]int{}
	for i := 0; i < len(key); i++ {
		counts[key[i]]++
	}
	entropy := 0.0
	for _, n := range counts {
		if n > 0 {
			p := float64(n) / float64(len(key))
			entropy -= p * math.Log2(p)
		}
	}
	return entropy < 3.5
}

func hasProviderKey(ps []modelgw.Provider) bool {
	for _, p := range ps {
		if p.APIKey != "" {
			return true
		}
	}
	return false
}

func modelKeyCheck(ctx context.Context, o Options, reachable, envSecret bool) Check {
	const name = "model_config_key"
	key := strings.TrimSpace(o.ModelConfigKey)
	if key != "" {
		if k, err := base64.StdEncoding.DecodeString(key); err != nil || len(k) != 32 {
			return Check{name, Failed, "WARDEN_MODEL_CONFIG_KEY must be a base64 encoded 32-byte key", ""}
		}
	}
	if reachable && o.ModelCredentials != nil {
		s, err := o.ModelCredentials(ctx)
		if err != nil {
			return Check{name, Failed, "model credential storage check failed", ""}
		}
		if err := s.Err(); err != nil {
			return Check{name, Failed, "stored model credentials unusable; core will refuse to start", err.Error()}
		}
	}
	if key == "" {
		if envSecret {
			return Check{name, Failed, "WARDEN_MODELS contains API keys but WARDEN_MODEL_CONFIG_KEY is unset; core will refuse to start", ""}
		}
		return Check{name, Warning, "WARDEN_MODEL_CONFIG_KEY unset; saving model configs with API keys will be refused", ""}
	}
	if !reachable || o.ModelCredentials == nil {
		return Check{name, OK, "model config key format valid; stored credentials not checked", ""}
	}
	return Check{name, OK, "model config key valid and stored credentials decrypt", ""}
}
