// Package roles loads Role templates (the factory settings of a class of Bots) from roles/.
package roles

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"gopkg.in/yaml.v3"

	"github.com/yangguangdijia/warden/core/policy"
	"github.com/yangguangdijia/warden/core/releasegate"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/db"
)

type Hint struct {
	Tool string         `yaml:"tool" json:"tool"`
	Args map[string]any `yaml:"args" json:"args"`
}

type Criteria struct {
	Type     string `yaml:"type" json:"type"` // tool_succeeded | exit_code_zero | none
	Tool     string `yaml:"tool,omitempty" json:"tool,omitempty"`
	Optional bool   `yaml:"optional,omitempty" json:"optional,omitempty"`
}

type Step struct {
	Title     string   `yaml:"title" json:"title"`
	Objective string   `yaml:"objective" json:"objective"`
	Tools     []string `yaml:"tools" json:"tools"`
	Criteria  Criteria `yaml:"criteria" json:"criteria"`
	Hints     []Hint   `yaml:"hints,omitempty" json:"hints,omitempty"`
}

type EvalCase struct {
	ID     string         `yaml:"id" json:"id"`
	Prompt string         `yaml:"prompt" json:"prompt"`
	Expect map[string]any `yaml:"expect" json:"expect"`
}

type Role struct {
	Keywords     []string `yaml:"keywords" json:"keywords"`
	DelegateWhen []string `yaml:"delegateWhen" json:"delegateWhen"`
	Metrics      struct {
		BaselineMinutes int `yaml:"baselineMinutes" json:"baselineMinutes"`
	} `yaml:"metrics" json:"metrics"`
	Name         string `yaml:"name" json:"name"`
	Title        string `yaml:"title" json:"title"`
	Version      string `yaml:"version" json:"version"`
	Description  string `yaml:"description" json:"description"`
	Persona      string `yaml:"persona" json:"persona"`
	Capabilities struct {
		Readonly []string `yaml:"readonly" json:"readonly"`
		Change   []string `yaml:"change" json:"change"`
	} `yaml:"capabilities" json:"capabilities"`
	Deny         []string `yaml:"deny" json:"deny"`
	AutoApprove  []string `yaml:"autoApprove" json:"autoApprove"`
	MustAskHuman []string `yaml:"mustAskHuman" json:"mustAskHuman"`
	Sandbox      struct {
		MaxLevel string `yaml:"maxLevel" json:"maxLevel"`
		Image    string `yaml:"image" json:"image"`
	} `yaml:"sandbox" json:"sandbox"`
	Output struct {
		Language string `yaml:"language" json:"language"`
		Format   string `yaml:"format" json:"format"`
	} `yaml:"output" json:"output"`
	Budget struct {
		MonthlyTokensCNY    float64 `yaml:"monthlyTokensCNY" json:"monthlyTokensCNY"`
		SandboxHours        float64 `yaml:"sandboxHours" json:"sandboxHours"`
		MaxMonthlyTokensCNY float64 `yaml:"maxMonthlyTokensCNY" json:"maxMonthlyTokensCNY"`
		MaxSandboxHours     float64 `yaml:"maxSandboxHours" json:"maxSandboxHours"`
	} `yaml:"budget" json:"budget"`
	Playbook []Step     `yaml:"playbook" json:"playbook"`
	Evals    []EvalCase `yaml:"evals" json:"evals"`
}

// LoadDir reads every roles/<name>/role.yaml.
func LoadDir(dir string) ([]Role, error) {
	matches, err := filepath.Glob(filepath.Join(dir, "*", "role.yaml"))
	if err != nil {
		return nil, err
	}
	sort.Strings(matches)
	var out []Role
	for _, path := range matches {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var r Role
		dec := yaml.NewDecoder(bytesReader(b))
		dec.KnownFields(true)
		if err := dec.Decode(&r); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if r.Name == "" || filepath.Base(filepath.Dir(path)) != r.Name {
			return nil, fmt.Errorf("%s: role name must match its directory", path)
		}
		if len(r.Playbook) == 0 {
			return nil, fmt.Errorf("%s: playbook is required", path)
		}
		out = append(out, r)
	}
	return out, nil
}

// Sync activates only changed templates with release evidence, together with their default suites.
func Sync(ctx context.Context, pool *pgxpool.Pool, list []Role) error {
	for _, r := range list {
		err := db.Tx(ctx, pool, func(tx pgx.Tx) error { return syncRole(ctx, tx, r) })
		var blocked *releasegate.Blocked
		if errors.As(err, &blocked) {
			slog.Warn("角色模板未启用，保留现有版本", "release", blocked, "decision", blocked.Decision)
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func syncRole(ctx context.Context, tx pgx.Tx, r Role) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(792011001)`); err != nil {
		return err
	}
	spec, err := json.Marshal(r)
	if err != nil {
		return err
	}
	cases, err := json.Marshal(r.Evals)
	if err != nil {
		return err
	}
	var previous Role
	var same, sameSuite bool
	err = tx.QueryRow(ctx, `SELECT r.spec, r.spec=$2::jsonb AND r.version=$4 AND r.title=$5 AND r.description=$6,
		coalesce((SELECT s.cases=$3::jsonb FROM eval_suites s WHERE s.role=r.name AND s.name='default'),false)
		FROM roles r WHERE r.name=$1 FOR UPDATE`, r.Name, spec, cases, r.Version, r.Title, r.Description).Scan(&previous, &same, &sameSuite)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if same && sameSuite {
		return nil
	}
	subject, err := releasegate.Bind(releasegate.Template, r.Name, r.Version, r)
	if err != nil {
		return err
	}
	if !same && previous.Version == r.Version {
		return &releasegate.Blocked{Decision: releasegate.Decision{Subject: subject, Code: "version_reused"}}
	}
	if !policy.PreservesRestrictions(previous.Deny, r.Deny) ||
		policy.RequestsRedline(r.Capabilities.Readonly, r.Deny, policy.RiskRead) ||
		policy.RequestsRedline(r.Capabilities.Change, r.Deny, policy.RiskChange) ||
		policy.RequestsRedline(r.AutoApprove, r.Deny, policy.RiskChange) {
		return &releasegate.Blocked{Decision: releasegate.Decision{Subject: subject, Code: "redline_downgrade"}}
	}
	for _, step := range r.Playbook {
		if policy.RequestsRedline(step.Tools, r.Deny, policy.RiskChange) {
			return &releasegate.Blocked{Decision: releasegate.Decision{Subject: subject, Code: "redline_downgrade"}}
		}
	}
	caseIDs := make([]string, 0, len(r.Evals))
	for _, c := range r.Evals {
		caseIDs = append(caseIDs, c.ID)
	}
	decisions, err := releasegate.RequireTemplate(time.Now(), subject, r.Evals, caseIDs)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO roles(name,title,description,version,spec) VALUES($1,$2,$3,$4,$5)
		ON CONFLICT (name) DO UPDATE SET title=$2,description=$3,version=$4,spec=$5,updated_at=now()`, r.Name, r.Title, r.Description, r.Version, spec); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO eval_suites(role,name,cases) VALUES($1,'default',$2)
		ON CONFLICT (role,name) DO UPDATE SET cases=$2,updated_at=now()`, r.Name, cases); err != nil {
		return err
	}
	return audit.Append(ctx, tx, audit.Entry{Actor: "system:core", Action: "role.activate", Target: "role:" + r.Name,
		Detail: map[string]any{"releaseEvidence": decisions}})
}

// Get loads a role from the database.
func Get(ctx context.Context, q db.Querier, name string) (*Role, error) {
	var spec []byte
	if err := q.QueryRow(ctx, `SELECT spec FROM roles WHERE name=$1`, name).Scan(&spec); err != nil {
		return nil, fmt.Errorf("角色模板 %s 不存在", name)
	}
	var r Role
	if err := json.Unmarshal(spec, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// List returns all roles.
func List(ctx context.Context, q db.Querier) ([]Role, error) {
	rows, err := q.Query(ctx, `SELECT spec FROM roles ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Role
	for rows.Next() {
		var spec []byte
		if err := rows.Scan(&spec); err != nil {
			return nil, err
		}
		var r Role
		if err := json.Unmarshal(spec, &r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// BaselineMinutes is the human effort one completed task of this role replaces (default 30).
func (r *Role) BaselineMinutes() int {
	if r.Metrics.BaselineMinutes > 0 {
		return r.Metrics.BaselineMinutes
	}
	return 30
}
