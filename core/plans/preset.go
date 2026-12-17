package plans

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// Preset is the tools and target range a schedule or watch rule fixes in advance. A requirement
// generated from a rule with a preset carries these steps and targets and goes straight to review;
// without one it stops at needs_clarification for the rule owner to complete.
type Preset struct {
	Steps       []string       `json:"steps"`
	TargetScope *charter.Scope `json:"targetScope"`
	Target      string         `json:"target,omitempty"`
	Environment string         `json:"environment"`
}

// Querier is the part of a pool or transaction preset validation needs.
type Querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func badPreset(format string, args ...any) error {
	return httpx.Errf(400, "invalid_preset", format, args...)
}

// NormalizePreset trims and checks a preset. An absent or entirely empty preset returns nil;
// a partial one is rejected so a rule never silently loses half of what its owner set.
func NormalizePreset(in *Preset) (*Preset, error) {
	if in == nil {
		return nil, nil
	}
	out := &Preset{Target: strings.TrimSpace(in.Target), Environment: strings.TrimSpace(in.Environment), TargetScope: normalizeScope(in.TargetScope)}
	for _, raw := range in.Steps {
		if step := strings.TrimSpace(raw); step != "" && !containsString(out.Steps, step) {
			out.Steps = append(out.Steps, step)
		}
	}
	scopeEmpty := out.TargetScope == nil || len(out.TargetScope.Clusters)+len(out.TargetScope.Namespaces)+len(out.TargetScope.Repos)+len(out.TargetScope.Metrics) == 0
	if len(out.Steps) == 0 && scopeEmpty && out.Target == "" && out.Environment == "" {
		return nil, nil
	}
	switch {
	case len(out.Steps) == 0:
		return nil, badPreset("预设需至少选择一个工具")
	case scopeEmpty:
		return nil, badPreset("预设需选择目标范围")
	case out.Environment == "":
		return nil, badPreset("预设需填写环境")
	case len(out.Steps) > grants.MaxAllowlistItems:
		return nil, badPreset("预设工具最多 %d 项", grants.MaxAllowlistItems)
	case utf8.RuneCountInString(out.Target) > 256 || utf8.RuneCountInString(out.Environment) > 128:
		return nil, badPreset("目标说明和环境分别不超过 256、128 字")
	}
	for _, step := range out.Steps {
		if strings.ContainsAny(step, "*?[]") {
			return nil, badPreset("预设须选择具体工具，不能使用通配：%s", step)
		}
	}
	return out, nil
}

func containsString(list []string, v string) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}

// CheckPresetForBot rejects preset tools outside the Bot's current Charter. Review and grant
// issuance check everything again; this only stops an obviously unusable rule at save time.
func CheckPresetForBot(ctx context.Context, q Querier, botID string, preset *Preset) error {
	if preset == nil {
		return nil
	}
	var yaml string
	err := q.QueryRow(ctx, `SELECT c.yaml FROM bots b JOIN bot_versions ver ON ver.bot_id=b.id AND ver.version=b.current_version
		JOIN charters c ON c.id=ver.charter_id WHERE b.id::text=$1`, botID).Scan(&yaml)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.Errf(404, "bot_not_found", "Bot 不存在")
	}
	if err != nil {
		return err
	}
	parsed, err := charter.Parse(yaml)
	if err != nil {
		return err
	}
	_, err = grants.ValidateAllowlist(preset.Steps, parsed)
	return err
}

// Apply copies the preset onto a generated submission. When the rule gave no target text, the
// selected targets stand in for it so the requirement has nothing left to clarify.
func (preset *Preset) Apply(sub *Submission) {
	if preset == nil {
		return
	}
	sub.Steps = append([]string(nil), preset.Steps...)
	scope := *normalizeScope(preset.TargetScope)
	sub.TargetScope = &scope
	sub.Environment = preset.Environment
	sub.Target = preset.Target
	if sub.Target == "" {
		parts := []string{}
		for _, group := range [][]string{scope.Clusters, scope.Namespaces, scope.Repos, scope.Metrics} {
			if len(group) > 0 {
				parts = append(parts, strings.Join(group, ","))
			}
		}
		sub.Target = truncateRunes(strings.Join(parts, " / "), 256)
	}
}

func truncateRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

// RecheckPreset validates a rule's preset against the Bot's Charter at the moment a requirement is
// generated: the Charter may have changed since the rule was saved. A preset that no longer fits is
// dropped, so the requirement stops at needs_clarification, and the returned reason tells the rule
// creator why. Database errors are returned as errors.
func RecheckPreset(ctx context.Context, q Querier, botID string, preset *Preset) (*Preset, string, error) {
	if preset == nil {
		return nil, "", nil
	}
	err := CheckPresetForBot(ctx, q, botID, preset)
	if err == nil {
		return preset, "", nil
	}
	var he *httpx.Error
	if errors.As(err, &he) && he.Status < 500 {
		return nil, "预设工具不符合 Bot 当前 Charter（" + he.Message + "），需求已退回待补充", nil
	}
	return nil, "", err
}
