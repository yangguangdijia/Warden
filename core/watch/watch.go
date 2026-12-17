// core/watch/watch.go

// Package watch receives monitoring signals, applies deterministic filters and turns the
// configured action into a notification, a digest entry or a normal task. It never calls
// tools itself (B6).
package watch

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/plans"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/ids"
)

const (
	MaxBody      = 1 << 20
	MaxSignals   = 100
	MaxRequests  = 60 // per watch per minute
	MaxTemplate  = 2000
	DefaultLevel = 1
	DefaultDedup = 1800
	DefaultPerHr = 6
	namePattern  = `^[a-z][a-z0-9-]{2,40}$`
)

var nameRe = regexp.MustCompile(namePattern)

type Match struct {
	Labels      map[string]string `json:"labels,omitempty"`      // "*" means the label must exist
	MinSeverity string            `json:"minSeverity,omitempty"` // info|warning|error|critical
}

type RuleInput struct {
	Name, Bot, Source, Action, Template string
	Match                               Match
	MaxLevel                            *int  `json:"maxLevel,omitempty"`
	DedupSeconds                        int   `json:"dedupSeconds,omitempty"`
	MaxPerHour                          int   `json:"maxPerHour,omitempty"`
	Enabled                             *bool `json:"enabled,omitempty"`
	// Preset fixes tools and targets for action=task; such requirements go straight to review.
	Preset *plans.Preset `json:"preset,omitempty"`
}

type Rule struct {
	OwnerID      string        `json:"ownerId"`
	BotID        string        `json:"botId"`
	ID           string        `json:"id"`
	Name         string        `json:"name"`
	Bot          string        `json:"bot"`
	Source       string        `json:"source"`
	Action       string        `json:"action"`
	Template     string        `json:"template"`
	Match        Match         `json:"match"`
	MaxLevel     int           `json:"maxLevel"`
	DedupSeconds int           `json:"dedupSeconds"`
	MaxPerHour   int           `json:"maxPerHour"`
	Enabled      bool          `json:"enabled"`
	CreatedAt    time.Time     `json:"createdAt"`
	UpdatedAt    time.Time     `json:"updatedAt"`
	Preset       *plans.Preset `json:"preset"`
}

type Signal struct {
	ID          string    `json:"id"`
	ExternalID  string    `json:"externalId"`
	Fingerprint string    `json:"fingerprint"`
	Severity    string    `json:"severity"`
	Title       string    `json:"title"`
	Status      string    `json:"status"`
	Reason      string    `json:"reason"`
	TaskID      string    `json:"taskId,omitempty"`
	Occurrences int       `json:"occurrences"`
	ReceivedAt  time.Time `json:"receivedAt"`
	LastSeenAt  time.Time `json:"lastSeenAt"`
}

type Service struct {
	Pool *pgxpool.Pool
	Now  func() time.Time

	mu   sync.Mutex
	hits map[string][]time.Time // watch id -> request timestamps in the last minute
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func normalize(in *RuleInput) {
	in.Template = strings.TrimSpace(in.Template)
	if in.Action == "task" && in.Template == "" {
		in.Template = "处理告警：{{alertname}}（命名空间 {{namespace}}）"
	}
}

func valid(in RuleInput) error {
	if !nameRe.MatchString(in.Name) {
		return httpx.Errf(http.StatusBadRequest, "invalid_rule", "规则名称需为 3-41 位小写字母、数字或连字符，并以字母开头")
	}
	switch in.Source {
	case "alertmanager", "webhook":
	default:
		return httpx.Errf(http.StatusBadRequest, "invalid_rule", "source 只能是 alertmanager 或 webhook")
	}
	switch in.Action {
	case "ignore", "digest", "notify", "task":
	default:
		return httpx.Errf(http.StatusBadRequest, "invalid_rule", "action 只能是 ignore/digest/notify/task")
	}
	if len([]rune(in.Template)) > MaxTemplate {
		return httpx.Errf(http.StatusBadRequest, "invalid_rule", "模板最长 %d 字", MaxTemplate)
	}
	if in.Action == "task" && strings.TrimSpace(in.Template) == "" {
		return httpx.Errf(http.StatusBadRequest, "invalid_rule", "action=task 时模板不能为空")
	}
	switch in.Match.MinSeverity {
	case "", "info", "warning", "error", "critical":
	default:
		return httpx.Errf(http.StatusBadRequest, "invalid_rule", "minSeverity 只能是 info/warning/error/critical")
	}
	if in.MaxLevel != nil && (*in.MaxLevel < 0 || *in.MaxLevel > 4) {
		return httpx.Errf(http.StatusBadRequest, "invalid_rule", "maxLevel 需在 0-4 之间")
	}
	if in.DedupSeconds != 0 && (in.DedupSeconds < 60 || in.DedupSeconds > 86400) {
		return httpx.Errf(http.StatusBadRequest, "invalid_rule", "dedupSeconds 需在 60-86400 之间")
	}
	if in.MaxPerHour != 0 && (in.MaxPerHour < 1 || in.MaxPerHour > 60) {
		return httpx.Errf(http.StatusBadRequest, "invalid_rule", "maxPerHour 需在 1-60 之间")
	}
	return nil
}

func orDefault(v, def int) int {
	if v == 0 {
		return def
	}
	return v
}

func level(in *int) int {
	if in == nil {
		return DefaultLevel
	}
	return *in
}

// token returns a new wdh_ token and its stored hash.
func token() (string, string) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	t := "wdh_" + hex.EncodeToString(b)
	return t, hash(t)
}

func hash(t string) string { return ids.SHA256(t) }

// severity maps monitoring vocabularies onto 1..4; unknown = 0.
func severity(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "info", "low", "notice":
		return 1
	case "warning", "warn", "medium":
		return 2
	case "error", "high", "major":
		return 3
	case "critical", "page", "fatal", "emergency":
		return 4
	}
	return 0
}

var placeholderRe = regexp.MustCompile(`\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}`)

// render replaces {{label}} with the label value when it is safe, otherwise "-".
func render(tpl string, labels map[string]string) string {
	return placeholderRe.ReplaceAllStringFunc(tpl, func(p string) string {
		v := labels[placeholderRe.FindStringSubmatch(p)[1]]
		if tasks.SafeValue(v) {
			return v
		}
		return "-"
	})
}

// trustedIntent is the rule owner's text with every placeholder removed: label values can
// never introduce an imperative or a resource.
func trustedIntent(tpl string) string { return placeholderRe.ReplaceAllString(tpl, "-") }

func matches(m Match, labels map[string]string, sev string) (bool, string) {
	for k, want := range m.Labels {
		got, ok := labels[k]
		if want == "*" {
			if !ok {
				return false, "缺少标签 " + k
			}
			continue
		}
		if !ok || got != want {
			return false, fmt.Sprintf("标签 %s=%s 不匹配", k, got)
		}
	}
	if m.MinSeverity != "" && severity(sev) < severity(m.MinSeverity) {
		return false, fmt.Sprintf("级别 %s 低于 %s", sev, m.MinSeverity)
	}
	return true, ""
}

const visibleRule = `(w.owner_id=$1::uuid OR b.owner_id=$1 OR $2)`

func ruleVis(u *bots.User) []any { return []any{u.ID, u.Has("admin") || u.Has("security")} }

const visibleBot = `(b.owner_id=$1::uuid OR (b.team<>'' AND b.team=ANY($2::text[])) OR $3)`

func vis(u *bots.User) []any {
	return []any{u.ID, u.MemberTeams(), u.Has("admin") || u.Has("security")}
}

// Create inserts a rule and returns the plaintext token once.
func (s *Service) Create(ctx context.Context, u *bots.User, in RuleInput) (*Rule, string, error) {
	normalize(&in)
	if err := valid(in); err != nil {
		return nil, "", err
	}
	preset, err := plans.NormalizePreset(in.Preset)
	if err != nil {
		return nil, "", err
	}
	var botID string
	if err := s.Pool.QueryRow(ctx, `SELECT b.id::text FROM bots b WHERE b.name=$4 AND `+visibleBot, append(vis(u), in.Bot)...).Scan(&botID); err != nil {
		return nil, "", httpx.Errf(http.StatusBadRequest, "bot_not_found", "Bot %s 不存在或你无权使用", in.Bot)
	}
	if preset, err = taskPreset(ctx, s.Pool, in.Action, botID, preset); err != nil {
		return nil, "", err
	}
	tok, hashed := token()
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	var r Rule
	err = s.Pool.QueryRow(ctx, `INSERT INTO watches(name, owner_id, bot_id, enabled, source, token_hash, match, action, template, max_level, dedup_seconds, max_per_hour, preset)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
		RETURNING id::text, name, source, action, template, match, max_level, dedup_seconds, max_per_hour, enabled, created_at, updated_at, preset`,
		in.Name, u.ID, botID, enabled, in.Source, hashed, in.Match, in.Action, strings.TrimSpace(in.Template),
		level(in.MaxLevel), orDefault(in.DedupSeconds, DefaultDedup), orDefault(in.MaxPerHour, DefaultPerHr), preset).
		Scan(&r.ID, &r.Name, &r.Source, &r.Action, &r.Template, &r.Match, &r.MaxLevel, &r.DedupSeconds, &r.MaxPerHour, &r.Enabled, &r.CreatedAt, &r.UpdatedAt, &r.Preset)
	if err != nil {
		if strings.Contains(err.Error(), "watches_name_key") {
			return nil, "", httpx.Errf(http.StatusBadRequest, "invalid_rule", "规则名称 %s 已被使用", in.Name)
		}
		return nil, "", err
	}
	r.Bot, r.BotID, r.OwnerID = in.Bot, botID, u.ID
	_ = audit.Record(ctx, s.Pool, audit.Entry{Actor: "user:" + u.Username, Action: "watch.create", Target: "watch:" + r.ID,
		Detail: map[string]any{"name": r.Name, "bot": in.Bot, "source": r.Source, "action": r.Action, "preset": preset != nil}})
	return &r, tok, nil
}

// Get returns a rule the user may see: the owner, the Bot owner, or admin/security.
func (s *Service) Get(ctx context.Context, u *bots.User, id string) (*Rule, error) {
	var r Rule
	err := s.Pool.QueryRow(ctx, `SELECT w.id::text, w.name, w.owner_id::text, w.bot_id::text, b.name, w.source, w.action, w.template, w.match, w.max_level, w.dedup_seconds,
		w.max_per_hour, w.enabled, w.created_at, w.updated_at, w.preset
		FROM watches w JOIN bots b ON b.id=w.bot_id
		WHERE w.id::text=$3 AND `+visibleRule, append(ruleVis(u), id)...).
		Scan(&r.ID, &r.Name, &r.OwnerID, &r.BotID, &r.Bot, &r.Source, &r.Action, &r.Template, &r.Match, &r.MaxLevel, &r.DedupSeconds, &r.MaxPerHour, &r.Enabled, &r.CreatedAt, &r.UpdatedAt, &r.Preset)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpx.Errf(http.StatusNotFound, "watch_not_found", "值守规则不存在")
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// Update edits a rule; only its owner or an admin may.
func (s *Service) Update(ctx context.Context, u *bots.User, id string, in RuleInput) (*Rule, error) {
	old, err := s.ownerRule(ctx, u, id)
	if err != nil {
		return nil, err
	}
	in.Name = old.Name
	normalize(&in)
	if err := valid(in); err != nil {
		return nil, err
	}
	preset, err := plans.NormalizePreset(in.Preset)
	if err != nil {
		return nil, err
	}
	var botID string
	if err := s.Pool.QueryRow(ctx, `SELECT b.id::text FROM bots b WHERE b.name=$4 AND `+visibleBot, append(vis(u), in.Bot)...).Scan(&botID); err != nil {
		return nil, httpx.Errf(http.StatusBadRequest, "bot_not_found", "Bot %s 不存在或你无权使用", in.Bot)
	}
	if preset, err = taskPreset(ctx, s.Pool, in.Action, botID, preset); err != nil {
		return nil, err
	}
	enabled := old.Enabled
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	_, err = s.Pool.Exec(ctx, `UPDATE watches SET bot_id=$2, enabled=$3, source=$4, match=$5, action=$6, template=$7,
		max_level=$8, dedup_seconds=$9, max_per_hour=$10, preset=$11, updated_at=now() WHERE id=$1`,
		id, botID, enabled, in.Source, in.Match, in.Action, strings.TrimSpace(in.Template),
		level(in.MaxLevel), orDefault(in.DedupSeconds, DefaultDedup), orDefault(in.MaxPerHour, DefaultPerHr), preset)
	if err != nil {
		return nil, err
	}
	_ = audit.Record(ctx, s.Pool, audit.Entry{Actor: "user:" + u.Username, Action: "watch.update", Target: "watch:" + id,
		Detail: map[string]any{"bot": in.Bot, "source": in.Source, "action": in.Action, "enabled": enabled, "preset": preset != nil}})
	return s.Get(ctx, u, id)
}

// taskPreset keeps a preset only for action=task (other actions never generate requirements)
// and checks its tools against the Bot's Charter.
func taskPreset(ctx context.Context, q plans.Querier, action, botID string, preset *plans.Preset) (*plans.Preset, error) {
	if action != "task" || preset == nil {
		return nil, nil
	}
	return preset, plans.CheckPresetForBot(ctx, q, botID, preset)
}

func (s *Service) ownerRule(ctx context.Context, u *bots.User, id string) (*Rule, error) {
	var owner string
	if err := s.Pool.QueryRow(ctx, `SELECT owner_id::text FROM watches WHERE id::text=$1`, id).Scan(&owner); err != nil {
		return nil, httpx.Errf(http.StatusNotFound, "watch_not_found", "值守规则不存在")
	}
	if owner != u.ID && !u.Has("admin") {
		return nil, httpx.Errf(http.StatusForbidden, "forbidden", "只有规则负责人或管理员能修改")
	}
	return s.Get(ctx, u, id)
}

// Rotate issues a new token; the old one stops working immediately.
func (s *Service) Rotate(ctx context.Context, u *bots.User, id string) (string, error) {
	if _, err := s.ownerRule(ctx, u, id); err != nil {
		return "", err
	}
	tok, hashed := token()
	if _, err := s.Pool.Exec(ctx, `UPDATE watches SET token_hash=$2, updated_at=now() WHERE id=$1`, id, hashed); err != nil {
		return "", err
	}
	_ = audit.Record(ctx, s.Pool, audit.Entry{Actor: "user:" + u.Username, Action: "watch.rotate", Target: "watch:" + id})
	return tok, nil
}

func (s *Service) List(ctx context.Context, u *bots.User) ([]Rule, error) {
	rows, err := s.Pool.Query(ctx, `SELECT w.id::text, w.name, w.owner_id::text, w.bot_id::text, b.name, w.source, w.action, w.template, w.match, w.max_level, w.dedup_seconds,
		w.max_per_hour, w.enabled, w.created_at, w.updated_at, w.preset
		FROM watches w JOIN bots b ON b.id=w.bot_id
		WHERE `+visibleRule+` ORDER BY w.created_at DESC`, ruleVis(u)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Rule{}
	for rows.Next() {
		var r Rule
		if err := rows.Scan(&r.ID, &r.Name, &r.OwnerID, &r.BotID, &r.Bot, &r.Source, &r.Action, &r.Template, &r.Match, &r.MaxLevel, &r.DedupSeconds,
			&r.MaxPerHour, &r.Enabled, &r.CreatedAt, &r.UpdatedAt, &r.Preset); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Service) Signals(ctx context.Context, u *bots.User, id string, limit int) ([]Signal, error) {
	if _, err := s.Get(ctx, u, id); err != nil {
		return nil, err
	}
	rows, err := s.Pool.Query(ctx, `SELECT id::text, external_id, fingerprint, severity, title, status, reason, coalesce(task_id::text,''), occurrences, received_at, last_seen_at
		FROM signals WHERE watch_id=$1 ORDER BY received_at DESC LIMIT $2`, id, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Signal{}
	for rows.Next() {
		var g Signal
		if err := rows.Scan(&g.ID, &g.ExternalID, &g.Fingerprint, &g.Severity, &g.Title, &g.Status, &g.Reason, &g.TaskID, &g.Occurrences, &g.ReceivedAt, &g.LastSeenAt); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}
