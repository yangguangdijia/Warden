// Package tasks creates Bot tasks for every source (chat, MCP, missions, delegation, watch)
// so that limits, reference handling and auditing are identical everywhere.
package tasks

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/modelgw"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/ids"
	"github.com/yangguangdijia/warden/internal/redact"
)

// Limits (spec section 4).
const (
	MaxInput   = 4000
	MaxRefText = 2000
)

// ParamKeys are the reference parameters a Bot may use as variable hints.
var ParamKeys = []string{"cluster", "namespace", "deployment", "pod", "repo", "ref", "pr"}

var safeRe = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,63}$`)

// SafeValue reports whether v may be used as a parameter or template value (B7).
func SafeValue(v string) bool { return safeRe.MatchString(v) }

// Ref is untrusted reference material attached to a task (B9): it informs the Bot but
// never becomes an instruction.
type Ref struct {
	Kind   string            `json:"kind"`
	Source string            `json:"source"`
	Bot    string            `json:"bot,omitempty"`
	Text   string            `json:"text"`
	Params map[string]string `json:"params,omitempty"`
}

// SanitizeParams keeps whitelisted keys whose values pass SafeValue; nil when none survive.
func SanitizeParams(in map[string]any) map[string]string {
	out := map[string]string{}
	for _, k := range ParamKeys {
		v, ok := in[k]
		if !ok || v == nil {
			continue
		}
		s := fmt.Sprint(v)
		if f, isFloat := v.(float64); isFloat {
			s = strconv.FormatFloat(f, 'f', -1, 64)
		}
		if SafeValue(s) {
			out[k] = s
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func sanitizeStrings(in map[string]string) map[string]string {
	m := make(map[string]any, len(in))
	for k, v := range in {
		m[k] = v
	}
	return SanitizeParams(m)
}

// Clip truncates s to n characters and marks the cut.
func Clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// CleanRef redacts and clips the text and keeps only safe whitelisted params.
func CleanRef(r Ref) Ref {
	r.Text, _ = redact.String(r.Text)
	r.Text = Clip(r.Text, MaxRefText)
	r.Params = sanitizeStrings(r.Params)
	return r
}

// Spec describes a task to create.
type Spec struct {
	BotID, RequestedBy, Source, Input                       string
	Title, ConversationID, MissionID, DelegatedBy, SignalID string
	GrantID                                                 string
	Actor, OnBehalfOf                                       string
	BotVersion, Depth                                       int
	DependsOn                                               []string
	TrustCap                                                *int
	ScopeCap                                                *charter.Scope
	Context                                                 []Ref
	// IntentInput is the trusted text change intent is read from (B7, B9). nil means Input
	// itself is trusted (a person typed it); watch tasks set it to the rule template with
	// every {{label}} removed, so signal label values can never grant change intent.
	IntentInput *string
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// Insert creates the task inside tx, records its "created" event and audits it.
// Under P0 execution governance, every task MUST carry a valid, active/issued ExecutionGrant.
func Insert(ctx context.Context, tx pgx.Tx, s Spec) (string, error) {
	if !grants.IsUUID(s.GrantID) {
		return "", grants.GrantRequiredError()
	}
	if httpx.TraceIDFromContext(ctx) == "" {
		id, err := httpx.GenerateTraceID()
		if err != nil {
			return "", err
		}
		ctx = httpx.WithTraceID(ctx, id)
	}
	input := strings.TrimSpace(s.Input)
	if input == "" || len([]rune(input)) > MaxInput {
		return "", httpx.Errf(http.StatusBadRequest, "bad_input", "任务内容不能为空且不超过 %d 字", MaxInput)
	}
	title := strings.TrimSpace(s.Title)
	if title == "" {
		title = Clip(input, 60)
	}
	var botName, requester string
	var current int
	if s.Source == "watch" && s.IntentInput == nil {
		return "", httpx.Errf(400, "bad_input", "值守任务缺少可信意图文本")
	}
	if tx == nil {
		return "", httpx.Errf(http.StatusInternalServerError, "tx_required", "任务入队必须在数据库事务中执行")
	}
	if err := tx.QueryRow(ctx, `SELECT b.name, b.current_version, u.username FROM bots b, users u WHERE b.id=$1 AND u.id=$2`,
		s.BotID, s.RequestedBy).Scan(&botName, &current, &requester); err != nil {
		return "", httpx.Errf(http.StatusNotFound, "not_found", "Bot 或发起人不存在")
	}
	version := s.BotVersion
	if version == 0 {
		version = current
	}
	var modelLimit float64
	if err := tx.QueryRow(ctx, `SELECT coalesce((c.spec->'budget'->>'monthlyTokensCNY')::float8,0) FROM bot_versions v JOIN charters c ON c.id=v.charter_id WHERE v.bot_id=$1 AND v.version=$2`, s.BotID, version).Scan(&modelLimit); err != nil {
		return "", err
	}
	if err := modelgw.BudgetAvailable(ctx, tx, s.BotID, modelLimit); err != nil {
		if errors.Is(err, modelgw.ErrBudget) {
			return "", httpx.Errf(http.StatusConflict, "model_budget_exhausted", "模型预算已用尽，暂不能创建任务")
		}
		return "", err
	}
	// Claim the grant for the new task in one statement: the conditional UPDATE locks the
	// grant row and binds it, so two concurrent inserts can never both pass a pre-check.
	// execution_grants.task_id -> tasks(id) is DEFERRABLE INITIALLY DEFERRED (migration 016),
	// so the task row inserted below satisfies it at commit.
	id := ids.UUID()
	var claimed string
	err := tx.QueryRow(ctx, `UPDATE execution_grants SET task_id=$5
		WHERE id=$1 AND bot_id=$2 AND bot_version=$3 AND requested_by=$4
		  AND task_id IS NULL AND status IN ('issued','active')
		  AND revoked_at IS NULL AND expires_at > clock_timestamp() AND executions_used < max_executions
		RETURNING id::text`, s.GrantID, s.BotID, version, s.RequestedBy, id).Scan(&claimed)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", grants.GrantRequiredError()
	}
	if err != nil {
		return "", err
	}
	status := "queued"
	if len(s.DependsOn) > 0 {
		status = "blocked"
	}
	refs := make([]Ref, 0, len(s.Context))
	for _, r := range s.Context {
		refs = append(refs, CleanRef(r))
	}
	deps := s.DependsOn
	if deps == nil {
		deps = []string{}
	}
	var scopeCap any
	if s.ScopeCap != nil {
		scopeCap = s.ScopeCap
	}
	if s.IntentInput != nil && len([]rune(*s.IntentInput)) > MaxInput {
		return "", httpx.Errf(http.StatusBadRequest, "bad_input", "任务内容不能为空且不超过 %d 字", MaxInput)
	}
	if err := tx.QueryRow(ctx, `INSERT INTO tasks(id, bot_id, bot_version, conversation_id, requested_by, source, title, input, status,
		mission_id, depends_on, delegated_by, depth, trust_cap, scope_cap, context, signal_id, intent_input, grant_id)
		VALUES ($19,$1,$2,$3,$4,$5,$6,$7,$8,$9,$10::text[]::uuid[],$11,$12,$13,$14,$15,$16,$17,$18) RETURNING id`,
		s.BotID, version, nullable(s.ConversationID), s.RequestedBy, s.Source, title, input, status,
		nullable(s.MissionID), deps, nullable(s.DelegatedBy), s.Depth, s.TrustCap, scopeCap, refs, nullable(s.SignalID), s.IntentInput, s.GrantID, id).Scan(&id); err != nil {
		return "", err
	}
	created := map[string]any{"by": requester, "source": s.Source, "status": status, "grantId": s.GrantID}
	if traceID := httpx.TraceIDFromContext(ctx); traceID != "" {
		created["trace_id"] = traceID
	}
	if _, err := tx.Exec(ctx, `INSERT INTO task_events(task_id, kind, data) VALUES ($1,'created',$2)`, id, created); err != nil {
		return "", err
	}
	actor, behalf := s.Actor, s.OnBehalfOf
	if actor == "" {
		actor = "user:" + requester
	}
	if behalf == "" && !strings.HasPrefix(actor, "user:") {
		behalf = requester
	}
	detail := map[string]any{"bot": botName, "version": version, "source": s.Source, "input": input, "grantId": s.GrantID}
	for k, v := range map[string]string{"mission": s.MissionID, "delegatedBy": s.DelegatedBy, "signal": s.SignalID} {
		if v != "" {
			detail[k] = v
		}
	}
	if s.Depth > 0 {
		detail["depth"] = s.Depth
	}
	if s.TrustCap != nil {
		detail["trustCap"] = *s.TrustCap
	}
	if len(deps) > 0 {
		detail["dependsOn"] = deps
	}
	return id, audit.Append(ctx, tx, audit.Entry{Actor: actor, OnBehalfOf: behalf, Action: "task.create", Target: "task:" + id, Detail: detail})
}
