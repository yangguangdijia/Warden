package plans

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// CatalogTool is a gateway tool as shown on the requirement form.
type CatalogTool struct {
	Name        string `json:"name"`
	Risk        string `json:"risk"` // read | change | high
	Description string `json:"description"`
}

// toolCatalog mirrors the tools registered by the gateway (gateway/tools.go, gateway/delegate.go).
// Risk here is only a label for the form; the gateway's own registration and policy decide at
// call time (a change on a production target is always treated as high).
var toolCatalog = []CatalogTool{
	{"k8s.read.pods", "read", "列出命名空间内的 Pod 及状态、重启次数、异常原因"},
	{"k8s.read.deployments", "read", "查看 Deployment 副本、就绪情况、镜像与版本"},
	{"k8s.read.events", "read", "读取命名空间事件"},
	{"k8s.read.logs", "read", "读取 Pod 日志"},
	{"metrics.query", "read", "查询监控指标"},
	{"git.checkout", "read", "把仓库检出到隔离环境（凭据不进入隔离环境）"},
	{"sandbox.run", "read", "在隔离环境中运行命令（无网络、无凭据）"},
	{"bot.delegate", "read", "把后续工作转给协作 Bot"},
	{"k8s.restart", "change", "滚动重启 Deployment（失败自动回滚）"},
	{"k8s.scale", "change", "调整 Deployment 副本数（失败恢复原副本数）"},
	{"git.pr.comment", "change", "在合并请求下发表评审评论"},
}

var destructiveTool = regexp.MustCompile(`(?i)(^|[. _-])(delete|purge|truncate|drain|destroy|drop|rm)([. _-]|$)`)

func toolRisk(name string) string {
	for _, t := range toolCatalog {
		if t.Name == name {
			return t.Risk
		}
	}
	if destructiveTool.MatchString(name) {
		return "high"
	}
	if grants.IsReadOnlyStepName(name) {
		return "read"
	}
	return "change" // unknown tools are treated as mutating (fail closed)
}

// CharterTools expands a Charter's allow/deny list against the catalog plus exact names it lists.
func CharterTools(c *charter.Charter) []CatalogTool {
	out := []CatalogTool{}
	if c == nil {
		return out
	}
	for _, t := range toolCatalog {
		if c.ToolAllowed(t.Name) {
			out = append(out, t)
		}
	}
	for _, pattern := range c.Spec.Tools.Allow {
		if strings.ContainsAny(pattern, "*?[]") || !c.ToolAllowed(pattern) || slices.ContainsFunc(out, func(t CatalogTool) bool { return t.Name == pattern }) {
			continue
		}
		out = append(out, CatalogTool{Name: pattern, Risk: toolRisk(pattern)})
	}
	if c.Spec.Risk.Change == "forbidden" {
		out = slices.DeleteFunc(out, func(t CatalogTool) bool { return t.Risk != "read" })
	}
	return out
}

// BotOption is a Bot the actor may give work to.
type BotOption struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	Owner       string `json:"owner"`
	HasReviewer bool   `json:"hasReviewer"`
}

// Connection is what the form may show about a registered connection: its name and kind only.
// Endpoint, config (environment, address, account) and secret never leave the server here.
type Connection struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

// FormOptions lists usable Bots, and for one Bot its Charter tools and scope; plus registered connections.
type FormOptions struct {
	Bots        []BotOption    `json:"bots"`
	Tools       []CatalogTool  `json:"tools,omitempty"`
	Scope       *charter.Scope `json:"scope,omitempty"`
	Connections []Connection   `json:"connections"`
	Priorities  []string       `json:"priorities"`
}

const usableBotSQL = `FROM bots b JOIN users owner ON owner.id=b.owner_id
	JOIN bot_versions ver ON ver.bot_id=b.id AND ver.version=b.current_version JOIN charters c ON c.id=ver.charter_id
	JOIN users viewer ON viewer.id=$1 AND NOT viewer.disabled
	WHERE ((b.team='' AND b.owner_id=viewer.id) OR (b.team<>'' AND EXISTS (SELECT 1 FROM user_teams ut WHERE ut.user_id=viewer.id AND ut.team=b.team)))
	AND b.status='running' AND (b.expires_at IS NULL OR b.expires_at>clock_timestamp()) AND ver.status='active'`

// Options returns what the requirement form needs. Only Bots the actor can see and use are listed.
func (service Service) Options(ctx context.Context, actor *bots.User, botRef string) (*FormOptions, error) {
	out := &FormOptions{Bots: []BotOption{}, Connections: []Connection{}, Priorities: Priorities}
	rows, err := service.Pool.Query(ctx, `SELECT b.id::text, b.name, coalesce(b.display_name,''), owner.username,
		owner.id<>viewer.id AND NOT owner.disabled AND b.team<>'' AND EXISTS (SELECT 1 FROM user_teams ut WHERE ut.user_id=owner.id AND ut.team=b.team) `+usableBotSQL+` ORDER BY b.name`, actor.ID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var b BotOption
		if err := rows.Scan(&b.ID, &b.Name, &b.DisplayName, &b.Owner, &b.HasReviewer); err != nil {
			rows.Close()
			return nil, err
		}
		out.Bots = append(out.Bots, b)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if botRef = strings.TrimSpace(botRef); botRef != "" {
		var yaml string
		err := service.Pool.QueryRow(ctx, `SELECT c.yaml `+usableBotSQL+` AND (b.id::text=$2 OR b.name=$2)`, actor.ID, botRef).Scan(&yaml)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, httpx.Errf(404, "bot_not_found", "Bot 不存在、不可用或无权访问")
		}
		if err != nil {
			return nil, err
		}
		parsed, err := charter.Parse(yaml)
		if err != nil {
			return nil, err
		}
		out.Tools = CharterTools(parsed)
		scope := parsed.Spec.Scope
		out.Scope = &scope
	}
	crow, err := service.Pool.Query(ctx, `SELECT name, kind FROM connections ORDER BY name LIMIT 500`)
	if err != nil {
		return nil, err
	}
	defer crow.Close()
	for crow.Next() {
		var c Connection
		if err := crow.Scan(&c.Name, &c.Kind); err != nil {
			return nil, err
		}
		out.Connections = append(out.Connections, c)
	}
	return out, crow.Err()
}

// PreviewInput is what the form sends to preview the effective authorization.
type PreviewInput struct {
	Bot         string         `json:"bot"`
	Steps       []string       `json:"steps"`
	TargetScope *charter.Scope `json:"targetScope,omitempty"`
	Environment string         `json:"environment"`
}

// ToolVerdict says whether a requested tool would be granted and why not.
type ToolVerdict struct {
	Name    string `json:"name"`
	Risk    string `json:"risk"`
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason,omitempty"`
}

// Preview is the read-only effective authorization: Charter ∩ owner ∩ requester (∩ requested targets).
type Preview struct {
	Bot            string              `json:"bot"`
	Reviewer       string              `json:"reviewer,omitempty"`
	ReviewerNote   string              `json:"reviewerNote,omitempty"`
	CharterScope   charter.Scope       `json:"charterScope"`
	OwnerScope     charter.Scope       `json:"ownerScope"`
	RequesterScope charter.Scope       `json:"requesterScope"`
	EffectiveScope charter.Scope       `json:"effectiveScope"`
	Dropped        map[string][]string `json:"droppedTargets,omitempty"`
	Tools          []ToolVerdict       `json:"tools"`
	Warnings       []string            `json:"warnings"`
}

var prodWords = regexp.MustCompile(`(?i)(prod|production|生产|线上)`)

// PreviewScope computes the effective authorization without writing anything. It uses the
// same checks as grant issuance (grants.ValidateAllowlist, grants.EffectiveScope); approval
// still re-checks everything at signing time.
func (service Service) PreviewScope(ctx context.Context, actor *bots.User, in PreviewInput) (*Preview, error) {
	if len(in.Steps) > grants.MaxAllowlistItems {
		return nil, httpx.Errf(400, "invalid_grant_allowlist", "工具最多 %d 项", grants.MaxAllowlistItems)
	}
	var yaml, owner, ownerID string
	var ownerScopes, reqScopes []byte
	var hasReviewer, ownerDisabled bool
	var botName, team, botID string
	err := service.Pool.QueryRow(ctx, `SELECT b.id::text, b.name, b.team, c.yaml, owner.id::text, owner.username, owner.disabled, owner.scopes, viewer.scopes,
		owner.id<>viewer.id AND NOT owner.disabled AND b.team<>'' AND EXISTS (SELECT 1 FROM user_teams ut WHERE ut.user_id=owner.id AND ut.team=b.team) `+usableBotSQL+` AND (b.id::text=$2 OR b.name=$2)`,
		actor.ID, strings.TrimSpace(in.Bot)).Scan(&botID, &botName, &team, &yaml, &ownerID, &owner, &ownerDisabled, &ownerScopes, &reqScopes, &hasReviewer)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpx.Errf(404, "bot_not_found", "Bot 不存在、不可用或无权访问")
	}
	if err != nil {
		return nil, err
	}
	parsed, err := charter.Parse(yaml)
	if err != nil {
		return nil, err
	}
	p := &Preview{Bot: botName, Tools: []ToolVerdict{}, Warnings: []string{}, CharterScope: parsed.Spec.Scope}
	_ = json.Unmarshal(ownerScopes, &p.OwnerScope)
	_ = json.Unmarshal(reqScopes, &p.RequesterScope)
	if hasReviewer {
		p.Reviewer = owner
	} else if ownerID == actor.ID {
		p.ReviewerNote = "你是该 Bot 的负责人，不能评审自己的需求；提交后将等待指派评审人"
	} else {
		p.ReviewerNote = "该 Bot 当前没有合格的评审人（负责人停用或不在同一团队）；提交后将等待指派评审人"
	}
	var requested *charter.Scope
	if in.TargetScope != nil {
		requested = normalizeScope(in.TargetScope)
	}
	p.EffectiveScope = grants.EffectiveScope(parsed.Spec.Scope, p.OwnerScope, p.RequesterScope, requested)
	if requested == nil {
		p.EffectiveScope = charter.Scope{}
		p.Warnings = append(p.Warnings, "未选择目标范围：批准后的授权不包含任何目标，带目标的操作都会被拒绝")
	} else {
		dropped := map[string][]string{}
		check := func(kind string, want, got []string) {
			for _, v := range want {
				if !slices.Contains(got, v) {
					dropped[kind] = append(dropped[kind], v)
				}
			}
		}
		check("clusters", requested.Clusters, p.EffectiveScope.Clusters)
		check("namespaces", requested.Namespaces, p.EffectiveScope.Namespaces)
		check("repos", requested.Repos, p.EffectiveScope.Repos)
		check("metrics", requested.Metrics, p.EffectiveScope.Metrics)
		if len(dropped) > 0 {
			p.Dropped = dropped
			p.Warnings = append(p.Warnings, "部分目标超出 Bot、负责人或你本人的权限，已从授权范围中去掉")
		}
	}
	prod := prodWords.MatchString(in.Environment)
	seen := map[string]bool{}
	for _, raw := range in.Steps {
		name := strings.TrimSpace(raw)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		v := ToolVerdict{Name: name, Risk: toolRisk(name), Allowed: true}
		if strings.ContainsAny(name, "*?[]") {
			v.Allowed, v.Reason = false, "须选择具体工具，不能使用通配"
		} else if _, err := grants.ValidateAllowlist([]string{name}, parsed); err != nil {
			v.Allowed, v.Reason = false, errMessage(err)
		} else if v.Risk != "read" && parsed.Spec.Risk.Change == "forbidden" {
			v.Allowed, v.Reason = false, "Bot Charter 禁止变更动作"
		}
		if v.Allowed && v.Risk == "change" && prod {
			v.Risk = "high"
			v.Reason = "生产环境的变更按高危处理，执行时需额外审批"
		}
		p.Tools = append(p.Tools, v)
	}
	if len(seen) == 0 {
		p.Warnings = append(p.Warnings, "未选择工具：评审人无法批准没有工具的方案")
	}
	if stop, err := grants.ActiveEStop(ctx, service.Pool, botID, team); err == nil && strings.TrimSpace(stop) != "" {
		p.Warnings = append(p.Warnings, "急停生效中，暂时无法签发授权："+stop)
	}
	return p, nil
}

// RequestDraft is a requirement started in IM and completed in Web.
type RequestDraft struct {
	ID        string    `json:"id"`
	Input     string    `json:"input"`
	Source    Source    `json:"source"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// GetDraft returns the actor's own open draft.
func (service Service) GetDraft(ctx context.Context, actor *bots.User, id string) (*RequestDraft, error) {
	if !planIDFormat.MatchString(id) {
		return nil, httpx.Errf(404, "draft_not_found", "需求草稿不存在、已提交或已过期")
	}
	var d RequestDraft
	err := service.Pool.QueryRow(ctx, `SELECT id::text,input,source,expires_at FROM request_drafts
		WHERE id=$1 AND user_id=$2 AND consumed_at IS NULL AND expires_at>clock_timestamp()`, id, actor.ID).Scan(&d.ID, &d.Input, &d.Source, &d.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpx.Errf(404, "draft_not_found", "需求草稿不存在、已提交或已过期")
	}
	return &d, err
}

// CreateDraftTx stores an IM requirement draft for a bound user and audits it.
func CreateDraftTx(ctx context.Context, tx pgx.Tx, userID, username, input string, source Source) (string, error) {
	input = strings.TrimSpace(input)
	if input == "" || len([]rune(input)) > 4000 || strings.ContainsRune(input, 0) {
		return "", httpx.Errf(400, "invalid_request", "任务描述须为 1–4000 字")
	}
	var id string
	if err := tx.QueryRow(ctx, `INSERT INTO request_drafts(user_id,input,source) VALUES ($1,$2,$3) RETURNING id::text`, userID, input, source).Scan(&id); err != nil {
		return "", err
	}
	return id, audit.Append(ctx, tx, audit.Entry{Actor: "user:" + username, Action: "request.draft.create", Target: "request_draft:" + id,
		Detail: map[string]any{"source": source}})
}

func errMessage(err error) string {
	var he *httpx.Error
	if errors.As(err, &he) {
		return he.Message
	}
	return "不允许授权"
}
