// Package grants implements P0 plan-revision ExecutionGrant lifecycle, fail-closed gating,
// scope/allowlist/redline enforcement, replay protection, and E-Stop linkage.
package grants

import (
	"fmt"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/policy"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// Status represents the lifecycle state of an ExecutionGrant.
type Status string

const (
	StatusIssued   Status = "issued"
	StatusActive   Status = "active"
	StatusConsumed Status = "consumed"
	StatusRevoked  Status = "revoked"
	StatusExpired  Status = "expired"
)

const (
	MinTTL             = time.Minute
	DefaultTTL         = time.Hour
	MaxTTL             = 24 * time.Hour
	MaxGrantExecutions = 64
	MaxAllowlistItems  = 32
	// DefaultMaxStepRetries is how many times a mutating step whose previous attempt was
	// explicitly recorded as failed may be retried under the same grant (1 first run + N retries).
	DefaultMaxStepRetries = 2
	// MaxStepRetriesLimit caps the reviewer-supplied maxStepRetries grant option.
	MaxStepRetriesLimit = 5
)

// StepResult is the recorded outcome of one mutating step attempt (execution_grant_uses.result).
type StepResult string

const (
	// StepPending means the attempt was authorized but no outcome has been reported yet.
	StepPending   StepResult = "pending"
	StepSucceeded StepResult = "succeeded"
	StepFailed    StepResult = "failed"
	// StepUnknown means the executor could not tell whether the change happened (timeout, lost reply).
	StepUnknown StepResult = "unknown"
)

// Valid reports whether r is a final, reportable step outcome.
func (r StepResult) Valid() bool {
	return r == StepSucceeded || r == StepFailed || r == StepUnknown
}

// StepAttempt is one recorded mutating attempt of a step under a grant.
type StepAttempt struct {
	Attempt int
	Result  StepResult
}

// NextStepAttempt decides whether a mutating step may run again under a grant.
// prior lists every earlier attempt of the same step (any order). A step may run once, and
// be retried at most maxRetries times, and only while its latest attempt was explicitly
// recorded as failed. A succeeded attempt closes the step for good; a pending or unknown
// latest attempt needs a human (fail-closed). It returns the attempt number to record,
// or a deny code and reason.
func NextStepAttempt(tool string, prior []StepAttempt, maxRetries int) (int, string, string) {
	if len(prior) == 0 {
		return 1, "", ""
	}
	last := prior[0]
	for _, a := range prior {
		if a.Result == StepSucceeded {
			return 0, "grant_step_consumed", fmt.Sprintf("变更步骤 %s 已在本 ExecutionGrant 下成功执行，禁止重复执行", tool)
		}
		if a.Attempt > last.Attempt {
			last = a
		}
	}
	if last.Result != StepFailed {
		return 0, "grant_step_outcome_unknown", fmt.Sprintf("变更步骤 %s 第 %d 次执行结果未知（未回报或超时），禁止自动重试，请人工核查", tool, last.Attempt)
	}
	if maxRetries < 0 {
		maxRetries = 0
	}
	if last.Attempt >= 1+maxRetries {
		return 0, "grant_step_retries_exhausted", fmt.Sprintf("变更步骤 %s 已执行 %d 次均失败，超过本授权允许的重试次数（%d）", tool, last.Attempt, maxRetries)
	}
	return last.Attempt + 1, "", ""
}

var (
	uuidPattern = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	toolPattern = regexp.MustCompile(`^[a-z0-9_*]+(\.[a-z0-9_*]+)*$`)
	keyPattern  = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,96}$`)
)

// IsTerminal reports whether the status cannot transition to any other state.
func (s Status) IsTerminal() bool {
	switch s {
	case StatusConsumed, StatusRevoked, StatusExpired:
		return true
	default:
		return false
	}
}

// CanTransition reports whether a grant lifecycle transition is permitted.
func CanTransition(from, to Status) bool {
	if from == to {
		return false
	}
	switch from {
	case StatusIssued:
		return to == StatusActive || to == StatusConsumed || to == StatusRevoked || to == StatusExpired
	case StatusActive:
		return to == StatusConsumed || to == StatusRevoked || to == StatusExpired
	default:
		return false
	}
}

// Gate controls whether the execution authorization path is open.
// Zero value and nil receiver are strictly fail-closed (disabled).
type Gate struct {
	enabled atomic.Bool
}

// NewGate constructs an execution gate. Production defaults must pass false.
func NewGate(enabled bool) *Gate {
	g := &Gate{}
	g.enabled.Store(enabled)
	return g
}

// FailClosedGate returns a closed execution gate (the P0 production default).
func FailClosedGate() *Gate {
	return NewGate(false)
}

// GateFromEnv reads WARDEN_EXECUTION_ENABLED and defaults strictly to closed (false).
func GateFromEnv() *Gate {
	return NewGate(strings.EqualFold(strings.TrimSpace(os.Getenv("WARDEN_EXECUTION_ENABLED")), "true"))
}

// Enabled reports whether execution is allowed. A nil gate is always closed.
func (g *Gate) Enabled() bool {
	return g != nil && g.enabled.Load()
}

// Set updates the gate state (primarily for controlled operator toggles or tests).
func (g *Gate) Set(enabled bool) {
	if g != nil {
		g.enabled.Store(enabled)
	}
}

// ExecutionGrant binds an approved plan revision to bounded execution authority.
type ExecutionGrant struct {
	ID             string        `json:"id"`
	PlanID         string        `json:"planId"`
	Revision       int           `json:"revision"`
	Digest         string        `json:"digest"`
	BotID          string        `json:"botId"`
	BotVersion     int           `json:"botVersion"`
	RequestedBy    string        `json:"requestedBy"`
	TaskID         string        `json:"taskId,omitempty"`
	StepAllowlist  []string      `json:"stepAllowlist"`
	TargetScope    charter.Scope `json:"targetScope"`
	MaxExecutions  int           `json:"maxExecutions"`
	MaxStepRetries int           `json:"maxStepRetries"`
	ExecutionsUsed int           `json:"executionsUsed"`
	IdempotencyKey string        `json:"idempotencyKey"`
	Status         Status        `json:"status"`
	IssuedByUserID string        `json:"issuedByUserId"`
	IssuedBy       string        `json:"issuedBy"`
	IssuedAt       time.Time     `json:"issuedAt"`
	ActivatedAt    *time.Time    `json:"activatedAt,omitempty"`
	ExpiresAt      time.Time     `json:"expiresAt"`
	ConsumedAt     *time.Time    `json:"consumedAt,omitempty"`
	RevokedAt      *time.Time    `json:"revokedAt,omitempty"`
	RevokedBy      string        `json:"revokedBy,omitempty"`
	RevokeReason   string        `json:"revokeReason,omitempty"`
	AuditSeq       int64         `json:"auditSeq,omitempty"`

	// optionsDigest is the canonical digest of the reviewer-supplied grant options
	// used to detect idempotent replays with altered options (in-memory store only;
	// PostgreSQL keeps it on plan_decisions.grant_options_digest).
	optionsDigest string
}

// IssueRequest holds inputs required to mint a plan-revision ExecutionGrant.
type IssueRequest struct {
	PlanID         string
	Revision       int
	Digest         string
	BotID          string
	BotVersion     int
	RequestedBy    string
	IssuedByUserID string
	IssuedBy       string
	IdempotencyKey string
	StepAllowlist  []string
	TargetScope    *charter.Scope
	Charter        *charter.Charter
	OwnerScope     charter.Scope
	RequesterScope charter.Scope
	MaxExecutions  int
	// MaxStepRetries is the reviewer-supplied retry budget per mutating step; nil means
	// DefaultMaxStepRetries. Must be within 0..MaxStepRetriesLimit.
	MaxStepRetries *int
	TTL            time.Duration
	PlanExpiresAt  time.Time
	Now            time.Time
	// OptionsDigest is the canonical digest of the requested grant options
	// (see plans.GrantOptionsDigest). Stores that dedupe by IdempotencyKey compare it
	// on replay and fail with grant_replay_mismatch when it differs.
	OptionsDigest string
}

// AuthorizeRequest represents a runtime check before claiming/running a step or tool.
type AuthorizeRequest struct {
	GrantID        string
	TaskID         string
	BotID          string
	BotVersion     int
	RequestedBy    string
	Team           string
	ExpectedDigest string
	Tool           policy.Tool
	Target         policy.Target
	InvocationID   string
	Now            time.Time
	Consume        bool
}

// AuthorizeResult describes the authorization verdict and machine-readable reason code.
type AuthorizeResult struct {
	Allowed bool            `json:"allowed"`
	Code    string          `json:"code"`
	Reason  string          `json:"reason,omitempty"`
	Grant   *ExecutionGrant `json:"grant,omitempty"`
	// Attempt is the attempt number recorded for a consumed mutating step (1 = first run).
	Attempt int `json:"attempt,omitempty"`
	// InvocationID is the invocation the use was recorded under; pass it to RecordStepResult.
	InvocationID string `json:"invocationId,omitempty"`
}

// StepResultRequest reports the outcome of a consumed mutating step attempt.
type StepResultRequest struct {
	GrantID      string
	InvocationID string
	Result       StepResult
	Actor        string
	Detail       string
}

// RevokeRequest revokes an existing ExecutionGrant.
type RevokeRequest struct {
	GrantID string
	Actor   string
	Reason  string
	Now     time.Time
}

// Standard fail-closed errors shared across entry points.
func ExecutionDisabledError() error {
	return httpx.Errf(http.StatusConflict, "execution_grant_unavailable", "当前未开启执行授权门禁（fail-closed），不签发执行授权，未批准、未派工")
}

func DirectDispatchBlockedError(entry string) error {
	return httpx.Errf(http.StatusConflict, "direct_dispatch_blocked", "直接派发已关闭（%s）：所有执行必须经由 /api/v3/requests 提交需求并获批签发 ExecutionGrant 后入队", entry)
}

// ReplayMismatchError is returned when an idempotency key is replayed with different grant options.
func ReplayMismatchError() error {
	return httpx.Errf(http.StatusConflict, "grant_replay_mismatch", "幂等键重放时授权选项（步骤白名单、目标范围、有效期或执行次数）与首次不一致，拒绝重放")
}

// IsReadOnly reports whether a tool call is read-only. Anything that is not explicitly
// RiskRead (including an empty/unknown risk) is treated as mutating (fail-closed).
func IsReadOnly(tool policy.Tool) bool {
	return tool.Risk == policy.RiskRead
}

// readOnlyStepNames are the gateway tools registered with RiskRead. Grant issuance only sees
// step names, so this list classifies allowlist entries when deriving the default
// maxExecutions. Anything not listed (including patterns) counts as mutating, which only
// widens the derived budget; per-step attempts stay capped by maxStepRetries regardless.
var readOnlyStepNames = map[string]bool{
	"bot.delegate":         true,
	"k8s.read.pods":        true,
	"k8s.read.deployments": true,
	"k8s.read.events":      true,
	"k8s.read.logs":        true,
	"metrics.query":        true,
	"git.checkout":         true,
	"sandbox.run":          true,
}

// IsReadOnlyStepName reports whether an allowlist entry names a known read-only tool.
func IsReadOnlyStepName(name string) bool {
	return readOnlyStepNames[strings.TrimSpace(name)]
}

// DefaultMaxExecutions derives maxExecutions when the reviewer did not set one:
// one per read-only step plus (1+maxStepRetries) per mutating step, so a default grant
// can actually use its retry budget. The result is clamped to 1..MaxGrantExecutions.
func DefaultMaxExecutions(allowlist []string, maxStepRetries int) int {
	if maxStepRetries < 0 {
		maxStepRetries = 0
	}
	n := 0
	for _, step := range allowlist {
		if IsReadOnlyStepName(step) {
			n++
		} else {
			n += 1 + maxStepRetries
		}
	}
	if n < 1 {
		n = 1
	}
	if n > MaxGrantExecutions {
		n = MaxGrantExecutions
	}
	return n
}

func GrantRequiredError() error {
	return httpx.Errf(http.StatusConflict, "execution_grant_required", "任务缺少有效的 ExecutionGrant，拒绝入队或执行")
}

func EStopBlockedError(reason string) error {
	if strings.TrimSpace(reason) == "" {
		reason = "已触发急停"
	}
	return httpx.Errf(http.StatusConflict, "estop_active", "急停生效中，拒绝签发或执行授权：%s", reason)
}

// IsUUID reports whether s is a valid canonical UUID string.
func IsUUID(s string) bool {
	return uuidPattern.MatchString(strings.TrimSpace(s))
}

// ValidateAllowlist normalizes and checks step/tool allowlist entries.
// Empty allowlists, catch-all "*" wildcards, redline tools, and tools disallowed by the Charter are rejected.
func ValidateAllowlist(allowlist []string, c *charter.Charter) ([]string, error) {
	if len(allowlist) == 0 {
		return nil, httpx.Errf(http.StatusBadRequest, "invalid_grant_allowlist", "执行授权必须显式声明至少一个允许的工具步骤")
	}
	if len(allowlist) > MaxAllowlistItems {
		return nil, httpx.Errf(http.StatusBadRequest, "invalid_grant_allowlist", "执行授权步骤白名单最多允许 %d 项", MaxAllowlistItems)
	}
	out := make([]string, 0, len(allowlist))
	for _, raw := range allowlist {
		item := strings.TrimSpace(raw)
		if item == "" || !toolPattern.MatchString(item) {
			return nil, httpx.Errf(http.StatusBadRequest, "invalid_grant_allowlist", "无效的授权工具模式 %q", raw)
		}
		if item == "*" || strings.HasPrefix(item, "*") {
			return nil, httpx.Errf(http.StatusBadRequest, "invalid_grant_allowlist", "授权白名单禁止通配全部工具 %q", item)
		}
		// Reject any tool pattern that hits a hard redline (read or change risk).
		for _, risk := range []string{policy.RiskRead, policy.RiskChange, policy.RiskHigh} {
			if reason, hit := policy.RedLine(policy.Tool{Name: item, Risk: risk}); hit {
				return nil, httpx.Errf(http.StatusForbidden, "redline_denied", "红线禁止授权工具 %s：%s", item, reason)
			}
		}
		if c != nil && !c.ToolAllowed(item) {
			return nil, httpx.Errf(http.StatusForbidden, "grant_tool_denied", "工具 %s 超出 Bot Charter 允许范围", item)
		}
		if !slices.Contains(out, item) {
			out = append(out, item)
		}
	}
	return out, nil
}

// EffectiveScope computes the narrowest target scope ceiling across Charter, Owner, Requester,
// and an optional requested scope cap. It never widens authority.
func EffectiveScope(charterScope, ownerScope, requesterScope charter.Scope, requested *charter.Scope) charter.Scope {
	effective := charter.Intersect(charter.Intersect(charterScope, ownerScope), requesterScope)
	if requested != nil {
		effective = charter.Intersect(effective, *requested)
	}
	return effective
}

func scopeContains(allowed []string, value string) bool {
	if value == "" {
		return true
	}
	for _, item := range allowed {
		if item == "*" || item == value {
			return true
		}
	}
	return false
}

// CheckTargetScope enforces that non-empty target fields fall within the grant's TargetScope.
func CheckTargetScope(scope charter.Scope, target policy.Target) error {
	if !scopeContains(scope.Clusters, target.Cluster) {
		return fmt.Errorf("集群 %s 超出 ExecutionGrant 目标范围", target.Cluster)
	}
	if !scopeContains(scope.Namespaces, target.Namespace) {
		return fmt.Errorf("命名空间 %s 超出 ExecutionGrant 目标范围", target.Namespace)
	}
	if !scopeContains(scope.Repos, target.Repo) {
		return fmt.Errorf("仓库 %s 超出 ExecutionGrant 目标范围", target.Repo)
	}
	return nil
}

// ValidateIssue checks all issuance invariants and constructs a normalized ExecutionGrant in StatusIssued.
func ValidateIssue(req IssueRequest) (*ExecutionGrant, error) {
	if strings.TrimSpace(req.PlanID) == "" || req.Revision <= 0 || strings.TrimSpace(req.Digest) == "" {
		return nil, httpx.Errf(http.StatusBadRequest, "invalid_grant", "授权缺少 planId、revision 或 digest")
	}
	if strings.TrimSpace(req.BotID) == "" || req.BotVersion <= 0 {
		return nil, httpx.Errf(http.StatusBadRequest, "invalid_grant", "授权缺少 botId 或 botVersion")
	}
	if strings.TrimSpace(req.RequestedBy) == "" || strings.TrimSpace(req.IssuedByUserID) == "" || strings.TrimSpace(req.IssuedBy) == "" {
		return nil, httpx.Errf(http.StatusBadRequest, "invalid_grant", "授权缺少发起人或批准人信息")
	}
	if req.IssuedByUserID == req.RequestedBy {
		return nil, httpx.Errf(http.StatusForbidden, "self_approval_forbidden", "发起人不能为自己的方案签发 ExecutionGrant")
	}
	if !keyPattern.MatchString(req.IdempotencyKey) {
		return nil, httpx.Errf(http.StatusBadRequest, "invalid_key", "授权幂等键格式无效")
	}
	allowlist, err := ValidateAllowlist(req.StepAllowlist, req.Charter)
	if err != nil {
		return nil, err
	}
	now := req.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ttl := req.TTL
	if ttl == 0 {
		ttl = DefaultTTL
	}
	if ttl < MinTTL || ttl > MaxTTL {
		return nil, httpx.Errf(http.StatusBadRequest, "invalid_grant_ttl", "授权有效期须在 %s 至 %s 之间", MinTTL, MaxTTL)
	}
	expiresAt := now.Add(ttl).UTC()
	if !req.PlanExpiresAt.IsZero() && req.PlanExpiresAt.UTC().Before(expiresAt) {
		expiresAt = req.PlanExpiresAt.UTC()
	}
	if !expiresAt.After(now) {
		return nil, httpx.Errf(http.StatusConflict, "plan_closed", "方案已过期，无法签发 ExecutionGrant")
	}
	retries := DefaultMaxStepRetries
	if req.MaxStepRetries != nil {
		retries = *req.MaxStepRetries
	}
	if retries < 0 || retries > MaxStepRetriesLimit {
		return nil, httpx.Errf(http.StatusBadRequest, "invalid_grant_retries", "变更步骤最大重试次数须在 0 至 %d 之间", MaxStepRetriesLimit)
	}
	maxExec := req.MaxExecutions
	if maxExec == 0 {
		// Derived default: never part of the options digest (only the reviewer-supplied
		// value is), so idempotent replays of earlier decisions stay consistent.
		maxExec = DefaultMaxExecutions(allowlist, retries)
	}
	if maxExec < 1 || maxExec > MaxGrantExecutions {
		return nil, httpx.Errf(http.StatusBadRequest, "invalid_grant_limit", "最大执行次数须在 1 至 %d 之间", MaxGrantExecutions)
	}
	var scope charter.Scope
	if req.Charter != nil {
		scope = EffectiveScope(req.Charter.Spec.Scope, req.OwnerScope, req.RequesterScope, req.TargetScope)
	} else if req.TargetScope != nil {
		scope = *req.TargetScope
	}
	return &ExecutionGrant{
		PlanID:         req.PlanID,
		Revision:       req.Revision,
		Digest:         req.Digest,
		BotID:          req.BotID,
		BotVersion:     req.BotVersion,
		RequestedBy:    req.RequestedBy,
		StepAllowlist:  allowlist,
		TargetScope:    scope,
		MaxExecutions:  maxExec,
		MaxStepRetries: retries,
		ExecutionsUsed: 0,
		IdempotencyKey: req.IdempotencyKey,
		Status:         StatusIssued,
		IssuedByUserID: req.IssuedByUserID,
		IssuedBy:       req.IssuedBy,
		IssuedAt:       now,
		ExpiresAt:      expiresAt,
		optionsDigest:  req.OptionsDigest,
	}, nil
}

// Evaluate deterministically verifies every P0 execution authorization invariant.
func Evaluate(gate *Gate, grant *ExecutionGrant, req AuthorizeRequest, estopReason string) AuthorizeResult {
	if !gate.Enabled() {
		return AuthorizeResult{Allowed: false, Code: "execution_disabled", Reason: "执行授权门禁默认关闭（fail-closed）"}
	}
	if strings.TrimSpace(estopReason) != "" {
		return AuthorizeResult{Allowed: false, Code: "estop_active", Reason: "急停生效，阻断执行：" + estopReason}
	}
	if req.Consume && (strings.TrimSpace(req.TaskID) == "" || strings.TrimSpace(req.BotID) == "" ||
		strings.TrimSpace(req.RequestedBy) == "" || strings.TrimSpace(req.Tool.Name) == "") {
		return AuthorizeResult{Allowed: false, Code: "grant_request_incomplete", Reason: "消费授权请求缺少 taskId、botId、requestedBy 或工具名称（fail-closed）"}
	}
	if grant == nil {
		return AuthorizeResult{Allowed: false, Code: "execution_grant_required", Reason: "任务缺少有效的 ExecutionGrant，禁止执行"}
	}
	if req.GrantID != "" && grant.ID != req.GrantID {
		return AuthorizeResult{Allowed: false, Code: "grant_mismatch", Reason: "ExecutionGrant 标识不匹配"}
	}
	if req.TaskID != "" && grant.TaskID != req.TaskID {
		return AuthorizeResult{Allowed: false, Code: "grant_mismatch", Reason: "ExecutionGrant 未绑定到当前任务"}
	}
	if req.BotID != "" && grant.BotID != req.BotID {
		return AuthorizeResult{Allowed: false, Code: "grant_mismatch", Reason: "ExecutionGrant 与目标 Bot 不匹配"}
	}
	if req.BotVersion > 0 && grant.BotVersion != req.BotVersion {
		return AuthorizeResult{Allowed: false, Code: "grant_mismatch", Reason: "ExecutionGrant 与 Bot 版本不匹配"}
	}
	if req.RequestedBy != "" && grant.RequestedBy != req.RequestedBy {
		return AuthorizeResult{Allowed: false, Code: "grant_mismatch", Reason: "ExecutionGrant 与任务发起人不匹配"}
	}
	if grant.RevokedAt != nil || grant.Status == StatusRevoked {
		reason := "ExecutionGrant 已被撤销"
		if grant.RevokeReason != "" {
			reason += "：" + grant.RevokeReason
		}
		return AuthorizeResult{Allowed: false, Code: "grant_revoked", Reason: reason, Grant: grant}
	}
	if grant.Status == StatusConsumed {
		return AuthorizeResult{Allowed: false, Code: "grant_consumed", Reason: "ExecutionGrant 已消耗完毕，禁止重放执行", Grant: grant}
	}
	now := req.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if grant.Status == StatusExpired || grant.ExpiresAt.IsZero() || !now.Before(grant.ExpiresAt) {
		return AuthorizeResult{Allowed: false, Code: "grant_expired", Reason: "ExecutionGrant 已过期", Grant: grant}
	}
	if grant.Status != StatusIssued && grant.Status != StatusActive {
		return AuthorizeResult{Allowed: false, Code: "grant_invalid_status", Reason: fmt.Sprintf("ExecutionGrant 状态异常：%s", grant.Status), Grant: grant}
	}
	if req.ExpectedDigest != "" && grant.Digest != req.ExpectedDigest {
		return AuthorizeResult{Allowed: false, Code: "grant_digest_mismatch", Reason: "方案修订摘要不一致，怀疑已篡改", Grant: grant}
	}
	if req.Tool.Name != "" {
		if reason, hit := policy.RedLine(req.Tool); hit {
			return AuthorizeResult{Allowed: false, Code: "redline_denied", Reason: fmt.Sprintf("红线：%s（%s），即使存在授权也不得执行", reason, req.Tool.Name), Grant: grant}
		}
		if len(grant.StepAllowlist) == 0 || !charter.MatchAny(grant.StepAllowlist, req.Tool.Name) {
			return AuthorizeResult{Allowed: false, Code: "grant_tool_denied", Reason: fmt.Sprintf("工具 %s 不在 ExecutionGrant 步骤白名单中", req.Tool.Name), Grant: grant}
		}
		if err := CheckTargetScope(grant.TargetScope, req.Target); err != nil {
			return AuthorizeResult{Allowed: false, Code: "grant_scope_denied", Reason: err.Error(), Grant: grant}
		}
	}
	// Read-only consumption is free within the grant TTL; only mutating steps spend maxExecutions.
	if req.Consume && IsReadOnly(req.Tool) {
		return AuthorizeResult{Allowed: true, Code: "allowed", Grant: grant}
	}
	if grant.MaxExecutions <= 0 || grant.ExecutionsUsed >= grant.MaxExecutions {
		return AuthorizeResult{Allowed: false, Code: "grant_exhausted", Reason: "ExecutionGrant 执行额度已耗尽", Grant: grant}
	}
	return AuthorizeResult{Allowed: true, Code: "allowed", Grant: grant}
}
