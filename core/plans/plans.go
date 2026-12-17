package plans

import (
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/plans/execplan"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/internal/httpx"
)

type Details struct {
	Input       string `json:"input"`
	Target      string `json:"target"`
	Environment string `json:"environment"`
	// Requirement metadata (C7). All optional and omitted when empty, so digests of
	// requirements submitted before migration 020 are unchanged.
	Priority    string       `json:"priority,omitempty"`
	DueAt       *time.Time   `json:"dueAt,omitempty"`
	Links       []string     `json:"links,omitempty"`
	Attachments []Attachment `json:"attachments,omitempty"`
}

type Submission struct {
	Details
	Steps          []string       `json:"steps,omitempty"`
	TargetScope    *charter.Scope `json:"targetScope,omitempty"`
	Bot            string         `json:"bot"`
	IdempotencyKey string         `json:"idempotencyKey"`
	// DraftID consumes an IM requirement draft owned by the submitter.
	DraftID string `json:"draftId,omitempty"`
	// Source and IntentInput are set by trusted server code only (schedules, watches).
	Source      *Source `json:"-"`
	IntentInput string  `json:"-"`
}

type Expected struct {
	Revision int    `json:"expectedRevision"`
	Digest   string `json:"digest"`
}

type Revision struct {
	Expected
	Details
	Steps       []string       `json:"steps,omitempty"`
	TargetScope *charter.Scope `json:"targetScope,omitempty"`
}

type GrantOptions struct {
	StepAllowlist []string       `json:"stepAllowlist,omitempty"`
	TargetScope   *charter.Scope `json:"targetScope,omitempty"`
	TTLSeconds    int            `json:"ttlSeconds,omitempty"`
	MaxExecutions int            `json:"maxExecutions,omitempty"`
	// MaxStepRetries is how many times a failed mutating step may be retried under the grant
	// (nil = grants.DefaultMaxStepRetries, max grants.MaxStepRetriesLimit).
	MaxStepRetries *int `json:"maxStepRetries,omitempty"`
}

type Decision struct {
	Expected
	Decision       string        `json:"decision"`
	Reason         string        `json:"reason"`
	IdempotencyKey string        `json:"idempotencyKey"`
	Grant          *GrantOptions `json:"grant,omitempty"`
}

type Draft struct {
	Details
	Bot           string         `json:"bot"`
	BotID         string         `json:"botId"`
	BotVersion    int            `json:"botVersion"`
	CharterDigest string         `json:"charterDigest"`
	ReviewerID    string         `json:"reviewerId,omitempty"`
	Questions     []string       `json:"questions"`
	Steps         []string       `json:"steps"`
	TargetScope   *charter.Scope `json:"targetScope,omitempty"`
	Source        *Source        `json:"source,omitempty"`
	// IntentInput is the trusted text change intent is read from when Input contains
	// untrusted content (watch signals). Empty means Input itself is trusted.
	IntentInput string `json:"intentInput,omitempty"`
}

type Review struct {
	Decision string    `json:"decision"`
	Reason   string    `json:"reason"`
	By       string    `json:"by"`
	At       time.Time `json:"at"`
}

type Plan struct {
	RequestID   string                 `json:"requestId"`
	PlanID      string                 `json:"planId"`
	RequestedBy string                 `json:"requestedBy"`
	Revision    int                    `json:"revision"`
	Digest      string                 `json:"digest"`
	Status      string                 `json:"status"`
	ExpiresAt   time.Time              `json:"expiresAt"`
	Draft       Draft                  `json:"draft"`
	Review      *Review                `json:"review,omitempty"`
	Grant       *grants.ExecutionGrant `json:"grant,omitempty"`
	TaskID      string                 `json:"taskId,omitempty"`
	ReviewState *ReviewState           `json:"reviewState,omitempty"`
	// Planning and ExecutionPlan come from the read-only planning phase (migration 021).
	Planning      *PlanningInfo  `json:"planning,omitempty"`
	ExecutionPlan *execplan.Plan `json:"executionPlan,omitempty"`
}

var keyFormat = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,96}$`)
var planIDFormat = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func (details *Details) normalize() error {
	details.Input = strings.TrimSpace(details.Input)
	details.Target = strings.TrimSpace(details.Target)
	details.Environment = strings.TrimSpace(details.Environment)
	if details.Input == "" || utf8.RuneCountInString(details.Input) > tasks.MaxInput ||
		utf8.RuneCountInString(details.Target) > 256 || utf8.RuneCountInString(details.Environment) > 128 ||
		strings.ContainsRune(details.Input+details.Target+details.Environment, 0) {
		return httpx.Errf(400, "invalid_request", "请填写 1–%d 字的需求；目标和环境分别不超过 256、128 字", tasks.MaxInput)
	}
	return details.normalizeMeta(time.Now())
}

func checkKey(key string) error {
	if !keyFormat.MatchString(key) {
		return httpx.Errf(400, "invalid_key", "幂等键须为 1–96 个字母、数字或 . _ : -")
	}
	return nil
}

func (expected Expected) check(plan *Plan) error {
	if expected.Revision != plan.Revision || expected.Digest != plan.Digest {
		return httpx.Errf(409, "stale_plan", "方案版本或摘要已过时，请重新读取")
	}
	return nil
}

func (draft Draft) questions() []string {
	questions := []string{}
	if draft.Target == "" {
		questions = append(questions, "本次需求的具体目标是什么？")
	}
	if draft.Environment == "" {
		questions = append(questions, "本次需求涉及哪个环境？")
	}
	return questions
}
