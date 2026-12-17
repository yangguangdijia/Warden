package plans

import (
	"encoding/json"
	"slices"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/internal/canonjson"
	"github.com/yangguangdijia/warden/internal/ids"
)

// Digest scheme
//
// v2 (current): SHA-256 over canonjson (sorted keys, no whitespace, canonical numbers).
// Ordered sequences (plan steps) keep their order; set-like values (target scope lists,
// grant step allowlists) are trimmed, de-duplicated and sorted before hashing, so
// semantically identical inputs always produce the same digest.
//
// v1 (legacy): SHA-256 over encoding/json of the same parts (struct field order, raw
// list order). Stored v1 digests stay valid: revision and grant digests are opaque
// strings compared as stored, and idempotent submission replay accepts either form.

// DecisionRecord is one persisted reviewer decision keyed by (plan, reviewer, idempotency key).
type DecisionRecord struct {
	PlanID     string
	Revision   int
	ReviewerID string
	Key        string
	Decision   string
	Reason     string
	// OptionsDigest is the canonical digest of the grant options sent with the decision.
	// nil means the decision predates migration 016 (legacy row).
	OptionsDigest *string
	// OnBehalfOf is the assigned reviewer a delegate decided for ("代 X 审批"); empty otherwise.
	OnBehalfOf string
}

func digestOf(parts ...any) (string, error) {
	return canonjson.Digest(parts)
}

func legacyDigestOf(parts ...any) (string, error) {
	data, err := json.Marshal(parts)
	if err != nil {
		return "", err
	}
	return ids.SHA256(string(data)), nil
}

func normalizeScope(scope *charter.Scope) *charter.Scope {
	if scope == nil {
		return nil
	}
	return &charter.Scope{
		Clusters:   canonjson.SortedSet(scope.Clusters),
		Namespaces: canonjson.SortedSet(scope.Namespaces),
		Repos:      canonjson.SortedSet(scope.Repos),
		Metrics:    canonjson.SortedSet(scope.Metrics),
	}
}

func revisionDigest(plan *Plan, draft Draft) (string, error) {
	draft.TargetScope = normalizeScope(draft.TargetScope)
	return digestOf(plan.RequestID, plan.PlanID, plan.RequestedBy, plan.Revision, plan.ExpiresAt, draft)
}

func submissionDigest(botID string, details Details, steps []string, scope *charter.Scope) (string, error) {
	if len(steps) == 0 && scope == nil {
		return digestOf(botID, details)
	}
	return digestOf(botID, details, steps, normalizeScope(scope))
}

func legacySubmissionDigest(botID string, details Details, steps []string, scope *charter.Scope) (string, error) {
	if len(steps) == 0 && scope == nil {
		return legacyDigestOf(botID, details)
	}
	return legacyDigestOf(botID, details, steps, scope)
}

// submissionMatches reports whether a stored submission digest (v2 or legacy v1) matches the input.
func submissionMatches(stored, botID string, details Details, steps []string, scope *charter.Scope) (bool, error) {
	current, err := submissionDigest(botID, details, steps, scope)
	if err != nil {
		return false, err
	}
	if stored == current {
		return true, nil
	}
	legacy, err := legacySubmissionDigest(botID, details, steps, scope)
	if err != nil {
		return false, err
	}
	return stored == legacy, nil
}

type canonicalGrantOptions struct {
	Version       int            `json:"v"`
	StepAllowlist []string       `json:"stepAllowlist,omitempty"`
	TargetScope   *charter.Scope `json:"targetScope,omitempty"`
	TTLSeconds    int            `json:"ttlSeconds"`
	MaxExecutions int            `json:"maxExecutions"`
	// MaxStepRetries is only present when it differs from the default, so digests of
	// decisions recorded before the option existed stay stable.
	MaxStepRetries *int `json:"maxStepRetries,omitempty"`
}

// GrantOptionsDigest returns the canonical digest of reviewer-supplied grant options.
// Equivalences follow buildIssueRequest: nil options, an empty allowlist (use reviewed steps),
// and ttlSeconds<=0 (default TTL) normalize to the same value; allowlist and scope lists are sets.
// A nil targetScope (no extra cap) differs from an explicit empty one.
func GrantOptionsDigest(opts *GrantOptions) (string, error) {
	c := canonicalGrantOptions{Version: 2, TTLSeconds: int(grants.DefaultTTL.Seconds())}
	if opts != nil {
		if len(opts.StepAllowlist) > 0 {
			c.StepAllowlist = canonjson.SortedSet(opts.StepAllowlist)
		}
		c.TargetScope = normalizeScope(opts.TargetScope)
		if opts.TTLSeconds > 0 {
			c.TTLSeconds = opts.TTLSeconds
		}
		c.MaxExecutions = opts.MaxExecutions
		if opts.MaxStepRetries != nil && *opts.MaxStepRetries != grants.DefaultMaxStepRetries {
			v := *opts.MaxStepRetries
			c.MaxStepRetries = &v
		}
	}
	return canonjson.Digest(c)
}

// legacyReplayMatches checks a pre-016 decision (no stored options digest) against what the
// issued grant can still prove: the step allowlist (as a set) and maxExecutions when requested.
func legacyReplayMatches(existing *Plan, opts *GrantOptions) bool {
	if opts == nil || existing == nil || existing.Grant == nil {
		return true
	}
	if len(opts.StepAllowlist) > 0 &&
		!slices.Equal(canonjson.SortedSet(opts.StepAllowlist), canonjson.SortedSet(existing.Grant.StepAllowlist)) {
		return false
	}
	if opts.MaxExecutions > 0 && opts.MaxExecutions != existing.Grant.MaxExecutions {
		return false
	}
	if opts.MaxStepRetries != nil && *opts.MaxStepRetries != existing.Grant.MaxStepRetries {
		return false
	}
	return true
}
