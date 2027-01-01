package ordinaryhandoff

import (
	"context"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const SummaryClass = "approved_synthetic_ordinary_summary"

// Intake is a local fixture already tied to the exact ordinary source. The
// summary cannot supply identity, target scope, approval, or executable input.
type Intake struct {
	Request Request
	Class   string
	Summary string
}

type IntakeGrant struct {
	Grant           Grant
	Class           string
	SummaryRevision string
}

// IntakeAuthority provides an already verified local manual decision and the
// approved summary revision. It must not connect to remote systems.
type IntakeAuthority interface {
	CurrentIntake(context.Context, Scope, Source) (IntakeGrant, error)
}

type Preview struct {
	Receipt Receipt `json:"receipt"`
	Summary string  `json:"summary,omitempty"`
	Trust   string  `json:"trust"`
}

type Result struct {
	Duplicate bool     `json:"duplicate"`
	Preview   *Preview `json:"preview,omitempty"`
}

// PreviewIntake produces only a synthetic draft projection. It never creates a
// Warden request, task, receipt row or capability that a dispatcher can consume.
func (l *Ledger) PreviewIntake(ctx context.Context, in Intake, auth IntakeAuthority) (Result, error) {
	if l == nil || auth == nil || ctx.Err() != nil || in.Class != SummaryClass || !syntheticSummary(in.Summary) || !validScope(in.Request.Scope) || !validSource(in.Request.Source) {
		return Result{}, ErrUnavailable
	}
	in.Summary = strings.TrimSpace(in.Summary)
	summaryRevision := SummaryRevision(in.Summary)
	before, err := auth.CurrentIntake(ctx, in.Request.Scope, in.Request.Source)
	if err != nil || ctx.Err() != nil || before.Class != SummaryClass || before.SummaryRevision != summaryRevision {
		return Result{}, ErrUnavailable
	}
	binding, err := Bind(in.Request, before.Grant, time.Now())
	if err != nil {
		return Result{}, err
	}
	after, err := auth.CurrentIntake(ctx, in.Request.Scope, in.Request.Source)
	now := time.Now()
	if err != nil || ctx.Err() != nil || before.Class != after.Class || before.SummaryRevision != after.SummaryRevision {
		return Result{}, ErrUnavailable
	}
	latest, err := Bind(in.Request, after.Grant, now)
	if err != nil || !validTime(before.Grant.ExpiresAt) || before.Grant.ExpiresAt.Before(binding.ExpiresAt) || latest.Digest != binding.Digest {
		return Result{}, ErrUnavailable
	}
	// Reserve the same idempotency key with a local bound summary fingerprint,
	// while receipts keep the shared cross-repository reference digest.
	stored := binding
	stored.Digest = fingerprint([]any{binding.Digest, summaryRevision})
	duplicate, err := l.Record(stored, now)
	if err != nil {
		return Result{}, err
	}
	if duplicate {
		return Result{Duplicate: true}, nil
	}
	state := PendingHumanReview
	if in.Summary == "" {
		state = NeedsDetails
	}
	r := Receipt{Binding: binding, State: state, ObservedAt: now.UTC(), ExpiresAt: binding.ExpiresAt}
	return Result{Preview: &Preview{Receipt: r, Summary: in.Summary, Trust: "untrusted_synthetic_data"}}, nil
}

// SummaryRevision is for the local approved fixture authority, not a wire credential.
func SummaryRevision(s string) string { return fingerprint([]any{SummaryClass, strings.TrimSpace(s)}) }

func syntheticSummary(s string) bool {
	if len(s) > 2048 || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}
