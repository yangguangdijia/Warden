package intake

import (
	"context"
	"time"
)

const (
	NeedsDetails       = "needs_details"
	PendingHumanReview = "pending_human_review"
)

// SourceAccess is a current, trusted local decision for the exact delivery source.
// Actor and Scope come from that decision, never from the event text.
type SourceAccess struct {
	Source     Source
	Actor      string
	Scope      string
	Generation string
	ValidUntil time.Time
	Allowed    bool
}

// ReviewContext comes from a trusted local snapshot, not from a channel payload.
// A zero value leaves the draft incomplete. These references do not authorize execution.
type ReviewContext struct {
	Target  string
	Version string
}

type ReviewAccess struct {
	Source     Source
	Actor      string
	Scope      string
	Target     ReviewContext
	Generation string
	ValidUntil time.Time
	Allowed    bool
}

// Authority performs only local authorization checks on supplied synthetic state.
// Implementations must return current permissions, not cached channel claims.
type Authority interface {
	SourceAccess(context.Context, Source) (SourceAccess, error)
	ReviewAccess(context.Context, SourceAccess, ReviewContext) (ReviewAccess, error)
}

// Draft is an offline preview for a human; it contains no steps, grants,
// submission handle, or executable arguments. Duplicate deliveries return no draft.
type Draft struct {
	Status      string         `json:"status"`
	Channel     Channel        `json:"channel"`
	SourceAlias string         `json:"sourceAlias"`
	Review      *ReviewContext `json:"reviewContext,omitempty"`
	Description string         `json:"description,omitempty"`
	Trust       string         `json:"trust"`
	ValidUntil  time.Time      `json:"validUntil"`
}

type Result struct {
	Duplicate bool   `json:"duplicate"`
	Draft     *Draft `json:"draft,omitempty"`
}

// Receive evaluates a supplied event. It never submits a plan, grants permission,
// registers a callback, or touches Warden's runtime draft store.
func (l *Ledger) Receive(ctx context.Context, e Event, requested ReviewContext, auth Authority) (Result, error) {
	if l == nil || auth == nil || ctx.Err() != nil {
		return Result{}, ErrUnavailable
	}
	n, err := normalize(e, time.Now())
	if err != nil {
		return Result{}, err
	}
	before, err := auth.SourceAccess(ctx, n.source)
	if err != nil || ctx.Err() != nil || !validSourceAccess(before, n.source, time.Now()) {
		return Result{}, ErrUnavailable
	}
	draft := &Draft{Status: NeedsDetails, Channel: n.source.Channel, SourceAlias: n.source.ID,
		Description: n.description, Trust: "untrusted_synthetic_data", ValidUntil: n.expires}
	var review ReviewAccess
	if requested != (ReviewContext{}) {
		if !eventID.MatchString(requested.Target) || !eventID.MatchString(requested.Version) {
			return Result{}, ErrUnavailable
		}
		review, err = auth.ReviewAccess(ctx, before, requested)
		if err != nil || ctx.Err() != nil || !validReviewAccess(review, before, requested, time.Now()) {
			return Result{}, ErrUnavailable
		}
		latest, err := auth.ReviewAccess(ctx, before, requested)
		if err != nil || ctx.Err() != nil || !validReviewAccess(latest, before, requested, time.Now()) || review.Generation != latest.Generation {
			return Result{}, ErrUnavailable
		}
		if n.description != "" {
			draft.Status = PendingHumanReview
			draft.Review = &requested
		}
		draft.ValidUntil = earlier(draft.ValidUntil, earlier(review.ValidUntil, latest.ValidUntil))
	}
	after, err := auth.SourceAccess(ctx, n.source)
	now := time.Now()
	if err != nil || ctx.Err() != nil || !validSourceAccess(before, n.source, now) || !validSourceAccess(after, n.source, now) ||
		before.Actor != after.Actor || before.Scope != after.Scope || before.Generation != after.Generation {
		return Result{}, ErrUnavailable
	}
	draft.ValidUntil = earlier(draft.ValidUntil, earlier(before.ValidUntil, after.ValidUntil))
	if !now.Before(draft.ValidUntil) {
		return Result{}, ErrUnavailable
	}
	binding := fingerprint([]any{before.Actor, before.Scope, before.Generation, requested, review.Generation})
	duplicate, err := l.remember(n, before.Scope, binding, now)
	if err != nil {
		return Result{}, err
	}
	if duplicate {
		return Result{Duplicate: true}, nil
	}
	return Result{Draft: draft}, nil
}

func validSourceAccess(a SourceAccess, s Source, now time.Time) bool {
	return a.Source == s && a.Allowed && now.Before(a.ValidUntil) && eventID.MatchString(a.Actor) && eventID.MatchString(a.Scope) && eventID.MatchString(a.Generation)
}

func validReviewAccess(a ReviewAccess, source SourceAccess, target ReviewContext, now time.Time) bool {
	return a.Source == source.Source && a.Actor == source.Actor && a.Scope == source.Scope && a.Target == target && a.Allowed &&
		now.Before(a.ValidUntil) && eventID.MatchString(a.Generation)
}

func earlier(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}
