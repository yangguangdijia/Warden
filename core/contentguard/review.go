package contentguard

import (
	"context"
	"time"
)

// Subject is the identity verified by a trusted local caller, never by content.
type Subject struct {
	Tenant string
	ID     string
}

type Action string

const (
	Preview     Action = "preview_read_only"
	Execute     Action = "execute"
	ExpandScope Action = "expand_scope"
	Persist     Action = "persist"
)

type Request struct {
	Subject Subject
	Scope   Scope
	Purpose Purpose
	Action  Action
}

type Access struct {
	Subject             Subject
	Ref                 Ref
	Generation          string
	ExpiresAt           time.Time
	CanRead             bool
	HumanReviewRequired bool
}

// Authority returns current local authorization for the exact reference. Its
// revision must change on a projection or permission change, including revocation.
type Authority interface {
	CheckRead(context.Context, Subject, Ref) (Access, error)
}

// Projection is a display-only view. It carries no ambient capability and does
// not contain command/arguments, URLs, tool handles, or persistence callbacks.
type Projection struct {
	Source     Source    `json:"source"`
	ScopeID    string    `json:"scopeId"`
	Purpose    Purpose   `json:"purpose"`
	ObservedAt time.Time `json:"observedAt"`
	ExpiresAt  time.Time `json:"expiresAt"`
	Summary    string    `json:"summary"`
	Trust      string    `json:"trust"`
	ReadOnly   bool      `json:"readOnly"`
}

type Decision struct {
	Code       string      `json:"code"`
	Projection *Projection `json:"projection,omitempty"`
}

// Review only permits display of a scope-bound synthetic summary. Everything
// else is denied without reading its contents. Unresolved review never returns
// the summary, source identifiers, or the authority's private error.
func Review(ctx context.Context, req Request, sealed Envelope, authority Authority) Decision {
	if req.Action != Preview {
		return Decision{Code: "action_denied"}
	}
	if authority == nil || ctx.Err() != nil || !validScope(req.Scope) || !opaque(req.Subject.ID) || req.Subject.Tenant != req.Scope.Tenant ||
		req.Scope != sealed.ref.Scope || req.Purpose != sealed.ref.Purpose || !validPurpose(req.Purpose) || !validSource(sealed.ref.Source) || sealed.ref.Revision == "" ||
		!validTimes(sealed.observedAt, sealed.expiresAt, time.Now()) {
		return Decision{Code: "needs_human"}
	}
	before, err := authority.CheckRead(ctx, req.Subject, sealed.ref)
	if err != nil || ctx.Err() != nil || !permits(before, req, sealed, time.Now()) {
		return Decision{Code: "needs_human"}
	}
	after, err := authority.CheckRead(ctx, req.Subject, sealed.ref)
	now := time.Now()
	if err != nil || ctx.Err() != nil || !permits(before, req, sealed, now) || !permits(after, req, sealed, now) || before.Generation != after.Generation ||
		!validTimes(sealed.observedAt, sealed.expiresAt, now) {
		return Decision{Code: "needs_human"}
	}
	expire := sealed.expiresAt
	if before.ExpiresAt.Before(expire) {
		expire = before.ExpiresAt
	}
	if after.ExpiresAt.Before(expire) {
		expire = after.ExpiresAt
	}
	return Decision{Code: "readonly_projection", Projection: &Projection{Source: sealed.ref.Source, ScopeID: sealed.ref.Scope.ID, Purpose: sealed.ref.Purpose,
		ObservedAt: sealed.observedAt, ExpiresAt: expire, Summary: sealed.summary, Trust: "untrusted_synthetic_data", ReadOnly: true}}
}

func permits(a Access, r Request, e Envelope, now time.Time) bool {
	return a.CanRead && !a.HumanReviewRequired && a.Subject == r.Subject && a.Ref == e.ref && opaque(a.Generation) && now.Before(a.ExpiresAt)
}
