package knowledge

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"time"
)

const maxDraftTTL = 24 * time.Hour

// ReviewAuthority is the local owner of read and review permissions. Review is
// a separate capability on the exact audience, not implied by seeing evidence.
type ReviewAuthority interface {
	Authority
	ReviewPermission(ctx context.Context, reviewer Session, audience Audience) (ReviewPermission, error)
}

type ReviewPermission struct {
	Reviewer   Session
	Audience   Audience
	Generation string
	ValidUntil time.Time
	Allowed    bool
}

type RetrospectiveInput struct {
	CandidateID string
	Version     string
	Audience    Audience
	ValidUntil  time.Time
	Class       string
	Summary     string
	Evidence    []EvidenceRef
}

// RetrospectiveDraft is intentionally opaque. There is no constructor that
// restores an approved draft or issues memory access from serialized data.
type RetrospectiveDraft struct {
	candidate        RetrospectiveInput
	author           Session
	authorGeneration string
	digest           string
}

type RetrospectiveView struct {
	CandidateID string     `json:"candidateId"`
	Version     string     `json:"version"`
	Digest      string     `json:"digest"`
	Summary     string     `json:"summary"`
	Citations   []Citation `json:"citations"`
	State       string     `json:"state"`
	Kind        string     `json:"kind"`
}

// DraftRetrospective accepts only an already reviewed synthetic summary input.
// It creates no Corpus fragment, memory record, or store write.
func (c *Corpus) DraftRetrospective(ctx context.Context, author Session, auth Authority, in RetrospectiveInput) (RetrospectiveDraft, error) {
	if c == nil || auth == nil || !validReviewSession(author) {
		return RetrospectiveDraft{}, ErrUnavailable
	}
	normalized, err := normalizeCandidate(in, author, time.Now())
	if err != nil {
		return RetrospectiveDraft{}, err
	}
	before, grants, err := accessSnapshot(ctx, author, auth)
	if err != nil {
		return RetrospectiveDraft{}, err
	}
	if !c.reviewableEvidence(normalized, grants, time.Now()) {
		return RetrospectiveDraft{}, ErrUnavailable
	}
	d := RetrospectiveDraft{candidate: normalized, author: author, authorGeneration: before.Generation}
	d.digest, err = candidateDigest(normalized, author, before.Generation)
	if err != nil {
		return RetrospectiveDraft{}, err
	}
	after, again, err := accessSnapshot(ctx, author, auth)
	if err != nil {
		return RetrospectiveDraft{}, err
	}
	now := time.Now()
	if after.Generation != before.Generation || !sameAccess(grants, again) || !now.Before(before.ValidUntil) || !now.Before(after.ValidUntil) || !c.reviewableEvidence(normalized, again, now) {
		return RetrospectiveDraft{}, ErrUnavailable
	}
	return d, nil
}

// PreviewRetrospective checks access again instead of exposing a stale draft view.
// Only the author or a distinct, currently eligible reviewer may see it.
func (c *Corpus) PreviewRetrospective(ctx context.Context, actor Session, auth ReviewAuthority, d RetrospectiveDraft, current RetrospectiveInput) (RetrospectiveView, error) {
	if err := c.checkRetrospective(ctx, actor, auth, d, current, d.digest, false); err != nil {
		return RetrospectiveView{}, err
	}
	citations := make([]Citation, 0, len(d.candidate.Evidence))
	for _, e := range d.candidate.Evidence {
		citations = append(citations, e.Citation)
	}
	return RetrospectiveView{CandidateID: d.candidate.CandidateID, Version: d.candidate.Version, Digest: d.digest, Summary: d.candidate.Summary, Citations: citations, State: "pending_review", Kind: "untrusted_synthetic_summary"}, nil
}

type Confirmation struct {
	CandidateID string `json:"candidateId"`
	Version     string `json:"version"`
	Digest      string `json:"digest"`
	State       string `json:"state"`
}

// ConfirmRetrospective requires a second person's explicit confirmation over
// the reviewed digest; current must come from the trusted local fixture owner.
// The result is a review receipt only, not a recall/index token.
func (c *Corpus) ConfirmRetrospective(ctx context.Context, reviewer Session, auth ReviewAuthority, d RetrospectiveDraft, current RetrospectiveInput, expectedDigest string) (Confirmation, error) {
	if err := c.checkRetrospective(ctx, reviewer, auth, d, current, expectedDigest, true); err != nil {
		return Confirmation{}, err
	}
	return Confirmation{CandidateID: d.candidate.CandidateID, Version: d.candidate.Version, Digest: d.digest, State: "confirmed_not_published"}, nil
}

func (c *Corpus) checkRetrospective(ctx context.Context, actor Session, auth ReviewAuthority, d RetrospectiveDraft, current RetrospectiveInput, expected string, confirm bool) error {
	if c == nil || auth == nil || !validReviewSession(actor) || !validReviewSession(d.author) || actor.Tenant != d.author.Tenant || d.digest == "" || expected != d.digest || (confirm && actor == d.author) {
		return ErrUnavailable
	}
	in, err := normalizeCandidate(current, d.author, time.Now())
	if err != nil {
		return err
	}
	digest, err := candidateDigest(in, d.author, d.authorGeneration)
	if err != nil || digest != d.digest {
		return ErrUnavailable
	}
	author, authorGrants, err := accessSnapshot(ctx, d.author, auth)
	if err != nil {
		return err
	}
	if author.Generation != d.authorGeneration || !c.reviewableEvidence(in, authorGrants, time.Now()) {
		return ErrUnavailable
	}
	if actor == d.author {
		latest, again, err := accessSnapshot(ctx, actor, auth)
		if err != nil {
			return err
		}
		now := time.Now()
		if latest.Generation != author.Generation || !sameAccess(authorGrants, again) || !now.Before(author.ValidUntil) || !now.Before(latest.ValidUntil) || !c.reviewableEvidence(in, again, now) {
			return ErrUnavailable
		}
		return ctx.Err()
	}
	before, actorGrants, err := accessSnapshot(ctx, actor, auth)
	if err != nil {
		return err
	}
	if !c.reviewableEvidence(in, actorGrants, time.Now()) {
		return ErrUnavailable
	}
	permission, err := reviewPermission(ctx, auth, actor, in.Audience)
	if err != nil {
		return err
	}
	authorCurrent, authorAgain, err := accessSnapshot(ctx, d.author, auth)
	if err != nil {
		return err
	}
	actorCurrent, actorAgain, err := accessSnapshot(ctx, actor, auth)
	if err != nil {
		return err
	}
	latest, err := reviewPermission(ctx, auth, actor, in.Audience)
	if err != nil {
		return err
	}
	now := time.Now()
	if authorCurrent.Generation != author.Generation || actorCurrent.Generation != before.Generation || latest.Generation != permission.Generation ||
		!sameAccess(authorGrants, authorAgain) || !sameAccess(actorGrants, actorAgain) || !now.Before(author.ValidUntil) || !now.Before(authorCurrent.ValidUntil) ||
		!now.Before(before.ValidUntil) || !now.Before(actorCurrent.ValidUntil) || !now.Before(permission.ValidUntil) || !now.Before(latest.ValidUntil) ||
		!c.reviewableEvidence(in, authorAgain, now) || !c.reviewableEvidence(in, actorAgain, now) {
		return ErrUnavailable
	}
	return ctx.Err()
}

func reviewPermission(ctx context.Context, auth ReviewAuthority, actor Session, audience Audience) (ReviewPermission, error) {
	p, err := auth.ReviewPermission(ctx, actor, audience)
	if err != nil || !p.Allowed || p.Reviewer != actor || p.Audience != audience || !versionID.MatchString(p.Generation) || !time.Now().Before(p.ValidUntil) {
		return ReviewPermission{}, ErrUnavailable
	}
	return p, nil
}

func normalizeCandidate(in RetrospectiveInput, author Session, now time.Time) (RetrospectiveInput, error) {
	if !opaqueID.MatchString(in.CandidateID) || !versionID.MatchString(in.Version) || in.Audience.Tenant != author.Tenant || !opaqueID.MatchString(in.Audience.Scope) ||
		in.Class != SummaryClass || !validText(in.Summary, maxSummaryBytes) || !now.Before(in.ValidUntil) || in.ValidUntil.Sub(now) > maxDraftTTL || len(in.Evidence) == 0 || len(in.Evidence) > maxEvidence {
		return RetrospectiveInput{}, ErrUnavailable
	}
	in.ValidUntil = in.ValidUntil.UTC()
	in.Evidence = slices.Clone(in.Evidence)
	for _, e := range in.Evidence {
		if e.Access.Audience != in.Audience || !contentRevision.MatchString(e.Access.Revision) || e.Citation.Source != e.Access.Ref.Source || e.Citation.Document != e.Access.Ref.Document || e.Citation.Version != e.Access.Ref.Version || !opaqueID.MatchString(e.Citation.Fragment) || e.Citation.Part <= 0 {
			return RetrospectiveInput{}, ErrUnavailable
		}
	}
	slices.SortFunc(in.Evidence, func(a, b EvidenceRef) int { return compareCitation(a.Citation, b.Citation) })
	for i := 1; i < len(in.Evidence); i++ {
		if in.Evidence[i-1].Citation == in.Evidence[i].Citation {
			return RetrospectiveInput{}, ErrUnavailable
		}
	}
	return in, nil
}

func (c *Corpus) reviewableEvidence(in RetrospectiveInput, grants map[AccessRef]struct{}, now time.Time) bool {
	if !now.Before(in.ValidUntil) {
		return false
	}
	for _, e := range in.Evidence {
		expiry, ok := c.allowedEvidence(e, grants, now)
		if !ok || in.ValidUntil.After(expiry) {
			return false
		}
	}
	return true
}

func candidateDigest(in RetrospectiveInput, author Session, generation string) (string, error) {
	b, err := json.Marshal([]any{"warden.synthetic-retrospective/v1", in, author, generation})
	if err != nil {
		return "", ErrUnavailable
	}
	return fmt.Sprintf("%x", sha256.Sum256(b)), nil
}
