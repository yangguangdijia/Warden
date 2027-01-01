package plans

import (
	"regexp"
	"time"
)

var offlineReviewID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// OfflineReviewRef identifies an exact synthetic revision and planning result.
// Digest is an opaque already-resolved revision binding, not computed here.
type OfflineReviewRef struct {
	Tenant, Team, Bot, Plan, Digest string
	Revision                        int
}

// OfflineReviewSnapshot is trusted input for one current revision. Voters
// include both actors and any principals they represented, already filtered by
// the exact revision and digest. No runtime approval is inferred or granted.
type OfflineReviewSnapshot struct {
	Ref                           OfflineReviewRef
	ObservedAt, CreatedAt, EndsAt time.Time
	Requester                     string
	Current, Pending, Ready       bool
	Voters                        []string
}

type OfflineReviewDelegation struct {
	Tenant, Team, Bot, Principal, Delegate string
	StartsAt, EndsAt                       time.Time
	Revoked                                bool
}

// OfflineDelegateAuthority is supplied by a trusted local fixture using the
// existing eligibility rules. SlotSource identifies the represented assignment;
// a regular qualification cannot satisfy a security or admin slot by itself.
type OfflineDelegateAuthority struct {
	Ref                          OfflineReviewRef
	ObservedAt                   time.Time
	Principal, Actor, SlotSource string
	PrincipalAssignedAndEligible bool
	ActorIndependentlyEligible   bool
	ActorAdmin, ActorSecurity    bool
}

type OfflineDelegationPreview struct {
	State        string
	AdvisoryOnly bool
}

// PreviewOfflineReviewDelegation evaluates one exact, time-bound delegation.
// It never records a vote, counts quorum, changes an assignment or approves.
func PreviewOfflineReviewDelegation(now time.Time, ref OfflineReviewRef, snapshot OfflineReviewSnapshot, d OfflineReviewDelegation, authority OfflineDelegateAuthority) OfflineDelegationPreview {
	out := OfflineDelegationPreview{State: "unavailable", AdvisoryOnly: true}
	if !validOfflineReviewSnapshot(now, ref, snapshot) || authority.Ref != ref || !authority.ObservedAt.Equal(now) ||
		d.Tenant != ref.Tenant || d.Team != ref.Team || d.Bot != ref.Bot ||
		!offlineReviewID.MatchString(d.Principal) || !offlineReviewID.MatchString(d.Delegate) ||
		authority.Principal != d.Principal || authority.Actor != d.Delegate || !validOfflineReviewTime(d.StartsAt) || !validOfflineReviewTime(d.EndsAt) || !d.EndsAt.After(d.StartsAt) {
		return out
	}
	out.State = "not_eligible"
	if !snapshot.Current || !snapshot.Pending || !snapshot.Ready || !snapshot.EndsAt.After(now) ||
		d.Revoked || now.Before(d.StartsAt) || !now.Before(d.EndsAt) ||
		d.Principal == d.Delegate || d.Principal == snapshot.Requester || d.Delegate == snapshot.Requester ||
		!authority.PrincipalAssignedAndEligible || !authority.ActorIndependentlyEligible ||
		!offlineDelegateSlotAllowed(authority) {
		return out
	}
	for _, voter := range snapshot.Voters {
		if voter == d.Principal || voter == d.Delegate {
			return out
		}
	}
	out.State = "eligible_preview"
	return out
}

func offlineDelegateSlotAllowed(a OfflineDelegateAuthority) bool {
	switch a.SlotSource {
	case SourceAdmin:
		return a.ActorAdmin
	case SourceSecurity:
		return a.ActorAdmin || a.ActorSecurity
	case SourceOwner, SourceLead, SourceGroup, SourceEscalated, SourceReassigned:
		return true
	default:
		return false
	}
}

func validOfflineReviewSnapshot(now time.Time, ref OfflineReviewRef, s OfflineReviewSnapshot) bool {
	if ref != s.Ref || ref.Revision < 1 || !offlineReviewID.MatchString(ref.Tenant) || !offlineReviewID.MatchString(ref.Team) ||
		!offlineReviewID.MatchString(ref.Bot) || !offlineReviewID.MatchString(ref.Plan) || !offlineReviewID.MatchString(ref.Digest) ||
		!offlineReviewID.MatchString(s.Requester) || !validOfflineReviewTime(now) || !s.ObservedAt.Equal(now) ||
		!validOfflineReviewTime(s.CreatedAt) || s.CreatedAt.After(now) || !validOfflineReviewTime(s.EndsAt) || !s.EndsAt.After(s.CreatedAt) || len(s.Voters) > 1024 {
		return false
	}
	for _, voter := range s.Voters {
		if !offlineReviewID.MatchString(voter) {
			return false
		}
	}
	return true
}

func validOfflineReviewTime(t time.Time) bool {
	return !t.IsZero() && t.UTC().Year() >= 1971 && t.UTC().Year() <= 9999
}
