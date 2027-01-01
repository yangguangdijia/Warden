package plans

import (
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/yangguangdijia/warden/core/grants"
)

const (
	OfflinePlanDenied     = "denied"
	OfflinePlanNeedsHuman = "needs_human"
	OfflinePlanHistorical = "historical_read_only"
	OfflinePlanCurrent    = "current_read_only"
)

var ErrOfflineContinuity = errors.New("offline plan continuity unavailable")

// OfflineContinuityAccess is an independently resolved synthetic read grant.
// Neither a historical execution grant nor a request may supply this grant.
type OfflineContinuityAccess struct {
	SubjectID, PlanID, TaskID, Revision string
	ValidUntil                          time.Time
	MayRead, Synthetic                  bool
}

// OfflinePlanVersion contains only trusted revision and digest metadata, not
// parameter values. Digest is the reviewed combined digest when applicable.
type OfflinePlanVersion struct {
	PlanID, Digest string
	Revision       int
}

type OfflineContinuityFacts struct {
	Bound, Current                            OfflinePlanVersion
	Grant                                     grants.ExecutionGrant
	ObservedAt                                time.Time
	ParameterComparisonKnown, ParametersMatch bool
	AuthorizationDenied, NeedsHuman           bool
}

type OfflineContinuityDecision struct{ State, Reason string }

// AssessOfflineContinuity describes an already persisted synthetic task. It
// never authorizes calls, including when the bound plan is still current.
func AssessOfflineContinuity(access OfflineContinuityAccess, f OfflineContinuityFacts, now time.Time) (OfflineContinuityDecision, error) {
	g := f.Grant
	if !access.Synthetic || !access.MayRead || !continuityID(access.SubjectID) || !continuityID(access.PlanID) || !continuityID(access.TaskID) || !continuityID(access.Revision) ||
		now.IsZero() || !now.Before(access.ValidUntil) || !f.ObservedAt.Equal(now) || !continuityID(g.ID) ||
		g.PlanID != access.PlanID || g.TaskID != access.TaskID || f.Bound.PlanID != g.PlanID || f.Current.PlanID != g.PlanID ||
		f.Bound.Revision <= 0 || f.Current.Revision < f.Bound.Revision || g.Revision != f.Bound.Revision || g.Digest != f.Bound.Digest ||
		!continuityDigest(f.Bound.Digest) || !continuityDigest(f.Current.Digest) {
		return OfflineContinuityDecision{}, ErrOfflineContinuity
	}
	if f.AuthorizationDenied || g.Status == grants.StatusRevoked || g.RevokedAt != nil {
		return OfflineContinuityDecision{OfflinePlanDenied, "authorization_denied_or_revoked"}, nil
	}
	if g.ExpiresAt.IsZero() || !now.Before(g.ExpiresAt) || g.Status == grants.StatusExpired {
		return OfflineContinuityDecision{OfflinePlanDenied, "authorization_expired_or_unavailable"}, nil
	}
	switch g.Status {
	case grants.StatusIssued, grants.StatusActive, grants.StatusConsumed:
	default:
		return OfflineContinuityDecision{OfflinePlanDenied, "authorization_status_unknown"}, nil
	}
	if f.Bound != f.Current {
		return OfflineContinuityDecision{OfflinePlanHistorical, "reviewed_revision_or_digest_changed"}, nil
	}
	if g.Status == grants.StatusConsumed {
		return OfflineContinuityDecision{OfflinePlanHistorical, "authorization_consumed"}, nil
	}
	if f.NeedsHuman || !f.ParameterComparisonKnown || !f.ParametersMatch {
		return OfflineContinuityDecision{OfflinePlanNeedsHuman, "parameters_unconfirmed_changed_or_human_required"}, nil
	}
	return OfflineContinuityDecision{OfflinePlanCurrent, "matches_reviewed_metadata"}, nil
}

func continuityID(s string) bool {
	return len(s) == 36 && s == strings.ToLower(s) && s != "00000000-0000-0000-0000-000000000000" && grants.IsUUID(s)
}

func continuityDigest(s string) bool {
	if len(s) != 64 || s != strings.ToLower(s) {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
