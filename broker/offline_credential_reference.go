package broker

import (
	"regexp"
	"time"
)

var offlineCredentialID = regexp.MustCompile(`^sim-[a-z0-9][a-z0-9-]{0,63}$`)

// OfflineCredentialScope is exact synthetic metadata. Its identifiers are
// neither broker connection names nor values accepted by any broker route.
type OfflineCredentialScope struct {
	Tenant, Bot, Resource string
}

type OfflineCredentialRef struct {
	Scope OfflineCredentialScope
	ID    string
}

// OfflineCredentialBinding describes the non-redeemable metadata for one
// projected lease; it contains no presented proof or credential material.
type OfflineCredentialBinding struct {
	Ref          OfflineCredentialRef
	Version      uint64
	LeaseVersion uint64
}

// OfflineCredentialLeaseEvidence is obtained by a trusted local fixture at the
// evaluation time. Unknown authorization or readback is never equivalent to no
// change. These flags describe a simulation, not authentication.
type OfflineCredentialLeaseEvidence struct {
	Binding                                                                  OfflineCredentialBinding
	ObservedAt, StartsAt, ExpiresAt                                          time.Time
	CurrentVersion, CurrentLeaseVersion                                      uint64
	AuthorityKnown, AuthorityAllowed, VersionKnown, RevocationKnown, Revoked bool
}

type OfflineCredentialDecision string

const (
	OfflineCredentialUnavailable OfflineCredentialDecision = "unavailable"
	OfflineCredentialRevoked     OfflineCredentialDecision = "revoked"
	OfflineCredentialExpired     OfflineCredentialDecision = "expired"
	OfflineCredentialSuperseded  OfflineCredentialDecision = "superseded"
	OfflineCredentialCurrent     OfflineCredentialDecision = "current_preview"
)

// EvaluateOfflineCredentialReference checks only supplied metadata. A current
// result cannot issue, redeem, delegate or revoke a lease.
func EvaluateOfflineCredentialReference(now time.Time, expected OfflineCredentialBinding, e OfflineCredentialLeaseEvidence) OfflineCredentialDecision {
	if !validOfflineCredentialBinding(expected) || expected != e.Binding || !validOfflineCredentialTime(now) || !e.ObservedAt.Equal(now) ||
		!validOfflineCredentialTime(e.StartsAt) || !validOfflineCredentialTime(e.ExpiresAt) || !e.ExpiresAt.After(e.StartsAt) ||
		!e.AuthorityKnown || !e.RevocationKnown {
		return OfflineCredentialUnavailable
	}
	if !e.AuthorityAllowed || e.Revoked {
		return OfflineCredentialRevoked
	}
	if now.Before(e.StartsAt) {
		return OfflineCredentialUnavailable
	}
	if !now.Before(e.ExpiresAt) {
		return OfflineCredentialExpired
	}
	if !e.VersionKnown || e.CurrentVersion < expected.Version || e.CurrentLeaseVersion < expected.LeaseVersion {
		return OfflineCredentialUnavailable
	}
	if e.CurrentVersion != expected.Version || e.CurrentLeaseVersion != expected.LeaseVersion {
		return OfflineCredentialSuperseded
	}
	return OfflineCredentialCurrent
}

func validOfflineCredentialBinding(b OfflineCredentialBinding) bool {
	return validOfflineCredentialRef(b.Ref) && b.Version > 0 && b.LeaseVersion > 0
}

func validOfflineCredentialRef(r OfflineCredentialRef) bool {
	return offlineCredentialID.MatchString(r.Scope.Tenant) && offlineCredentialID.MatchString(r.Scope.Bot) &&
		offlineCredentialID.MatchString(r.Scope.Resource) && offlineCredentialID.MatchString(r.ID)
}

func validOfflineCredentialTime(t time.Time) bool {
	return !t.IsZero() && t.UTC().Year() >= 1971 && t.UTC().Year() <= 9999
}
