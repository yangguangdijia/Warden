package broker

import "time"

// OfflineCredentialRotation binds the exact older and replacement versions of
// one synthetic reference. It carries neither a credential nor a write grant.
type OfflineCredentialRotation struct {
	Previous, Replacement OfflineCredentialBinding
}

// OfflineRotationAuthority is a trusted local snapshot of the authority to
// evaluate this exact synthetic transition, not permission to perform it.
type OfflineRotationAuthority struct {
	Rotation   OfflineCredentialRotation
	ObservedAt time.Time
	Allowed    bool
}

// OfflineRotationReadback groups the two lease observations from the same
// current synthetic snapshot. Older and replacement evidence must agree.
type OfflineRotationReadback struct {
	Previous, Replacement OfflineCredentialLeaseEvidence
}

type OfflineCredentialRotationPreview struct {
	State               string
	OldReferenceInvalid bool
	AdvisoryOnly        bool
}

// PreviewOfflineCredentialRotation checks an exact proposed transition or a
// supplied readback. It never rotates a credential or invalidates a lease.
func PreviewOfflineCredentialRotation(now time.Time, rotation OfflineCredentialRotation, authority OfflineRotationAuthority, previous OfflineCredentialLeaseEvidence, readback *OfflineRotationReadback) OfflineCredentialRotationPreview {
	out := OfflineCredentialRotationPreview{State: "unavailable", AdvisoryOnly: true}
	old, replacement := rotation.Previous, rotation.Replacement
	if !validOfflineCredentialTime(now) || !validOfflineCredentialBinding(old) || !validOfflineCredentialBinding(replacement) || old.Ref != replacement.Ref ||
		replacement.Version <= old.Version || replacement.LeaseVersion <= old.LeaseVersion || authority.Rotation != rotation || !authority.ObservedAt.Equal(now) || !authority.Allowed ||
		previous.ObservedAt.After(now) || EvaluateOfflineCredentialReference(previous.ObservedAt, old, previous) != OfflineCredentialCurrent {
		return out
	}
	if readback == nil {
		if previous.ObservedAt.Equal(now) {
			out.State = "eligible_preview"
		}
		return out
	}
	oldNow, replacementNow := readback.Previous, readback.Replacement
	if !previous.ObservedAt.Before(now) || oldNow.Binding != old || !oldNow.ObservedAt.Equal(now) ||
		!oldNow.StartsAt.Equal(previous.StartsAt) || !oldNow.ExpiresAt.Equal(previous.ExpiresAt) ||
		!oldNow.VersionKnown || oldNow.CurrentVersion != replacement.Version || oldNow.CurrentLeaseVersion != replacement.LeaseVersion ||
		!replacementNow.StartsAt.After(previous.ObservedAt) ||
		EvaluateOfflineCredentialReference(now, replacement, replacementNow) != OfflineCredentialCurrent {
		return out
	}
	switch EvaluateOfflineCredentialReference(now, old, oldNow) {
	case OfflineCredentialRevoked, OfflineCredentialExpired, OfflineCredentialSuperseded:
		out.State = "old_reference_invalid_preview"
		out.OldReferenceInvalid = true
	}
	return out
}
