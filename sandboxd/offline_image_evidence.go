package sandboxd

import (
	"regexp"
	"time"
)

var (
	offlineSandboxID   = regexp.MustCompile(`^sim-[a-z0-9][a-z0-9-]{0,63}$`)
	offlineImageDigest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

// OfflineSandboxRef is an exact, synthetic evidence partition. None of its
// fields are runtime IDs or connection parameters.
type OfflineSandboxRef struct {
	Scope, Sandbox, Revision string
}

type OfflineImageIdentity struct {
	ImageAlias string
	Digest     string
}

// OfflineImageAllowlist is an explicitly complete, already approved synthetic
// policy snapshot. Entries bind both the synthetic image alias and digest.
type OfflineImageAllowlist struct {
	Scope, Revision string
	ObservedAt      time.Time
	Complete        bool
	Entries         []OfflineImageIdentity
}

type OfflineImageEvidence struct {
	Ref        OfflineSandboxRef
	ObservedAt time.Time
	Identity   OfflineImageIdentity
}

type OfflineSandboxCheck struct {
	State   string
	Reasons []string
}

// CheckOfflineImageEvidence compares supplied digest metadata. It neither
// resolves tags nor verifies any artifact, signature or runtime admission.
func CheckOfflineImageEvidence(now time.Time, ref OfflineSandboxRef, policy OfflineImageAllowlist, image OfflineImageEvidence) OfflineSandboxCheck {
	if !validOfflineSandboxRef(ref) || !validOfflineSandboxTime(now) || image.Ref != ref || !image.ObservedAt.Equal(now) ||
		policy.Scope != ref.Scope || policy.Revision != ref.Revision || !policy.ObservedAt.Equal(now) || !policy.Complete || len(policy.Entries) > 512 {
		return offlineSandboxDenied("image_evidence_unavailable")
	}
	if !validOfflineImageIdentity(image.Identity) {
		return offlineSandboxDenied("image_identity_missing_or_invalid")
	}
	seen := make(map[OfflineImageIdentity]bool, len(policy.Entries))
	for _, entry := range policy.Entries {
		if !validOfflineImageIdentity(entry) || seen[entry] {
			return offlineSandboxDenied("image_allowlist_invalid")
		}
		seen[entry] = true
	}
	if !seen[image.Identity] {
		return offlineSandboxDenied("image_not_allowlisted")
	}
	return OfflineSandboxCheck{State: "matched_preview"}
}

func validOfflineSandboxRef(ref OfflineSandboxRef) bool {
	return offlineSandboxID.MatchString(ref.Scope) && offlineSandboxID.MatchString(ref.Sandbox) && offlineSandboxID.MatchString(ref.Revision)
}

func validOfflineSandboxTime(t time.Time) bool {
	return !t.IsZero() && t.UTC().Year() >= 1971 && t.UTC().Year() <= 9999
}

func validOfflineImageIdentity(i OfflineImageIdentity) bool {
	return offlineSandboxID.MatchString(i.ImageAlias) && offlineImageDigest.MatchString(i.Digest)
}

func offlineSandboxDenied(reason string) OfflineSandboxCheck {
	return OfflineSandboxCheck{State: "denied", Reasons: []string{reason}}
}
