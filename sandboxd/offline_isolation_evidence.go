package sandboxd

import "time"

// OfflineIsolationEvidence is supplied by a trusted synthetic fixture. It is
// not a runtime configuration or a request to inspect a container or engine.
// Nil boolean fields mean unknown; false is an explicit observation.
type OfflineIsolationEvidence struct {
	Ref        OfflineSandboxRef
	ObservedAt time.Time
	Image      OfflineImageIdentity

	NetworkMode, User, IPCMode              string
	NetworkDisabled, ReadOnlyRoot           *bool
	AllCapabilitiesDropped, NoNewPrivileges *bool
	Privileged, WorkloadHasEngineSocket     *bool
	SingleEngine, SharedHostLockDomain      *bool
	Limits                                  *Limits
}

// CheckOfflineSandboxIsolation compares supplied facts with the existing S1
// baseline. A conforming preview never authorizes a claim or proves isolation.
func CheckOfflineSandboxIsolation(now time.Time, ref OfflineSandboxRef, policy OfflineImageAllowlist, image OfflineImageEvidence, evidence OfflineIsolationEvidence) OfflineSandboxCheck {
	imageCheck := CheckOfflineImageEvidence(now, ref, policy, image)
	if imageCheck.State != "matched_preview" {
		return imageCheck
	}
	if evidence.Ref != ref || !evidence.ObservedAt.Equal(now) || evidence.Image != image.Identity {
		return offlineSandboxDenied("isolation_evidence_unavailable")
	}
	out := OfflineSandboxCheck{State: "denied"}
	if evidence.NetworkMode != "none" || !offlineSandboxFact(evidence.NetworkDisabled, true) {
		out.Reasons = append(out.Reasons, "default_network_isolation_not_confirmed")
	}
	if evidence.User != "10001:10001" || !offlineSandboxFact(evidence.ReadOnlyRoot, true) || evidence.IPCMode != "private" {
		out.Reasons = append(out.Reasons, "user_filesystem_or_ipc_not_confirmed")
	}
	if !offlineSandboxFact(evidence.AllCapabilitiesDropped, true) || !offlineSandboxFact(evidence.NoNewPrivileges, true) || !offlineSandboxFact(evidence.Privileged, false) {
		out.Reasons = append(out.Reasons, "process_privilege_limits_not_confirmed")
	}
	if !offlineSandboxFact(evidence.WorkloadHasEngineSocket, false) || !offlineSandboxFact(evidence.SingleEngine, true) || !offlineSandboxFact(evidence.SharedHostLockDomain, true) {
		out.Reasons = append(out.Reasons, "engine_control_boundary_not_confirmed")
	}
	// Observations must already satisfy the runtime's resource bounds; silently
	// applying defaults would disguise missing or out-of-range evidence.
	if evidence.Limits == nil || *evidence.Limits != evidence.Limits.withDefaults() || evidence.Limits.CPUs < 1e-9 {
		out.Reasons = append(out.Reasons, "resource_limits_not_confirmed")
	}
	if len(out.Reasons) == 0 {
		out.State = "conforms_preview"
	}
	return out
}

func offlineSandboxFact(observed *bool, expected bool) bool {
	return observed != nil && *observed == expected
}
