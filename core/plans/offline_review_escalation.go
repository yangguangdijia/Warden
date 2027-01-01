package plans

import (
	"cmp"
	"slices"
	"time"
)

const offlineReviewPreviewLimit = 1024

// OfflineReviewTiming binds the existing reminder/escalation thresholds to
// this exact revision. Policy must be resolved by the trusted fixture caller.
type OfflineReviewTiming struct {
	Ref        OfflineReviewRef
	ObservedAt time.Time
	Policy     ReviewPolicy
}

// OfflineReviewRecipient contains only the eligibility already established by
// the current local fixture. No role or assignment is inferred from its ID.
type OfflineReviewRecipient struct {
	Ref        OfflineReviewRef
	ObservedAt time.Time
	ID         string
	Tier       string // assigned, lead, or admin
	Eligible   bool
}

// OfflineReviewRoster declares coverage for the exact revision so an omitted
// lead cannot be mistaken for a verified absence and trigger admin fallback.
type OfflineReviewRoster struct {
	Ref        OfflineReviewRef
	ObservedAt time.Time
	Complete   bool
	Recipients []OfflineReviewRecipient
}

// OfflineReviewEventKey is an in-memory replay key, not an outbox identifier.
// The empty recipient is reserved for the revision-level timeout observation.
type OfflineReviewEventKey struct {
	Ref             OfflineReviewRef
	Kind, Recipient string
}

type OfflineReviewReceipt struct {
	Key        OfflineReviewEventKey
	RecordedAt time.Time
	State      string // recorded or uncertain
}

// OfflineReviewHistory must cover the current revision and all current
// recipients; missing history is not evidence that an intent is new.
type OfflineReviewHistory struct {
	Ref        OfflineReviewRef
	ObservedAt time.Time
	Complete   bool
	Receipts   []OfflineReviewReceipt
}

type OfflineReviewAuditPreview struct {
	Key         OfflineReviewEventKey
	DueAt       time.Time
	Disposition string // new_preview, already_recorded, or unresolved
}

type OfflineReviewEscalationPreview struct {
	State        string
	AdvisoryOnly bool
	Audit        []OfflineReviewAuditPreview
}

// PreviewOfflineReviewEscalation is deterministic for the same inputs. It
// cannot dispatch, persist a receipt, retry a delivery, or change review state.
func PreviewOfflineReviewEscalation(now time.Time, ref OfflineReviewRef, snapshot OfflineReviewSnapshot, timing OfflineReviewTiming, roster OfflineReviewRoster, history OfflineReviewHistory) OfflineReviewEscalationPreview {
	out := OfflineReviewEscalationPreview{State: "unavailable", AdvisoryOnly: true}
	if !validOfflineReviewSnapshot(now, ref, snapshot) {
		return out
	}
	if !snapshot.Current || !snapshot.Pending || !snapshot.Ready {
		out.State = "not_pending"
		return out
	}
	if timing.Ref != ref || !timing.ObservedAt.Equal(now) || timing.Policy.BotID != ref.Bot || timing.Policy.Validate() != nil ||
		history.Ref != ref || !history.ObservedAt.Equal(now) || !history.Complete {
		return out
	}
	remindAt := snapshot.CreatedAt.Add(time.Duration(timing.Policy.RemindAfterHours) * time.Hour)
	escalateAt := snapshot.CreatedAt.Add(time.Duration(timing.Policy.EscalateAfterHours) * time.Hour)
	if leadTime := snapshot.EndsAt.Add(-time.Hour); leadTime.Before(escalateAt) {
		escalateAt = leadTime
	}
	if escalateAt.Before(snapshot.CreatedAt) {
		escalateAt = snapshot.CreatedAt
	}
	deadlines := map[string]time.Time{"reminder": remindAt, "escalation": escalateAt, "timeout": snapshot.EndsAt}
	seenReceipts := make(map[OfflineReviewEventKey]string)
	for _, r := range history.Receipts {
		if r.Key.Ref != ref {
			continue
		}
		due, validKind := deadlines[r.Key.Kind]
		if !validKind || (r.Key.Kind == "timeout" && r.Key.Recipient != "") || (r.Key.Kind != "timeout" && !offlineReviewID.MatchString(r.Key.Recipient)) ||
			!validOfflineReviewTime(r.RecordedAt) || r.RecordedAt.Before(due) || r.RecordedAt.After(now) ||
			(r.Key.Kind != "timeout" && !r.RecordedAt.Before(snapshot.EndsAt)) ||
			(r.State != "recorded" && r.State != "uncertain") || len(seenReceipts) >= offlineReviewPreviewLimit || seenReceipts[r.Key] != "" {
			return out
		}
		seenReceipts[r.Key] = r.State
	}
	appendPreview := func(kind, recipient string) {
		key := OfflineReviewEventKey{Ref: ref, Kind: kind, Recipient: recipient}
		disposition := "new_preview"
		switch seenReceipts[key] {
		case "recorded":
			disposition = "already_recorded"
		case "uncertain":
			disposition = "unresolved"
		}
		out.Audit = append(out.Audit, OfflineReviewAuditPreview{Key: key, DueAt: deadlines[kind].UTC(), Disposition: disposition})
	}
	if !now.Before(snapshot.EndsAt) {
		out.State = "timed_out"
		appendPreview("timeout", "")
		return out
	}
	kind := "reminder"
	switch {
	case !now.Before(escalateAt):
		kind = "escalation"
	case now.Before(remindAt):
		out.State = "not_due"
		return out
	}
	if roster.Ref != ref || !roster.ObservedAt.Equal(now) || !roster.Complete {
		return out
	}
	voted := make(map[string]bool, len(snapshot.Voters))
	for _, id := range snapshot.Voters {
		voted[id] = true
	}
	tiers := map[string]map[string]bool{"assigned": {}, "lead": {}, "admin": {}}
	count := 0
	for _, r := range roster.Recipients {
		if r.Ref != ref || !r.Eligible || r.ID == snapshot.Requester || voted[r.ID] {
			continue
		}
		ids, knownTier := tiers[r.Tier]
		if !knownTier || !offlineReviewID.MatchString(r.ID) || !r.ObservedAt.Equal(now) {
			return out
		}
		if !ids[r.ID] {
			if count == offlineReviewPreviewLimit {
				return out
			}
			ids[r.ID] = true
			count++
		}
	}
	chosen := tiers["assigned"]
	if kind == "escalation" {
		chosen = tiers["lead"]
		if len(chosen) == 0 {
			chosen = tiers["admin"]
		}
	}
	if len(chosen) == 0 {
		out.State = "no_eligible_recipient"
		return out
	}
	out.State = kind + "_due"
	for id := range chosen {
		appendPreview(kind, id)
	}
	slices.SortFunc(out.Audit, func(a, b OfflineReviewAuditPreview) int {
		return cmp.Compare(a.Key.Recipient, b.Key.Recipient)
	})
	return out
}
