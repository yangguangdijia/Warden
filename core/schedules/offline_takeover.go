package schedules

import "time"

const maxOfflineTakeoverFacts = 128

type OfflineTakeoverAccess struct {
	SubjectID          string
	Slot               OfflineScheduleSlot
	TaskID             string
	Generation         uint64
	ValidUntil         time.Time
	MayRead, Synthetic bool
}

// OfflineTakeoverCheckpoint contains only the cursor and shutdown observations
// already collected by a trusted fixture. No runtime stream is opened.
type OfflineTakeoverCheckpoint struct {
	Slot                                       OfflineScheduleSlot
	TaskID                                     string
	Generation                                 uint64
	CapturedAt                                 time.Time
	LastReadSequence, LastPersistedSequence    int64
	ProgressComplete, AttemptInventoryComplete bool
	Boundary                                   string // disconnected, exit_requested, or exit_recorded
}

// OfflineAttemptFact binds an observed attempt to a stable action. Confirmation
// is an independent fixture fact, never inferred from a local checkpoint.
type OfflineAttemptFact struct {
	Slot                        OfflineScheduleSlot
	TaskID, ActionID, AttemptID string
	Generation                  uint64
	Outcome                     string // unknown, confirmed_applied, or confirmed_not_applied
	IndependentlyConfirmed      bool
}

type OfflineTakeoverView struct {
	Ownership                                  OfflineOwnershipDecision
	Boundary, State                            string
	ProgressComplete, AttemptInventoryComplete bool
	After, Through                             int64
	PendingReview                              []OfflinePendingAttempt
}

type OfflinePendingAttempt struct {
	ActionID, AttemptID string
	Generation          uint64
}

func ProjectOfflineTakeover(access OfflineTakeoverAccess, ownership OfflineOwnershipInput, c OfflineTakeoverCheckpoint, attempts []OfflineAttemptFact, now time.Time) (OfflineTakeoverView, error) {
	if !access.Synthetic || !access.MayRead || !offlineOwnershipTime(access.ValidUntil) || !now.Before(access.ValidUntil) ||
		access.SubjectID != ownership.SubjectID || !sameOfflineSlot(access.Slot, ownership.Slot) || !sameOfflineSlot(c.Slot, access.Slot) ||
		!offlineOwnershipID(c.TaskID) || access.TaskID != c.TaskID || access.Generation != ownership.Generation || c.Generation == 0 || c.Generation > ownership.Generation ||
		!offlineOwnershipTime(c.CapturedAt) || c.CapturedAt.Before(c.Slot.DueAt) || c.CapturedAt.After(now) ||
		c.LastReadSequence < 0 || c.LastPersistedSequence < c.LastReadSequence || len(attempts) > maxOfflineTakeoverFacts {
		return OfflineTakeoverView{}, ErrOfflineOwnership
	}
	switch c.Boundary {
	case "disconnected", "exit_requested", "exit_recorded":
	default:
		return OfflineTakeoverView{}, ErrOfflineOwnership
	}
	owner, err := AssessOfflineOwnership(ownership, now)
	if err != nil {
		return OfflineTakeoverView{}, err
	}
	v := OfflineTakeoverView{Ownership: owner, Boundary: c.Boundary, State: "unknown",
		ProgressComplete: c.ProgressComplete, AttemptInventoryComplete: c.AttemptInventoryComplete}
	seen := make(map[string]bool, len(attempts))
	for _, a := range attempts {
		if !sameOfflineSlot(a.Slot, c.Slot) || a.TaskID != c.TaskID || a.Generation == 0 || a.Generation > c.Generation || !offlineOwnershipID(a.ActionID) ||
			!offlineOwnershipID(a.AttemptID) || a.ActionID == a.AttemptID || seen[a.AttemptID] {
			return OfflineTakeoverView{}, ErrOfflineOwnership
		}
		seen[a.AttemptID] = true
		switch a.Outcome {
		case "unknown":
			if a.IndependentlyConfirmed {
				return OfflineTakeoverView{}, ErrOfflineOwnership
			}
		case "confirmed_applied", "confirmed_not_applied":
		default:
			return OfflineTakeoverView{}, ErrOfflineOwnership
		}
		if !a.IndependentlyConfirmed {
			v.PendingReview = append(v.PendingReview, OfflinePendingAttempt{a.ActionID, a.AttemptID, a.Generation})
		}
	}
	if c.ProgressComplete {
		v.After, v.Through = c.LastReadSequence, c.LastPersistedSequence
	}
	if len(v.PendingReview) > 0 || !c.AttemptInventoryComplete {
		v.State = "needs_human"
	} else if c.ProgressComplete && owner.State == OfflineOwnershipConfirmed && c.Boundary != "exit_requested" {
		v.State = "read_only_checkpoint"
	}
	return v, nil
}

func sameOfflineSlot(a, b OfflineScheduleSlot) bool {
	return a.ScheduleID == b.ScheduleID && a.DueAt.Equal(b.DueAt)
}
