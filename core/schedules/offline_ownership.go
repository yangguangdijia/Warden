package schedules

import (
	"errors"
	"strings"
	"time"

	"github.com/yangguangdijia/warden/core/grants"
)

var ErrOfflineOwnership = errors.New("offline schedule ownership evidence unavailable")

const (
	OfflineOwnershipUnknown   = "unknown"
	OfflineOwnershipExpired   = "expired"
	OfflineOwnershipConflict  = "conflict"
	OfflineOwnershipOther     = "other_owner"
	OfflineOwnershipConfirmed = "confirmed_owner"
	maxOfflineLeaseFacts      = 64
)

// OfflineScheduleSlot is a logical slot, not a job or dispatch request.
type OfflineScheduleSlot struct {
	ScheduleID string
	DueAt      time.Time
}

// OfflineLeaseFact comes from a supplied synthetic authority view. A newer
// generation does not override a simultaneously live, conflicting claim.
type OfflineLeaseFact struct {
	Slot                  OfflineScheduleSlot
	OwnerID               string
	Generation            uint64
	ValidFrom, ValidUntil time.Time
}

type OfflineOwnershipInput struct {
	Slot                OfflineScheduleSlot
	SubjectID           string
	Generation          uint64
	ObservedAt          time.Time
	Synthetic, Complete bool
	Leases              []OfflineLeaseFact
}

type OfflineOwnershipDecision struct {
	State      string
	Generation uint64
}

// AssessOfflineOwnership identifies a recorded owner; it never acquires a
// lease or grants permission to execute or schedule work.
func AssessOfflineOwnership(in OfflineOwnershipInput, now time.Time) (OfflineOwnershipDecision, error) {
	if !in.Synthetic || !offlineOwnershipID(in.Slot.ScheduleID) || !offlineOwnershipID(in.SubjectID) || !offlineOwnershipTime(in.Slot.DueAt) ||
		!offlineOwnershipTime(now) || !now.Equal(in.ObservedAt) || in.Generation == 0 || len(in.Leases) > maxOfflineLeaseFacts {
		return OfflineOwnershipDecision{}, ErrOfflineOwnership
	}
	if !in.Complete || now.Before(in.Slot.DueAt) {
		return OfflineOwnershipDecision{State: OfflineOwnershipUnknown}, nil
	}
	var live OfflineLeaseFact
	var newest uint64
	var expired bool
	for _, lease := range in.Leases {
		if lease.Slot.ScheduleID != in.Slot.ScheduleID || !lease.Slot.DueAt.Equal(in.Slot.DueAt) || !offlineOwnershipID(lease.OwnerID) || lease.Generation == 0 ||
			!offlineOwnershipTime(lease.ValidFrom) || !offlineOwnershipTime(lease.ValidUntil) || !lease.ValidFrom.Before(lease.ValidUntil) || now.Before(lease.ValidFrom) {
			return OfflineOwnershipDecision{}, ErrOfflineOwnership
		}
		newest = max(newest, lease.Generation)
		if !now.Before(lease.ValidUntil) {
			expired = true
			continue
		}
		if live.Generation != 0 {
			return OfflineOwnershipDecision{State: OfflineOwnershipConflict}, nil
		}
		live = lease
	}
	if newest != in.Generation {
		return OfflineOwnershipDecision{State: OfflineOwnershipUnknown}, nil
	}
	if live.Generation == 0 && expired {
		return OfflineOwnershipDecision{State: OfflineOwnershipExpired}, nil
	}
	if live.Generation != in.Generation {
		return OfflineOwnershipDecision{State: OfflineOwnershipUnknown}, nil
	}
	if live.OwnerID != in.SubjectID {
		return OfflineOwnershipDecision{State: OfflineOwnershipOther}, nil
	}
	return OfflineOwnershipDecision{State: OfflineOwnershipConfirmed, Generation: live.Generation}, nil
}

func offlineOwnershipID(id string) bool {
	return len(id) == 36 && id == strings.ToLower(id) && id != "00000000-0000-0000-0000-000000000000" && grants.IsUUID(id)
}

func offlineOwnershipTime(t time.Time) bool {
	return !t.IsZero() && t.UTC().Year() >= 1971 && t.UTC().Year() <= 9999
}
