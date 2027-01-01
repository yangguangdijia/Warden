package plans

import "time"

const (
	maxOfflineContinuityEvents = 1024
	maxOfflineContinuityPage   = 100
)

// OfflineContinuityEvent is metadata projected from a supplied synthetic
// durable-state fixture, not a task_events payload or dispatch indication.
type OfflineContinuityEvent struct {
	TaskID, GrantID string
	Version         OfflinePlanVersion
	Sequence        int64
	At              time.Time
	Kind            string
}

type OfflineContinuitySnapshot struct {
	ID     string
	Facts  OfflineContinuityFacts
	Events []OfflineContinuityEvent
}

type OfflineContinuityCursor struct {
	SnapshotID, SubjectID, GrantRevision, TaskID, GrantID string
	Version                                               OfflinePlanVersion
	After                                                 int64
}

type OfflineContinuityPage struct {
	Decision OfflineContinuityDecision
	Events   []OfflineContinuityEvent
	Next     OfflineContinuityCursor
	HasMore  bool
}

// ProjectOfflineContinuity projects one read-only page. Cursors are internal
// values bound to an immutable fixture and the current trusted read grant.
func ProjectOfflineContinuity(access OfflineContinuityAccess, snapshot OfflineContinuitySnapshot, cursor OfflineContinuityCursor, limit int, now time.Time) (OfflineContinuityPage, error) {
	decision, err := AssessOfflineContinuity(access, snapshot.Facts, now)
	if err != nil || !continuityID(snapshot.ID) || limit < 1 || limit > maxOfflineContinuityPage || len(snapshot.Events) > maxOfflineContinuityEvents {
		return OfflineContinuityPage{}, ErrOfflineContinuity
	}
	f := snapshot.Facts
	base := OfflineContinuityCursor{SnapshotID: snapshot.ID, SubjectID: access.SubjectID, GrantRevision: access.Revision,
		TaskID: access.TaskID, GrantID: f.Grant.ID, Version: f.Bound}
	if cursor != (OfflineContinuityCursor{}) {
		after := cursor.After
		cursor.After = 0
		if cursor != base || after <= 0 {
			return OfflineContinuityPage{}, ErrOfflineContinuity
		}
		base.After = after
	}
	page := OfflineContinuityPage{Decision: decision, Next: base, Events: make([]OfflineContinuityEvent, 0, min(limit, len(snapshot.Events)))}
	var lastSeq int64
	var lastAt time.Time
	found := base.After == 0
	for _, e := range snapshot.Events {
		if e.TaskID != base.TaskID || e.GrantID != base.GrantID || e.Version != base.Version || e.Sequence <= lastSeq ||
			e.At.IsZero() || e.At.After(now) || e.At.Before(lastAt) || !knownOfflineContinuityEvent(e.Kind) {
			return OfflineContinuityPage{}, ErrOfflineContinuity
		}
		lastSeq, lastAt = e.Sequence, e.At
		if e.Sequence == base.After {
			found = true
		}
		if e.Sequence <= base.After {
			continue
		}
		if len(page.Events) == limit {
			page.HasMore = true
			continue
		}
		e.At = e.At.UTC()
		page.Events = append(page.Events, e)
		page.Next.After = e.Sequence
	}
	if !found {
		return OfflineContinuityPage{}, ErrOfflineContinuity
	}
	if decision.State == OfflinePlanCurrent && len(snapshot.Events) > 0 {
		switch snapshot.Events[len(snapshot.Events)-1].Kind {
		case "plan.deviation", "step.failed":
			page.Decision = OfflineContinuityDecision{OfflinePlanNeedsHuman, "persisted_event_requires_review"}
		}
	}
	return page, nil
}

func knownOfflineContinuityEvent(kind string) bool {
	switch kind {
	case "created", "status", "step.start", "step.failed", "plan.deviation", "intervention", "tool.cancel":
		return true
	default:
		return false
	}
}
