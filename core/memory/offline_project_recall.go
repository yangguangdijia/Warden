package memory

import (
	"cmp"
	"context"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	OfflineMemoryFact       = "fact"
	OfflineMemoryProcedure  = "procedure"
	OfflineMemoryPreference = "preference"
	OfflineMemoryPitfall    = "pitfall"

	offlineMemoryMaxMatches = 1024
	offlineMemoryMaxResults = 5
)

var offlineMemoryID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// OfflineProjectMemoryQuery is an exact partition and topic. The subject comes
// from the authenticated local caller, never from a candidate or its content.
type OfflineProjectMemoryQuery struct {
	Subject                string
	Tenant, Project, Scope string
	Kind, Topic            string
}

// OfflineProjectMemoryPermit is resolved from current local project ACLs and
// the authorized topic projection, not from the input batch. Its revisions
// change when this subject's relevant ACL or the visible topic changes. Global
// or hidden-project revisions must not be used in their place.
type OfflineProjectMemoryPermit struct {
	Query                         OfflineProjectMemoryQuery
	ACLRevision, SnapshotRevision string
	Read                          bool
}

type OfflineProjectMemoryAuthority func(context.Context, OfflineProjectMemoryQuery) (OfflineProjectMemoryPermit, error)

type OfflineProjectMemoryCandidate struct {
	Tenant, Project, Scope string
	Kind, Topic            string
	ID, Summary            string
	// Class is established by the trusted fixture loader, not inferred from text.
	Class string
	// Conclusion is affirmative, negative, or none for a trusted canonical
	// topic. This is structured metadata, not a conclusion inferred from text.
	Conclusion string
}

// OfflineProjectMemoryBatch represents the already-prequalified synthetic
// snapshot. Complete is the coverage of this exact query, not a global count.
// The snapshot revision binds coverage and all visible approved candidates.
type OfflineProjectMemoryBatch struct {
	Query      OfflineProjectMemoryQuery
	Revision   string
	Complete   bool
	Candidates []OfflineProjectMemoryCandidate
}

type OfflineProjectMemoryHit struct {
	Kind    string `json:"kind"`
	Summary string `json:"summary"`
}

type OfflineProjectMemoryResult struct {
	State string                    `json:"state"`
	Hits  []OfflineProjectMemoryHit `json:"hits,omitempty"`
}

// RecallOfflineProjectMemory is a pure synthetic read. The authority must
// resolve fresh local state on each call. It never reads the memory store or
// treats the presence of data as authorization.
func RecallOfflineProjectMemory(ctx context.Context, q OfflineProjectMemoryQuery, resolve OfflineProjectMemoryAuthority, batch OfflineProjectMemoryBatch) OfflineProjectMemoryResult {
	denied := OfflineProjectMemoryResult{State: "denied"}
	if ctx == nil || resolve == nil || !validOfflineProjectMemoryQuery(q) {
		return denied
	}
	initial, ok := offlineProjectMemoryPermit(ctx, q, resolve)
	if !ok {
		return denied
	}
	result := projectOfflineMemory(q, initial.SnapshotRevision, batch)
	current, ok := offlineProjectMemoryPermit(ctx, q, resolve)
	if !ok || current.ACLRevision != initial.ACLRevision {
		return denied
	}
	if current.SnapshotRevision != initial.SnapshotRevision {
		return OfflineProjectMemoryResult{State: "unavailable"}
	}
	return result
}

func offlineProjectMemoryPermit(ctx context.Context, q OfflineProjectMemoryQuery, resolve OfflineProjectMemoryAuthority) (OfflineProjectMemoryPermit, bool) {
	if ctx.Err() != nil {
		return OfflineProjectMemoryPermit{}, false
	}
	permit, err := resolve(ctx, q)
	return permit, err == nil && ctx.Err() == nil && permit.Read && permit.Query == q && offlineMemoryID.MatchString(permit.ACLRevision) && offlineMemoryID.MatchString(permit.SnapshotRevision)
}

func projectOfflineMemory(q OfflineProjectMemoryQuery, revision string, batch OfflineProjectMemoryBatch) OfflineProjectMemoryResult {
	unavailable := OfflineProjectMemoryResult{State: "unavailable"}
	if batch.Query != q || batch.Revision != revision || !batch.Complete {
		return unavailable
	}
	seen := make(map[string]bool)
	var visible []OfflineProjectMemoryCandidate
	var affirmative, negative bool
	for _, row := range batch.Candidates {
		if row.Tenant != q.Tenant || row.Project != q.Project || row.Scope != q.Scope || row.Kind != q.Kind || row.Topic != q.Topic || row.Class != "approved_synthetic_memory" {
			continue
		}
		if !offlineMemoryID.MatchString(row.ID) || seen[row.ID] || len(seen) >= offlineMemoryMaxMatches || !validOfflineMemorySummary(row.Summary) {
			return unavailable
		}
		switch row.Conclusion {
		case "affirmative":
			affirmative = true
		case "negative":
			negative = true
		case "none":
		default:
			return unavailable
		}
		seen[row.ID] = true
		visible = append(visible, row)
	}
	if affirmative && negative {
		return OfflineProjectMemoryResult{State: "conflict"}
	}
	if len(visible) == 0 {
		return OfflineProjectMemoryResult{State: "missing"}
	}
	slices.SortFunc(visible, func(a, b OfflineProjectMemoryCandidate) int { return cmp.Compare(a.ID, b.ID) })
	out := OfflineProjectMemoryResult{State: "available", Hits: make([]OfflineProjectMemoryHit, 0, min(len(visible), offlineMemoryMaxResults))}
	for _, row := range visible[:min(len(visible), offlineMemoryMaxResults)] {
		out.Hits = append(out.Hits, OfflineProjectMemoryHit{Kind: row.Kind, Summary: row.Summary})
	}
	return out
}

func validOfflineProjectMemoryQuery(q OfflineProjectMemoryQuery) bool {
	switch q.Kind {
	case OfflineMemoryFact, OfflineMemoryProcedure, OfflineMemoryPreference, OfflineMemoryPitfall:
	default:
		return false
	}
	return offlineMemoryID.MatchString(q.Subject) && offlineMemoryID.MatchString(q.Tenant) && offlineMemoryID.MatchString(q.Project) && offlineMemoryID.MatchString(q.Scope) && offlineMemoryID.MatchString(q.Topic)
}

func validOfflineMemorySummary(s string) bool {
	return len(s) <= 2048 && utf8.ValidString(s) && strings.TrimSpace(s) != "" && !strings.ContainsFunc(s, unicode.IsControl)
}
