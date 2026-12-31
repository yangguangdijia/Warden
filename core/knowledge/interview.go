package knowledge

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"time"
)

const maxEvidence = 32

var contentRevision = regexp.MustCompile(`^[0-9a-f]{64}$`)

// EvidenceRef ties a citation to an exact approved local document revision.
// Only Corpus may confirm that the cited fragment and part actually exist.
type EvidenceRef struct {
	Access   AccessRef
	Citation Citation
}

type GapKind string

const (
	MissingOwner        GapKind = "missing_owner"
	MissingRunbook      GapKind = "missing_runbook"
	MissingEscalation   GapKind = "missing_escalation"
	MissingVerification GapKind = "missing_verification"
)

type Gap struct {
	Kind     GapKind
	Evidence EvidenceRef
}

type InterviewQuestion struct {
	Kind     GapKind  `json:"kind"`
	Question string   `json:"question"`
	Citation Citation `json:"citation"`
}

// InterviewQuestions accepts structured, locally supplied gap observations.
// Neither the source text nor its metadata can select arbitrary question text.
func (c *Corpus) InterviewQuestions(ctx context.Context, session Session, auth Authority, gaps []Gap) ([]InterviewQuestion, error) {
	if !validReviewSession(session) || auth == nil || c == nil || len(gaps) > maxEvidence {
		return nil, ErrUnavailable
	}
	first, grants, err := accessSnapshot(ctx, session, auth)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	selected := make(map[InterviewQuestion]time.Time, len(gaps))
	for _, g := range gaps {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		text, ok := question(g.Kind)
		if !ok {
			continue
		}
		expiry, ok := c.allowedEvidence(g.Evidence, grants, now)
		if !ok {
			continue
		}
		q := InterviewQuestion{Kind: g.Kind, Question: text, Citation: g.Evidence.Citation}
		if old, ok := selected[q]; !ok || expiry.Before(old) {
			selected[q] = expiry
		}
	}
	out := make([]InterviewQuestion, 0, len(selected))
	for q := range selected {
		out = append(out, q)
	}
	slices.SortFunc(out, func(a, b InterviewQuestion) int {
		if n := strings.Compare(string(a.Kind), string(b.Kind)); n != 0 {
			return n
		}
		return compareCitation(a.Citation, b.Citation)
	})
	current, again, err := accessSnapshot(ctx, session, auth)
	if err != nil {
		return nil, err
	}
	now = time.Now()
	if first.Generation != current.Generation || !sameAccess(grants, again) || !now.Before(first.ValidUntil) || !now.Before(current.ValidUntil) {
		return []InterviewQuestion{}, nil
	}
	for _, expiry := range selected {
		if !now.Before(expiry) {
			return []InterviewQuestion{}, nil
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func validReviewSession(s Session) bool {
	return opaqueID.MatchString(s.Tenant) && opaqueID.MatchString(s.Subject)
}

func (c *Corpus) allowedEvidence(e EvidenceRef, grants map[AccessRef]struct{}, now time.Time) (time.Time, bool) {
	if _, allowed := grants[e.Access]; !allowed {
		return time.Time{}, false
	}
	if !contentRevision.MatchString(e.Access.Revision) {
		return time.Time{}, false
	}
	for _, d := range c.documents {
		if d.ref != e.Access || !now.Before(d.expires) {
			continue
		}
		for _, part := range d.chunks {
			if part.citation == e.Citation {
				return d.expires, true
			}
		}
	}
	return time.Time{}, false
}

func compareCitation(a, b Citation) int {
	for _, p := range [][2]string{{a.Source, b.Source}, {a.Document, b.Document}, {a.Version, b.Version}, {a.Fragment, b.Fragment}} {
		if n := strings.Compare(p[0], p[1]); n != 0 {
			return n
		}
	}
	if a.Part < b.Part {
		return -1
	}
	if a.Part > b.Part {
		return 1
	}
	return 0
}

func question(kind GapKind) (string, bool) {
	switch kind {
	case MissingOwner:
		return "该资源当前由哪个岗位负责？请说明可核对的交接出处。", true
	case MissingRunbook:
		return "该资源是否有经确认的操作手册？请给出可核对的版本引用。", true
	case MissingEscalation:
		return "该资源需要升级处理时应找哪个岗位？请说明适用范围。", true
	case MissingVerification:
		return "如何确认处置有效？请提供独立可核对的判据。", true
	}
	return "", false
}
