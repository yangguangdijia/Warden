package knowledge

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"
)

const maxResults = 20

var ErrUnavailable = errors.New("synthetic knowledge retrieval unavailable")

// Session is a trusted, already authenticated local identity. Search never
// derives it from the query or uses an administrator override.
type Session struct {
	Tenant  string
	Subject string
}

// AccessSnapshot binds a live authorization decision to an exact content revision.
// Grants must contain only the subject's currently permitted source revisions.
// Change Generation whenever ACLs, source versions or the visible projection change.
type AccessSnapshot struct {
	Session    Session
	Generation string
	ValidUntil time.Time
	Grants     []AccessRef
}

// Authority is the trusted local ACL owner. Each call must return current state,
// not cached caller input. Implementations must not contact a network or model.
type Authority interface {
	Snapshot(ctx context.Context, session Session) (AccessSnapshot, error)
}

type Hit struct {
	Summary  string   `json:"summary"`
	Citation Citation `json:"citation"`
	Kind     string   `json:"kind"`
}

// Search performs bounded local lexical scoring on authorized summaries only.
// It does not return source content, rejected identities, global counts or scores.
func (c *Corpus) Search(ctx context.Context, session Session, auth Authority, query string, limit int) ([]Hit, error) {
	if c == nil || auth == nil || !opaqueID.MatchString(session.Tenant) || !opaqueID.MatchString(session.Subject) || limit < 1 || limit > maxResults || !validText(query, 512) {
		return nil, ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	initial, first, err := accessSnapshot(ctx, session, auth)
	if err != nil {
		return nil, err
	}
	hits, err := c.rank(ctx, session, first, query, limit, time.Now())
	if err != nil {
		return nil, err
	}
	current, second, err := accessSnapshot(ctx, session, auth)
	if err != nil {
		return nil, err
	}
	if initial.Generation != current.Generation || !sameAccess(first, second) {
		return []Hit{}, nil
	}
	now := time.Now()
	if !now.Before(initial.ValidUntil) || !now.Before(current.ValidUntil) {
		return []Hit{}, nil
	}
	out := make([]Hit, 0, len(hits))
	for _, h := range hits {
		if !now.Before(h.expires) {
			return []Hit{}, nil
		}
		if _, ok := second[h.ref]; !ok {
			return []Hit{}, nil
		}
		out = append(out, Hit{Summary: h.chunk.summary, Citation: h.chunk.citation, Kind: "untrusted_synthetic_summary"})
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func accessSnapshot(ctx context.Context, s Session, auth Authority) (AccessSnapshot, map[AccessRef]struct{}, error) {
	if err := ctx.Err(); err != nil {
		return AccessSnapshot{}, nil, err
	}
	a, err := auth.Snapshot(ctx, s)
	if err != nil || a.Session != s || !versionID.MatchString(a.Generation) || !time.Now().Before(a.ValidUntil) || len(a.Grants) > maxDocuments {
		return AccessSnapshot{}, nil, ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return AccessSnapshot{}, nil, err
	}
	grants := make(map[AccessRef]struct{}, len(a.Grants))
	for _, g := range a.Grants {
		if g.Audience.Tenant != s.Tenant {
			return AccessSnapshot{}, nil, ErrUnavailable
		}
		grants[g] = struct{}{}
	}
	return a, grants, nil
}

func sameAccess(a, b map[AccessRef]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}

type ranked struct {
	ref     AccessRef
	expires time.Time
	chunk   chunk
	score   int
}

func (c *Corpus) rank(ctx context.Context, session Session, allowed map[AccessRef]struct{}, query string, limit int, now time.Time) ([]ranked, error) {
	queryTerms := terms(query)
	if len(queryTerms) == 0 {
		return nil, ErrUnavailable
	}
	candidates := make([]ranked, 0, limit)
	for _, doc := range c.documents {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if doc.ref.Audience.Tenant != session.Tenant || !now.Before(doc.expires) {
			continue
		}
		if _, ok := allowed[doc.ref]; !ok {
			continue
		}
		for _, part := range doc.chunks {
			score := 0
			for term := range terms(part.summary) {
				if _, hit := queryTerms[term]; hit {
					score++
				}
			}
			if score > 0 {
				candidates = append(candidates, ranked{doc.ref, doc.expires, part, score})
			}
		}
	}
	slices.SortFunc(candidates, func(a, b ranked) int {
		if n := cmp.Compare(b.score, a.score); n != 0 {
			return n
		}
		x, y := a.chunk.citation, b.chunk.citation
		if n := cmp.Compare(x.Source, y.Source); n != 0 {
			return n
		}
		if n := cmp.Compare(x.Document, y.Document); n != 0 {
			return n
		}
		if n := cmp.Compare(x.Version, y.Version); n != 0 {
			return n
		}
		if n := cmp.Compare(x.Fragment, y.Fragment); n != 0 {
			return n
		}
		return cmp.Compare(x.Part, y.Part)
	})
	return candidates[:min(len(candidates), limit)], nil
}

// Use words for alphabetic text and contiguous bigrams for Han text. Each query
// term counts at most once, independent of corpus-wide statistics.
func terms(s string) map[string]struct{} {
	out := map[string]struct{}{}
	var word strings.Builder
	var prev rune
	flush := func() {
		if word.Len() > 0 {
			out[word.String()] = struct{}{}
			word.Reset()
		}
	}
	for _, r := range s {
		switch {
		case unicode.Is(unicode.Han, r):
			flush()
			out[string(r)] = struct{}{}
			if prev != 0 {
				out[string([]rune{prev, r})] = struct{}{}
			}
			prev = r
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			prev = 0
			word.WriteRune(unicode.ToLower(r))
		default:
			prev = 0
			flush()
		}
	}
	flush()
	return out
}
