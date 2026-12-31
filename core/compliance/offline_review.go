// Package compliance evaluates synthetic compliance metadata without issuing exports.
package compliance

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/yangguangdijia/warden/core/grants"
)

const (
	CompliancePurpose = "synthetic_compliance"
	ReadPermission    = "compliance_read"
	ReviewPermission  = "compliance_review"
	maxOfflineRows    = 1024
)

var ErrUnavailable = errors.New("offline compliance projection or permission unavailable")

type Scope struct{ Tenant, Team, Bot string }

type Request struct {
	ID, Requester string
	Scope         Scope
	Purpose       string
	From, To      time.Time
}

// LedgerRow has no free text, raw audit detail, source-chain sequence, or
// investigation evidence. Input is pre-sanitized by the trusted fixture source.
type LedgerRow struct {
	ID    string
	Scope Scope
	Kind  string
	At    time.Time
}

type Grant struct {
	Subject, Revision   string
	Scope               Scope
	Purpose, Permission string
	ValidUntil          time.Time
	Synthetic           bool
}

// Authorize resolves the exact grant from trusted synthetic identity and scope
// facts. The review grant is separate from requester read access.
type Authorize func(context.Context, string, Scope, string) (Grant, error)

type Projection struct {
	request    Request
	preparedAt time.Time
	requester  Grant
	rows       []LedgerRow
}

type Review struct {
	projection Projection
	reviewer   Grant
	reviewedAt time.Time
}

func Prepare(ctx context.Context, authorize Authorize, req Request, rows []LedgerRow, now time.Time) (Projection, error) {
	if req.Purpose != CompliancePurpose || !validID(req.ID) || !validID(req.Requester) || !validID(req.Scope.Tenant) || !validID(req.Scope.Team) || (req.Scope.Bot != "" && !validID(req.Scope.Bot)) ||
		!offlineTime(now) || !offlineTime(req.From) || !offlineTime(req.To) || !req.From.Before(req.To) || req.To.After(now) || req.To.Sub(req.From) > 31*24*time.Hour {
		return Projection{}, ErrUnavailable
	}
	req.From, req.To = req.From.UTC(), req.To.UTC()
	g, err := grant(ctx, authorize, req.Requester, req.Scope, ReadPermission, now)
	if err != nil {
		return Projection{}, err
	}
	out := make([]LedgerRow, 0)
	seen := make(map[string]bool)
	for _, row := range rows {
		if row.Scope != req.Scope || row.At.Before(req.From) || !row.At.Before(req.To) || !allowedKind(row.Kind) {
			continue
		}
		if !validID(row.ID) || seen[row.ID] || len(out) >= maxOfflineRows || ctx.Err() != nil {
			return Projection{}, ErrUnavailable
		}
		seen[row.ID] = true
		row.At = row.At.UTC()
		out = append(out, row)
	}
	slices.SortFunc(out, func(a, b LedgerRow) int {
		if c := a.At.Compare(b.At); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	if current, err := grant(ctx, authorize, req.Requester, req.Scope, ReadPermission, now); err != nil || current != g {
		return Projection{}, ErrUnavailable
	}
	return Projection{request: req, preparedAt: now.UTC(), requester: g, rows: out}, nil
}

func (p Projection) Confirm(ctx context.Context, authorize Authorize, reviewer string, now time.Time) (Review, error) {
	if !validID(p.request.ID) || !validID(reviewer) || reviewer == p.request.Requester || !now.After(p.preparedAt) {
		return Review{}, ErrUnavailable
	}
	g, err := grant(ctx, authorize, reviewer, p.request.Scope, ReviewPermission, now)
	if err != nil {
		return Review{}, err
	}
	r := Review{projection: p, reviewer: g, reviewedAt: now.UTC()}
	if err := r.recheck(ctx, authorize, now); err != nil {
		return Review{}, err
	}
	return r, nil
}

func (r Review) Rows(ctx context.Context, authorize Authorize, now time.Time) ([]LedgerRow, error) {
	if err := r.recheck(ctx, authorize, now); err != nil {
		return nil, err
	}
	return slices.Clone(r.projection.rows), nil
}

func (r Review) recheck(ctx context.Context, authorize Authorize, now time.Time) error {
	p := r.projection
	if !validID(p.request.ID) || r.reviewedAt.IsZero() || now.Before(r.reviewedAt) {
		return ErrUnavailable
	}
	first, err := grant(ctx, authorize, p.request.Requester, p.request.Scope, ReadPermission, now)
	if err != nil || first != p.requester {
		return ErrUnavailable
	}
	second, err := grant(ctx, authorize, r.reviewer.Subject, p.request.Scope, ReviewPermission, now)
	if err != nil || second != r.reviewer {
		return ErrUnavailable
	}
	return nil
}

func grant(ctx context.Context, authorize Authorize, subject string, scope Scope, permission string, now time.Time) (Grant, error) {
	if authorize == nil || ctx.Err() != nil || !offlineTime(now) {
		return Grant{}, ErrUnavailable
	}
	g, err := authorize(ctx, subject, scope, permission)
	if err != nil || ctx.Err() != nil || !g.Synthetic || g.Subject != subject || !validID(g.Revision) || g.Scope != scope ||
		g.Purpose != CompliancePurpose || g.Permission != permission || !offlineTime(g.ValidUntil) || !now.Before(g.ValidUntil) {
		return Grant{}, ErrUnavailable
	}
	g.ValidUntil = g.ValidUntil.UTC()
	return g, nil
}

func allowedKind(kind string) bool {
	switch kind {
	case "decision", "grant_issued", "grant_used", "grant_revoked", "memory_lifecycle", "delivery_receipt":
		return true
	default:
		return false
	}
}

func offlineTime(t time.Time) bool {
	return !t.IsZero() && t.UTC().Year() >= 1971 && t.UTC().Year() <= 9999
}

func validID(s string) bool {
	return len(s) == 36 && s == strings.ToLower(s) && s != "00000000-0000-0000-0000-000000000000" && grants.IsUUID(s)
}
