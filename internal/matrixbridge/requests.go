package matrixbridge

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yangguangdijia/warden/internal/db"
)

var ErrUnauthorized = errors.New("current Matrix item authorization unavailable or denied")

const maxEvidenceRefs = 16

// Projection identifies a caller and a versioned, authorized Matrix view, not a grant.
// The trusted service obtains the subject from its own authenticated context.
type Projection struct {
	TenantID          string
	SubjectID         string
	ID                string
	Version           string
	PermissionVersion string
}

type EvidenceRef struct {
	ScopeID      string `json:"scope_id"`
	ScopeVersion string `json:"scope_version"`
	ItemID       string `json:"item_id"`
	ItemVersion  string `json:"item_version"`
}

type Purpose string

const (
	ReadAdvice          Purpose = "read_advice"
	RecordManualRequest Purpose = "record_manual_request"
)

// Authority is implemented by a trusted server-side Matrix projection provider.
// In one current snapshot it must validate the subject, tenant, view and permission
// versions, purpose (including code), and data policy. Return only individually
// authorized references from items. No stale grants or partial success are accepted.
// This offline package supplies no implementation, network client or default grant.
type Authority interface {
	AuthorizedItems(ctx context.Context, projection Projection, purpose Purpose, code string, items []EvidenceRef) ([]EvidenceRef, error)
}

type Service struct {
	pool      *pgxpool.Pool
	authority Authority
}

func NewService(pool *pgxpool.Pool, authority Authority) (*Service, error) {
	if pool == nil {
		return nil, ErrInvalid
	}
	if authority == nil {
		return nil, ErrUnauthorized
	}
	return &Service{pool: pool, authority: authority}, nil
}

type AdviceCode string

const (
	VerifyEvidence      AdviceCode = "verify_evidence"
	CollectMoreEvidence AdviceCode = "collect_more_evidence"
	SeekHumanReview     AdviceCode = "seek_human_review"
)

// Advice is a non-executing suggestion. Evidence references are opaque Matrix IDs,
// never a credential, command, event body or source record.
type Advice struct {
	Code     AdviceCode
	Evidence []EvidenceRef
}

func (s *Service) PreviewAdvice(ctx context.Context, p Projection, advice Advice) (Advice, error) {
	switch advice.Code {
	case VerifyEvidence, CollectMoreEvidence, SeekHumanReview:
	default:
		return Advice{}, ErrInvalid
	}
	evidence, err := validatedEvidence(p, advice.Evidence)
	if err != nil {
		return Advice{}, err
	}
	if err := s.authorize(ctx, p, ReadAdvice, string(advice.Code), evidence); err != nil {
		return Advice{}, err
	}
	return Advice{Code: advice.Code, Evidence: evidence}, nil
}

type ReviewReason string

const (
	UncertainEvidence   ReviewReason = "uncertain_evidence"
	ConflictingEvidence ReviewReason = "conflicting_evidence"
	UnconfirmedResult   ReviewReason = "unconfirmed_result"
)

type ManualRequest struct {
	ID       string
	ScopeID  string
	Reason   ReviewReason
	Evidence []EvidenceRef
}

const RecordedLocally = "recorded_locally"

type ManualRequestReceipt struct {
	RequestID  string
	LocalState string
}

type manualPayload struct {
	ProjectionID      string        `json:"projection_id"`
	ProjectionVersion string        `json:"projection_version"`
	PermissionVersion string        `json:"permission_version"`
	ScopeID           string        `json:"scope_id"`
	Reason            ReviewReason  `json:"reason"`
	Evidence          []EvidenceRef `json:"evidence"`
}

func (request ManualRequest) validatedEvidence(p Projection) ([]EvidenceRef, error) {
	switch request.Reason {
	case UncertainEvidence, ConflictingEvidence, UnconfirmedResult:
	default:
		return nil, ErrInvalid
	}
	if !validRefs(request.ID, request.ScopeID) {
		return nil, ErrInvalid
	}
	evidence, err := validatedEvidence(p, request.Evidence)
	if err != nil {
		return nil, err
	}
	for _, item := range evidence {
		if item.ScopeID != request.ScopeID {
			return nil, ErrInvalid
		}
	}
	return evidence, nil
}

// RecordManual stores a handoff locally, never enqueues a task or contacts Matrix.
// Its receipt is neither acceptance by Matrix nor permission to resolve anything.
func (s *Service) RecordManual(ctx context.Context, p Projection, request ManualRequest) (ManualRequestReceipt, error) {
	evidence, err := request.validatedEvidence(p)
	if err != nil {
		return ManualRequestReceipt{}, err
	}
	if err := s.authorize(ctx, p, RecordManualRequest, string(request.Reason), evidence); err != nil {
		return ManualRequestReceipt{}, err
	}
	payload, err := json.Marshal(manualPayload{p.ID, p.Version, p.PermissionVersion, request.ScopeID, request.Reason, evidence})
	if err != nil {
		return ManualRequestReceipt{}, err
	}
	err = db.Tx(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO matrix_bridge_manual_requests (tenant_id,subject_id,request_id,payload)
			VALUES ($1,$2,$3,$4::jsonb) ON CONFLICT DO NOTHING`, p.TenantID, p.SubjectID, request.ID, string(payload)); err != nil {
			return err
		}
		var same bool
		if err := tx.QueryRow(ctx, `SELECT payload=$4::jsonb FROM matrix_bridge_manual_requests
			WHERE tenant_id=$1 AND subject_id=$2 AND request_id=$3`, p.TenantID, p.SubjectID, request.ID, string(payload)).Scan(&same); err != nil {
			return err
		}
		if !same {
			return ErrConflict
		}
		return s.authorize(ctx, p, RecordManualRequest, string(request.Reason), evidence)
	})
	if err != nil {
		return ManualRequestReceipt{}, err
	}
	return ManualRequestReceipt{RequestID: request.ID, LocalState: RecordedLocally}, nil
}

func validatedEvidence(p Projection, evidence []EvidenceRef) ([]EvidenceRef, error) {
	if !validRefs(p.TenantID, p.SubjectID, p.ID, p.Version, p.PermissionVersion) ||
		len(evidence) == 0 || len(evidence) > maxEvidenceRefs {
		return nil, ErrInvalid
	}
	seen := make(map[[2]string]bool, len(evidence))
	for _, item := range evidence {
		key := [2]string{item.ScopeID, item.ItemID}
		if !validRefs(item.ScopeID, item.ScopeVersion, item.ItemID, item.ItemVersion) || seen[key] {
			return nil, ErrInvalid
		}
		seen[key] = true
	}
	ordered := append([]EvidenceRef(nil), evidence...)
	slices.SortFunc(ordered, func(a, b EvidenceRef) int {
		if order := strings.Compare(a.ScopeID, b.ScopeID); order != 0 {
			return order
		}
		return strings.Compare(a.ItemID, b.ItemID)
	})
	return ordered, nil
}

func (s *Service) authorize(ctx context.Context, p Projection, purpose Purpose, code string, evidence []EvidenceRef) error {
	if s.authority == nil {
		return ErrUnauthorized
	}
	granted, err := s.authority.AuthorizedItems(ctx, p, purpose, code, append([]EvidenceRef(nil), evidence...))
	if err != nil || !sameEvidence(evidence, granted) {
		return ErrUnauthorized
	}
	return nil
}

func sameEvidence(want, granted []EvidenceRef) bool {
	if len(want) != len(granted) {
		return false
	}
	set := make(map[EvidenceRef]bool, len(granted))
	for _, item := range granted {
		set[item] = true
	}
	for _, item := range want {
		if !set[item] {
			return false
		}
	}
	return true
}
