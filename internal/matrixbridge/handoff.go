package matrixbridge

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yangguangdijia/warden/internal/db"
	"github.com/yangguangdijia/warden/internal/ids"
)

const (
	MatrixAudience = "matrix"
	MatrixReceived = "received"
	MatrixNotFound = "not_found"
	MatrixUnknown  = "unknown"
)

var ErrManualRequestNotFound = errors.New("local Matrix manual request not found")

// ManualHandoff is the complete binding for both Matrix acceptance and lookup.
// The attempt identifier is local and must not be part of the Matrix request key.
type ManualHandoff struct {
	Purpose    Purpose
	Audience   string
	Projection Projection
	Request    ManualRequest
}

type MatrixManualReceipt struct {
	RequestID string
	State     string
}

// ManualAuthority revalidates the full binding in a current Matrix authorization
// snapshot and returns only individually authorized references. No cached or
// payload-supplied authorization is sufficient.
type ManualAuthority interface {
	AuthorizedManualItems(context.Context, ManualHandoff) ([]EvidenceRef, error)
}

// ManualRecipient is an explicit trusted dependency. Both methods must revalidate
// the same binding against current Matrix authority. LookupManual is read-only.
type ManualRecipient interface {
	AcceptManual(context.Context, ManualHandoff) (MatrixManualReceipt, error)
	LookupManual(context.Context, ManualHandoff) (MatrixManualReceipt, error)
}

type ManualHandoffService struct {
	pool      *pgxpool.Pool
	authority ManualAuthority
	recipient ManualRecipient
}

func NewManualHandoffService(pool *pgxpool.Pool, authority ManualAuthority, recipient ManualRecipient) (*ManualHandoffService, error) {
	if pool == nil {
		return nil, ErrInvalid
	}
	if authority == nil {
		return nil, ErrUnauthorized
	}
	return &ManualHandoffService{pool: pool, authority: authority, recipient: recipient}, nil
}

type ManualHandoffStatus struct {
	RequestID   string
	AttemptID   string
	LocalState  string
	MatrixState string
}

// LookupLocal reads the saved request and handoff state only after current per-item authorization.
// The caller supplies the subject and tenant from trusted context, never from an unverified payload.
func (s *ManualHandoffService) LookupLocal(ctx context.Context, p Projection, requestID string) (ManualRequest, ManualHandoffStatus, error) {
	h, err := s.load(ctx, p, requestID)
	if err != nil {
		return ManualRequest{}, ManualHandoffStatus{}, err
	}
	state, err := s.status(ctx, h)
	if err != nil {
		return ManualRequest{}, ManualHandoffStatus{}, err
	}
	if err := s.authorize(ctx, h); err != nil {
		return ManualRequest{}, ManualHandoffStatus{}, err
	}
	return h.Request, state, nil
}

// DeliverManual makes at most one accept call per request. Persisting the claim
// before calling the recipient means a crash can leave unknown even if nothing was sent.
func (s *ManualHandoffService) DeliverManual(ctx context.Context, p Projection, requestID string) (ManualHandoffStatus, error) {
	h, err := s.load(ctx, p, requestID)
	if err != nil {
		return ManualHandoffStatus{}, err
	}
	if s.recipient == nil {
		return ManualHandoffStatus{}, ErrInvalid
	}
	attempt := ids.UUID()
	for attempt == requestID {
		attempt = ids.UUID()
	}
	tag, err := s.pool.Exec(ctx, `INSERT INTO matrix_bridge_manual_handoffs
		(tenant_id,subject_id,request_id,attempt_id) VALUES ($1,$2,$3,$4)
		ON CONFLICT (tenant_id,subject_id,request_id) DO NOTHING`, p.TenantID, p.SubjectID, requestID, attempt)
	if err != nil {
		return ManualHandoffStatus{}, err
	}
	if err := s.authorize(ctx, h); err != nil {
		return ManualHandoffStatus{}, err
	}
	if tag.RowsAffected() == 0 {
		return s.status(ctx, h)
	}
	return s.observe(ctx, h, s.recipient.AcceptManual)
}

// ReconcileManual queries only an existing unresolved attempt. Neither an
// authorized not_found nor an unavailable result releases the durable claim.
func (s *ManualHandoffService) ReconcileManual(ctx context.Context, p Projection, requestID string) (ManualHandoffStatus, error) {
	h, err := s.load(ctx, p, requestID)
	if err != nil {
		return ManualHandoffStatus{}, err
	}
	state, err := s.status(ctx, h)
	if err != nil {
		return ManualHandoffStatus{}, err
	}
	if err := s.authorize(ctx, h); err != nil {
		return ManualHandoffStatus{}, err
	}
	if state.MatrixState != MatrixUnknown {
		return state, nil
	}
	if s.recipient == nil {
		return ManualHandoffStatus{}, ErrInvalid
	}
	return s.observe(ctx, h, s.recipient.LookupManual)
}

func (s *ManualHandoffService) observe(ctx context.Context, h ManualHandoff, query func(context.Context, ManualHandoff) (MatrixManualReceipt, error)) (ManualHandoffStatus, error) {
	if err := ctx.Err(); err != nil {
		return ManualHandoffStatus{}, err
	}
	copyOfHandoff := h
	copyOfHandoff.Request.Evidence = append([]EvidenceRef(nil), h.Request.Evidence...)
	receipt, err := query(ctx, copyOfHandoff)
	if errors.Is(err, ErrUnauthorized) {
		return ManualHandoffStatus{}, ErrUnauthorized
	}
	if err := s.authorize(ctx, h); err != nil {
		return ManualHandoffStatus{}, err
	}
	if errors.Is(err, ErrConflict) {
		return ManualHandoffStatus{}, ErrConflict
	}
	if err == nil && receipt.RequestID == h.Request.ID && receipt.State == MatrixReceived {
		p := h.Projection
		if _, err := s.pool.Exec(ctx, `UPDATE matrix_bridge_manual_handoffs SET confirmed_at=now()
			WHERE tenant_id=$1 AND subject_id=$2 AND request_id=$3 AND confirmed_at IS NULL`,
			p.TenantID, p.SubjectID, h.Request.ID); err != nil {
			return ManualHandoffStatus{}, err
		}
	}
	state, err := s.status(ctx, h)
	if err != nil {
		return ManualHandoffStatus{}, err
	}
	if err := s.authorize(ctx, h); err != nil {
		return ManualHandoffStatus{}, err
	}
	return state, nil
}

func (s *ManualHandoffService) status(ctx context.Context, h ManualHandoff) (ManualHandoffStatus, error) {
	state := ManualHandoffStatus{RequestID: h.Request.ID, LocalState: RecordedLocally}
	p := h.Projection
	var confirmed bool
	err := s.pool.QueryRow(ctx, `SELECT attempt_id,confirmed_at IS NOT NULL FROM matrix_bridge_manual_handoffs
		WHERE tenant_id=$1 AND subject_id=$2 AND request_id=$3`, p.TenantID, p.SubjectID, h.Request.ID).Scan(&state.AttemptID, &confirmed)
	if errors.Is(err, pgx.ErrNoRows) {
		return state, nil
	}
	if err != nil {
		return ManualHandoffStatus{}, err
	}
	state.MatrixState = MatrixUnknown
	if confirmed {
		state.MatrixState = MatrixReceived
	}
	return state, nil
}

func (s *ManualHandoffService) load(ctx context.Context, p Projection, requestID string) (ManualHandoff, error) {
	if !validRefs(p.TenantID, p.SubjectID, p.ID, p.Version, p.PermissionVersion, requestID) {
		return ManualHandoff{}, ErrInvalid
	}
	var raw []byte
	err := s.pool.QueryRow(ctx, `SELECT payload FROM matrix_bridge_manual_requests
		WHERE tenant_id=$1 AND subject_id=$2 AND request_id=$3`, p.TenantID, p.SubjectID, requestID).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return ManualHandoff{}, ErrManualRequestNotFound
	}
	if err != nil {
		return ManualHandoff{}, err
	}
	var payload manualPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return ManualHandoff{}, err
	}
	if payload.ProjectionID != p.ID || payload.ProjectionVersion != p.Version || payload.PermissionVersion != p.PermissionVersion {
		return ManualHandoff{}, ErrUnauthorized
	}
	request := ManualRequest{ID: requestID, ScopeID: payload.ScopeID, Reason: payload.Reason, Evidence: payload.Evidence}
	evidence, err := request.validatedEvidence(p)
	if err != nil {
		return ManualHandoff{}, err
	}
	request.Evidence = evidence
	h := ManualHandoff{Purpose: RecordManualRequest, Audience: MatrixAudience, Projection: p, Request: request}
	if err := s.authorize(ctx, h); err != nil {
		return ManualHandoff{}, err
	}
	return h, nil
}

func (s *ManualHandoffService) authorize(ctx context.Context, h ManualHandoff) error {
	if s.authority == nil {
		return ErrUnauthorized
	}
	copyOfHandoff := h
	copyOfHandoff.Request.Evidence = append([]EvidenceRef(nil), h.Request.Evidence...)
	granted, err := s.authority.AuthorizedManualItems(ctx, copyOfHandoff)
	if err != nil || !sameEvidence(h.Request.Evidence, granted) {
		return ErrUnauthorized
	}
	return nil
}
