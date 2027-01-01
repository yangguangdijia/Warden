// Package matrixbridge records offline handoffs without granting authority to act in Matrix.
package matrixbridge

import (
	"context"
	"errors"
	"regexp"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/internal/db"
)

var (
	ErrInvalid          = errors.New("invalid Matrix bridge input")
	ErrConflict         = errors.New("Matrix bridge identifier already bound to different data")
	ErrDeliveryNotFound = errors.New("committed task delivery not found")
	ErrReceiptNotFound  = errors.New("pending verification receipt not found")
)

const PendingVerification = "pending_verification"

var canonicalTaskID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ActionBinding identifies a Matrix-approved action for correlation only. None of
// these values grant approval or authorize an attempt in Warden.
type ActionBinding struct {
	TenantID        string
	ActionID        string
	ScopeID         string
	TargetRef       string
	TargetVersion   string
	OperationRef    string
	ApprovalVersion string
}

// AttemptBinding is supplied by a trusted caller, not inferred from task status or trace ID.
type AttemptBinding struct {
	Action    ActionBinding
	AttemptID string
	TaskID    string
}

type Receipt struct {
	TaskID             string
	ActionID           string
	AttemptID          string
	DeliverySeq        int64
	TaskTerminalStatus string
	ExternalState      string
}

type ReceiptSink struct {
	pool    *pgxpool.Pool
	binding AttemptBinding
}

var _ tasks.DeliverySink = (*ReceiptSink)(nil)

func NewReceiptSink(pool *pgxpool.Pool, b AttemptBinding) (*ReceiptSink, error) {
	a := b.Action
	if pool == nil || a.ActionID == b.AttemptID || !canonicalTaskID.MatchString(b.TaskID) ||
		!validRefs(a.TenantID, a.ActionID, a.ScopeID, a.TargetRef, a.TargetVersion, a.OperationRef, a.ApprovalVersion, b.AttemptID) {
		return nil, ErrInvalid
	}
	return &ReceiptSink{pool: pool, binding: b}, nil
}

// ReceiptDeliverer fans every task out to every sink. Only the bound task
// belongs here, and its record must roll back with the other sinks.
func (s *ReceiptSink) Deliver(ctx context.Context, tx pgx.Tx, r tasks.Receipt) error {
	if r.TaskID != s.binding.TaskID {
		return nil
	}
	if tx == nil || r.Status == "" {
		return ErrInvalid
	}
	_, err := s.recordTx(ctx, tx, nil, r.Status)
	return err
}

// Record links to a committed run.delivery for the bound task.
func (s *ReceiptSink) Record(ctx context.Context, seq int64) (Receipt, error) {
	if seq <= 0 {
		return Receipt{}, ErrInvalid
	}
	return s.record(ctx, &seq)
}

// RecordTaskDelivery supports an explicit handoff without a subscriber or polling.
func (s *ReceiptSink) RecordTaskDelivery(ctx context.Context) (Receipt, error) {
	return s.record(ctx, nil)
}

func (s *ReceiptSink) record(ctx context.Context, deliverySeq *int64) (Receipt, error) {
	var r Receipt
	err := db.Tx(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		r, err = s.recordTx(ctx, tx, deliverySeq, "")
		return err
	})
	if err != nil {
		return Receipt{}, err
	}
	return r, nil
}

func (s *ReceiptSink) recordTx(ctx context.Context, tx pgx.Tx, deliverySeq *int64, expectedStatus string) (Receipt, error) {
	b := s.binding
	a := b.Action
	var seq int64
	var terminal string
	err := tx.QueryRow(ctx, `SELECT seq,data->>'terminal_status' FROM task_events
			WHERE task_id=$1::text::uuid AND kind='run.delivery' AND ($2::bigint IS NULL OR seq=$2)
			ORDER BY seq LIMIT 1`, b.TaskID, deliverySeq).Scan(&seq, &terminal)
	if errors.Is(err, pgx.ErrNoRows) {
		return Receipt{}, ErrDeliveryNotFound
	}
	if err != nil {
		return Receipt{}, err
	}
	if terminal == "" || (expectedStatus != "" && terminal != expectedStatus) {
		return Receipt{}, ErrConflict
	}
	if _, err := tx.Exec(ctx, `INSERT INTO matrix_bridge_actions
			(tenant_id, action_id, scope_id, target_ref, target_version, operation_ref, approval_version)
			VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`, a.TenantID, a.ActionID,
		a.ScopeID, a.TargetRef, a.TargetVersion, a.OperationRef, a.ApprovalVersion); err != nil {
		return Receipt{}, err
	}
	var same bool
	if err := tx.QueryRow(ctx, `SELECT (scope_id,target_ref,target_version,operation_ref,approval_version)=($3,$4,$5,$6,$7)
			FROM matrix_bridge_actions WHERE tenant_id=$1 AND action_id=$2`, a.TenantID, a.ActionID,
		a.ScopeID, a.TargetRef, a.TargetVersion, a.OperationRef, a.ApprovalVersion).Scan(&same); err != nil {
		return Receipt{}, err
	}
	if !same {
		return Receipt{}, ErrConflict
	}
	if _, err := tx.Exec(ctx, `INSERT INTO matrix_bridge_receipts
			(tenant_id,attempt_id,action_id,delivery_seq,external_state)
			VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`, a.TenantID, b.AttemptID, a.ActionID, seq, PendingVerification); err != nil {
		return Receipt{}, err
	}
	var storedSeq int64
	var storedAction, state string
	if err := tx.QueryRow(ctx, `SELECT action_id, delivery_seq, external_state FROM matrix_bridge_receipts
			WHERE tenant_id=$1 AND attempt_id=$2`, a.TenantID, b.AttemptID).Scan(&storedAction, &storedSeq, &state); err != nil {
		return Receipt{}, err
	}
	if storedAction != a.ActionID || storedSeq != seq {
		return Receipt{}, ErrConflict
	}
	return Receipt{b.TaskID, a.ActionID, b.AttemptID, seq, terminal, state}, nil
}

// Lookup reads an existing attempt without recording another one or touching task state.
func (s *ReceiptSink) Lookup(ctx context.Context) (Receipt, error) {
	b := s.binding
	a := b.Action
	r := Receipt{TaskID: b.TaskID, ActionID: a.ActionID, AttemptID: b.AttemptID}
	err := s.pool.QueryRow(ctx, `SELECT r.delivery_seq,e.data->>'terminal_status',r.external_state
		FROM matrix_bridge_receipts r JOIN task_events e ON e.seq=r.delivery_seq
		JOIN matrix_bridge_actions a ON a.tenant_id=r.tenant_id AND a.action_id=r.action_id
		WHERE r.tenant_id=$1 AND r.attempt_id=$2 AND r.action_id=$3 AND e.task_id::text=$4
		AND (a.scope_id,a.target_ref,a.target_version,a.operation_ref,a.approval_version)=($5,$6,$7,$8,$9)`,
		a.TenantID, b.AttemptID, a.ActionID, b.TaskID, a.ScopeID, a.TargetRef, a.TargetVersion,
		a.OperationRef, a.ApprovalVersion).Scan(&r.DeliverySeq, &r.TaskTerminalStatus, &r.ExternalState)
	if errors.Is(err, pgx.ErrNoRows) {
		return Receipt{}, ErrReceiptNotFound
	}
	if err != nil {
		return Receipt{}, err
	}
	return r, nil
}

func validRefs(values ...string) bool {
	for _, value := range values {
		if len(value) == 0 || len(value) > 128 {
			return false
		}
		for i := 0; i < len(value); i++ {
			c := value[i]
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
				continue
			}
			if i == 0 || (c != '.' && c != '_' && c != ':' && c != '-') {
				return false
			}
		}
	}
	return true
}
