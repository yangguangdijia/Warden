// Package im provides durable storage only; it never sends messages or executes plans.
package im

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var ErrInvalid = errors.New("invalid IM input")
var ErrUnavailable = errors.New("IM action unavailable")
var ErrConflict = errors.New("IM idempotency conflict")

type Store struct{ Pool *pgxpool.Pool }

func nonempty(v ...string) bool {
	for _, s := range v {
		if strings.TrimSpace(s) == "" {
			return false
		}
	}
	return true
}

// Bind must only be called by a trusted binding workflow, not from an IM callback.
func (s Store) Bind(ctx context.Context, tenant, openID, userID string) error {
	if !nonempty(tenant, openID, userID) {
		return ErrInvalid
	}
	tag, err := s.Pool.Exec(ctx, `INSERT INTO im_bindings(tenant_id,open_id,user_id) SELECT $1,$2,id FROM users WHERE id=$3 AND NOT disabled ON CONFLICT (tenant_id,open_id) DO UPDATE SET user_id=excluded.user_id,generation=gen_random_uuid(),revoked_at=NULL`, tenant, openID, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrUnavailable
	}
	return nil
}
func (s Store) RevokeBinding(ctx context.Context, tenant, openID string) error {
	if !nonempty(tenant, openID) {
		return ErrInvalid
	}
	_, err := s.Pool.Exec(ctx, `UPDATE im_bindings SET revoked_at=clock_timestamp() WHERE tenant_id=$1 AND open_id=$2`, tenant, openID)
	return err
}

// RecordInbound deduplicates authenticated provider event IDs per tenant.
func (s Store) RecordInbound(ctx context.Context, tenant, event string) (bool, error) {
	if !nonempty(tenant, event) {
		return false, ErrInvalid
	}
	tag, err := s.Pool.Exec(ctx, `INSERT INTO im_inbound(tenant_id,event_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, tenant, event)
	return tag.RowsAffected() == 1, err
}

type OutboxMessage struct {
	ID, Tenant, Key, ChatID, State, MessageID string
	Payload                                   json.RawMessage
}

// Enqueue rejects reuse of a key for different content.
func (s Store) Enqueue(ctx context.Context, tenant, key, chat string, payload json.RawMessage) (string, error) {
	if !nonempty(tenant, key, chat) || !json.Valid(payload) {
		return "", ErrInvalid
	}
	var id string
	err := s.Pool.QueryRow(ctx, `INSERT INTO im_outbox(tenant_id,dedup_key,chat_id,payload) VALUES ($1,$2,$3,$4::jsonb)
 ON CONFLICT (tenant_id,dedup_key) DO UPDATE SET dedup_key=excluded.dedup_key WHERE im_outbox.chat_id=excluded.chat_id AND im_outbox.payload=excluded.payload RETURNING id::text`, tenant, key, chat, string(payload)).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrConflict
	}
	return id, err
}

// Prepare creates an unsendable draft for a card containing generated nonces.
// A repeated key is rejected so a crash cannot silently replace the original card.
func (s Store) Prepare(ctx context.Context, tenant, key, chat string) (string, error) {
	if !nonempty(tenant, key, chat) {
		return "", ErrInvalid
	}
	var id string
	err := s.Pool.QueryRow(ctx, `INSERT INTO im_outbox(tenant_id,dedup_key,chat_id,payload,state) VALUES ($1,$2,$3,'{}','draft') ON CONFLICT (tenant_id,dedup_key) DO NOTHING RETURNING id::text`, tenant, key, chat).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrConflict
	}
	return id, err
}

// Claim moves a message to uncertain before delivery. A crash or timeout must
// never cause an automatic resend: reconciliation is an operator responsibility.
func (s Store) Claim(ctx context.Context) (*OutboxMessage, error) {
	var m OutboxMessage
	err := s.Pool.QueryRow(ctx, `UPDATE im_outbox SET state='uncertain' WHERE id=(SELECT id FROM im_outbox WHERE state='pending' ORDER BY created_at,id FOR UPDATE SKIP LOCKED LIMIT 1) RETURNING id::text,tenant_id,dedup_key,chat_id,state,payload`).Scan(&m.ID, &m.Tenant, &m.Key, &m.ChatID, &m.State, &m.Payload)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}

// SetPayload installs the completed card before it is claimed for delivery.
func (s Store) SetPayload(ctx context.Context, id string, payload json.RawMessage) error {
	if !nonempty(id) || !json.Valid(payload) {
		return ErrInvalid
	}
	tag, err := s.Pool.Exec(ctx, `UPDATE im_outbox SET payload=$2::jsonb,state='pending' WHERE id=$1 AND state='draft'`, id, string(payload))
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrUnavailable
	}
	return nil
}

// MarkSent atomically confirms delivery and binds every issued nonce to the provider message.
func (s Store) MarkSent(ctx context.Context, id, messageID string) error {
	if !nonempty(id, messageID) {
		return ErrInvalid
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `UPDATE im_outbox SET state='sent',message_id=$2 WHERE id=$1 AND state='uncertain'`, id, messageID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrUnavailable
	}
	if _, err = tx.Exec(ctx, `UPDATE im_nonces SET message_id=$2 WHERE outbox_id=$1`, id, messageID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

type Action struct {
	Tenant, OpenID, ChatID, MessageID, OutboxID, UserID, PlanID, Action string
	Revision                                                            int
	ExpiresAt                                                           time.Time
}

// IssueNonce generates a random bearer secret for a Web-only action. The caller
// must securely deliver it and authenticate callback identity fields.
func (s Store) IssueNonce(ctx context.Context, a Action) (string, error) {
	if !nonempty(a.Tenant, a.OpenID, a.ChatID, a.OutboxID, a.UserID, a.PlanID) || a.Revision < 1 || a.Action != "open_web" || a.ExpiresAt.IsZero() {
		return "", ErrInvalid
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	secret := base64.RawURLEncoding.EncodeToString(random[:])
	h := sha256.Sum256([]byte(secret))
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	var generation string
	err = tx.QueryRow(ctx, `SELECT b.generation::text FROM im_bindings b JOIN users u ON u.id=b.user_id AND NOT u.disabled JOIN im_outbox o ON o.id=$7 AND o.tenant_id=b.tenant_id AND o.chat_id=$8 AND o.state='draft' JOIN plan_requests p ON p.plan_id=$4 AND p.current_revision=$5 JOIN plan_revisions r ON r.plan_id=p.plan_id AND r.revision=p.current_revision AND (r.reviewer_id=u.id OR EXISTS (SELECT 1 FROM plan_review_assignments ra WHERE ra.plan_id=r.plan_id AND ra.revision=r.revision AND ra.reviewer_id=u.id AND ra.revoked_at IS NULL)) AND r.intake_status='pending_review'
 WHERE b.tenant_id=$1 AND b.open_id=$2 AND b.user_id=$3 AND b.revoked_at IS NULL AND $6::timestamptz>clock_timestamp() AND $6::timestamptz<=clock_timestamp()+interval '15 minutes' AND $6::timestamptz<=r.expires_at FOR SHARE OF b,u,p,r,o`, a.Tenant, a.OpenID, a.UserID, a.PlanID, a.Revision, a.ExpiresAt, a.OutboxID, a.ChatID).Scan(&generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrUnavailable
	}
	if err != nil {
		return "", err
	}
	if err = checkUndecided(ctx, tx, a.PlanID, a.Revision); err != nil {
		return "", err
	}
	_, err = tx.Exec(ctx, `INSERT INTO im_nonces(nonce_hash,binding_generation,tenant_id,open_id,chat_id,outbox_id,user_id,plan_id,revision,action,expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, h[:], generation, a.Tenant, a.OpenID, a.ChatID, a.OutboxID, a.UserID, a.PlanID, a.Revision, a.Action, a.ExpiresAt)
	if err != nil {
		return "", err
	}
	if err = tx.Commit(ctx); err != nil {
		return "", err
	}
	return secret, nil
}

// Plan decisions serialize through the plan request lock in the plan service.
func checkUndecided(ctx context.Context, tx pgx.Tx, planID string, revision int) error {
	var decided bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM plan_decisions WHERE plan_id=$1 AND revision=$2)`, planID, revision).Scan(&decided); err != nil {
		return err
	}
	if decided {
		return ErrUnavailable
	}
	return nil
}

// ConsumeNonce checks authenticated callback fields against the binding and locks
// the binding, user and plan rows until the one-time consumption commits.
func (s Store) ConsumeNonce(ctx context.Context, secret string, a Action) (string, error) {
	if len(secret) < 32 || !nonempty(a.Tenant, a.OpenID, a.ChatID, a.MessageID, a.UserID, a.PlanID) || a.Revision < 1 || a.Action != "open_web" {
		return "", ErrInvalid
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	h := sha256.Sum256([]byte(secret))
	var plan string
	err = tx.QueryRow(ctx, `SELECT n.plan_id::text FROM im_nonces n JOIN im_outbox o ON o.id=n.outbox_id AND o.tenant_id=n.tenant_id AND o.chat_id=n.chat_id AND o.state='sent' AND o.message_id=n.message_id JOIN im_bindings b ON b.tenant_id=n.tenant_id AND b.open_id=n.open_id AND b.user_id=n.user_id AND b.generation=n.binding_generation AND b.revoked_at IS NULL JOIN users u ON u.id=n.user_id AND NOT u.disabled JOIN plan_requests p ON p.plan_id=n.plan_id AND p.current_revision=n.revision JOIN plan_revisions r ON r.plan_id=p.plan_id AND r.revision=p.current_revision AND (r.reviewer_id=n.user_id OR EXISTS (SELECT 1 FROM plan_review_assignments ra WHERE ra.plan_id=r.plan_id AND ra.revision=r.revision AND ra.reviewer_id=n.user_id AND ra.revoked_at IS NULL)) AND r.intake_status='pending_review' AND r.expires_at>clock_timestamp()
 WHERE n.nonce_hash=$1 AND n.tenant_id=$2 AND n.open_id=$3 AND n.chat_id=$4 AND n.message_id=$5 AND n.user_id=$6 AND n.plan_id=$7 AND n.revision=$8 AND n.action=$9 AND n.consumed_at IS NULL AND n.expires_at>clock_timestamp() FOR UPDATE OF n FOR SHARE OF b,u,p,r,o`, h[:], a.Tenant, a.OpenID, a.ChatID, a.MessageID, a.UserID, a.PlanID, a.Revision, a.Action).Scan(&plan)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrUnavailable
	}
	if err != nil {
		return "", err
	}
	if err = checkUndecided(ctx, tx, a.PlanID, a.Revision); err != nil {
		return "", err
	}
	tag, err := tx.Exec(ctx, `UPDATE im_nonces SET consumed_at=clock_timestamp() WHERE nonce_hash=$1 AND expires_at>clock_timestamp() AND EXISTS (SELECT 1 FROM plan_revisions r WHERE r.plan_id=im_nonces.plan_id AND r.revision=im_nonces.revision AND r.expires_at>clock_timestamp())`, h[:])
	if err != nil {
		return "", err
	}
	if tag.RowsAffected() != 1 {
		return "", ErrUnavailable
	}
	if err = tx.Commit(ctx); err != nil {
		return "", err
	}
	return fmt.Sprintf("/#/plans/%s?revision=%d", plan, a.Revision), nil
}
