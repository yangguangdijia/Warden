package memory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yangguangdijia/warden/internal/audit"
	"golang.org/x/text/unicode/norm"
)

var ErrInvalid = errors.New("invalid memory input")
var ErrConflict = errors.New("memory conflict")
var ErrForgotten = errors.New("memory has been forgotten")

type ConflictError struct {
	MemoryID string `json:"memoryId"`
}

func (e *ConflictError) Error() string { return fmt.Sprintf("memory conflict: %s", e.MemoryID) }
func (e *ConflictError) Unwrap() error { return ErrConflict }

type Scope struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

func (s Scope) valid() bool {
	return (s.Type == "global" && s.ID == "global") || ((s.Type == "project" || s.Type == "bot" || s.Type == "user") && strings.TrimSpace(s.ID) != "")
}

type Candidate struct {
	ID           string     `json:"id"`
	Scope        Scope      `json:"scope"`
	Key          string     `json:"key"`
	Content      string     `json:"content"`
	ContentHash  string     `json:"contentHash"`
	SourceTaskID *string    `json:"sourceTaskId,omitempty"`
	SourceBotID  *string    `json:"sourceBotId,omitempty"`
	ExpiresAt    *time.Time `json:"expiresAt,omitempty"`
	Status       string     `json:"status"`
}
type Approval struct {
	ReplaceExisting bool       `json:"replaceExisting"`
	ExpiresAt       *time.Time `json:"expiresAt,omitempty"`
}
type Memory struct {
	ID           string     `json:"id"`
	CandidateID  *string    `json:"candidateId,omitempty"`
	Scope        Scope      `json:"scope"`
	Key          string     `json:"key"`
	Content      string     `json:"content"`
	ContentHash  string     `json:"contentHash"`
	Status       string     `json:"status"`
	ExpiresAt    *time.Time `json:"expiresAt,omitempty"`
	SupersedesID *string    `json:"supersedesId,omitempty"`
	CreatedAt    time.Time  `json:"createdAt"`
}
type Tombstone struct {
	ID          string    `json:"id"`
	MemoryID    *string   `json:"memoryId"`
	Scope       Scope     `json:"scope"`
	Key         string    `json:"key"`
	ContentHash string    `json:"contentHash"`
	ForgottenBy string    `json:"forgottenBy"`
	Reason      *string   `json:"reason"`
	ForgottenAt time.Time `json:"forgottenAt"`
}
type RecallProvider interface {
	Recall(context.Context, Scope) ([]Memory, error)
}
type Service struct{ Pool *pgxpool.Pool }

// Hashing normalizes Unicode and whitespace without changing stored content.
func hash(s string) string {
	h := sha256.Sum256([]byte(strings.Join(strings.Fields(norm.NFC.String(s)), " ")))
	return hex.EncodeToString(h[:])
}
func uuid(s string) bool { var u pgtype.UUID; return u.Scan(s) == nil && u.Valid }
func lock(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(727012)`)
	return err
}
func record(ctx context.Context, tx pgx.Tx, actor, action, id string, details map[string]any) error {
	return audit.Append(ctx, tx, audit.Entry{Actor: "user:" + actor, Action: "memory." + action, Target: "memory:" + id, Detail: details})
}
func blocked(ctx context.Context, tx pgx.Tx, sc Scope, id, h string) (bool, error) {
	var b bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM memory_tombstones WHERE memory_id::text=$1 OR (scope_type=$2 AND scope_id=$3 AND content_sha256=$4))`, id, sc.Type, sc.ID, h).Scan(&b)
	return b, err
}
func (s Service) SubmitCandidate(ctx context.Context, actor string, c Candidate) (Candidate, error) {
	if !uuid(actor) || !c.Scope.valid() || strings.TrimSpace(c.Key) == "" || strings.TrimSpace(c.Content) == "" || (c.SourceTaskID != nil && !uuid(*c.SourceTaskID)) || (c.SourceBotID != nil && !uuid(*c.SourceBotID)) {
		return Candidate{}, ErrInvalid
	}
	forgotten := false
	c.ContentHash = hash(c.Content)
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if err := lock(ctx, tx); err != nil {
			return err
		}
		b, err := blocked(ctx, tx, c.Scope, "", c.ContentHash)
		if err != nil {
			return err
		}
		if b {
			forgotten = true
			return record(ctx, tx, actor, "submit_forgotten", "", nil)
		}
		err = tx.QueryRow(ctx, `INSERT INTO memory_candidates(scope_type,scope_id,mem_key,content,content_sha256,source_task_id,source_bot_id,submitted_by,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id,status`, c.Scope.Type, c.Scope.ID, c.Key, c.Content, c.ContentHash, c.SourceTaskID, c.SourceBotID, actor, c.ExpiresAt).Scan(&c.ID, &c.Status)
		if err != nil {
			return err
		}
		return record(ctx, tx, actor, "submit", c.ID, nil)
	})
	if err != nil {
		return Candidate{}, err
	}
	if forgotten {
		return Candidate{}, ErrForgotten
	}
	return c, nil
}
func (s Service) ApproveCandidate(ctx context.Context, actor, id string, a Approval) (Memory, error) {
	var out Memory
	if !uuid(actor) || !uuid(id) {
		return out, ErrInvalid
	}
	forgotten := false
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if err := lock(ctx, tx); err != nil {
			return err
		}
		var c Candidate
		err := tx.QueryRow(ctx, `SELECT scope_type,scope_id,mem_key,content,content_sha256,status,expires_at FROM memory_candidates WHERE id=$1 FOR UPDATE`, id).Scan(&c.Scope.Type, &c.Scope.ID, &c.Key, &c.Content, &c.ContentHash, &c.Status, &c.ExpiresAt)
		if err != nil {
			return err
		}
		b, err := blocked(ctx, tx, c.Scope, "", c.ContentHash)
		if err != nil {
			return err
		}
		if b {
			forgotten = true
			return record(ctx, tx, actor, "approve_forgotten", id, nil)
		}
		if c.Status != "pending" || c.Content == "" {
			return ErrConflict
		}
		expiry := c.ExpiresAt
		if a.ExpiresAt != nil {
			expiry = a.ExpiresAt
		}
		if expiry != nil && !expiry.After(time.Now()) {
			return ErrInvalid
		}
		_, err = tx.Exec(ctx, `UPDATE memories SET status='expired',updated_at=now() WHERE scope_type=$1 AND scope_id=$2 AND mem_key=$3 AND status='active' AND expires_at<=now()`, c.Scope.Type, c.Scope.ID, c.Key)
		if err != nil {
			return err
		}
		var current string
		err = tx.QueryRow(ctx, `SELECT id::text FROM memories WHERE scope_type=$1 AND scope_id=$2 AND mem_key=$3 AND status='active'`, c.Scope.Type, c.Scope.ID, c.Key).Scan(&current)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if current != "" && !a.ReplaceExisting {
			return &ConflictError{MemoryID: current}
		}
		if current != "" {
			if _, err = tx.Exec(ctx, `UPDATE memories SET status='superseded',updated_at=now() WHERE id=$1`, current); err != nil {
				return err
			}
		}
		err = tx.QueryRow(ctx, `INSERT INTO memories(candidate_id,scope_type,scope_id,mem_key,content,content_sha256,expires_at,supersedes_id,approved_by) VALUES($1,$2,$3,$4,$5,$6,$7,nullif($8,'')::uuid,$9) RETURNING id::text,approved_at`, id, c.Scope.Type, c.Scope.ID, c.Key, c.Content, c.ContentHash, expiry, current, actor).Scan(&out.ID, &out.CreatedAt)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE memory_candidates SET status='approved',reviewed_by=$2,reviewed_at=now(),promoted_memory_id=$3 WHERE id=$1`, id, actor, out.ID)
		if err != nil {
			return err
		}
		out.CandidateID = &id
		out.Scope = c.Scope
		out.Key = c.Key
		out.Content = c.Content
		out.ContentHash = c.ContentHash
		out.Status = "active"
		out.ExpiresAt = expiry
		if current != "" {
			out.SupersedesID = &current
		}
		return record(ctx, tx, actor, "approve", out.ID, nil)
	})
	if err != nil {
		return Memory{}, err
	}
	if forgotten {
		return Memory{}, ErrForgotten
	}
	return out, nil
}
func (s Service) RejectCandidate(ctx context.Context, actor, id, note string) error {
	if !uuid(actor) || !uuid(id) {
		return ErrInvalid
	}
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if err := lock(ctx, tx); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE memory_candidates SET status='rejected',reviewed_by=$2,reviewed_at=now(),review_note=$3 WHERE id=$1 AND status='pending'`, id, actor, note)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		return record(ctx, tx, actor, "reject", id, nil)
	})
}
func (s Service) Recall(ctx context.Context, scope Scope) ([]Memory, error) {
	if !scope.valid() {
		return nil, ErrInvalid
	}
	rows, err := s.Pool.Query(ctx, `SELECT m.id::text,m.candidate_id::text,m.scope_type,m.scope_id,m.mem_key,m.content,m.content_sha256,m.status,m.expires_at,m.supersedes_id::text,m.approved_at FROM memories m WHERE m.scope_type=$1 AND m.scope_id=$2 AND m.status='active' AND (m.expires_at IS NULL OR m.expires_at>now()) AND NOT EXISTS (SELECT 1 FROM memory_tombstones t WHERE t.memory_id=m.id OR (t.scope_type=m.scope_type AND t.scope_id=m.scope_id AND t.content_sha256=m.content_sha256)) ORDER BY m.mem_key,m.id`, scope.Type, scope.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Memory{}
	for rows.Next() {
		var m Memory
		if err = rows.Scan(&m.ID, &m.CandidateID, &m.Scope.Type, &m.Scope.ID, &m.Key, &m.Content, &m.ContentHash, &m.Status, &m.ExpiresAt, &m.SupersedesID, &m.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
func (s Service) SweepExpired(ctx context.Context, actor string) (int64, error) {
	if !uuid(actor) {
		return 0, ErrInvalid
	}
	var n int64
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if err := lock(ctx, tx); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE memories SET status='expired',updated_at=now() WHERE status='active' AND expires_at<=now()`)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		if n > 0 {
			return record(ctx, tx, actor, "expire", "", map[string]any{"count": n})
		}
		return nil
	})
	return n, err
}
