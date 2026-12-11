package memory

import (
	"context"
	"encoding/hex"
	"errors"
	"github.com/jackc/pgx/v5"
	"strings"
)

func scrub(ctx context.Context, tx pgx.Tx, t Tombstone) error {
	_, err := tx.Exec(ctx, `UPDATE memory_candidates SET content='',status='blocked_forgotten',review_note=NULL WHERE promoted_memory_id=$1 OR id IN (SELECT candidate_id FROM memories WHERE id=$1) OR (scope_type=$2 AND scope_id=$3 AND content_sha256=$4)`, t.MemoryID, t.Scope.Type, t.Scope.ID, t.ContentHash)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE memories SET content='',status='forgotten',updated_at=now() WHERE id=$1 OR (scope_type=$2 AND scope_id=$3 AND content_sha256=$4)`, t.MemoryID, t.Scope.Type, t.Scope.ID, t.ContentHash)
	return err
}
func (s Service) Forget(ctx context.Context, actor, id, reason string) error {
	if !uuid(actor) || !uuid(id) {
		return ErrInvalid
	}
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if err := lock(ctx, tx); err != nil {
			return err
		}
		var t Tombstone
		t.MemoryID = &id
		err := tx.QueryRow(ctx, `SELECT scope_type,scope_id,mem_key,content_sha256 FROM memories WHERE id=$1 FOR UPDATE`, id).Scan(&t.Scope.Type, &t.Scope.ID, &t.Key, &t.ContentHash)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO memory_tombstones(memory_id,scope_type,scope_id,mem_key,content_sha256,forgotten_by,reason) SELECT $1,$2,$3,$4,$5,$6,$7 WHERE NOT EXISTS (SELECT 1 FROM memory_tombstones WHERE memory_id=$1 AND scope_type=$2 AND scope_id=$3 AND content_sha256=$5)`, id, t.Scope.Type, t.Scope.ID, t.Key, t.ContentHash, actor, reason)
		if err != nil {
			return err
		}
		if err = scrub(ctx, tx, t); err != nil {
			return err
		}
		return record(ctx, tx, actor, "forget", id, nil)
	})
}
func (s Service) ExportTombstones(ctx context.Context) ([]Tombstone, error) {
	rows, err := s.Pool.Query(ctx, `SELECT id::text,memory_id::text,scope_type,scope_id,mem_key,content_sha256,forgotten_by::text,reason,forgotten_at FROM memory_tombstones ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Tombstone{}
	for rows.Next() {
		var t Tombstone
		if err = rows.Scan(&t.ID, &t.MemoryID, &t.Scope.Type, &t.Scope.ID, &t.Key, &t.ContentHash, &t.ForgottenBy, &t.Reason, &t.ForgottenAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}
func (s Service) ApplyTombstones(ctx context.Context, actor string, items []Tombstone) error {
	if !uuid(actor) {
		return ErrInvalid
	}
	for _, t := range items {
		b, err := hex.DecodeString(t.ContentHash)
		if !uuid(t.ID) || (t.MemoryID != nil && !uuid(*t.MemoryID)) || !t.Scope.valid() || strings.TrimSpace(t.Key) == "" || !uuid(t.ForgottenBy) || len(b) != 32 || err != nil || t.ContentHash != strings.ToLower(t.ContentHash) || t.ForgottenAt.IsZero() {
			return ErrInvalid
		}
	}
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if err := lock(ctx, tx); err != nil {
			return err
		}
		for _, t := range items {
			var existing Tombstone
			err := tx.QueryRow(ctx, `SELECT memory_id::text,scope_type,scope_id,mem_key,content_sha256,forgotten_by::text,reason,forgotten_at FROM memory_tombstones WHERE id=$1`, t.ID).Scan(&existing.MemoryID, &existing.Scope.Type, &existing.Scope.ID, &existing.Key, &existing.ContentHash, &existing.ForgottenBy, &existing.Reason, &existing.ForgottenAt)
			if err == nil {
				sameID := (existing.MemoryID == nil && t.MemoryID == nil) || (existing.MemoryID != nil && t.MemoryID != nil && *existing.MemoryID == *t.MemoryID)
				sameReason := (existing.Reason == nil && t.Reason == nil) || (existing.Reason != nil && t.Reason != nil && *existing.Reason == *t.Reason)
				if !sameID || existing.Scope != t.Scope || existing.Key != t.Key || existing.ContentHash != t.ContentHash || existing.ForgottenBy != t.ForgottenBy || !sameReason || !existing.ForgottenAt.Equal(t.ForgottenAt) {
					return ErrConflict
				}
			} else if !errors.Is(err, pgx.ErrNoRows) {
				return err
			} else {
				_, err = tx.Exec(ctx, `INSERT INTO memory_tombstones(id,memory_id,scope_type,scope_id,mem_key,content_sha256,forgotten_by,reason,forgotten_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, t.ID, t.MemoryID, t.Scope.Type, t.Scope.ID, t.Key, t.ContentHash, t.ForgottenBy, t.Reason, t.ForgottenAt)
				if err != nil {
					return err
				}
			}
			if err = scrub(ctx, tx, t); err != nil {
				return err
			}
		}
		return record(ctx, tx, actor, "apply_tombstones", "", map[string]any{"count": len(items)})
	})
}
