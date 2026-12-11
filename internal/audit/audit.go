// Package audit maintains the tamper-evident, hash-chained operation log.
package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/internal/db"
	"github.com/yangguangdijia/warden/internal/httpx"
)

const genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// Entry records who did what. Actor is "user:<name>", "bot:<name>" or "system:<service>".
type Entry struct {
	Seq        int64          `json:"seq"`
	At         time.Time      `json:"at"`
	Actor      string         `json:"actor"`
	OnBehalfOf string         `json:"onBehalfOf,omitempty"`
	ApprovedBy string         `json:"approvedBy,omitempty"`
	Action     string         `json:"action"`
	Target     string         `json:"target,omitempty"`
	Detail     map[string]any `json:"detail,omitempty"`
	PrevHash   string         `json:"prevHash"`
	Hash       string         `json:"hash"`
}

func canonicalDetail(d map[string]any) (string, error) {
	if d == nil {
		d = map[string]any{}
	}
	b, err := json.Marshal(d)
	if err != nil {
		return "", err
	}
	// Round-trip through jsonb-equivalent normalisation so hashes are stable after storage.
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return "", err
	}
	b, err = json.Marshal(v)
	return string(b), err
}

func hashEntry(e Entry, detail string) string {
	b, _ := json.Marshal([]any{e.Seq, e.At.UTC().Format(time.RFC3339Nano), e.Actor, e.OnBehalfOf, e.ApprovedBy, e.Action, e.Target, detail, e.PrevHash})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Append writes an entry inside q's transaction (or autocommit if q is a pool).
func Append(ctx context.Context, q db.Querier, e Entry) error {
	if _, err := q.Exec(ctx, `SELECT pg_advisory_xact_lock(727002)`); err != nil {
		return err
	}
	var seq int64
	prev := genesis
	err := q.QueryRow(ctx, `SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&seq, &prev)
	if err != nil && err != pgx.ErrNoRows {
		return err
	}
	e.Seq = seq + 1
	e.PrevHash = prev
	e.At = time.Now().UTC().Truncate(time.Microsecond)
	if traceID := httpx.TraceIDFromContext(ctx); traceID != "" {
		if _, exists := e.Detail["trace_id"]; !exists {
			detail := make(map[string]any, len(e.Detail)+1)
			for k, v := range e.Detail {
				detail[k] = v
			}
			detail["trace_id"] = traceID
			e.Detail = detail
		}
	}
	detail, err := canonicalDetail(e.Detail)
	if err != nil {
		return err
	}
	e.Hash = hashEntry(e, detail)
	_, err = q.Exec(ctx, `INSERT INTO audit_log(seq, at, actor, on_behalf_of, approved_by, action, target, detail, prev_hash, hash)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10)`, e.Seq, e.At, e.Actor, e.OnBehalfOf, e.ApprovedBy, e.Action, e.Target, detail, e.PrevHash, e.Hash)
	return err
}

// Record appends an entry in its own transaction.
func Record(ctx context.Context, pool *pgxpool.Pool, e Entry) error {
	return db.Tx(ctx, pool, func(tx pgx.Tx) error { return Append(ctx, tx, e) })
}

// Result summarises a chain verification.
type Result struct {
	OK      bool   `json:"ok"`
	Count   int64  `json:"count"`
	Head    string `json:"head"`
	BrokeAt int64  `json:"brokeAt,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// Verify recomputes the whole chain.
func Verify(ctx context.Context, q db.Querier) (Result, error) {
	rows, err := q.Query(ctx, `SELECT seq, at, actor, on_behalf_of, approved_by, action, target, detail::text, prev_hash, hash FROM audit_log ORDER BY seq`)
	if err != nil {
		return Result{}, err
	}
	defer rows.Close()
	res := Result{OK: true, Head: genesis}
	for rows.Next() {
		var e Entry
		var detail string
		if err := rows.Scan(&e.Seq, &e.At, &e.Actor, &e.OnBehalfOf, &e.ApprovedBy, &e.Action, &e.Target, &detail, &e.PrevHash, &e.Hash); err != nil {
			return res, err
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(detail), &m); err != nil {
			return res, err
		}
		canon, err := canonicalDetail(m)
		if err != nil {
			return res, err
		}
		res.Count++
		switch {
		case e.Seq != res.Count:
			res.OK, res.Reason = false, fmt.Sprintf("sequence gap: expected %d", res.Count)
		case e.PrevHash != res.Head:
			res.OK, res.Reason = false, "previous hash mismatch"
		case hashEntry(e, canon) != e.Hash:
			res.OK, res.Reason = false, "entry hash mismatch"
		}
		if !res.OK {
			res.BrokeAt = e.Seq
			return res, nil
		}
		res.Head = e.Hash
	}
	return res, rows.Err()
}

// List returns recent entries, newest first, optionally filtered by target prefix.
func List(ctx context.Context, q db.Querier, target string, limit int) ([]Entry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := q.Query(ctx, `SELECT seq, at, actor, on_behalf_of, approved_by, action, target, detail, prev_hash, hash
		FROM audit_log WHERE ($1 = '' OR target LIKE $1 || '%') ORDER BY seq DESC LIMIT $2`, target, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var e Entry
		if err := rows.Scan(&e.Seq, &e.At, &e.Actor, &e.OnBehalfOf, &e.ApprovedBy, &e.Action, &e.Target, &e.Detail, &e.PrevHash, &e.Hash); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
