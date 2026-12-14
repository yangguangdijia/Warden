package tasks

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// Delivery records a terminal task outcome in the durable task event stream and audit log.
// The caller must commit the transaction before notifying external subscribers.
func Delivery(ctx context.Context, tx pgx.Tx, id, status string) (bool, error) {
	switch status {
	case "completed", "failed", "stopped", "cancelled", "needs_human":
	default:
		return false, fmt.Errorf("non-terminal delivery status %q", status)
	}
	var current, trace, reason, source string
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT status, coalesce(error,''), source FROM tasks WHERE id=$1 FOR UPDATE`, id).Scan(&current, &reason, &source); err != nil {
		return false, err
	}
	if err := tx.QueryRow(ctx, `SELECT coalesce((SELECT data->>'trace_id' FROM task_events WHERE task_id=$1 AND kind='created' ORDER BY seq LIMIT 1),''), EXISTS(SELECT 1 FROM task_events WHERE task_id=$1 AND kind='run.delivery')`, id).Scan(&trace, &exists); err != nil {
		return false, err
	}
	if current != status {
		return false, fmt.Errorf("task %s status %s does not match delivery %s", id, current, status)
	}
	if exists {
		return false, nil
	}
	if trace != "" {
		ctx = httpx.WithTraceID(ctx, trace)
	}
	data := map[string]any{"task_id": id, "terminal_status": status, "reason": reason, "source": source, "delivered_at": time.Now().UTC().Format(time.RFC3339Nano), "trace_id": httpx.TraceIDFromContext(ctx)}
	if traceID := httpx.TraceIDFromContext(ctx); traceID != "" {
		data["trace_id"] = traceID
	}
	if _, err := tx.Exec(ctx, `INSERT INTO task_events(task_id,kind,data) VALUES ($1,'run.delivery',$2)`, id, data); err != nil {
		return false, err
	}
	// The receipt outbox row commits atomically with the event; ReceiptDeliverer fans it out.
	if _, err := tx.Exec(ctx, `INSERT INTO task_receipts(task_id,terminal_status,trace_id) VALUES ($1,$2,$3) ON CONFLICT (task_id) DO NOTHING`, id, status, httpx.TraceIDFromContext(ctx)); err != nil {
		return false, err
	}
	if err := audit.Append(ctx, tx, audit.Entry{Actor: "system:tasks", Action: "run.delivery", Target: "task:" + id, Detail: data}); err != nil {
		return false, err
	}
	return true, nil
}

// TraceContext restores the originating trace for asynchronous processing.
func TraceContext(ctx context.Context, tx interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, id string) (context.Context, error) {
	var trace string
	err := tx.QueryRow(ctx, `SELECT coalesce(data->>'trace_id','') FROM task_events WHERE task_id=$1 AND kind='created' ORDER BY seq LIMIT 1`, id).Scan(&trace)
	if err == pgx.ErrNoRows {
		return ctx, nil
	}
	if err != nil {
		return ctx, err
	}
	if trace == "" {
		return ctx, nil
	}
	return httpx.WithTraceID(ctx, trace), nil
}
