package tasks

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yangguangdijia/warden/core/inbox"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// Receipt is the minimal, server-owned view of a terminal task outcome handed to
// sinks. It deliberately carries no task input, goal, result or credentials.
type Receipt struct {
	TaskID, Status, Title, RequestedBy, TraceID string
}

// DeliverySink receives a committed terminal receipt inside the deliverer's
// transaction. Sinks must only write durable state (for example an outbox row);
// network sends belong to their own dispatcher so a rollback can never duplicate them.
type DeliverySink interface {
	Deliver(context.Context, pgx.Tx, Receipt) error
}

// StatusLabel is the user-facing label for a terminal status.
func StatusLabel(status string) string {
	switch status {
	case "completed":
		return "已完成"
	case "failed":
		return "失败"
	case "stopped":
		return "已停止"
	case "cancelled":
		return "已取消"
	case "needs_human":
		return "需要人工确认"
	}
	return status
}

// WebLink is the exact Web console route for a task.
func WebLink(taskID string) string { return "#/admin/tasks/" + taskID }

// NotificationSink writes the in-app notification for the requester.
type NotificationSink struct{}

func (NotificationSink) Deliver(ctx context.Context, tx pgx.Tx, r Receipt) error {
	// The harness already notifies needs_human with its own message in the same transaction.
	if r.Status == "needs_human" {
		return nil
	}
	return inbox.Add(ctx, tx, r.RequestedBy, "task", "任务"+StatusLabel(r.Status)+"："+Clip(r.Title, 40), "", WebLink(r.TaskID))
}

// ReceiptDeliverer drains task_receipts. It is safe to run on many instances:
// each receipt is claimed with FOR UPDATE SKIP LOCKED and all sinks run in the
// claiming transaction, so a receipt is either fully fanned out or not at all.
type ReceiptDeliverer struct {
	Pool        *pgxpool.Pool
	Sinks       []DeliverySink
	MaxAttempts int                     // default 8; then the receipt is parked as failed for operators
	Backoff     func(int) time.Duration // default exponential, 5s doubling, capped at 30m
}

var ErrReceiptParked = errors.New("task receipt delivery exhausted retries; operator review required")

func (d ReceiptDeliverer) backoff(attempt int) time.Duration {
	if d.Backoff != nil {
		return d.Backoff(attempt)
	}
	b := 5 * time.Second
	for i := 1; i < attempt && b < 30*time.Minute; i++ {
		b *= 2
	}
	if b > 30*time.Minute {
		b = 30 * time.Minute
	}
	return b
}

// DeliverOne processes at most one due receipt. claimed reports whether one was found.
func (d ReceiptDeliverer) DeliverOne(ctx context.Context) (claimed bool, err error) {
	tx, err := d.Pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	var r Receipt
	var attempts int
	err = tx.QueryRow(ctx, `SELECT r.task_id::text, r.terminal_status, r.trace_id, r.attempts, t.title, t.requested_by::text
 FROM task_receipts r JOIN tasks t ON t.id=r.task_id
 WHERE r.state='pending' AND r.next_attempt_at<=clock_timestamp()
 ORDER BY r.next_attempt_at, r.task_id LIMIT 1 FOR UPDATE OF r SKIP LOCKED`).Scan(&r.TaskID, &r.Status, &r.TraceID, &attempts, &r.Title, &r.RequestedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	sinkCtx := ctx
	if r.TraceID != "" {
		sinkCtx = httpx.WithTraceID(ctx, r.TraceID)
	}
	sinkErr := pgx.BeginFunc(sinkCtx, tx, func(sp pgx.Tx) error { // savepoint
		for _, sink := range d.Sinks {
			if err := sink.Deliver(sinkCtx, sp, r); err != nil {
				return err
			}
		}
		return nil
	})
	if sinkErr == nil {
		if _, err := tx.Exec(ctx, `UPDATE task_receipts SET state='delivered', delivered_at=clock_timestamp(), attempts=attempts+1, last_error='' WHERE task_id=$1`, r.TaskID); err != nil {
			return true, err
		}
		return true, tx.Commit(ctx)
	}
	if ctx.Err() != nil {
		return true, ctx.Err()
	}
	max := d.MaxAttempts
	if max <= 0 {
		max = 8
	}
	attempts++
	state := "pending"
	if attempts >= max {
		state = "failed"
	}
	// Only a fixed class name is stored; sink errors may embed provider or SQL details.
	if _, err := tx.Exec(ctx, `UPDATE task_receipts SET attempts=$2, state=$3, next_attempt_at=clock_timestamp()+make_interval(secs=>$4), last_error='sink_error' WHERE task_id=$1`, r.TaskID, attempts, state, d.backoff(attempts).Seconds()); err != nil {
		return true, err
	}
	if err := tx.Commit(ctx); err != nil {
		return true, err
	}
	if state == "failed" {
		return true, ErrReceiptParked
	}
	return true, sinkErr
}

// Run drains receipts until ctx is cancelled.
func (d ReceiptDeliverer) Run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		claimed, err := d.DeliverOne(ctx)
		if err != nil && ctx.Err() == nil {
			slog.Warn("task receipt delivery failed", "err", err)
		}
		if claimed && err == nil {
			continue
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}
