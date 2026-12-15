package notify

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/core/tasks"
)

// ReceiptSink enqueues external notifications for terminal task receipts (完成 / 失败 / 需要人工) in the
// receipt deliverer's transaction, next to the in-app NotificationSink.
type ReceiptSink struct{}

func (ReceiptSink) Deliver(ctx context.Context, tx pgx.Tx, r tasks.Receipt) error {
	typ := TypeTaskFinished
	if r.Status == "needs_human" {
		typ = TypeTaskNeedsHuman
	}
	return Enqueue(ctx, tx, r.RequestedBy, typ, "task:"+r.TaskID+":"+r.Status,
		Message{Title: "任务" + tasks.StatusLabel(r.Status) + "：" + tasks.Clip(r.Title, 40), Link: tasks.WebLink(r.TaskID)})
}
