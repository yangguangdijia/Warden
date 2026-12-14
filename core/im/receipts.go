package im

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/yangguangdijia/warden/core/tasks"
)

// ReceiptSink queues a terminal-receipt card for every approved Feishu destination
// of the task requester. It only writes im_outbox rows inside the deliverer's
// transaction; Intake.DispatchReceiptOne performs the network send.
type ReceiptSink struct {
	Tenant, Origin string
	Enabled        bool
}

// receiptCard contains only the status, the task title and an exact Web link.
func receiptCard(origin string, r tasks.Receipt) (json.RawMessage, error) {
	link := fmt.Sprintf("%s/%s", origin, "#/admin/tasks/"+url.PathEscape(r.TaskID))
	return json.Marshal(map[string]interface{}{"config": map[string]interface{}{"wide_screen_mode": true}, "elements": []interface{}{
		map[string]interface{}{"tag": "div", "text": map[string]string{"tag": "plain_text", "content": fmt.Sprintf("任务%s\n标题：%s", tasks.StatusLabel(r.Status), tasks.Clip(r.Title, 80))}},
		map[string]interface{}{"tag": "action", "actions": []interface{}{map[string]interface{}{"tag": "button", "text": map[string]string{"tag": "plain_text", "content": "在 Web 中查看"}, "type": "default", "url": link}}},
	}})
}

func (s ReceiptSink) Deliver(ctx context.Context, tx pgx.Tx, r tasks.Receipt) error {
	if !s.Enabled {
		return nil
	}
	if !nonempty(s.Tenant, r.TaskID, r.RequestedBy) {
		return ErrInvalid
	}
	origin, err := (Service{Origin: s.Origin}).origin()
	if err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT d.chat_id, d.generation::text, b.generation::text FROM im_destinations d
 JOIN im_bindings b ON b.tenant_id=d.tenant_id AND b.open_id=d.open_id AND b.user_id=d.user_id AND b.revoked_at IS NULL
 JOIN users u ON u.id=d.user_id AND NOT u.disabled
 WHERE d.tenant_id=$1 AND d.enabled AND d.user_id=$2::uuid ORDER BY d.chat_id, d.open_id FOR SHARE OF d, b, u`, s.Tenant, r.RequestedBy)
	if err != nil {
		return err
	}
	type dest struct{ chat, generation, binding string }
	var dests []dest
	for rows.Next() {
		var d dest
		if err := rows.Scan(&d.chat, &d.generation, &d.binding); err != nil {
			rows.Close()
			return err
		}
		dests = append(dests, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(dests) == 0 {
		return nil
	}
	card, err := receiptCard(origin, r)
	if err != nil {
		return err
	}
	for _, d := range dests {
		var id string
		err := tx.QueryRow(ctx, `INSERT INTO im_outbox(tenant_id,dedup_key,chat_id,payload) VALUES ($1,$2,$3,$4::jsonb) ON CONFLICT (tenant_id,dedup_key) DO NOTHING RETURNING id::text`,
			s.Tenant, "receipt:"+d.generation+":"+r.TaskID, d.chat, string(card)).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO im_task_receipts(destination_generation,binding_generation,task_id,outbox_id) VALUES ($1,$2,$3,$4)`, d.generation, d.binding, r.TaskID, id); err != nil {
			return err
		}
	}
	return nil
}

const receiptAuthorizationSQL = `SELECT true FROM im_task_receipts n
 JOIN im_destinations d ON d.generation=n.destination_generation AND d.enabled
 JOIN im_outbox o ON o.id=n.outbox_id AND o.tenant_id=d.tenant_id AND o.chat_id=d.chat_id AND o.state='uncertain'
 JOIN im_bindings b ON b.tenant_id=d.tenant_id AND b.open_id=d.open_id AND b.user_id=d.user_id AND b.generation=n.binding_generation AND b.revoked_at IS NULL
 JOIN users u ON u.id=d.user_id AND NOT u.disabled
 JOIN tasks t ON t.id=n.task_id AND t.requested_by=d.user_id
 WHERE n.outbox_id=$1 AND d.tenant_id=$2`

// DispatchReceiptOne sends one queued receipt card. Like DispatchOne it commits the
// uncertain state before calling the provider and never resends automatically: a
// provider error or crash leaves the row uncertain for operator reconciliation.
// A message whose authorization lapsed before the send is marked withdrawn.
func (i Intake) DispatchReceiptOne(ctx context.Context) (bool, error) {
	if !i.Enabled {
		return false, nil
	}
	if i.Store.Pool == nil || i.Adapter == nil || !nonempty(i.Tenant) || i.SendTimeout <= 0 || i.SendTimeout > 10*time.Second {
		return false, ErrInvalid
	}
	var m OutboxMessage
	err := i.Store.Pool.QueryRow(ctx, `UPDATE im_outbox SET state='uncertain' WHERE id=(SELECT o.id FROM im_outbox o JOIN im_task_receipts n ON n.outbox_id=o.id WHERE o.state='pending' AND o.tenant_id=$1 ORDER BY o.created_at,o.id FOR UPDATE OF o SKIP LOCKED LIMIT 1) RETURNING id::text,tenant_id,dedup_key,chat_id,payload`, i.Tenant).Scan(&m.ID, &m.Tenant, &m.Key, &m.ChatID, &m.Payload)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	tx, err := i.Store.Pool.Begin(ctx)
	if err != nil {
		return true, err
	}
	defer tx.Rollback(ctx)
	var ok bool
	err = tx.QueryRow(ctx, receiptAuthorizationSQL+` FOR SHARE OF d,b,u,o`, m.ID, i.Tenant).Scan(&ok)
	if err == nil {
		// Fresh snapshot with the authorization locks held is the send authorization point.
		err = tx.QueryRow(ctx, receiptAuthorizationSQL, m.ID, i.Tenant).Scan(&ok)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		if _, err := tx.Exec(ctx, `UPDATE im_outbox SET state='withdrawn' WHERE id=$1 AND state='uncertain'`, m.ID); err != nil {
			return true, err
		}
		return true, tx.Commit(ctx)
	}
	if err != nil {
		return true, err
	}
	sendCtx, cancel := context.WithTimeout(ctx, i.SendTimeout)
	defer cancel()
	id, err := i.Adapter.SendCard(sendCtx, m.ChatID, m.Payload, m.ID)
	if err != nil {
		return true, err
	}
	if !nonempty(id) {
		return true, ErrUnavailable
	}
	if _, err = tx.Exec(ctx, `UPDATE im_outbox SET state='sent',message_id=$2 WHERE id=$1 AND state='uncertain'`, m.ID, id); err != nil {
		return true, err
	}
	return true, tx.Commit(ctx)
}
