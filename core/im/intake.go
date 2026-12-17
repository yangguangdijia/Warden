package im

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/jackc/pgx/v5"
)

// Intake is disabled unless Enabled is explicitly set by trusted runtime configuration.
type Intake struct {
	Store       Store
	Adapter     IMAdapter
	Origin      string
	Tenant      string
	SendTimeout time.Duration
	Enabled     bool
}

// ApproveDestination is an administrative operation, never a callback operation.
// Reapproval rotates the generation so prior queued messages cannot be revived.
func (s Store) ApproveDestination(ctx context.Context, tenant, chat, openID, user string) error {
	if s.Pool == nil || !nonempty(tenant, chat, openID, user) {
		return ErrInvalid
	}
	tag, err := s.Pool.Exec(ctx, `INSERT INTO im_destinations(tenant_id,chat_id,open_id,user_id,enabled)
 SELECT b.tenant_id,$2,b.open_id,b.user_id,true FROM im_bindings b JOIN users u ON u.id=b.user_id AND NOT u.disabled
 WHERE b.tenant_id=$1 AND b.open_id=$3 AND b.user_id=$4 AND b.revoked_at IS NULL
 ON CONFLICT (tenant_id,chat_id,open_id) DO UPDATE SET user_id=excluded.user_id,enabled=true,generation=gen_random_uuid()`, tenant, chat, openID, user)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrUnavailable
	}
	return nil
}

// RevokeDestination waits for an already-started send to finish; after it returns
// no further send using this approval can start.
func (s Store) RevokeDestination(ctx context.Context, tenant, chat, openID string) error {
	if s.Pool == nil || !nonempty(tenant, chat, openID) {
		return ErrInvalid
	}
	_, err := s.Pool.Exec(ctx, `UPDATE im_destinations SET enabled=false WHERE tenant_id=$1 AND chat_id=$2 AND open_id=$3`, tenant, chat, openID)
	return err
}

// PollOne atomically creates one notification for an approved destination and
// current undecided review. Repeated polling and crashes cannot duplicate it.
func (i Intake) PollOne(ctx context.Context) (bool, error) {
	if !i.Enabled {
		return false, nil
	}
	if i.Store.Pool == nil || !nonempty(i.Tenant) {
		return false, ErrInvalid
	}
	origin, err := (Service{Origin: i.Origin}).origin()
	if err != nil {
		return false, err
	}
	tx, err := i.Store.Pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	var tenant, chat, openID, user, generation, bindingGeneration, plan, bot, status, notification string
	var revision, version int
	err = tx.QueryRow(ctx, `SELECT d.tenant_id,d.chat_id,d.open_id,d.user_id::text,d.generation::text,b.generation::text,p.plan_id::text,r.revision,bot.name,r.bot_version,r.intake_status,note.id::text
 FROM im_destinations d JOIN im_bindings b ON b.tenant_id=d.tenant_id AND b.open_id=d.open_id AND b.user_id=d.user_id AND b.revoked_at IS NULL
 JOIN users u ON u.id=d.user_id AND NOT u.disabled
 JOIN plan_revisions r ON (r.reviewer_id=d.user_id OR EXISTS (SELECT 1 FROM plan_review_assignments ra WHERE ra.plan_id=r.plan_id AND ra.revision=r.revision AND ra.reviewer_id=d.user_id AND ra.revoked_at IS NULL)) AND r.intake_status='pending_review' AND r.expires_at>clock_timestamp() AND (NOT r.planning_required OR (SELECT pr.status FROM plan_planning_runs pr WHERE pr.plan_id=r.plan_id AND pr.revision=r.revision ORDER BY pr.attempt DESC LIMIT 1)='ready')
 JOIN plan_requests p ON p.plan_id=r.plan_id AND p.current_revision=r.revision
 JOIN bots bot ON bot.id=r.bot_id AND bot.team=p.team AND bot.team<>'' AND (EXISTS (SELECT 1 FROM user_teams ut WHERE ut.user_id=u.id AND ut.team=bot.team) OR 'admin'=ANY(u.roles)) AND bot.status='running' AND (bot.expires_at IS NULL OR bot.expires_at>clock_timestamp())
 JOIN users requester ON requester.id=p.requested_by AND NOT requester.disabled AND EXISTS (SELECT 1 FROM user_teams ut WHERE ut.user_id=requester.id AND ut.team=bot.team)
 JOIN notifications note ON note.user_id=u.id AND note.kind='plan' AND note.link='/api/v3/plans/'||p.plan_id::text||'?revision='||r.revision::text
 WHERE d.tenant_id=$1 AND d.enabled AND NOT EXISTS (SELECT 1 FROM plan_decisions x WHERE x.plan_id=r.plan_id AND x.revision=r.revision)
 AND NOT EXISTS (SELECT 1 FROM im_notification_intake n WHERE n.destination_generation=d.generation AND n.plan_id=r.plan_id AND n.revision=r.revision)
 ORDER BY note.created_at,note.id,d.chat_id,d.open_id
 LIMIT 1 FOR UPDATE OF d SKIP LOCKED FOR SHARE OF b,u,p,r,bot,requester,note`, i.Tenant).Scan(&tenant, &chat, &openID, &user, &generation, &bindingGeneration, &plan, &revision, &bot, &version, &status, &notification)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// The bot name is server-owned metadata; no draft fields enter the group card.
	card, err := json.Marshal(map[string]interface{}{"config": map[string]interface{}{"wide_screen_mode": true}, "elements": []interface{}{map[string]interface{}{"tag": "div", "text": map[string]string{"tag": "plain_text", "content": fmt.Sprintf("Plan review requested\nBot: %s (version %d)\nGroup: %s\nRevision: %d\nStatus: %s", bot, version, chat, revision, status)}}, map[string]interface{}{"tag": "action", "actions": []interface{}{map[string]interface{}{"tag": "button", "text": map[string]string{"tag": "plain_text", "content": "Open in Web"}, "type": "default", "url": fmt.Sprintf("%s/#/plans/%s?revision=%d", origin, url.PathEscape(plan), revision)}}}}})
	if err != nil {
		return false, err
	}
	var id string
	err = tx.QueryRow(ctx, `INSERT INTO im_outbox(tenant_id,dedup_key,chat_id,payload) VALUES($1,$2,$3,$4::jsonb) RETURNING id::text`, tenant, fmt.Sprintf("intake:%s:%s:%d", generation, plan, revision), chat, string(card)).Scan(&id)
	if err != nil {
		return false, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO im_notification_intake(destination_generation,binding_generation,plan_id,revision,outbox_id,notification_id) VALUES($1,$2,$3,$4,$5,$6)`, generation, bindingGeneration, plan, revision, id, notification)
	if err != nil {
		return false, err
	}
	if err = tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

// DispatchOne commits the uncertain state before calling the provider. It locks
// approval and authorization rows during the send, serializing revocation with it.
func (i Intake) DispatchOne(ctx context.Context) (bool, error) {
	if !i.Enabled {
		return false, nil
	}
	if i.Store.Pool == nil || i.Adapter == nil || !nonempty(i.Tenant) || i.SendTimeout <= 0 || i.SendTimeout > 10*time.Second {
		return false, ErrInvalid
	}
	var m OutboxMessage
	err := i.Store.Pool.QueryRow(ctx, `UPDATE im_outbox SET state='uncertain' WHERE id=(SELECT o.id FROM im_outbox o JOIN im_notification_intake n ON n.outbox_id=o.id WHERE o.state='pending' AND o.tenant_id=$1 ORDER BY o.created_at,o.id FOR UPDATE OF o SKIP LOCKED LIMIT 1) RETURNING id::text,tenant_id,dedup_key,chat_id,payload`, i.Tenant).Scan(&m.ID, &m.Tenant, &m.Key, &m.ChatID, &m.Payload)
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
	var approved bool
	// Plan mutations lock the request before recording a decision or revision.
	err = tx.QueryRow(ctx, `SELECT true FROM im_notification_intake n JOIN plan_requests p ON p.plan_id=n.plan_id WHERE n.outbox_id=$1 FOR SHARE OF p`, m.ID).Scan(&approved)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return true, err
	}
	authorizationSQL := `SELECT true FROM im_notification_intake n JOIN im_destinations d ON d.generation=n.destination_generation AND d.enabled JOIN im_outbox o ON o.id=n.outbox_id AND o.tenant_id=d.tenant_id AND o.chat_id=d.chat_id AND o.state='uncertain'
 JOIN im_bindings b ON b.tenant_id=d.tenant_id AND b.open_id=d.open_id AND b.user_id=d.user_id AND b.generation=n.binding_generation AND b.revoked_at IS NULL
 JOIN users u ON u.id=d.user_id AND NOT u.disabled JOIN plan_requests p ON p.plan_id=n.plan_id AND p.current_revision=n.revision
 JOIN plan_revisions r ON r.plan_id=n.plan_id AND r.revision=n.revision AND (r.reviewer_id=d.user_id OR EXISTS (SELECT 1 FROM plan_review_assignments ra WHERE ra.plan_id=r.plan_id AND ra.revision=r.revision AND ra.reviewer_id=d.user_id AND ra.revoked_at IS NULL)) AND r.intake_status='pending_review' AND r.expires_at>clock_timestamp() AND (NOT r.planning_required OR (SELECT pr.status FROM plan_planning_runs pr WHERE pr.plan_id=r.plan_id AND pr.revision=r.revision ORDER BY pr.attempt DESC LIMIT 1)='ready')
 JOIN bots bot ON bot.id=p.bot_id AND bot.team=p.team AND bot.team<>'' AND (EXISTS (SELECT 1 FROM user_teams ut WHERE ut.user_id=u.id AND ut.team=bot.team) OR 'admin'=ANY(u.roles)) AND bot.status='running' AND (bot.expires_at IS NULL OR bot.expires_at>clock_timestamp())
 JOIN users requester ON requester.id=p.requested_by AND NOT requester.disabled AND EXISTS (SELECT 1 FROM user_teams ut WHERE ut.user_id=requester.id AND ut.team=bot.team)
 JOIN notifications note ON note.id=n.notification_id AND note.user_id=u.id AND note.kind='plan' AND note.link='/api/v3/plans/'||p.plan_id::text||'?revision='||r.revision::text
 WHERE n.outbox_id=$1 AND d.tenant_id=$2 AND NOT EXISTS(SELECT 1 FROM plan_decisions x WHERE x.plan_id=n.plan_id AND x.revision=n.revision)`
	err = tx.QueryRow(ctx, authorizationSQL+` FOR SHARE OF d,b,u,p,r,bot,requester,note,o`, m.ID, i.Tenant).Scan(&approved)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return true, err
	}
	// This fresh snapshot, taken with all authorization locks held, is the send authorization point.
	err = tx.QueryRow(ctx, authorizationSQL, m.ID, i.Tenant).Scan(&approved)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil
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
	_, err = tx.Exec(ctx, `UPDATE im_outbox SET state='sent',message_id=$2 WHERE id=$1 AND state='uncertain'`, m.ID, id)
	if err != nil {
		return true, err
	}
	return true, tx.Commit(ctx)
}
