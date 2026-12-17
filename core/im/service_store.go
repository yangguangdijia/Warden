package im

import (
	"context"
	"crypto/sha256"
	"errors"

	"github.com/jackc/pgx/v5"
)

// LookupNonce retrieves server-owned plan and reviewer data; ConsumeNonce
// independently revalidates all authorization and lifecycle conditions.
func (s Store) LookupNonce(ctx context.Context, secret string, c Callback) (Action, error) {
	if len(secret) < 32 || !nonempty(c.Tenant, c.OpenID, c.ChatID, c.MessageID) {
		return Action{}, ErrInvalid
	}
	h := sha256.Sum256([]byte(secret))
	var a Action
	err := s.Pool.QueryRow(ctx, `SELECT tenant_id,open_id,chat_id,message_id,user_id::text,plan_id::text,revision,action FROM im_nonces WHERE nonce_hash=$1 AND tenant_id=$2 AND open_id=$3 AND chat_id=$4 AND message_id=$5 AND consumed_at IS NULL AND expires_at>clock_timestamp()`, h[:], c.Tenant, c.OpenID, c.ChatID, c.MessageID).Scan(&a.Tenant, &a.OpenID, &a.ChatID, &a.MessageID, &a.UserID, &a.PlanID, &a.Revision, &a.Action)
	if errors.Is(err, pgx.ErrNoRows) {
		return Action{}, ErrUnavailable
	}
	if err != nil {
		return Action{}, err
	}
	return a, nil
}
