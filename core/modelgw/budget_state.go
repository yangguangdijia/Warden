package modelgw

import (
	"context"
	"errors"
	"math"

	"github.com/yangguangdijia/warden/internal/db"
)

type budgetState int

const (
	budgetUnlimited budgetState = iota
	budgetNormal
	budgetLow
	budgetExhausted
)

// BudgetAvailable checks whether there is remaining capacity before admitting or
// resuming work. It is not a reservation; paid attempts still use ReserveBudget.
func BudgetAvailable(ctx context.Context, q db.Querier, botID string, fallback float64) error {
	state, err := budgetStatus(ctx, q, botID, fallback)
	if err == nil && state == budgetExhausted {
		return ErrBudget
	}
	return err
}

func budgetStatus(ctx context.Context, q db.Querier, botID string, fallback float64) (budgetState, error) {
	if botID == "" {
		return budgetUnlimited, nil
	}
	if q == nil || math.IsNaN(fallback) || math.IsInf(fallback, 0) || fallback < 0 {
		return budgetUnlimited, errors.New("invalid model budget lookup")
	}
	var configured, exhausted, low bool
	// An explicit monthly limit (including zero) outranks the Charter fallback.
	// Ignore stale holds in the advisory read; ReserveBudget reclaims under lock.
	err := q.QueryRow(ctx, `WITH m AS (SELECT date_trunc('month',now()) AS start), b AS (
		SELECT coalesce(mb.limit_cny,$2::numeric) AS lim,
		       coalesce(mb.spent_cny, (SELECT coalesce(sum(cost_cny),0) FROM usage_ledger u WHERE u.bot_id=$1::uuid AND u.kind='model' AND u.at>=m.start AND u.at<m.start+interval '1 month')) AS spent,
		       coalesce((SELECT sum(reserved_cny) FROM model_budget_reservations r WHERE r.bot_id=$1::uuid AND r.month=m.start::date AND r.status='reserved' AND r.expires_at>now()),0) AS held,
		       mb.bot_id IS NOT NULL OR $2::numeric>0 AS configured
		FROM m LEFT JOIN model_budgets mb ON mb.bot_id=$1::uuid AND mb.month=m.start::date)
		SELECT configured, spent+held>=lim, (lim-spent-held)*5<lim FROM b`, botID, fallback).Scan(&configured, &exhausted, &low)
	if err != nil {
		return budgetUnlimited, err
	}
	if !configured {
		return budgetUnlimited, nil
	}
	if exhausted {
		return budgetExhausted, nil
	}
	if low {
		return budgetLow, nil
	}
	return budgetNormal, nil
}
