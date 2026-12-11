package modelgw

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
)

type BudgetReservation struct {
	ID          string
	BotID       string
	TaskID      string
	AmountMicro int64
}
type BudgetSettlement struct {
	TaskID    string
	Purpose   string
	Response  Response
	OK        bool
	Latency   time.Duration
	CostMicro int64
}

var ErrReservationState = errors.New("budget reservation is not active")

// ReserveBudget reserves millionths of CNY. A stored monthly limit takes precedence;
// zero is a zero limit. The caller must bound each provider attempt to 120 seconds.
func (g *Gateway) ReserveBudget(ctx context.Context, r BudgetReservation, fallbackCNY float64) error {
	if g.pool == nil {
		return errors.New("budget database unavailable")
	}
	if r.ID == "" || r.BotID == "" || r.AmountMicro < 0 || math.IsNaN(fallbackCNY) || math.IsInf(fallbackCNY, 0) || fallbackCNY < 0 || fallbackCNY > 99999999 {
		return errors.New("invalid budget reservation")
	}
	tx, err := g.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var bot string
	if err = tx.QueryRow(ctx, `SELECT id::text FROM bots WHERE id=$1::uuid FOR UPDATE`, r.BotID).Scan(&bot); err != nil {
		return err
	}
	var same bool
	var status string
	err = tx.QueryRow(ctx, `SELECT bot_id=$2::uuid AND reserved_cny=$3::numeric/1000000 AND task_id IS NOT DISTINCT FROM NULLIF($4,'')::uuid, status FROM model_budget_reservations WHERE id=$1::uuid FOR UPDATE`, r.ID, r.BotID, r.AmountMicro, r.TaskID).Scan(&same, &status)
	if err == nil {
		if !same || status != "reserved" {
			return ErrReservationState
		}
		return tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	// The bot lock serializes creation, expiry, settlement, and release across months.
	_, err = tx.Exec(ctx, `INSERT INTO model_budgets(bot_id,month,limit_cny,spent_cny) SELECT $1::uuid,date_trunc('month',now())::date,$2::numeric,COALESCE(sum(cost_cny),0) FROM usage_ledger WHERE bot_id=$1::uuid AND kind='model' AND at >= date_trunc('month',now()) AND at < date_trunc('month',now()) + interval '1 month' ON CONFLICT(bot_id,month) DO NOTHING`, r.BotID, fallbackCNY)
	if err != nil {
		return err
	}
	var month time.Time
	if err = tx.QueryRow(ctx, `SELECT month FROM model_budgets WHERE bot_id=$1::uuid AND month=date_trunc('month',now())::date FOR UPDATE`, r.BotID).Scan(&month); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `WITH expired AS (UPDATE model_budget_reservations SET status='released',reason='expired',settled_at=now() WHERE bot_id=$1::uuid AND month=$2 AND status='reserved' AND expires_at<=now() RETURNING reserved_cny) UPDATE model_budgets SET reserved_cny=reserved_cny-COALESCE((SELECT sum(reserved_cny) FROM expired),0),updated_at=now() WHERE bot_id=$1::uuid AND month=$2`, r.BotID, month)
	if err != nil {
		return err
	}
	var allowed bool
	if err = tx.QueryRow(ctx, `SELECT spent_cny+reserved_cny+$3::numeric/1000000<=limit_cny FROM model_budgets WHERE bot_id=$1::uuid AND month=$2`, r.BotID, month, r.AmountMicro).Scan(&allowed); err != nil {
		return err
	}
	if !allowed {
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		return ErrBudget
	}
	if _, err = tx.Exec(ctx, `INSERT INTO model_budget_reservations(id,bot_id,task_id,month,reserved_cny) VALUES($1::uuid,$2::uuid,NULLIF($3,'')::uuid,$4,$5::numeric/1000000)`, r.ID, r.BotID, r.TaskID, month, r.AmountMicro); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE model_budgets SET reserved_cny=reserved_cny+$3::numeric/1000000,updated_at=now() WHERE bot_id=$1::uuid AND month=$2`, r.BotID, month, r.AmountMicro); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// budgetEnabled checks for a managed limit when the request supplies no fallback.
func (g *Gateway) budgetEnabled(ctx context.Context, req Request) (bool, error) {
	if req.BotID == "" {
		return false, nil
	}
	if req.BudgetCNY > 0 {
		return true, nil
	}
	if g.pool == nil {
		return false, errors.New("budget database unavailable")
	}
	var exists bool
	err := g.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM model_budgets WHERE bot_id=$1::uuid AND month=date_trunc('month',now())::date)`, req.BotID).Scan(&exists)
	return exists, err
}

// lockReservation always acquires the bot lock before the budget and reservation locks.
func lockReservation(ctx context.Context, tx pgx.Tx, id string) (string, time.Time, string, int64, *int64, error) {
	var bot, status string
	var month time.Time
	var amount int64
	var actual *int64
	if err := tx.QueryRow(ctx, `SELECT bot_id::text FROM model_budget_reservations WHERE id=$1::uuid`, id).Scan(&bot); err != nil {
		return "", month, "", 0, nil, err
	}
	var ignored string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM bots WHERE id=$1::uuid FOR UPDATE`, bot).Scan(&ignored); err != nil {
		return "", month, "", 0, nil, err
	}
	if err := tx.QueryRow(ctx, `SELECT month FROM model_budget_reservations WHERE id=$1::uuid`, id).Scan(&month); err != nil {
		return "", month, "", 0, nil, err
	}
	if err := tx.QueryRow(ctx, `SELECT bot_id::text FROM model_budgets WHERE bot_id=$1::uuid AND month=$2 FOR UPDATE`, bot, month).Scan(&ignored); err != nil {
		return "", month, "", 0, nil, err
	}
	err := tx.QueryRow(ctx, `SELECT status,(reserved_cny*1000000)::bigint,(actual_cny*1000000)::bigint FROM model_budget_reservations WHERE id=$1::uuid FOR UPDATE`, id).Scan(&status, &amount, &actual)
	return bot, month, status, amount, actual, err
}

// SettleBudget atomically records usage and moves the reservation into spend.
func (g *Gateway) SettleBudget(ctx context.Context, id string, s BudgetSettlement) error {
	if g.pool == nil {
		return errors.New("budget database unavailable")
	}
	if id == "" || s.CostMicro < 0 || s.Response.TokensIn < 0 || s.Response.TokensOut < 0 || s.Latency < 0 || s.Latency.Milliseconds() > math.MaxInt32 {
		return errors.New("invalid budget settlement")
	}
	tx, err := g.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	bot, month, status, amount, actual, err := lockReservation(ctx, tx, id)
	if err != nil {
		return err
	}
	if status == "settled" {
		if actual == nil || *actual != s.CostMicro {
			return ErrReservationState
		}
		return tx.Commit(ctx)
	}
	if status != "reserved" {
		return ErrReservationState
	}
	// Attribute the ledger entry to the reservation month, including calls crossing midnight.
	_, err = tx.Exec(ctx, `INSERT INTO usage_ledger(at,bot_id,task_id,kind,provider,model,tier,purpose,tokens_in,tokens_out,cached,ok,latency_ms,cost_cny) SELECT created_at,bot_id,NULLIF($2,'')::uuid,'model',$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::numeric/1000000 FROM model_budget_reservations WHERE id=$1::uuid`, id, s.TaskID, s.Response.Provider, s.Response.Model, s.Response.Tier, s.Purpose, s.Response.TokensIn, s.Response.TokensOut, s.Response.Cached, s.OK, s.Latency.Milliseconds(), s.CostMicro)
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE model_budgets SET reserved_cny=reserved_cny-$3::numeric/1000000,spent_cny=spent_cny+$4::numeric/1000000,updated_at=now() WHERE bot_id=$1::uuid AND month=$2`, bot, month, amount, s.CostMicro); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE model_budget_reservations SET status='settled',actual_cny=$2::numeric/1000000,settled_at=now() WHERE id=$1::uuid`, id, s.CostMicro); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ReleaseBudget returns an unsuccessful attempt's reservation exactly once.
func (g *Gateway) ReleaseBudget(ctx context.Context, id string) error {
	if g.pool == nil {
		return errors.New("budget database unavailable")
	}
	if id == "" {
		return errors.New("empty reservation ID")
	}
	tx, err := g.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	bot, month, status, amount, _, err := lockReservation(ctx, tx, id)
	if err != nil {
		return err
	}
	if status == "settled" {
		return fmt.Errorf("%w: already settled", ErrReservationState)
	}
	if status == "reserved" {
		if _, err = tx.Exec(ctx, `UPDATE model_budgets SET reserved_cny=reserved_cny-$3::numeric/1000000,updated_at=now() WHERE bot_id=$1::uuid AND month=$2`, bot, month, amount); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE model_budget_reservations SET status='released',reason='released',settled_at=now() WHERE id=$1::uuid`, id); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
