package broker

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// planningAuthz is the short-lived, read-only authorization of a planning run
// (plan_planning_runs, migration 021). It never allows a write method.
type planningAuthz struct {
	Live      bool
	ExpiresAt time.Time
	Scope     charter.Scope
	EStop     *string
}

func (b *Broker) planningAuthz(ctx context.Context, runID, botID string) (*planningAuthz, error) {
	if !grants.IsUUID(runID) || !grants.IsUUID(botID) {
		return nil, httpx.Errf(http.StatusBadRequest, "bad_request", "planningRunId 与 botId 必须为 UUID")
	}
	var a planningAuthz
	var scope []byte
	err := b.pool.QueryRow(ctx, `SELECT r.status='running' AND r.expires_at>clock_timestamp(), r.expires_at, r.target_scope,
		(SELECT CASE WHEN e.reason='' THEN '已触发急停' ELSE e.reason END FROM estops e WHERE e.active AND ((e.scope='global')
			OR (e.scope='bot' AND e.target=r.bot_id::text) OR (e.scope='team' AND e.target=bt.team AND bt.team<>'')) LIMIT 1)
		FROM plan_planning_runs r JOIN bots bt ON bt.id=r.bot_id WHERE r.id=$1 AND r.bot_id=$2`, runID, botID).
		Scan(&a.Live, &a.ExpiresAt, &scope, &a.EStop)
	if err != nil {
		return nil, httpx.Errf(http.StatusForbidden, "planning_invalid", "规划授权不存在或不属于该 Bot")
	}
	if err := json.Unmarshal(scope, &a.Scope); err != nil {
		return nil, httpx.Errf(http.StatusForbidden, "planning_invalid", "规划授权范围无法解析")
	}
	if a.EStop != nil {
		return nil, grants.EStopBlockedError(*a.EStop)
	}
	if !a.Live {
		return nil, httpx.Errf(http.StatusForbidden, "planning_expired", "规划授权已结束或过期")
	}
	return &a, nil
}

func getOnly(methods []string) bool {
	for _, m := range methods {
		if m != "GET" {
			return false
		}
	}
	return len(methods) > 0
}

func (b *Broker) issuePlanning(w http.ResponseWriter, r *http.Request, req leaseReq) error {
	if !getOnly(req.Scope.Methods) {
		return httpx.Errf(http.StatusForbidden, "planning_read_only", "规划阶段只能签发只读凭据租约")
	}
	c, err := b.connection(r.Context(), req.Connection)
	if err != nil {
		return err
	}
	authz, err := b.planningAuthz(r.Context(), req.PlanningRunID, req.BotID)
	if err != nil {
		return err
	}
	scope, err := narrowScope(req.Scope, authz.Scope)
	if err != nil {
		return err
	}
	if err := scopeUsable(c.Kind, scope); err != nil {
		return httpx.Errf(http.StatusForbidden, "scope_denied", "%v", err)
	}
	exp := time.Now().Add(10 * time.Minute)
	if authz.ExpiresAt.Before(exp) {
		exp = authz.ExpiresAt
	}
	scopeJSON, _ := json.Marshal(scope)
	var id string
	if err := b.pool.QueryRow(r.Context(), `INSERT INTO credential_leases(planning_run_id, bot_id, connection, scope, expires_at)
		VALUES ($1,$2,$3,$4,$5) RETURNING id`, req.PlanningRunID, req.BotID, req.Connection, scopeJSON, exp).Scan(&id); err != nil {
		return err
	}
	_ = audit.Record(r.Context(), b.pool, audit.Entry{Actor: "system:broker", Action: "lease.issue", Target: "planning:" + req.PlanningRunID,
		Detail: map[string]any{"lease": id, "connection": req.Connection, "scope": scope, "readOnly": true, "expiresAt": exp}})
	httpx.JSON(w, http.StatusCreated, map[string]any{"leaseId": id, "expiresAt": exp, "scope": scope})
	return nil
}

// planningLease re-validates a planning lease on every use and forces it GET-only.
func (b *Broker) planningLease(ctx context.Context, l *lease, runID string) (*lease, error) {
	authz, err := b.planningAuthz(ctx, runID, l.BotID)
	if err != nil {
		return nil, err
	}
	if l.Scope, err = narrowScope(l.Scope, authz.Scope); err != nil {
		return nil, err
	}
	l.Scope.Methods = []string{"GET"}
	return l, nil
}
