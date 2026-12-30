package modelgw

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/internal/db"
)

type ModelRole string

const (
	RolePlanner    ModelRole = "planner"
	RoleExecutor   ModelRole = "executor"
	RoleSummarizer ModelRole = "summarizer"
	RoleVerifier   ModelRole = "verifier"
	RoleEmbedding  ModelRole = "embedding"
	RoleRerank     ModelRole = "rerank"
	maxFailovers             = 2
)

func validRole(role ModelRole) bool {
	switch role {
	case RolePlanner, RoleExecutor, RoleSummarizer, RoleVerifier, RoleEmbedding, RoleRerank:
		return true
	}
	return false
}

func validateRoles(ps []Provider) error {
	for i, p := range ps {
		seen := map[ModelRole]bool{}
		for _, role := range p.Roles {
			if !validRole(role) || seen[role] {
				return fmt.Errorf("provider %d: invalid or duplicate model role", i)
			}
			seen[role] = true
		}
	}
	return nil
}

func requestRole(req Request) (ModelRole, error) {
	role := req.Role
	if role == "" {
		switch req.Purpose {
		case "plan", "planning":
			role = RolePlanner
		case "final":
			role = RoleSummarizer
		default:
			role = RoleExecutor
		}
	}
	switch role {
	case RolePlanner, RoleExecutor, RoleSummarizer, RoleVerifier:
		return role, nil
	default:
		return "", errors.New("requested role is not supported by the chat gateway")
	}
}

func roleProviders(ps []Provider, tier string, role ModelRole) []Provider {
	var explicit, defaults []Provider
	for _, p := range ps {
		if slices.Contains(p.Roles, role) {
			explicit = append(explicit, p)
		} else if len(p.Roles) == 0 {
			defaults = append(defaults, p)
		}
	}
	if len(explicit) > 0 {
		return explicit
	}
	return candidates(defaults, tier)
}

type costedProvider struct {
	provider Provider
	micro    int64
}

func prioritizeBudget(req Request, role ModelRole, ps []Provider, low bool) ([]Provider, bool, error) {
	if !low || (role != RoleExecutor && role != RoleSummarizer) || len(ps) < 2 {
		return ps, false, nil
	}
	costs := make([]costedProvider, 0, len(ps))
	for _, p := range ps {
		cost, err := estimateBudgetMicro(req, p)
		if err != nil {
			return nil, false, err
		}
		costs = append(costs, costedProvider{p, cost})
	}
	main := costs[0].micro
	// Keep stable order on ties. After degrading, a backup must not undo the
	// cost reduction by taking the request back to the normal-price chain.
	slices.SortStableFunc(costs, func(a, b costedProvider) int {
		if a.micro < b.micro {
			return -1
		}
		if a.micro > b.micro {
			return 1
		}
		return 0
	})
	if costs[0].micro >= main {
		return ps, false, nil
	}
	out := make([]Provider, 0, len(ps))
	for _, c := range costs {
		if c.micro >= main {
			break
		}
		out = append(out, c.provider)
	}
	return out, true, nil
}

// Classify known failure outcomes only. Unknown transport or response failures
// may have occurred after upstream processing and do not authorize a backup.
func failureClass(err error) string {
	var status *ProviderError
	switch {
	case errors.Is(err, ErrBudget):
		return "budget"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.As(err, &status):
		if status.Status == http.StatusTooManyRequests {
			return "rate_limited"
		}
		if status.Status >= 500 && status.Status <= 599 {
			return "upstream_5xx"
		}
		if status.Status >= 400 && status.Status <= 499 {
			return "client_4xx"
		}
	}
	return "unknown"
}

func canFailover(class string) bool {
	return class == "timeout" || class == "rate_limited" || class == "upstream_5xx"
}

// CompletionError marks a gateway failure that caller-side prompt repair must
// not reinterpret as permission to send the request through a different route.
type CompletionError struct{ cause error }

func (e *CompletionError) Error() string { return e.cause.Error() }
func (e *CompletionError) Unwrap() error { return e.cause }

func (g *Gateway) recordFailover(ctx context.Context, req Request, role ModelRole, from, to, reason string, switches int) error {
	if req.TaskID == "" {
		if switches > maxFailovers {
			return errors.New("模型备用路由次数已用尽")
		}
		return nil
	}
	if g.pool == nil {
		return errors.New("model failover database unavailable")
	}
	return db.Tx(ctx, g.pool, func(tx pgx.Tx) error {
		var id string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM tasks WHERE id=$1 AND bot_id=$2 FOR UPDATE`, req.TaskID, req.BotID).Scan(&id); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM task_events WHERE task_id=$1 AND kind='model.failover'`, id).Scan(&n); err != nil {
			return err
		}
		if n >= maxFailovers {
			return errors.New("模型备用路由次数已用尽")
		}
		_, err := tx.Exec(ctx, `INSERT INTO task_events(task_id,kind,data) VALUES($1,'model.failover',$2)`, id, map[string]string{"role": string(role), "from": from, "to": to, "reason": reason})
		return err
	})
}
