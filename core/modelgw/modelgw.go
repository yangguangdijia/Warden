// Package modelgw is the model gateway: tier routing (small/medium/large) across
// OpenAI-compatible providers, fallback, rate limits, exact caching, budget and ledger.
package modelgw

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/internal/db"
	"github.com/yangguangdijia/warden/internal/ids"
)

// Tiers in escalation order.
var Tiers = []string{"small", "medium", "large"}

// Provider is one model endpoint. Protocol selects the wire format (see Protocols);
// empty means "openai" so older stored configurations keep their meaning.
type Provider struct {
	Name     string  `json:"name"`
	BaseURL  string  `json:"baseURL"`
	APIKey   string  `json:"apiKey"`
	Model    string  `json:"model"`
	Tier     string  `json:"tier"`
	PriceIn  float64 `json:"priceIn"`  // CNY per million input tokens
	PriceOut float64 `json:"priceOut"` // CNY per million output tokens
	RPM      int     `json:"rpm"`
	// Optional fields are omitted when empty so configuration hashes of older data are unchanged.
	Protocol   string            `json:"protocol,omitempty"`
	APIVersion string            `json:"apiVersion,omitempty"` // azure: api-version (required); anthropic: anthropic-version override
	Deployment string            `json:"deployment,omitempty"` // azure deployment name (required for azure)
	Headers    map[string]string `json:"headers,omitempty"`    // extra non-credential request headers
	Roles      []ModelRole       `json:"roles,omitempty"`      // array order of providers defines each role's primary/backups
	Network    string            `json:"network,omitempty"`    // private requires explicit approval and a private literal address
}

// Message is a chat message.
type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// Request to the gateway.
type Request struct {
	BotID, TaskID, Purpose, Tier string
	Role                         ModelRole
	DataClass                    DataClass // server-derived; never populate from a customer payload
	BudgetCNY                    float64   // monthly budget for the Bot (0 = unlimited)
	Messages                     []Message
	JSON                         bool
	MaxTokens                    int
}

// Response from a provider.
type Response struct {
	Content   string `json:"content"`
	Provider  string `json:"provider"`
	Model     string `json:"model"`
	Tier      string `json:"tier"`
	TokensIn  int    `json:"tokensIn"`
	TokensOut int    `json:"tokensOut"`
	Cached    bool   `json:"cached"`
	// UsageEstimated is set when the provider reported no token usage and tokens were estimated.
	UsageEstimated bool `json:"usageEstimated,omitempty"`
}

// ErrBudget is returned when the Bot's monthly model budget is exhausted.
var ErrBudget = errors.New("模型预算已用尽")

// Gateway routes requests.
type Gateway struct {
	pool        *pgxpool.Pool
	providers   []Provider
	version     string
	configMu    sync.RWMutex
	http        *http.Client
	privateHTTP *http.Client
	mu          sync.Mutex
	cache       map[string]Response
	window      map[string][]time.Time
}

// New creates a gateway; with no providers it runs in offline (deterministic) mode.
func New(pool *pgxpool.Pool, providers []Provider) *Gateway {
	return &Gateway{pool: pool, providers: append([]Provider(nil), providers...), version: initialVersion(providers), http: newHTTPClient(120 * time.Second), privateHTTP: privateHTTPClient(120 * time.Second),
		cache: map[string]Response{}, window: map[string][]time.Time{}}
}

// ParseProviders reads the WARDEN_MODELS JSON array.
func ParseProviders(s string) ([]Provider, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var ps []Provider
	if err := json.Unmarshal([]byte(s), &ps); err != nil {
		return nil, fmt.Errorf("WARDEN_MODELS: %w", err)
	}
	for i, p := range ps {
		if p.BaseURL == "" || p.Model == "" {
			return nil, fmt.Errorf("WARDEN_MODELS[%d]: baseURL and model are required", i)
		}
		if tierIndex(p.Tier) < 0 {
			return nil, fmt.Errorf("WARDEN_MODELS[%d]: tier must be small|medium|large", i)
		}
		if err := validateProtocol(&ps[i]); err != nil {
			return nil, fmt.Errorf("WARDEN_MODELS[%d]: %w", i, err)
		}
		if ps[i].Name == "" {
			ps[i].Name = p.Model
		}
	}
	if err := validateRoles(ps); err != nil {
		return nil, err
	}
	if err := validateNetworks(ps); err != nil {
		return nil, err
	}
	return ps, nil
}

// Offline reports whether no real model is configured.
func (g *Gateway) Offline() bool {
	g.configMu.RLock()
	defer g.configMu.RUnlock()
	return len(g.providers) == 0
}

// Providers lists configured providers without keys.
func (g *Gateway) Providers() []map[string]any {
	g.configMu.RLock()
	defer g.configMu.RUnlock()
	return publicProviders(g.providers)
}

func publicProviders(providers []Provider) []map[string]any {
	out := []map[string]any{}
	for _, p := range providers {
		headers := map[string]string{}
		for k, v := range p.Headers {
			headers[k] = v
		}
		out = append(out, map[string]any{"name": p.Name, "model": p.Model, "tier": p.Tier, "baseURL": p.BaseURL, "priceIn": p.PriceIn, "priceOut": p.PriceOut, "rpm": p.RPM, "hasApiKey": p.APIKey != "",
			"protocol": p.ProtocolName(), "apiVersion": p.APIVersion, "deployment": p.Deployment, "headers": headers, "roles": append([]ModelRole(nil), p.Roles...), "network": p.Network})
	}
	if len(providers) == 0 {
		out = append(out, map[string]any{"name": "offline", "model": "warden-offline", "tier": "all", "baseURL": "", "priceIn": 0, "priceOut": 0})
	}
	return out
}

func tierIndex(t string) int {
	for i, x := range Tiers {
		if x == t {
			return i
		}
	}
	return -1
}

// candidates returns providers for the tier, then higher tiers, then lower tiers as fallback.
func candidates(providers []Provider, tier string) []Provider {
	idx := tierIndex(tier)
	if idx < 0 {
		idx = 1
	}
	var out []Provider
	order := []int{idx}
	for i := idx + 1; i < len(Tiers); i++ {
		order = append(order, i)
	}
	for i := idx - 1; i >= 0; i-- {
		order = append(order, i)
	}
	for _, i := range order {
		for _, p := range providers {
			if p.Tier == Tiers[i] {
				out = append(out, p)
			}
		}
	}
	return out
}

func (g *Gateway) allow(p Provider) bool {
	if p.RPM <= 0 {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	w := g.window[p.Name]
	for len(w) > 0 && now.Sub(w[0]) > time.Minute {
		w = w[1:]
	}
	if len(w) >= p.RPM {
		g.window[p.Name] = w
		return false
	}
	g.window[p.Name] = append(w, now)
	return true
}

// SpentThisMonth returns the Bot's model spend in CNY for the current month.
func (g *Gateway) SpentThisMonth(ctx context.Context, botID string) (float64, error) {
	var spent float64
	err := g.pool.QueryRow(ctx, `SELECT coalesce(sum(cost_cny),0)::float8 FROM usage_ledger WHERE bot_id=$1 AND kind='model' AND at >= date_trunc('month', now())`, botID).Scan(&spent)
	return spent, err
}

// Record writes a ledger row (also used for offline calls).
func (g *Gateway) Record(ctx context.Context, req Request, r Response, ok bool, latency time.Duration, cost float64) {
	_ = g.record(ctx, req, r, ok, latency, cost)
}

func (g *Gateway) record(ctx context.Context, req Request, r Response, ok bool, latency time.Duration, cost float64) error {
	if g.pool == nil {
		return errors.New("ledger database unavailable")
	}
	_, err := g.pool.Exec(ctx, `INSERT INTO usage_ledger(bot_id, task_id, kind, provider, model, tier, purpose, tokens_in, tokens_out, cached, ok, latency_ms, cost_cny)
		VALUES (NULLIF($1,'')::uuid, NULLIF($2,'')::uuid, 'model', $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
		req.BotID, req.TaskID, r.Provider, r.Model, r.Tier, req.Purpose, r.TokensIn, r.TokensOut, r.Cached, ok, int(latency.Milliseconds()), cost)
	return err
}

// Complete sends the request to the best available provider for its tier.
func (g *Gateway) Complete(ctx context.Context, req Request) (*Response, error) {
	r, err := g.complete(ctx, req)
	if err != nil {
		return nil, &CompletionError{cause: err}
	}
	return r, nil
}

func (g *Gateway) complete(ctx context.Context, req Request) (*Response, error) {
	role, err := requestRole(req)
	if err != nil {
		return nil, err
	}
	class, err := dataClass(req)
	if err != nil {
		return nil, err
	}
	snapshot, err := g.snapshot(ctx, req.TaskID)
	if err != nil {
		return nil, err
	}
	if len(snapshot.Providers) == 0 {
		return nil, errors.New("no model provider configured")
	}
	if req.MaxTokens <= 0 {
		req.MaxTokens = defaultBudgetMaxTokens
	}
	var q db.Querier
	if g.pool != nil {
		q = g.pool
	}
	state, err := budgetStatus(ctx, q, req.BotID, req.BudgetCNY)
	if err != nil {
		return nil, fmt.Errorf("check budget: %w", err)
	}
	if state == budgetExhausted {
		return nil, ErrBudget
	}
	enabled := state != budgetUnlimited
	eligible := roleProviders(snapshot.Providers, req.Tier, role)
	if class == DataInternal {
		eligible = privateProviders(eligible)
		if len(eligible) == 0 {
			return nil, ErrModelEgress
		}
	}
	providers, degraded, err := prioritizeBudget(req, role, eligible, state == budgetLow)
	if err != nil {
		return nil, err
	}
	var lastErr error
	var previous, reason string
	for i, p := range providers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if i > 0 {
			if err := g.recordFailover(ctx, req, role, previous, p.Name, reason, i); err != nil {
				return nil, err
			}
		}
		if class == DataInternal || p.Network == NetworkPrivate {
			if err := g.authorizePrivate(ctx, p, role); err != nil {
				return nil, err
			}
		}
		cacheInput, _ := json.Marshal([]any{snapshot.Version, req.BotID, req.TaskID, class, role, req.Tier, p.Name, degraded, req.JSON, req.MaxTokens, req.Messages})
		key := ids.SHA256(string(cacheInput))
		g.mu.Lock()
		cached, hit := g.cache[key]
		g.mu.Unlock()
		if hit {
			cached.Cached = true
			if err := g.record(ctx, req, cached, true, 0, 0); err != nil {
				return nil, fmt.Errorf("record cached usage: %w", err)
			}
			return &cached, nil
		}
		if !g.allow(p) {
			lastErr = &ProviderError{Status: http.StatusTooManyRequests}
			previous, reason = p.Name, failureClass(lastErr)
			continue
		}
		attemptCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
		var reservationID string
		if enabled {
			amount, err := estimateBudgetMicro(req, p)
			if err != nil {
				cancel()
				return nil, fmt.Errorf("estimate budget: %w", err)
			}
			reservationID = ids.UUID()
			err = g.ReserveBudget(attemptCtx, BudgetReservation{ID: reservationID, BotID: req.BotID, TaskID: req.TaskID, AmountMicro: amount}, req.BudgetCNY)
			if err != nil {
				cancel()
				return nil, fmt.Errorf("reserve budget: %w", err)
			}
		}
		if p.Network == NetworkPrivate {
			if err := g.authorizePrivate(attemptCtx, p, role); err != nil {
				cancel()
				if enabled {
					if releaseErr := g.releaseFailedAttempt(reservationID); releaseErr != nil {
						return nil, fmt.Errorf("%w: release budget: %v", err, releaseErr)
					}
				}
				return nil, err
			}
		}
		start := time.Now()
		// A reservation covers retries only if unsuccessful 429/5xx attempts are not billed by the provider.
		r, callErr := g.call(attemptCtx, p, req)
		cancel()
		latency := time.Since(start)
		if callErr != nil {
			if enabled {
				if err := g.releaseFailedAttempt(reservationID); err != nil {
					return nil, fmt.Errorf("模型失败（%s），释放预算失败: %w", failureClass(callErr), err)
				}
			}
			if err := g.record(context.WithoutCancel(ctx), req, Response{Provider: p.Name, Model: p.Model, Tier: p.Tier}, false, latency, 0); err != nil {
				return nil, fmt.Errorf("record failed attempt: %w", err)
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			class := failureClass(callErr)
			if !canFailover(class) {
				return nil, fmt.Errorf("模型请求失败（%s）", class)
			}
			lastErr = fmt.Errorf("模型请求失败（%s）", class)
			previous, reason = p.Name, class
			continue
		}
		if r.TokensIn == 0 && r.TokensOut == 0 {
			// The provider reported no usage: fall back to the byte-based upper bound used for reservations.
			r.TokensIn, r.TokensOut, r.UsageEstimated = estimateInputTokens(req), len(r.Content), true
		}
		micro := math.Ceil(float64(r.TokensIn)*p.PriceIn + float64(r.TokensOut)*p.PriceOut)
		if r.TokensIn < 0 || r.TokensOut < 0 || math.IsNaN(micro) || math.IsInf(micro, 0) || micro < 0 || micro > float64(math.MaxInt64/2) {
			return nil, errors.New("invalid provider usage cost; reservation retained")
		}
		if enabled {
			settleCtx, settleCancel := context.WithTimeout(context.Background(), 30*time.Second)
			err = g.SettleBudget(settleCtx, reservationID, BudgetSettlement{TaskID: req.TaskID, Purpose: req.Purpose, Response: *r, OK: true, Latency: latency, CostMicro: int64(micro)})
			settleCancel()
			if err != nil {
				return nil, fmt.Errorf("settle budget reservation %s: %w", reservationID, err)
			}
		} else if err := g.record(ctx, req, *r, true, latency, micro/1e6); err != nil {
			return nil, fmt.Errorf("record usage: %w", err)
		}
		g.mu.Lock()
		if len(g.cache) > 2000 {
			g.cache = map[string]Response{}
		}
		g.cache[key] = *r
		g.mu.Unlock()
		return r, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("没有配置适用于该角色的模型")
}

func (g *Gateway) releaseFailedAttempt(id string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return g.ReleaseBudget(ctx, id)
}

func (g *Gateway) call(ctx context.Context, p Provider, req Request) (*Response, error) {
	if p.Network == NetworkPrivate {
		return callProvider(ctx, g.privateHTTP, p, req, 1)
	}
	return callProvider(ctx, g.http, p, req, 2)
}

// StoredProvider returns the active provider with this name, including its credential.
// Callers must never expose the returned APIKey.
func (g *Gateway) StoredProvider(name string) (Provider, bool) {
	g.configMu.RLock()
	defer g.configMu.RUnlock()
	for _, p := range g.providers {
		if p.Name == name {
			return p, true
		}
	}
	return Provider{}, false
}
