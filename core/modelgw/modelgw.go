// Package modelgw is the model gateway: tier routing (small/medium/large) across
// OpenAI-compatible providers, fallback, rate limits, exact caching, budget and ledger.
package modelgw

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/internal/ids"
)

// Tiers in escalation order.
var Tiers = []string{"small", "medium", "large"}

// Provider is one OpenAI-compatible endpoint/model.
type Provider struct {
	Name     string  `json:"name"`
	BaseURL  string  `json:"baseURL"`
	APIKey   string  `json:"apiKey"`
	Model    string  `json:"model"`
	Tier     string  `json:"tier"`
	PriceIn  float64 `json:"priceIn"`  // CNY per million input tokens
	PriceOut float64 `json:"priceOut"` // CNY per million output tokens
	RPM      int     `json:"rpm"`
}

// Message is a chat message.
type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// Request to the gateway.
type Request struct {
	BotID, TaskID, Purpose, Tier string
	BudgetCNY                    float64 // monthly budget for the Bot (0 = unlimited)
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
}

// ErrBudget is returned when the Bot's monthly model budget is exhausted.
var ErrBudget = errors.New("模型预算已用尽")

// Gateway routes requests.
type Gateway struct {
	pool      *pgxpool.Pool
	providers []Provider
	version   string
	configMu  sync.RWMutex
	http      *http.Client
	mu        sync.Mutex
	cache     map[string]Response
	window    map[string][]time.Time
}

// New creates a gateway; with no providers it runs in offline (deterministic) mode.
func New(pool *pgxpool.Pool, providers []Provider) *Gateway {
	return &Gateway{pool: pool, providers: append([]Provider(nil), providers...), version: initialVersion(providers), http: &http.Client{Timeout: 120 * time.Second},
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
		if ps[i].Name == "" {
			ps[i].Name = p.Model
		}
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
		out = append(out, map[string]any{"name": p.Name, "model": p.Model, "tier": p.Tier, "baseURL": p.BaseURL, "priceIn": p.PriceIn, "priceOut": p.PriceOut, "rpm": p.RPM, "hasApiKey": p.APIKey != ""})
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
	cacheInput, _ := json.Marshal([]any{snapshot.Version, req.Tier, req.JSON, req.MaxTokens, req.Messages})
	key := ids.SHA256(string(cacheInput))
	g.mu.Lock()
	if r, ok := g.cache[key]; ok {
		g.mu.Unlock()
		r.Cached = true
		if err := g.record(ctx, req, r, true, 0, 0); err != nil {
			return nil, fmt.Errorf("record cached usage: %w", err)
		}
		return &r, nil
	}
	g.mu.Unlock()
	enabled, err := g.budgetEnabled(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("check budget: %w", err)
	}
	var errs []string
	var budgetDenied bool
	for _, p := range candidates(snapshot.Providers, req.Tier) {
		if !g.allow(p) {
			errs = append(errs, p.Name+": 限流")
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
			if errors.Is(err, ErrBudget) {
				cancel()
				budgetDenied = true
				errs = append(errs, p.Name+": budget exhausted")
				continue
			}
			if err != nil {
				cancel()
				return nil, fmt.Errorf("reserve budget: %w", err)
			}
		}
		start := time.Now()
		// A reservation covers retries only if unsuccessful 429/5xx attempts are not billed by the provider.
		r, callErr := g.call(attemptCtx, p, req)
		cancel()
		latency := time.Since(start)
		if callErr != nil {
			if enabled {
				cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
				err = g.ReleaseBudget(cleanupCtx, reservationID)
				cleanupCancel()
				if err != nil {
					return nil, fmt.Errorf("provider failed (%v); release budget: %w", callErr, err)
				}
			}
			if err := g.record(context.WithoutCancel(ctx), req, Response{Provider: p.Name, Model: p.Model, Tier: p.Tier}, false, latency, 0); err != nil {
				return nil, fmt.Errorf("record failed attempt: %w", err)
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			errs = append(errs, p.Name+": "+callErr.Error())
			continue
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
	if budgetDenied {
		return nil, fmt.Errorf("%w: %s", ErrBudget, strings.Join(errs, "; "))
	}
	return nil, fmt.Errorf("所有模型均不可用: %s", strings.Join(errs, "; "))
}

func (g *Gateway) call(ctx context.Context, p Provider, req Request) (*Response, error) {
	body := map[string]any{"model": p.Model, "messages": req.Messages, "temperature": 0}
	if req.MaxTokens > 0 {
		body["max_tokens"] = req.MaxTokens
	}
	if req.JSON {
		body["response_format"] = map[string]string{"type": "json_object"}
	}
	b, _ := json.Marshal(body)
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		hreq, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(p.BaseURL, "/")+"/chat/completions", bytes.NewReader(b))
		if err != nil {
			return nil, errors.New("invalid provider URL")
		}
		hreq.Header.Set("Content-Type", "application/json")
		if p.APIKey != "" {
			hreq.Header.Set("Authorization", "Bearer "+p.APIKey)
		}
		resp, err := g.http.Do(hreq)
		if err != nil {
			lastErr = errors.New("provider transport error")
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		closeErr := resp.Body.Close()
		if readErr != nil || closeErr != nil {
			return nil, errors.New("provider response read failed")
		}
		if resp.StatusCode == 429 || resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			if attempt == 1 {
				break
			}
			timer := time.NewTimer(time.Duration(attempt+1) * 500 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
			continue
		}
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		var out struct {
			Choices []struct {
				Message Message `json:"message"`
			} `json:"choices"`
			Usage struct {
				PromptTokens     int `json:"prompt_tokens"`
				CompletionTokens int `json:"completion_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(data, &out); err != nil || len(out.Choices) == 0 {
			return nil, errors.New("invalid provider response")
		}
		return &Response{Content: out.Choices[0].Message.Content, Provider: p.Name, Model: p.Model, Tier: p.Tier,
			TokensIn: out.Usage.PromptTokens, TokensOut: out.Usage.CompletionTokens}, nil
	}
	return nil, lastErr
}
