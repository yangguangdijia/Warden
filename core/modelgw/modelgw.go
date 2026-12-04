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
	http      *http.Client
	mu        sync.Mutex
	cache     map[string]Response
	window    map[string][]time.Time
}

// New creates a gateway; with no providers it runs in offline (deterministic) mode.
func New(pool *pgxpool.Pool, providers []Provider) *Gateway {
	return &Gateway{pool: pool, providers: providers, http: &http.Client{Timeout: 120 * time.Second},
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
func (g *Gateway) Offline() bool { return len(g.providers) == 0 }

// Providers lists configured providers without keys.
func (g *Gateway) Providers() []map[string]any {
	out := []map[string]any{}
	for _, p := range g.providers {
		out = append(out, map[string]any{"name": p.Name, "model": p.Model, "tier": p.Tier, "baseURL": p.BaseURL, "priceIn": p.PriceIn, "priceOut": p.PriceOut, "rpm": p.RPM})
	}
	if g.Offline() {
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
func (g *Gateway) candidates(tier string) []Provider {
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
		for _, p := range g.providers {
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
	_, _ = g.pool.Exec(ctx, `INSERT INTO usage_ledger(bot_id, task_id, kind, provider, model, tier, purpose, tokens_in, tokens_out, cached, ok, latency_ms, cost_cny)
		VALUES (NULLIF($1,'')::uuid, NULLIF($2,'')::uuid, 'model', $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
		req.BotID, req.TaskID, r.Provider, r.Model, r.Tier, req.Purpose, r.TokensIn, r.TokensOut, r.Cached, ok, int(latency.Milliseconds()), cost)
}

// Complete sends the request to the best available provider for its tier.
func (g *Gateway) Complete(ctx context.Context, req Request) (*Response, error) {
	if g.Offline() {
		return nil, errors.New("no model provider configured")
	}
	if req.BudgetCNY > 0 && req.BotID != "" {
		spent, err := g.SpentThisMonth(ctx, req.BotID)
		if err != nil {
			return nil, err
		}
		if spent >= req.BudgetCNY {
			return nil, fmt.Errorf("%w: 本月已用 ¥%.2f / ¥%.2f", ErrBudget, spent, req.BudgetCNY)
		}
	}
	key := ids.SHA256(fmt.Sprintf("%s|%v|%v", req.Tier, req.JSON, req.Messages))
	g.mu.Lock()
	if r, ok := g.cache[key]; ok {
		g.mu.Unlock()
		r.Cached = true
		g.Record(ctx, req, r, true, 0, 0)
		return &r, nil
	}
	g.mu.Unlock()
	var errs []string
	for _, p := range g.candidates(req.Tier) {
		if !g.allow(p) {
			errs = append(errs, p.Name+": 限流")
			continue
		}
		start := time.Now()
		r, err := g.call(ctx, p, req)
		if err != nil {
			g.Record(ctx, req, Response{Provider: p.Name, Model: p.Model, Tier: p.Tier}, false, time.Since(start), 0)
			errs = append(errs, p.Name+": "+err.Error())
			continue
		}
		cost := (float64(r.TokensIn)*p.PriceIn + float64(r.TokensOut)*p.PriceOut) / 1e6
		g.Record(ctx, req, *r, true, time.Since(start), cost)
		g.mu.Lock()
		if len(g.cache) > 2000 {
			g.cache = map[string]Response{}
		}
		g.cache[key] = *r
		g.mu.Unlock()
		return r, nil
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
		hreq, _ := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(p.BaseURL, "/")+"/chat/completions", bytes.NewReader(b))
		hreq.Header.Set("Content-Type", "application/json")
		if p.APIKey != "" {
			hreq.Header.Set("Authorization", "Bearer "+p.APIKey)
		}
		resp, err := g.http.Do(hreq)
		if err != nil {
			lastErr = err
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if resp.StatusCode == 429 || resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			time.Sleep(time.Duration(attempt+1) * 500 * time.Millisecond)
			continue
		}
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("HTTP %d: %.300s", resp.StatusCode, data)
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
			return nil, fmt.Errorf("invalid response: %.200s", data)
		}
		return &Response{Content: out.Choices[0].Message.Content, Provider: p.Name, Model: p.Model, Tier: p.Tier,
			TokensIn: out.Usage.PromptTokens, TokensOut: out.Usage.CompletionTokens}, nil
	}
	return nil, lastErr
}
