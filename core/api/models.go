package api

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yangguangdijia/warden/internal/audit"
	"strings"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/modelgw"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// modelGovernanceStore must atomically persist each mutation and its audit entry.
// Implementations must never include provider credentials in audit details or errors.
type modelGovernanceStore interface {
	Config(context.Context) (string, []map[string]any, []modelConfigHistory, error)
	// SetConfig saves providers; keep[i] says whether an empty key on
	// providers[i] keeps the saved key (otherwise it is cleared).
	SetConfig(context.Context, string, []modelgw.Provider, []bool) (string, error)
	Budgets(context.Context) ([]modelBudget, error)
	SetBudget(context.Context, string, modelBudget) error
	// StoredProvider returns the saved provider (with credential) for server-side use only.
	StoredProvider(context.Context, string) (modelgw.Provider, bool, error)
	// AuditProbe records a /api/models/test or /list call. detail must never carry
	// the API key or header values.
	AuditProbe(ctx context.Context, actor, action, provider string, detail map[string]any) error
}

type modelBudget struct {
	BotID        string  `json:"botId"`
	Month        string  `json:"month"`
	LimitCNY     float64 `json:"limitCNY"`
	SpentCNY     float64 `json:"spentCNY"`
	ReservedCNY  float64 `json:"reservedCNY"`
	RemainingCNY float64 `json:"remainingCNY"`
}
type modelConfigHistory struct {
	Version   int64   `json:"version"`
	CreatedAt string  `json:"createdAt"`
	CreatedBy *string `json:"createdBy"`
}

type modelGovernanceDB struct {
	pool    *pgxpool.Pool
	gateway *modelgw.Gateway
}

func (s modelGovernanceDB) Config(ctx context.Context) (string, []map[string]any, []modelConfigHistory, error) {
	if err := s.gateway.LoadActiveConfig(ctx); err != nil {
		return "", nil, nil, err
	}
	version, providers := s.gateway.Config()
	rows, err := s.pool.Query(ctx, `SELECT version, created_at::text, created_by::text FROM model_configs ORDER BY version DESC LIMIT 100`)
	if err != nil {
		return "", nil, nil, err
	}
	defer rows.Close()
	history := []modelConfigHistory{}
	for rows.Next() {
		var entry modelConfigHistory
		if err := rows.Scan(&entry.Version, &entry.CreatedAt, &entry.CreatedBy); err != nil {
			return "", nil, nil, err
		}
		history = append(history, entry)
	}
	return version, providers, history, rows.Err()
}
func (s modelGovernanceDB) SetConfig(ctx context.Context, actor string, providers []modelgw.Provider, keep []bool) (string, error) {
	return s.gateway.UpdateConfigExplicit(ctx, providers, keep, actor)
}
func (s modelGovernanceDB) StoredProvider(ctx context.Context, name string) (modelgw.Provider, bool, error) {
	if err := s.gateway.LoadActiveConfig(ctx); err != nil {
		return modelgw.Provider{}, false, err
	}
	p, found := s.gateway.StoredProvider(name)
	return p, found, nil
}
func (s modelGovernanceDB) AuditProbe(ctx context.Context, actor, action, provider string, detail map[string]any) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		return audit.Append(ctx, tx, audit.Entry{Actor: "user:" + actor, Action: action, Target: "model:" + provider, Detail: detail})
	})
}
func (s modelGovernanceDB) Budgets(ctx context.Context) ([]modelBudget, error) {
	rows, err := s.pool.Query(ctx, `SELECT bot_id::text, month::text, limit_cny::float8, spent_cny::float8, reserved_cny::float8, (limit_cny-spent_cny-reserved_cny)::float8 FROM model_budgets WHERE month=date_trunc('month',now())::date ORDER BY bot_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []modelBudget{}
	for rows.Next() {
		var b modelBudget
		if err := rows.Scan(&b.BotID, &b.Month, &b.LimitCNY, &b.SpentCNY, &b.ReservedCNY, &b.RemainingCNY); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}
func (s modelGovernanceDB) SetBudget(ctx context.Context, actor string, b modelBudget) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var id string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM bots WHERE id::text=$1 FOR UPDATE`, b.BotID).Scan(&id); err != nil {
			if err == pgx.ErrNoRows {
				return httpx.Errf(http.StatusNotFound, "bot_not_found", "Bot 不存在")
			}
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO model_budgets(bot_id,month,limit_cny,spent_cny) SELECT $1::uuid,date_trunc('month',now())::date,$2::numeric,coalesce(sum(cost_cny),0) FROM usage_ledger WHERE bot_id=$1::uuid AND kind='model' AND at >= date_trunc('month',now()) AND at < date_trunc('month',now()) + interval '1 month' ON CONFLICT(bot_id,month) DO UPDATE SET limit_cny=EXCLUDED.limit_cny, updated_at=now()`, id, b.LimitCNY); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "user:" + actor, Action: "model.budget.update", Target: "bot:" + id, Detail: map[string]any{"limitCNY": b.LimitCNY}})
	})
}

func modelGovernanceRoutes(m *http.ServeMux, store modelGovernanceStore) {
	requireAdmin := func(u *bots.User) error {
		if u == nil || !u.Has("admin") {
			return httpx.Errf(http.StatusForbidden, "forbidden", "需要管理员角色")
		}
		return nil
	}
	requireReader := func(u *bots.User) error {
		if u == nil || (!u.Has("admin") && !u.Has("security") && !u.Has("auditor")) {
			return httpx.Errf(http.StatusForbidden, "forbidden", "需要管理员、安全或审计角色")
		}
		return nil
	}
	m.Handle("GET /api/models/config", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		if err := requireReader(u); err != nil {
			return err
		}
		version, providers, history, err := store.Config(r.Context())
		if err != nil {
			return err
		}
		views := make([]map[string]any, 0, len(providers))
		for _, p := range providers {
			view := map[string]any{}
			for _, key := range []string{"name", "model", "tier", "priceIn", "priceOut", "rpm", "hasApiKey", "protocol", "apiVersion", "deployment", "headers", "roles", "network"} {
				if v, exists := p[key]; exists {
					view[key] = v
				}
			}
			if raw, ok := p["baseURL"].(string); ok {
				if parsed, err := url.Parse(raw); err == nil {
					parsed.User = nil
					parsed.RawQuery = ""
					parsed.Fragment = ""
					view["baseURL"] = parsed.String()
				}
			}
			views = append(views, view)
		}
		return ok(w, map[string]any{"version": version, "providers": views, "history": history})
	}))
	m.Handle("PUT /api/models/config", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		if err := requireAdmin(u); err != nil {
			return err
		}
		var in struct {
			Providers []struct {
				modelgw.Provider
				KeepAPIKey bool `json:"keepApiKey"`
			} `json:"providers"`
		}
		if err := httpx.Decode(r, 1<<16, &in); err != nil {
			return httpx.Errf(http.StatusBadRequest, "bad_request", "请求体无效")
		}
		if in.Providers == nil {
			return httpx.Errf(http.StatusBadRequest, "bad_request", "providers 必须是数组")
		}
		providers := make([]modelgw.Provider, 0, len(in.Providers))
		keep := make([]bool, 0, len(in.Providers))
		for _, p := range in.Providers {
			if p.APIKey != "" && p.KeepAPIKey {
				return httpx.Errf(http.StatusBadRequest, "bad_request", "不能同时设置 apiKey 和 keepApiKey")
			}
			if p.APIKey == "" && modelgw.KeyRequiredFor(p.Provider) {
				if !p.KeepAPIKey {
					return httpx.Errf(http.StatusBadRequest, "key_required", "请提供 apiKey 或明确保留现有密钥")
				}
				// Keeping the saved key follows the /api/models/test borrowing rule: same
				// name, protocol and base URL; otherwise the key must be entered again.
				saved, found, err := store.StoredProvider(r.Context(), p.Name)
				if err != nil {
					return httpx.Errf(http.StatusInternalServerError, "internal", "读取已保存模型配置失败")
				}
				if !found || !modelgw.KeyReusable(saved, p.Provider) {
					return httpx.Errf(http.StatusBadRequest, "key_required", "%s：协议或地址与已保存配置不同（或无已保存密钥），请重新填写 apiKey", p.Name)
				}
			}
			parsed, err := url.Parse(p.BaseURL)
			if err != nil || parsed == nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
				return httpx.Errf(http.StatusBadRequest, "bad_request", "模型地址无效")
			}
			if strings.TrimSpace(p.Name) == "" || strings.TrimSpace(p.BaseURL) == "" || strings.TrimSpace(p.Model) == "" || (p.Tier != "small" && p.Tier != "medium" && p.Tier != "large") || p.PriceIn < 0 || p.PriceOut < 0 || p.RPM < 0 {
				return httpx.Errf(http.StatusBadRequest, "bad_request", "模型配置无效")
			}
			if _, err := modelgw.ValidateProvider(p.Provider); err != nil {
				return httpx.Errf(http.StatusBadRequest, "invalid_provider", "%s：%s", p.Name, validationMessage(err))
			}
			providers = append(providers, p.Provider)
			// An empty key without keepApiKey clears the saved key (keyless local
			// endpoints); it never silently inherits the previous credential.
			keep = append(keep, p.APIKey == "" && p.KeepAPIKey)
		}
		version, err := store.SetConfig(r.Context(), u.Username, providers, keep)
		if errors.Is(err, modelgw.ErrConfigKeyRequired) || errors.Is(err, modelgw.ErrConfigKeyInvalid) || errors.Is(err, modelgw.ErrConfigKeyMissing) {
			return httpx.Errf(http.StatusConflict, "model_config_key_required", "服务端未正确配置 WARDEN_MODEL_CONFIG_KEY，拒绝以明文保存模型 API Key；请管理员配置 base64 编码的 32 字节密钥后重试")
		}
		if releaseDenial(err) != nil {
			return err
		}
		if err != nil {
			return httpx.Errf(http.StatusInternalServerError, "internal", "保存模型配置失败")
		}
		return ok(w, map[string]any{"version": version})
	}))
	requireOperator := func(u *bots.User) error {
		if u == nil || (!u.Has("admin") && !u.Has("security")) {
			return httpx.Errf(http.StatusForbidden, "forbidden", "需要管理员或安全角色")
		}
		return nil
	}
	m.Handle("GET /api/models/presets", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		if u == nil {
			return httpx.Errf(http.StatusUnauthorized, "unauthorized", "请先登录")
		}
		return ok(w, map[string]any{"protocols": modelgw.Protocols, "presets": modelgw.Presets()})
	}))
	m.Handle("POST /api/models/test", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		if err := requireOperator(u); err != nil {
			return err
		}
		p, err := probeTarget(r, store, true)
		if err != nil {
			return err
		}
		res := modelgw.TestProvider(r.Context(), p)
		if err := auditProbe(r.Context(), store, u, "model.test", p, res.OK, map[string]any{"model": p.Model, "latencyMs": res.LatencyMS}); err != nil {
			return err
		}
		return ok(w, res)
	}))
	m.Handle("POST /api/models/list", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		if err := requireOperator(u); err != nil {
			return err
		}
		p, err := probeTarget(r, store, false)
		if err != nil {
			return err
		}
		models, err := modelgw.ListModels(r.Context(), p)
		if aerr := auditProbe(r.Context(), store, u, "model.list", p, err == nil, map[string]any{"models": len(models)}); aerr != nil {
			return aerr
		}
		if err != nil {
			return ok(w, map[string]any{"ok": false, "models": []string{}, "error": err.Error()})
		}
		if models == nil {
			models = []string{}
		}
		return ok(w, map[string]any{"ok": true, "models": models})
	}))
	m.Handle("GET /api/models/budgets", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		if err := requireReader(u); err != nil {
			return err
		}
		budgets, err := store.Budgets(r.Context())
		if err != nil {
			return err
		}
		if budgets == nil {
			budgets = []modelBudget{}
		}
		return ok(w, map[string]any{"budgets": budgets})
	}))
	m.Handle("PUT /api/models/budgets/{bot_id}", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		if err := requireAdmin(u); err != nil {
			return err
		}
		var in struct {
			LimitCNY *float64 `json:"limitCNY"`
		}
		if err := httpx.Decode(r, 4096, &in); err != nil {
			return err
		}
		if strings.TrimSpace(r.PathValue("bot_id")) == "" || in.LimitCNY == nil || *in.LimitCNY < 0 || *in.LimitCNY > 99999999 {
			return httpx.Errf(http.StatusBadRequest, "bad_request", "预算无效")
		}
		if err := store.SetBudget(r.Context(), u.Username, modelBudget{BotID: r.PathValue("bot_id"), LimitCNY: *in.LimitCNY}); err != nil {
			return err
		}
		return ok(w, map[string]any{"ok": true})
	}))
}

func validationMessage(err error) string {
	msg := err.Error()
	if i := strings.Index(msg, ": "); i >= 0 && strings.HasPrefix(msg, "provider ") {
		msg = msg[i+2:]
	}
	if msg == "invalid baseURL" {
		return "模型地址无效"
	}
	if msg == "model and valid tier required" {
		return "需要模型名和有效档位"
	}
	return msg
}

// probeTarget decodes one provider for a connectivity test or model listing.
// An empty apiKey borrows the saved key of the same-named provider only when the
// protocol and base URL are unchanged, so a caller cannot redirect a saved key elsewhere.
func probeTarget(r *http.Request, store modelGovernanceStore, needModel bool) (modelgw.Provider, error) {
	var p modelgw.Provider
	if err := httpx.Decode(r, 1<<14, &p); err != nil {
		return p, httpx.Errf(http.StatusBadRequest, "bad_request", "请求体无效")
	}
	if strings.TrimSpace(p.Tier) == "" {
		p.Tier = "small"
	}
	if strings.TrimSpace(p.Model) == "" {
		if needModel {
			return p, httpx.Errf(http.StatusBadRequest, "invalid_provider", "需要模型名")
		}
		p.Model = "list"
	}
	checked, err := modelgw.ValidateProvider(p)
	if err != nil {
		return p, httpx.Errf(http.StatusBadRequest, "invalid_provider", "%s", validationMessage(err))
	}
	if checked.APIKey == "" && strings.TrimSpace(p.Name) != "" {
		saved, found, err := store.StoredProvider(r.Context(), checked.Name)
		if err != nil {
			return p, httpx.Errf(http.StatusInternalServerError, "internal", "读取已保存模型配置失败")
		}
		if found && saved.APIKey != "" && checked.ProtocolName() != modelgw.ProtocolOllama {
			if !modelgw.KeyReusable(saved, checked) {
				return p, httpx.Errf(http.StatusBadRequest, "key_required", "协议或地址与已保存配置不同，请重新填写 apiKey")
			}
			checked.APIKey = saved.APIKey
		}
	}
	return checked, nil
}

// auditProbe records a provider probe with its name, protocol and outcome. It never
// records the API key, header values, or the provider's error text.
func auditProbe(ctx context.Context, store modelGovernanceStore, u *bots.User, action string, p modelgw.Provider, okResult bool, extra map[string]any) error {
	result := "failed"
	if okResult {
		result = "ok"
	}
	detail := map[string]any{"provider": p.Name, "protocol": p.ProtocolName(), "result": result, "ok": okResult, "hasApiKey": p.APIKey != ""}
	for k, v := range extra {
		detail[k] = v
	}
	if err := store.AuditProbe(ctx, u.Username, action, p.Name, detail); err != nil {
		return httpx.Errf(http.StatusInternalServerError, "internal", "写入审计失败")
	}
	return nil
}
