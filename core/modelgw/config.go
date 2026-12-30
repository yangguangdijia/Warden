package modelgw

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/yangguangdijia/warden/core/releasegate"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/ids"
)

type configSnapshot struct {
	Version   string     `json:"version"`
	Providers []Provider `json:"providers"`
}

// Config returns a key-free view of the current configuration.
func (g *Gateway) Config() (string, []map[string]any) {
	g.configMu.RLock()
	defer g.configMu.RUnlock()
	return g.version, publicProviders(g.providers)
}

func validateProviders(ps []Provider) ([]Provider, error) {
	out := append([]Provider(nil), ps...)
	names := map[string]bool{}
	for i := range out {
		p := &out[i]
		p.Name = strings.TrimSpace(p.Name)
		p.Model = strings.TrimSpace(p.Model)
		p.BaseURL = strings.TrimSpace(p.BaseURL)
		u, e := url.Parse(p.BaseURL)
		if e != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("provider %d: invalid baseURL", i)
		}
		if p.Model == "" || tierIndex(p.Tier) < 0 {
			return nil, fmt.Errorf("provider %d: model and valid tier required", i)
		}
		if err := validateProtocol(p); err != nil {
			return nil, fmt.Errorf("provider %d: %w", i, err)
		}
		if p.Name == "" {
			p.Name = p.Model
		}
		if names[p.Name] {
			return nil, fmt.Errorf("provider %d: duplicate name", i)
		}
		names[p.Name] = true
		if p.RPM < 0 || p.PriceIn < 0 || p.PriceOut < 0 || math.IsNaN(p.PriceIn) || math.IsNaN(p.PriceOut) || math.IsInf(p.PriceIn, 0) || math.IsInf(p.PriceOut, 0) {
			return nil, fmt.Errorf("provider %d: invalid price or rpm", i)
		}
	}
	if err := validateRoles(out); err != nil {
		return nil, err
	}
	if err := validateNetworks(out); err != nil {
		return nil, err
	}
	return out, nil
}

// The JSONB envelope separates encrypted ciphertext from plaintext provider arrays.
// A plaintext array is only produced when it carries no API key (fail closed).
func sealConfig(b []byte, secret bool) ([]byte, error) {
	k, err := configKey()
	if err != nil {
		return nil, err
	}
	if k == nil {
		if secret {
			return nil, ErrConfigKeyRequired
		}
		return b, nil
	}
	block, _ := aes.NewCipher(k)
	a, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, a.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		Algorithm string `json:"algorithm"`
		Data      string `json:"data"`
	}{"aes-256-gcm", base64.StdEncoding.EncodeToString(a.Seal(nonce, nonce, b, nil))})
}
func openConfig(b []byte) ([]byte, error) {
	b = []byte(strings.TrimSpace(string(b)))
	if len(b) > 0 && b[0] == '[' {
		return b, nil
	}
	var envelope struct {
		Algorithm string `json:"algorithm"`
		Data      string `json:"data"`
	}
	if json.Unmarshal(b, &envelope) != nil || envelope.Algorithm != "aes-256-gcm" {
		return nil, errors.New("invalid stored model config")
	}
	k, err := configKey()
	if err != nil {
		return nil, err
	}
	if k == nil {
		return nil, ErrConfigKeyMissing
	}
	data, err := base64.StdEncoding.DecodeString(envelope.Data)
	if err != nil {
		return nil, errors.New("invalid encrypted model config")
	}
	block, _ := aes.NewCipher(k)
	a, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(data) < a.NonceSize() {
		return nil, errors.New("invalid encrypted model config")
	}
	result, err := a.Open(nil, data[:a.NonceSize()], data[a.NonceSize():], nil)
	if err != nil {
		return nil, errors.New("cannot decrypt model config")
	}
	return result, nil
}
func encodeSnapshot(s configSnapshot) ([]byte, error) {
	providers := s.Providers
	if providers == nil {
		providers = []Provider{}
	}
	b, err := json.Marshal(providers)
	if err != nil {
		return nil, err
	}
	return sealConfig(b, hasAPIKey(providers))
}
func decodeSnapshot(version int64, b []byte) (configSnapshot, error) {
	var s configSnapshot
	b, err := openConfig(b)
	if err != nil {
		return s, err
	}
	if err = json.Unmarshal(b, &s.Providers); err != nil {
		return s, errors.New("invalid stored model config")
	}
	s.Providers, err = validateProviders(s.Providers)
	if err != nil {
		return s, err
	}
	if version == 0 {
		s.Version = initialVersion(s.Providers)
	} else if version > 0 {
		s.Version = fmt.Sprintf("db-%d", version)
	} else {
		return s, errors.New("invalid model config version")
	}
	return s, nil
}
func snapshotVersion(s configSnapshot) (int64, error) {
	if strings.HasPrefix(s.Version, "env-") {
		return 0, nil
	}
	if !strings.HasPrefix(s.Version, "db-") {
		return 0, errors.New("invalid model config version")
	}
	version, err := strconv.ParseInt(strings.TrimPrefix(s.Version, "db-"), 10, 64)
	if err != nil || version <= 0 {
		return 0, errors.New("invalid model config version")
	}
	return version, nil
}
func initialVersion(ps []Provider) string {
	if len(ps) == 0 {
		ps = nil
	}
	b, _ := json.Marshal(ps)
	return "env-" + ids.SHA256(string(b))
}

// LoadActiveConfig loads the latest database version, falling back to the initial environment configuration.
func (g *Gateway) LoadActiveConfig(ctx context.Context) error {
	if g.pool == nil {
		return nil
	}
	var b []byte
	var version int64
	err := g.pool.QueryRow(ctx, `SELECT version, providers_json FROM model_configs ORDER BY version DESC LIMIT 1`).Scan(&version, &b)
	if errors.Is(err, pgx.ErrNoRows) {
		g.configMu.RLock()
		defer g.configMu.RUnlock()
		if _, active := dbVersion(g.version); active || len(g.providers) == 0 {
			return nil
		}
		subject, err := routeSubject("bootstrap", g.providers)
		if err != nil {
			return err
		}
		_, err = releasegate.RequireAll(time.Now(), subject)
		return err
	}
	if err != nil {
		return err
	}
	s, err := decodeSnapshot(version, b)
	if err != nil {
		return err
	}
	g.configMu.Lock()
	defer g.configMu.Unlock()
	if current, ok := dbVersion(g.version); ok && current > version {
		return nil
	}
	g.providers = s.Providers
	g.version = s.Version
	return nil
}

// UpdateConfig persists a new version. Empty API keys retain keys of providers with the same name.
func (g *Gateway) UpdateConfig(ctx context.Context, providers []Provider) (string, error) {
	return g.updateConfig(ctx, providers, nil, "")
}

// UpdateConfigAudited records the actor atomically with the configuration version.
func (g *Gateway) UpdateConfigAudited(ctx context.Context, providers []Provider, actor string) (string, error) {
	if actor == "" {
		return "", errors.New("model config actor required")
	}
	return g.updateConfig(ctx, providers, nil, actor)
}

// UpdateConfigExplicit is UpdateConfigAudited where an empty APIKey inherits
// the saved key only when keep[i] is true: an entry the caller did not mark as
// kept is saved without a key instead of silently reusing the old one. keep
// must have one flag per provider.
func (g *Gateway) UpdateConfigExplicit(ctx context.Context, providers []Provider, keep []bool, actor string) (string, error) {
	if actor == "" {
		return "", errors.New("model config actor required")
	}
	if len(keep) != len(providers) {
		return "", errors.New("model config keep flags must match providers")
	}
	return g.updateConfig(ctx, providers, keep, actor)
}

func (g *Gateway) updateConfig(ctx context.Context, providers []Provider, keep []bool, actor string) (string, error) {
	if g.pool == nil {
		return "", errors.New("model config database unavailable")
	}
	g.configMu.Lock()
	defer g.configMu.Unlock()
	tx, e := g.pool.Begin(ctx)
	if e != nil {
		return "", e
	}
	defer tx.Rollback(ctx)
	if _, e = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(781392054)`); e != nil {
		return "", e
	}
	old := g.providers
	var stored []byte
	var oldVersion int64
	e = tx.QueryRow(ctx, `SELECT version, providers_json FROM model_configs ORDER BY version DESC LIMIT 1`).Scan(&oldVersion, &stored)
	if e == nil {
		s, err := decodeSnapshot(oldVersion, stored)
		if err != nil {
			return "", err
		}
		old = s.Providers
	} else if !errors.Is(e, pgx.ErrNoRows) {
		return "", e
	}
	providers, e = validateProviders(providers)
	if e != nil {
		return "", e
	}
	for i := range providers {
		if providers[i].APIKey == "" && (keep == nil || keep[i]) {
			// Keep a saved key only for the same name, protocol and base URL, so a
			// renamed endpoint never receives the old credential; ollama inherits none.
			for _, p := range old {
				if p.Name == providers[i].Name {
					if KeyReusable(p, providers[i]) {
						providers[i].APIKey = p.APIKey
					}
					break
				}
			}
		}
	}
	parent := fmt.Sprintf("db-%d", oldVersion)
	subject, e := routeSubject(parent, providers)
	if e != nil {
		return "", e
	}
	decisions, e := releasegate.RequireAll(time.Now(), subject)
	if e != nil {
		return "", e
	}
	var version int64
	if e = tx.QueryRow(ctx, `SELECT nextval(pg_get_serial_sequence('model_configs','version'))`).Scan(&version); e != nil {
		return "", e
	}
	s := configSnapshot{Version: fmt.Sprintf("db-%d", version), Providers: providers}
	b, e := encodeSnapshot(s)
	if e != nil {
		return "", e
	}
	if _, e = tx.Exec(ctx, `INSERT INTO model_configs(version, providers_json) VALUES($1,$2::jsonb)`, version, b); e != nil {
		return "", e
	}
	auditActor := "system:core"
	if actor != "" {
		auditActor = "user:" + actor
	}
	if e = audit.Append(ctx, tx, audit.Entry{Actor: auditActor, Action: "model.config.update", Target: "model:config", Detail: map[string]any{"version": s.Version, "releaseEvidence": decisions}}); e != nil {
		return "", e
	}
	if e = tx.Commit(ctx); e != nil {
		return "", e
	}
	g.version = s.Version
	g.providers = providers
	return s.Version, nil
}

// OfflineForTask freezes the task configuration if necessary and reports its offline state.
func (g *Gateway) OfflineForTask(ctx context.Context, taskID string) (bool, error) {
	if taskID == "" {
		return false, errors.New("task ID required")
	}
	s, err := g.snapshot(ctx, taskID)
	if err != nil {
		return false, err
	}
	return len(s.Providers) == 0, nil
}

// FreezeTaskConfig idempotently freezes the current configuration for a task.
func (g *Gateway) FreezeTaskConfig(ctx context.Context, taskID string) error {
	_, e := g.snapshot(ctx, taskID)
	return e
}
func (g *Gateway) snapshot(ctx context.Context, taskID string) (configSnapshot, error) {
	g.configMu.RLock()
	s := configSnapshot{Version: g.version, Providers: append([]Provider(nil), g.providers...)}
	g.configMu.RUnlock()
	if taskID == "" {
		return s, nil
	}
	if g.pool == nil {
		return s, errors.New("task snapshot database unavailable")
	}
	b, e := encodeSnapshot(s)
	if e != nil {
		return s, e
	}
	version, e := snapshotVersion(s)
	if e != nil {
		return s, e
	}
	var stored []byte
	var storedVersion int64
	e = g.pool.QueryRow(ctx, `INSERT INTO task_model_snapshots(task_id, config_version, providers_json) VALUES($1::uuid,$2,$3::jsonb) ON CONFLICT(task_id) DO UPDATE SET task_id=EXCLUDED.task_id RETURNING config_version, providers_json`, taskID, version, b).Scan(&storedVersion, &stored)
	if e != nil {
		return s, e
	}
	return decodeSnapshot(storedVersion, stored)
}
