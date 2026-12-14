package modelgw

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yangguangdijia/warden/internal/audit"
)

// ConfigKeyEnv names the AES-256-GCM key protecting stored model credentials.
const ConfigKeyEnv = "WARDEN_MODEL_CONFIG_KEY"

var (
	// ErrConfigKeyRequired refuses to persist an API key without encryption.
	ErrConfigKeyRequired = errors.New("未设置 WARDEN_MODEL_CONFIG_KEY：拒绝以明文保存模型 API Key，请配置 base64 编码的 32 字节密钥")
	// ErrConfigKeyInvalid reports a malformed key.
	ErrConfigKeyInvalid = errors.New("WARDEN_MODEL_CONFIG_KEY 无效：必须是 base64 编码的 32 字节密钥")
	// ErrConfigKeyMissing reports encrypted data that cannot be opened without a key.
	ErrConfigKeyMissing = errors.New("数据库中已有加密的模型凭据，但未设置 WARDEN_MODEL_CONFIG_KEY")
)

// configKey returns nil, nil when no key is configured.
func configKey() ([]byte, error) {
	raw := strings.TrimSpace(os.Getenv(ConfigKeyEnv))
	if raw == "" {
		return nil, nil
	}
	k, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(k) != 32 {
		return nil, ErrConfigKeyInvalid
	}
	return k, nil
}

func hasAPIKey(ps []Provider) bool {
	for _, p := range ps {
		if p.APIKey != "" {
			return true
		}
	}
	return false
}

// CredentialStatus summarizes how model credentials are stored. It never holds secrets.
type CredentialStatus struct {
	KeyConfigured     bool
	KeyValid          bool
	Encrypted         int // encrypted rows in model_configs and task_model_snapshots
	PlaintextWithKeys int // plaintext rows that carry a non-empty apiKey
	DecryptFailures   int // sampled encrypted rows the configured key cannot open
}

// Err returns a Chinese, operator-facing error when core must not start.
func (s CredentialStatus) Err() error {
	switch {
	case s.KeyConfigured && !s.KeyValid:
		return ErrConfigKeyInvalid
	case s.Encrypted > 0 && !s.KeyConfigured:
		return fmt.Errorf("%w（%d 行），core 拒绝启动；请恢复原密钥", ErrConfigKeyMissing, s.Encrypted)
	case s.DecryptFailures > 0:
		return fmt.Errorf("WARDEN_MODEL_CONFIG_KEY 无法解密数据库中的模型凭据（%d 行，密钥错误或已更换），core 拒绝启动", s.DecryptFailures)
	case s.PlaintextWithKeys > 0:
		return fmt.Errorf("数据库中存在 %d 行明文保存的模型 API Key，core 拒绝启动；请设置 WARDEN_MODEL_CONFIG_KEY 后运行 `warden model-config reencrypt` 完成加密迁移", s.PlaintextWithKeys)
	}
	return nil
}

const plaintextWithKeySQL = `jsonb_typeof(providers_json)='array' AND EXISTS(SELECT 1 FROM jsonb_array_elements(providers_json) e WHERE jsonb_typeof(e)='object' AND COALESCE(e->>'apiKey','')<>'')`

// InspectStoredCredentials is read-only; it samples the newest encrypted rows for decryption.
func InspectStoredCredentials(ctx context.Context, pool *pgxpool.Pool) (CredentialStatus, error) {
	var s CredentialStatus
	_, keyErr := configKey()
	s.KeyConfigured = strings.TrimSpace(os.Getenv(ConfigKeyEnv)) != ""
	s.KeyValid = s.KeyConfigured && keyErr == nil
	for _, table := range []string{"model_configs", "task_model_snapshots"} {
		var enc, plain int
		if err := pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE jsonb_typeof(providers_json)='object'), count(*) FILTER (WHERE `+plaintextWithKeySQL+`) FROM `+table).Scan(&enc, &plain); err != nil {
			return s, err
		}
		s.Encrypted += enc
		s.PlaintextWithKeys += plain
		if enc == 0 || !s.KeyValid {
			continue
		}
		order := "version"
		if table == "task_model_snapshots" {
			order = "frozen_at"
		}
		rows, err := pool.Query(ctx, `SELECT providers_json FROM `+table+` WHERE jsonb_typeof(providers_json)='object' ORDER BY `+order+` DESC LIMIT 20`)
		if err != nil {
			return s, err
		}
		blobs, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
		if err != nil {
			return s, err
		}
		for _, b := range blobs {
			if _, err := openConfig(b); err != nil {
				s.DecryptFailures++
			}
		}
	}
	return s, nil
}

// VerifyCredentialProtection fails closed before core serves traffic.
func (g *Gateway) VerifyCredentialProtection(ctx context.Context) error {
	if _, err := configKey(); err != nil {
		return err
	}
	g.configMu.RLock()
	envSecret := hasAPIKey(g.providers)
	g.configMu.RUnlock()
	if k, _ := configKey(); k == nil && envSecret {
		return errors.New("WARDEN_MODELS 含 API Key，但未设置 WARDEN_MODEL_CONFIG_KEY；任务配置快照会持久化凭据，拒绝明文落库，core 拒绝启动")
	}
	if g.pool == nil {
		return nil
	}
	s, err := InspectStoredCredentials(ctx, g.pool)
	if err != nil {
		return fmt.Errorf("检查模型凭据存储: %w", err)
	}
	return s.Err()
}

// ReencryptStoredCredentials seals every plaintext provider array that carries an API key.
// It is idempotent and holds the model config lock so it cannot race UpdateConfig.
func ReencryptStoredCredentials(ctx context.Context, pool *pgxpool.Pool, actor string) (int, error) {
	k, err := configKey()
	if err != nil {
		return 0, err
	}
	if k == nil {
		return 0, ErrConfigKeyRequired
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(781392054)`); err != nil {
		return 0, err
	}
	total := 0
	for _, t := range []struct{ table, key string }{{"model_configs", "version::text"}, {"task_model_snapshots", "task_id::text"}} {
		rows, err := tx.Query(ctx, `SELECT `+t.key+`, providers_json FROM `+t.table+` WHERE `+plaintextWithKeySQL+` FOR UPDATE`)
		if err != nil {
			return 0, err
		}
		type row struct {
			ID   string
			Blob []byte
		}
		list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])
		if err != nil {
			return 0, err
		}
		for _, r := range list {
			sealed, err := sealConfig(r.Blob, true)
			if err != nil {
				return 0, err
			}
			if _, err = tx.Exec(ctx, `UPDATE `+t.table+` SET providers_json=$2::jsonb WHERE `+t.key+`=$1`, r.ID, sealed); err != nil {
				return 0, err
			}
			total++
		}
	}
	if total > 0 {
		if actor == "" {
			actor = "system:cli"
		}
		if err = audit.Append(ctx, tx, audit.Entry{Actor: actor, Action: "model.config.reencrypt", Target: "model:config", Detail: map[string]any{"rows": total}}); err != nil {
			return 0, err
		}
	}
	return total, tx.Commit(ctx)
}
