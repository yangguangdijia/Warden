package sso

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/core/users"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// KeyEnv holds the base64 AES-256 key that encrypts the client secret. When it
// is unset the model-config key (WARDEN_MODEL_CONFIG_KEY) is used instead.
const KeyEnv = "WARDEN_SSO_KEY"

const fallbackKeyEnv = "WARDEN_MODEL_CONFIG_KEY"

// ErrKeyMissing means no encryption key is configured, so a secret cannot be saved or read.
var ErrKeyMissing = errors.New("未配置 " + KeyEnv + "（或 " + fallbackKeyEnv + "），无法保存或读取客户端密钥")

func secretKey() ([]byte, error) {
	raw := strings.TrimSpace(os.Getenv(KeyEnv))
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv(fallbackKeyEnv))
	}
	if raw == "" {
		return nil, ErrKeyMissing
	}
	k, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(k) != 32 {
		return nil, errors.New(KeyEnv + " 需为 base64 编码的 32 字节密钥")
	}
	return k, nil
}

func sealSecret(plain string) (string, error) {
	k, err := secretKey()
	if err != nil {
		return "", err
	}
	block, _ := aes.NewCipher(k)
	g, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return "v1:" + base64.StdEncoding.EncodeToString(g.Seal(nonce, nonce, []byte(plain), []byte("warden-sso-client-secret"))), nil
}

func openSecret(sealed string) (string, error) {
	if sealed == "" {
		return "", nil
	}
	data, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(sealed, "v1:"))
	if err != nil || !strings.HasPrefix(sealed, "v1:") {
		return "", errors.New("客户端密钥密文无效")
	}
	k, err := secretKey()
	if err != nil {
		return "", err
	}
	block, _ := aes.NewCipher(k)
	g, err := cipher.NewGCM(block)
	if err != nil || len(data) < g.NonceSize() {
		return "", errors.New("客户端密钥密文无效")
	}
	plain, err := g.Open(nil, data[:g.NonceSize()], data[g.NonceSize():], []byte("warden-sso-client-secret"))
	if err != nil {
		return "", errors.New("无法解密客户端密钥（密钥已更换？）")
	}
	return string(plain), nil
}

// Config is the single SSO configuration row. The client secret is never part
// of it; ClientSecretSet only says whether one is stored.
type Config struct {
	Enabled         bool      `json:"enabled"`
	DisplayName     string    `json:"displayName"`
	Issuer          string    `json:"issuer"`
	ClientID        string    `json:"clientId"`
	ClientSecretSet bool      `json:"clientSecretSet"`
	RedirectURL     string    `json:"redirectUrl"`
	Scopes          []string  `json:"scopes"`
	ClaimUsername   string    `json:"claimUsername"`
	ClaimEmail      string    `json:"claimEmail"`
	ClaimName       string    `json:"claimName"`
	ClaimGroups     string    `json:"claimGroups"`
	AllowedDomains  []string  `json:"allowedDomains"`
	RequiredGroups  []string  `json:"requiredGroups"`
	AutoCreate      bool      `json:"autoCreate"`
	LinkByEmail     bool      `json:"linkByEmail"`
	SSOOnly         bool      `json:"ssoOnly"`
	BreakGlassUsers []string  `json:"breakGlassUsers"`
	InactiveDays    int       `json:"inactiveDays"`
	AutoDisable     bool      `json:"autoDisable"`
	UpdatedAt       time.Time `json:"updatedAt"`
	UpdatedBy       string    `json:"updatedBy"`
	secretSealed    string
}

// ConfigPatch is an admin update. A nil ClientSecret keeps the stored one;
// ClearClientSecret removes it.
type ConfigPatch struct {
	Config
	ClientSecret      *string `json:"clientSecret,omitempty"`
	ClearClientSecret bool    `json:"clearClientSecret,omitempty"`
}

const configCols = `enabled, display_name, issuer, client_id, client_secret_enc, redirect_url, scopes, claim_username, claim_email, claim_name, claim_groups,
	allowed_domains, required_groups, auto_create, link_by_email, sso_only, break_glass_users, inactive_days, auto_disable, updated_at, updated_by`

type querier interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// LoadConfig reads the configuration row.
func LoadConfig(ctx context.Context, q querier) (*Config, error) {
	c := &Config{}
	err := q.QueryRow(ctx, `SELECT `+configCols+` FROM sso_config WHERE id=1`).Scan(&c.Enabled, &c.DisplayName, &c.Issuer, &c.ClientID, &c.secretSealed,
		&c.RedirectURL, &c.Scopes, &c.ClaimUsername, &c.ClaimEmail, &c.ClaimName, &c.ClaimGroups, &c.AllowedDomains, &c.RequiredGroups,
		&c.AutoCreate, &c.LinkByEmail, &c.SSOOnly, &c.BreakGlassUsers, &c.InactiveDays, &c.AutoDisable, &c.UpdatedAt, &c.UpdatedBy)
	c.ClientSecretSet = c.secretSealed != ""
	return c, err
}

func cleanList(in []string, lower bool) []string {
	out := []string{}
	for _, v := range in {
		v = strings.TrimSpace(v)
		if lower {
			v = strings.ToLower(v)
		}
		if v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

func bad(code, format string, args ...any) error {
	return httpx.Errf(http.StatusBadRequest, code, format, args...)
}

// SaveConfig validates and stores the configuration in one audited
// transaction. Enabling "SSO only" requires at least one enabled local admin
// break-glass account, and drops the browser sessions of every other local
// account so the switch takes effect at once.
func SaveConfig(ctx context.Context, tx pgx.Tx, actor string, p ConfigPatch) (*Config, error) {
	cur, err := LoadConfig(ctx, tx)
	if err != nil {
		return nil, err
	}
	c := p.Config
	c.Issuer, c.ClientID, c.RedirectURL = strings.TrimSpace(c.Issuer), strings.TrimSpace(c.ClientID), strings.TrimSpace(c.RedirectURL)
	c.DisplayName = strings.TrimSpace(c.DisplayName)
	if c.DisplayName == "" {
		c.DisplayName = "企业账号"
	}
	c.Scopes = cleanList(c.Scopes, false)
	if !slices.Contains(c.Scopes, "openid") {
		c.Scopes = append([]string{"openid"}, c.Scopes...)
	}
	for _, f := range []*string{&c.ClaimUsername, &c.ClaimEmail, &c.ClaimName, &c.ClaimGroups} {
		*f = strings.TrimSpace(*f)
	}
	if c.ClaimUsername == "" {
		c.ClaimUsername = "preferred_username"
	}
	if c.ClaimEmail == "" {
		c.ClaimEmail = "email"
	}
	c.AllowedDomains = cleanList(c.AllowedDomains, true)
	for i, d := range c.AllowedDomains {
		c.AllowedDomains[i] = strings.TrimPrefix(d, "@")
	}
	c.RequiredGroups = cleanList(c.RequiredGroups, false)
	c.BreakGlassUsers = cleanList(c.BreakGlassUsers, true)
	if c.InactiveDays < 0 || c.InactiveDays > 3650 {
		return nil, bad("bad_inactive_days", "长期未登录天数需在 0–3650 之间")
	}
	if c.AutoDisable && c.InactiveDays == 0 {
		return nil, bad("bad_inactive_days", "开启自动停用时需填写长期未登录天数")
	}
	if c.Issuer != "" {
		if err := ValidEndpoint(c.Issuer); err != nil {
			return nil, bad("bad_issuer", "Issuer %v", err)
		}
	}
	if c.RedirectURL != "" {
		if err := ValidEndpoint(c.RedirectURL); err != nil {
			return nil, bad("bad_redirect", "回调地址%v", err)
		}
	}
	sealed := cur.secretSealed
	switch {
	case p.ClearClientSecret:
		sealed = ""
	case p.ClientSecret != nil && *p.ClientSecret != "":
		if sealed, err = sealSecret(*p.ClientSecret); err != nil {
			return nil, bad("sso_key_missing", "%v", err)
		}
	}
	if c.Enabled && (c.Issuer == "" || c.ClientID == "") {
		return nil, bad("sso_incomplete", "启用前需填写 Issuer 与 Client ID")
	}
	if c.SSOOnly {
		if !c.Enabled {
			return nil, bad("sso_only_requires_sso", "仅企业账号登录需先启用企业账号登录")
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM users WHERE lower(username)=ANY($1::text[]) AND 'admin'=ANY(roles) AND NOT disabled AND password_hash<>''`,
			c.BreakGlassUsers).Scan(&n); err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, bad("break_glass_required", "仅企业账号登录需至少指定一个已启用、有密码的管理员应急账号")
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE sso_config SET enabled=$1, display_name=$2, issuer=$3, client_id=$4, client_secret_enc=$5, redirect_url=$6, scopes=$7,
		claim_username=$8, claim_email=$9, claim_name=$10, claim_groups=$11, allowed_domains=$12, required_groups=$13, auto_create=$14, link_by_email=$15,
		sso_only=$16, break_glass_users=$17, inactive_days=$18, auto_disable=$19, updated_at=now(), updated_by=$20 WHERE id=1`,
		c.Enabled, c.DisplayName, c.Issuer, c.ClientID, sealed, c.RedirectURL, c.Scopes, c.ClaimUsername, c.ClaimEmail, c.ClaimName, c.ClaimGroups,
		c.AllowedDomains, c.RequiredGroups, c.AutoCreate, c.LinkByEmail, c.SSOOnly, c.BreakGlassUsers, c.InactiveDays, c.AutoDisable, actor); err != nil {
		return nil, err
	}
	// While "SSO only" is on, local accounts other than the break-glass admins
	// keep neither sessions nor API tokens. This also covers an account that
	// was just removed from the break-glass list.
	dropped, revokedTokens := int64(0), []string(nil)
	if c.SSOOnly {
		tag, err := tx.Exec(ctx, `DELETE FROM user_sessions s USING users u WHERE s.user_id=u.id AND u.auth_source='local'
			AND NOT (lower(u.username)=ANY($1::text[]) AND 'admin'=ANY(u.roles))`, c.BreakGlassUsers)
		if err != nil {
			return nil, err
		}
		dropped = tag.RowsAffected()
		if revokedTokens, err = revokeLocalTokens(ctx, tx, c.BreakGlassUsers); err != nil {
			return nil, err
		}
	}
	detail := map[string]any{"enabled": c.Enabled, "issuer": c.Issuer, "clientId": c.ClientID, "scopes": c.Scopes, "allowedDomains": c.AllowedDomains,
		"requiredGroups": c.RequiredGroups, "autoCreate": c.AutoCreate, "linkByEmail": c.LinkByEmail, "ssoOnly": c.SSOOnly,
		"breakGlassUsers": c.BreakGlassUsers, "inactiveDays": c.InactiveDays, "autoDisable": c.AutoDisable,
		"clientSecretChanged": sealed != cur.secretSealed, "clientSecretSet": sealed != "", "droppedLocalSessions": dropped,
		"revokedLocalTokens": len(revokedTokens)}
	if err := audit.Append(ctx, tx, audit.Entry{Actor: actor, Action: "sso.config_update", Target: "sso:config", Detail: detail}); err != nil {
		return nil, err
	}
	if len(revokedTokens) > 0 {
		if err := audit.Append(ctx, tx, audit.Entry{Actor: actor, Action: "sso.local_tokens_revoke", Target: "sso:config",
			Detail: map[string]any{"reason": "sso_only", "tokens": len(revokedTokens), "users": uniqueSorted(revokedTokens)}}); err != nil {
			return nil, err
		}
	}
	return LoadConfig(ctx, tx)
}

// Mapping maps one IdP group to a team (optionally as its lead) and/or platform roles.
type Mapping struct {
	ID        string    `json:"id"`
	Group     string    `json:"group"`
	Team      string    `json:"team"`
	Lead      bool      `json:"lead"`
	Roles     []string  `json:"roles"`
	CreatedAt time.Time `json:"createdAt"`
}

// MappableRoles are the platform roles a group may grant. "lead" is set per
// team through Lead instead.
var MappableRoles = []string{"admin", "security", "auditor"}

// ListMappings returns every mapping.
func ListMappings(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}) ([]Mapping, error) {
	rows, err := q.Query(ctx, `SELECT id, group_name, team, is_lead, roles, created_at FROM sso_group_mappings ORDER BY group_name, team`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Mapping{}
	for rows.Next() {
		var m Mapping
		if err := rows.Scan(&m.ID, &m.Group, &m.Team, &m.Lead, &m.Roles, &m.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// CreateMapping validates and stores a mapping with its audit entry.
func CreateMapping(ctx context.Context, tx pgx.Tx, actor string, m Mapping) (*Mapping, error) {
	m.Group, m.Team = strings.TrimSpace(m.Group), strings.TrimSpace(m.Team)
	if m.Group == "" {
		return nil, bad("bad_group", "请填写组名")
	}
	if m.Team != "" {
		if _, err := users.NormMemberships([]users.Membership{{Team: m.Team}}); err != nil {
			return nil, err
		}
	}
	if m.Lead && m.Team == "" {
		return nil, bad("lead_requires_team", "团队负责人映射必须指定团队")
	}
	roles := []string{}
	for _, r := range m.Roles {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if !slices.Contains(MappableRoles, r) {
			return nil, bad("bad_role", "组只能映射到 admin、security、auditor 角色：%s", r)
		}
		if !slices.Contains(roles, r) {
			roles = append(roles, r)
		}
	}
	slices.Sort(roles)
	if m.Team == "" && len(roles) == 0 {
		return nil, bad("empty_mapping", "请至少指定团队或角色")
	}
	err := tx.QueryRow(ctx, `INSERT INTO sso_group_mappings(group_name, team, is_lead, roles) VALUES ($1,$2,$3,$4)
		ON CONFLICT (group_name, team) DO UPDATE SET is_lead=EXCLUDED.is_lead, roles=EXCLUDED.roles RETURNING id, created_at`,
		m.Group, m.Team, m.Lead, roles).Scan(&m.ID, &m.CreatedAt)
	if err != nil {
		return nil, err
	}
	m.Roles = roles
	return &m, audit.Append(ctx, tx, audit.Entry{Actor: actor, Action: "sso.mapping_save", Target: "sso_mapping:" + m.ID,
		Detail: map[string]any{"group": m.Group, "team": m.Team, "lead": m.Lead, "roles": roles}})
}

// DeleteMapping removes a mapping with its audit entry.
func DeleteMapping(ctx context.Context, tx pgx.Tx, actor, id string) error {
	var group, team string
	err := tx.QueryRow(ctx, `DELETE FROM sso_group_mappings WHERE id::text=$1 RETURNING group_name, team`, id).Scan(&group, &team)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.Errf(http.StatusNotFound, "mapping_not_found", "映射不存在")
	}
	if err != nil {
		return err
	}
	return audit.Append(ctx, tx, audit.Entry{Actor: actor, Action: "sso.mapping_delete", Target: "sso_mapping:" + id,
		Detail: map[string]any{"group": group, "team": team}})
}

// revokeLocalTokens revokes the live API tokens of local accounts that are not
// break-glass admins and returns the owning username of each revoked token.
func revokeLocalTokens(ctx context.Context, tx pgx.Tx, breakGlass []string) ([]string, error) {
	rows, err := tx.Query(ctx, `UPDATE api_tokens t SET revoked_at=now() FROM users u
		WHERE t.user_id=u.id AND t.revoked_at IS NULL AND u.auth_source='local'
		AND NOT (lower(u.username)=ANY($1::text[]) AND 'admin'=ANY(u.roles))
		RETURNING u.username`, breakGlass)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

func uniqueSorted(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

// TokenAllowed reports whether a new API token may be issued to an account
// under the current settings: with "SSO only" on, local accounts other than
// the break-glass admins get none.
func TokenAllowed(ctx context.Context, q querier, username string) (bool, error) {
	cfg, err := LoadConfig(ctx, q)
	if err != nil {
		return false, err
	}
	if !cfg.SSOOnly {
		return true, nil
	}
	var source string
	var isAdmin bool
	err = q.QueryRow(ctx, `SELECT auth_source, 'admin'=ANY(roles) FROM users WHERE lower(username)=lower($1)`, username).Scan(&source, &isAdmin)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil // the caller reports the missing account
	}
	if err != nil {
		return false, err
	}
	return source != "local" || (isAdmin && slices.Contains(cfg.BreakGlassUsers, strings.ToLower(username))), nil
}
