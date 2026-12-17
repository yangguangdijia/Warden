// Package notify fans user notifications out to admin-configured external channels: a generic signed
// Webhook, a WeCom (企业微信) group robot and SMTP e-mail. In-app notifications (inbox) and Feishu stay
// where they are; this package only adds the outbox rows and delivers them with retries.
package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/mail"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/db"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// Notification types a user can subscribe to.
const (
	TypeReviewPending   = "review_pending"
	TypeReviewDueSoon   = "review_due_soon"
	TypeReviewEscalated = "review_escalated"
	TypeTaskNeedsHuman  = "task_needs_human"
	TypeTaskFinished    = "task_finished"
)

// Types lists every type with its label, in display order.
var Types = []struct{ ID, Label string }{
	{TypeReviewPending, "待审方案"},
	{TypeReviewDueSoon, "待审即将超时"},
	{TypeReviewEscalated, "待审已升级"},
	{TypeTaskNeedsHuman, "任务需要人工"},
	{TypeTaskFinished, "任务完成或失败"},
}

func knownType(t string) bool {
	return slices.ContainsFunc(Types, func(e struct{ ID, Label string }) bool { return e.ID == t })
}

// Message is the content sent to a channel. It never carries task input, results or credentials.
type Message struct {
	Title string `json:"title"`
	Body  string `json:"body,omitempty"`
	Link  string `json:"link,omitempty"`
}

func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}

// Enqueue writes one outbox row per external channel the user chose for this type. It must run inside
// the caller's transaction so a rollback never leaves a stray notification. Duplicate dedup keys are ignored.
func Enqueue(ctx context.Context, q db.Querier, userID, typ, dedup string, msg Message) error {
	if !knownType(typ) || userID == "" || dedup == "" {
		return nil
	}
	msg.Title, msg.Body = clip(msg.Title, 120), clip(msg.Body, 500)
	payload, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	_, err = q.Exec(ctx, `INSERT INTO notify_outbox(channel_id,user_id,type,dedup_key,payload)
		SELECT c.id, p.user_id, $2, $3, $4 FROM notify_preferences p JOIN notify_channels c ON c.id=ANY(p.channels) AND c.enabled
		JOIN users u ON u.id=p.user_id AND NOT u.disabled
		WHERE p.user_id=$1 AND $2=ANY(p.types)
		ON CONFLICT (channel_id,user_id,dedup_key) DO NOTHING`, userID, typ, dedup, payload)
	return err
}

// Sign returns the hex HMAC-SHA256 of "timestamp.body" with the channel's signing secret.
// Receivers verify X-Warden-Signature: sha256=<hex> and reject stale X-Warden-Timestamp values.
func Sign(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// Verify checks a signature in constant time.
func Verify(secret, timestamp string, body []byte, signature string) bool {
	expected := "sha256=" + Sign(secret, timestamp, body)
	return hmac.Equal([]byte(expected), []byte(signature))
}

// HostAllowed matches host against the admin allowlist ("example.com" exact, "*.example.com" any subdomain).
func HostAllowed(allowed []string, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return false
	}
	for _, entry := range allowed {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if entry == host {
			return true
		}
		if strings.HasPrefix(entry, "*.") && strings.HasSuffix(host, entry[1:]) && len(host) > len(entry)-1 {
			return true
		}
	}
	return false
}

// Service holds admin settings, channels and user preferences.
type Service struct{ Pool *pgxpool.Pool }

// Settings is the admin outbound allowlist.
type Settings struct {
	AllowedHosts []string `json:"allowedHosts"`
}

func (s Service) Settings(ctx context.Context) (Settings, error) {
	var st Settings
	err := s.Pool.QueryRow(ctx, `SELECT allowed_hosts FROM notify_settings WHERE id`).Scan(&st.AllowedHosts)
	if errors.Is(err, pgx.ErrNoRows) {
		return Settings{AllowedHosts: []string{}}, nil
	}
	return st, err
}

func normalizeHosts(in []string) ([]string, error) {
	out := []string{}
	for _, h := range in {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		bare := strings.TrimPrefix(h, "*.")
		if len(h) > 253 || strings.ContainsAny(bare, "/:@ *?#") || !strings.Contains(bare, ".") && net.ParseIP(bare) == nil && bare != "localhost" {
			return nil, httpx.Errf(400, "invalid_host", "出站地址须为域名或 IP，可用 *.example.com 表示子域名：%s", h)
		}
		if !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	if len(out) > 100 {
		return nil, httpx.Errf(400, "invalid_host", "出站地址白名单最多 100 项")
	}
	return out, nil
}

func (s Service) SetSettings(ctx context.Context, actorID, actor string, in Settings) (Settings, error) {
	hosts, err := normalizeHosts(in.AllowedHosts)
	if err != nil {
		return Settings{}, err
	}
	err = db.Tx(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO notify_settings(id,allowed_hosts,updated_by,updated_at) VALUES (true,$1,$2,now())
			ON CONFLICT (id) DO UPDATE SET allowed_hosts=EXCLUDED.allowed_hosts, updated_by=EXCLUDED.updated_by, updated_at=now()`, hosts, actorID); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: actor, Action: "notify.allowlist.update", Target: "notify:settings", Detail: map[string]any{"allowedHosts": hosts}})
	})
	return Settings{AllowedHosts: hosts}, err
}

// Channel is an admin-configured external channel. Secret values are write-only.
type Channel struct {
	ID        string            `json:"id"`
	Kind      string            `json:"kind"`
	Name      string            `json:"name"`
	Enabled   bool              `json:"enabled"`
	Config    map[string]string `json:"config"`
	HasSecret bool              `json:"hasSecret"`
	// Secret is accepted on write only; an empty value keeps the stored secret. Never returned.
	Secret      string `json:"secret,omitempty"`
	ClearSecret bool   `json:"clearSecret,omitempty"`
}

var configKeys = map[string][]string{
	"webhook": {"url"},
	"wecom":   {"endpoint"},
	"email":   {"host", "port", "from", "username", "tls"},
}

// DefaultWeComEndpoint is the public WeCom group robot API; the key is the stored secret.
const DefaultWeComEndpoint = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send"

func endpointURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, httpx.Errf(400, "invalid_channel", "地址须为 http(s) 网址，且不能包含账号信息")
	}
	return u, nil
}

// targetHost returns the host the channel connects to, for the allowlist.
func targetHost(kind string, config map[string]string) (string, error) {
	switch kind {
	case "webhook":
		u, err := endpointURL(config["url"])
		if err != nil {
			return "", err
		}
		return u.Hostname(), nil
	case "wecom":
		endpoint := config["endpoint"]
		if endpoint == "" {
			endpoint = DefaultWeComEndpoint
		}
		u, err := endpointURL(endpoint)
		if err != nil {
			return "", err
		}
		if u.RawQuery != "" {
			return "", httpx.Errf(400, "invalid_channel", "企业微信机器人 key 请填在密钥栏，不要写在地址里")
		}
		return u.Hostname(), nil
	case "email":
		host := config["host"]
		port, err := strconv.Atoi(config["port"])
		if host == "" || strings.ContainsAny(host, "/:@ ") || err != nil || port < 1 || port > 65535 {
			return "", httpx.Errf(400, "invalid_channel", "请填写 SMTP 服务器与端口")
		}
		if _, err := mail.ParseAddress(config["from"]); err != nil {
			return "", httpx.Errf(400, "invalid_channel", "请填写有效的发件人地址")
		}
		switch config["tls"] {
		case "starttls", "tls", "none":
		default:
			return "", httpx.Errf(400, "invalid_channel", "加密方式须为 STARTTLS、TLS 或不加密")
		}
		return host, nil
	}
	return "", httpx.Errf(400, "invalid_channel", "渠道类型须为通用 Webhook、企业微信或邮件")
}

func (s Service) ListChannels(ctx context.Context) ([]Channel, error) {
	rows, err := s.Pool.Query(ctx, `SELECT id::text, kind, name, enabled, config, secret IS NOT NULL FROM notify_channels ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Channel{}
	for rows.Next() {
		var c Channel
		if err := rows.Scan(&c.ID, &c.Kind, &c.Name, &c.Enabled, &c.Config, &c.HasSecret); err != nil {
			return nil, err
		}
		if c.Config == nil {
			c.Config = map[string]string{}
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SaveChannel creates (id empty) or updates a channel. Secrets are sealed before storage.
func (s Service) SaveChannel(ctx context.Context, actorID, actor string, in Channel) (*Channel, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || utf8.RuneCountInString(in.Name) > 64 {
		return nil, httpx.Errf(400, "invalid_channel", "请填写 1–64 字的渠道名称")
	}
	keys, ok := configKeys[in.Kind]
	if !ok {
		return nil, httpx.Errf(400, "invalid_channel", "渠道类型须为通用 Webhook、企业微信或邮件")
	}
	config := map[string]string{}
	for _, k := range keys {
		if v := strings.TrimSpace(in.Config[k]); v != "" {
			if utf8.RuneCountInString(v) > 512 {
				return nil, httpx.Errf(400, "invalid_channel", "配置项过长")
			}
			config[k] = v
		}
	}
	host, err := targetHost(in.Kind, config)
	if err != nil {
		return nil, err
	}
	settings, err := s.Settings(ctx)
	if err != nil {
		return nil, err
	}
	if !HostAllowed(settings.AllowedHosts, host) {
		return nil, httpx.Errf(400, "host_not_allowed", "目标地址 %s 不在出站白名单中，请先由管理员加入白名单", host)
	}
	if utf8.RuneCountInString(in.Secret) > 1024 {
		return nil, httpx.Errf(400, "invalid_channel", "密钥过长")
	}
	var sealed []byte
	if in.Secret != "" {
		if sealed, err = seal([]byte(in.Secret)); err != nil {
			return nil, err
		}
	}
	out := &Channel{Kind: in.Kind, Name: in.Name, Enabled: in.Enabled, Config: config}
	err = db.Tx(ctx, s.Pool, func(tx pgx.Tx) error {
		if in.ID == "" {
			if in.Kind == "wecom" && sealed == nil {
				return httpx.Errf(400, "invalid_channel", "请填写企业微信机器人 key")
			}
			if err := tx.QueryRow(ctx, `INSERT INTO notify_channels(kind,name,enabled,config,secret,created_by) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id::text`,
				in.Kind, in.Name, in.Enabled, config, sealed, actorID).Scan(&out.ID); err != nil {
				return conflict(err)
			}
		} else {
			tag, err := tx.Exec(ctx, `UPDATE notify_channels SET name=$3, enabled=$4, config=$5,
				secret=CASE WHEN $6::jsonb IS NOT NULL THEN $6::jsonb WHEN $7 THEN NULL ELSE secret END, updated_at=now() WHERE id::text=$1 AND kind=$2`,
				in.ID, in.Kind, in.Name, in.Enabled, config, sealed, in.ClearSecret)
			if err != nil {
				return conflict(err)
			}
			if tag.RowsAffected() == 0 {
				return httpx.Errf(404, "channel_not_found", "通知渠道不存在")
			}
			out.ID = in.ID
		}
		if err := tx.QueryRow(ctx, `SELECT secret IS NOT NULL FROM notify_channels WHERE id::text=$1`, out.ID).Scan(&out.HasSecret); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: actor, Action: "notify.channel.save", Target: "notify_channel:" + out.ID,
			Detail: map[string]any{"kind": in.Kind, "name": in.Name, "enabled": in.Enabled, "host": host, "secretChanged": sealed != nil || in.ClearSecret}})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func conflict(err error) error {
	if err != nil && strings.Contains(err.Error(), "duplicate key") {
		return httpx.Errf(409, "channel_exists", "已有同名通知渠道")
	}
	return err
}

func (s Service) DeleteChannel(ctx context.Context, actor, id string) error {
	return db.Tx(ctx, s.Pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM notify_channels WHERE id::text=$1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return httpx.Errf(404, "channel_not_found", "通知渠道不存在")
		}
		if _, err := tx.Exec(ctx, `UPDATE notify_preferences SET channels=array_remove(channels,$1::uuid)`, id); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: actor, Action: "notify.channel.delete", Target: "notify_channel:" + id})
	})
}

// Preferences is a user's choice of external channels and types. In-app notifications are always on.
type Preferences struct {
	Channels []string `json:"channels"`
	Types    []string `json:"types"`
	Email    string   `json:"email"`
}

// ChannelOption is the user-visible part of an enabled channel.
type ChannelOption struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	Name string `json:"name"`
}

func (s Service) Preferences(ctx context.Context, userID string) (Preferences, []ChannelOption, error) {
	p := Preferences{Channels: []string{}, Types: []string{}}
	for _, t := range Types {
		p.Types = append(p.Types, t.ID)
	}
	err := s.Pool.QueryRow(ctx, `SELECT array(SELECT c::text FROM unnest(channels) c), types, email FROM notify_preferences WHERE user_id=$1`, userID).
		Scan(&p.Channels, &p.Types, &p.Email)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return p, nil, err
	}
	rows, err := s.Pool.Query(ctx, `SELECT id::text, kind, name FROM notify_channels WHERE enabled ORDER BY name`)
	if err != nil {
		return p, nil, err
	}
	defer rows.Close()
	options := []ChannelOption{}
	for rows.Next() {
		var o ChannelOption
		if err := rows.Scan(&o.ID, &o.Kind, &o.Name); err != nil {
			return p, nil, err
		}
		options = append(options, o)
	}
	return p, options, rows.Err()
}

func (s Service) SetPreferences(ctx context.Context, userID, actor string, in Preferences) (Preferences, error) {
	in.Email = strings.TrimSpace(in.Email)
	if in.Email != "" {
		if a, err := mail.ParseAddress(in.Email); err != nil || a.Address != in.Email || len(in.Email) > 254 {
			return in, httpx.Errf(400, "invalid_email", "请填写有效的邮箱地址")
		}
	}
	types := []string{}
	for _, t := range in.Types {
		if !knownType(t) {
			return in, httpx.Errf(400, "invalid_type", "未知的通知类型")
		}
		if !slices.Contains(types, t) {
			types = append(types, t)
		}
	}
	in.Types = types
	channels := []string{}
	for _, c := range in.Channels {
		if !slices.Contains(channels, c) {
			channels = append(channels, c)
		}
	}
	in.Channels = channels
	err := db.Tx(ctx, s.Pool, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM notify_channels WHERE enabled AND id::text=ANY($1)`, channels).Scan(&n); err != nil {
			return err
		}
		if n != len(channels) {
			return httpx.Errf(400, "invalid_channel", "所选通知渠道不存在或已停用")
		}
		if _, err := tx.Exec(ctx, `INSERT INTO notify_preferences(user_id,channels,types,email,updated_at) VALUES ($1,$2::text[]::uuid[],$3,$4,now())
			ON CONFLICT (user_id) DO UPDATE SET channels=EXCLUDED.channels, types=EXCLUDED.types, email=EXCLUDED.email, updated_at=now()`,
			userID, channels, types, in.Email); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: actor, Action: "notify.preferences.update", Target: "user:" + userID,
			Detail: map[string]any{"channels": channels, "types": types, "emailSet": in.Email != ""}})
	})
	return in, err
}

// PublicLink makes an in-app route absolute when WARDEN_PUBLIC_URL is configured.
func PublicLink(link string) string {
	base := strings.TrimRight(strings.TrimSpace(os.Getenv("WARDEN_PUBLIC_URL")), "/")
	if base == "" || link == "" || strings.HasPrefix(link, "http") {
		return link
	}
	if strings.HasPrefix(link, "#") {
		return base + "/" + link
	}
	return base + link
}
