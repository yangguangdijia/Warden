package notify

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/internal/httpx"
)

// KeyEnv holds the base64 32-byte key that seals channel secrets; WARDEN_MODEL_CONFIG_KEY is used when unset.
const KeyEnv = "WARDEN_NOTIFY_KEY"

func key() ([]byte, error) {
	raw := strings.TrimSpace(os.Getenv(KeyEnv))
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("WARDEN_MODEL_CONFIG_KEY"))
	}
	if raw == "" {
		return nil, httpx.Errf(409, "notify_key_required", "未配置通知密钥（WARDEN_NOTIFY_KEY），不能保存渠道密钥")
	}
	k, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(k) != 32 {
		return nil, httpx.Errf(409, "notify_key_invalid", "通知密钥须为 base64 编码的 32 字节")
	}
	return k, nil
}

func seal(plain []byte) ([]byte, error) {
	k, err := key()
	if err != nil {
		return nil, err
	}
	block, _ := aes.NewCipher(k)
	a, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, a.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return json.Marshal(map[string]string{"algorithm": "aes-256-gcm", "data": base64.StdEncoding.EncodeToString(a.Seal(nonce, nonce, plain, []byte("notify")))})
}

func open(sealed []byte) (string, error) {
	if len(sealed) == 0 {
		return "", nil
	}
	var env struct{ Algorithm, Data string }
	if json.Unmarshal(sealed, &env) != nil || env.Algorithm != "aes-256-gcm" {
		return "", errors.New("invalid sealed secret")
	}
	k, err := key()
	if err != nil {
		return "", err
	}
	data, err := base64.StdEncoding.DecodeString(env.Data)
	if err != nil {
		return "", errors.New("invalid sealed secret")
	}
	block, _ := aes.NewCipher(k)
	a, err := cipher.NewGCM(block)
	if err != nil || len(data) < a.NonceSize() {
		return "", errors.New("invalid sealed secret")
	}
	plain, err := a.Open(nil, data[:a.NonceSize()], data[a.NonceSize():], []byte("notify"))
	if err != nil {
		return "", errors.New("cannot decrypt channel secret")
	}
	return string(plain), nil
}

// Dispatcher delivers due outbox rows. Network sends happen outside any transaction: a row is leased
// (next_attempt_at pushed out) and committed first, so a crash re-sends at most once after the lease.
type Dispatcher struct {
	Pool        *pgxpool.Pool
	HTTP        *http.Client
	SendMail    func(ctx context.Context, cfg map[string]string, password, to string, msg []byte) error
	MaxAttempts int // default 6, then the row is parked as failed
	Lease       time.Duration
}

type permanentError struct{ msg string }

func (e permanentError) Error() string { return e.msg }

func (d Dispatcher) client() *http.Client {
	if d.HTTP != nil {
		return d.HTTP
	}
	return &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func backoff(attempt int) time.Duration {
	b := 30 * time.Second
	for i := 1; i < attempt && b < time.Hour; i++ {
		b *= 2
	}
	return min(b, time.Hour)
}

type job struct {
	id, kind, typ, username, email string
	attempts                       int
	config                         map[string]string
	secret                         []byte
	payload                        Message
	allowed                        []string
	created                        time.Time
}

// DeliverDue sends up to limit due rows and reports how many were attempted.
func (d Dispatcher) DeliverDue(ctx context.Context, limit int) (int, error) {
	n := 0
	for ; n < limit; n++ {
		j, err := d.claim(ctx)
		if err != nil || j == nil {
			return n, err
		}
		sendErr := d.send(ctx, j)
		if err := d.finish(ctx, j, sendErr); err != nil {
			return n, err
		}
	}
	return n, nil
}

func (d Dispatcher) claim(ctx context.Context) (*job, error) {
	lease := d.Lease
	if lease <= 0 {
		lease = 2 * time.Minute
	}
	var j job
	err := pgx.BeginFunc(ctx, d.Pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT o.id::text, c.kind, o.type, o.attempts, c.config, c.secret, o.payload, u.username,
			COALESCE(NULLIF(p.email,''), u.email), s.allowed_hosts, o.created_at
			FROM notify_outbox o JOIN notify_channels c ON c.id=o.channel_id JOIN users u ON u.id=o.user_id
			LEFT JOIN notify_preferences p ON p.user_id=o.user_id CROSS JOIN notify_settings s
			WHERE o.state='pending' AND o.next_attempt_at<=clock_timestamp()
			ORDER BY o.next_attempt_at, o.id LIMIT 1 FOR UPDATE OF o SKIP LOCKED`).
			Scan(&j.id, &j.kind, &j.typ, &j.attempts, &j.config, &j.secret, &j.payload, &j.username, &j.email, &j.allowed, &j.created)
		if err != nil {
			return err
		}
		j.attempts++
		_, err = tx.Exec(ctx, `UPDATE notify_outbox SET attempts=$2, next_attempt_at=clock_timestamp()+make_interval(secs=>$3) WHERE id=$1`,
			j.id, j.attempts, lease.Seconds())
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &j, nil
}

func (d Dispatcher) finish(ctx context.Context, j *job, sendErr error) error {
	if sendErr == nil {
		_, err := d.Pool.Exec(ctx, `UPDATE notify_outbox SET state='sent', sent_at=clock_timestamp(), last_error='' WHERE id=$1`, j.id)
		return err
	}
	max := d.MaxAttempts
	if max <= 0 {
		max = 6
	}
	state := "pending"
	var perm permanentError
	if j.attempts >= max || errors.As(sendErr, &perm) {
		state = "failed"
	}
	// Only a short class of the error is stored: upstream bodies may echo secrets.
	msg := sendErr.Error()
	if len(msg) > 200 {
		msg = msg[:200]
	}
	slog.Warn("notification delivery failed", "id", j.id, "kind", j.kind, "attempt", j.attempts, "err", msg)
	_, err := d.Pool.Exec(ctx, `UPDATE notify_outbox SET state=$2, last_error=$3, next_attempt_at=clock_timestamp()+make_interval(secs=>$4) WHERE id=$1`,
		j.id, state, msg, backoff(j.attempts).Seconds())
	return err
}

func (d Dispatcher) send(ctx context.Context, j *job) error {
	host, err := targetHost(j.kind, j.config)
	if err != nil {
		return permanentError{"channel_config_invalid"}
	}
	if !HostAllowed(j.allowed, host) {
		return permanentError{"host_not_allowed"}
	}
	secret, err := open(j.secret)
	if err != nil {
		return permanentError{"secret_unavailable"}
	}
	link := PublicLink(j.payload.Link)
	switch j.kind {
	case "webhook":
		body, _ := json.Marshal(map[string]any{"id": j.id, "type": j.typ, "title": j.payload.Title, "body": j.payload.Body, "link": link,
			"user": j.username, "createdAt": j.created.UTC().Format(time.RFC3339)})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, j.config["url"], bytes.NewReader(body))
		if err != nil {
			return permanentError{"bad_request"}
		}
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Warden-Event", j.typ)
		req.Header.Set("X-Warden-Delivery", j.id)
		req.Header.Set("X-Warden-Timestamp", ts)
		if secret != "" {
			req.Header.Set("X-Warden-Signature", "sha256="+Sign(secret, ts, body))
		}
		return d.post(req, nil)
	case "wecom":
		endpoint := j.config["endpoint"]
		if endpoint == "" {
			endpoint = DefaultWeComEndpoint
		}
		content := "**" + j.payload.Title + "**"
		if j.payload.Body != "" {
			content += "\n" + j.payload.Body
		}
		content += "\n> 接收人：" + j.username
		if strings.HasPrefix(link, "http") {
			content += "\n[打开 Warden](" + link + ")"
		}
		body, _ := json.Marshal(map[string]any{"msgtype": "markdown", "markdown": map[string]string{"content": content}})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"?key="+url.QueryEscape(secret), bytes.NewReader(body))
		if err != nil {
			return permanentError{"bad_request"}
		}
		req.Header.Set("Content-Type", "application/json")
		return d.post(req, func(b []byte) error {
			var r struct {
				ErrCode int `json:"errcode"`
			}
			if json.Unmarshal(b, &r) != nil || r.ErrCode != 0 {
				return fmt.Errorf("wecom_errcode_%d", r.ErrCode)
			}
			return nil
		})
	case "email":
		if j.email == "" {
			return permanentError{"no_email_address"}
		}
		msg := buildMail(j.config["from"], j.email, j.payload.Title, j.payload.Body, link)
		sender := d.SendMail
		if sender == nil {
			sender = smtpSend
		}
		return sender(ctx, j.config, secret, j.email, msg)
	}
	return permanentError{"unknown_kind"}
}

func (d Dispatcher) post(req *http.Request, check func([]byte) error) error {
	resp, err := d.client().Do(req)
	if err != nil {
		return errors.New("http_unreachable")
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode >= 300 {
		if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != 408 && resp.StatusCode != 429 {
			return permanentError{fmt.Sprintf("http_%d", resp.StatusCode)}
		}
		return fmt.Errorf("http_%d", resp.StatusCode)
	}
	if check != nil {
		return check(b)
	}
	return nil
}

func buildMail(from, to, subject, body, link string) []byte {
	var b strings.Builder
	b.WriteString("From: " + from + "\r\n")
	b.WriteString("To: " + to + "\r\n")
	b.WriteString("Subject: " + mime.QEncoding.Encode("utf-8", "[Warden] "+subject) + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n")
	b.WriteString(subject + "\r\n")
	if body != "" {
		b.WriteString("\r\n" + body + "\r\n")
	}
	if link != "" {
		b.WriteString("\r\n" + link + "\r\n")
	}
	return []byte(b.String())
}

func smtpSend(ctx context.Context, cfg map[string]string, password, to string, msg []byte) error {
	addr := net.JoinHostPort(cfg["host"], cfg["port"])
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var conn net.Conn
	var err error
	tlsConfig := &tls.Config{ServerName: cfg["host"], MinVersion: tls.VersionTLS12}
	if cfg["tls"] == "tls" {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, tlsConfig)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return errors.New("smtp_unreachable")
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	c, err := smtp.NewClient(conn, cfg["host"])
	if err != nil {
		conn.Close()
		return errors.New("smtp_handshake")
	}
	defer c.Close()
	if cfg["tls"] == "starttls" {
		if err := c.StartTLS(tlsConfig); err != nil {
			return errors.New("smtp_starttls")
		}
	}
	if cfg["username"] != "" {
		// net/smtp refuses PLAIN auth over an unencrypted connection to a remote host.
		if err := c.Auth(smtp.PlainAuth("", cfg["username"], password, cfg["host"])); err != nil {
			return permanentError{"smtp_auth"}
		}
	}
	from := cfg["from"]
	if a, err := parseAddr(from); err == nil {
		from = a
	}
	if err := c.Mail(from); err != nil {
		return errors.New("smtp_mail_from")
	}
	if err := c.Rcpt(to); err != nil {
		return permanentError{"smtp_rcpt"}
	}
	w, err := c.Data()
	if err != nil {
		return errors.New("smtp_data")
	}
	if _, err := w.Write(msg); err != nil {
		return errors.New("smtp_write")
	}
	if err := w.Close(); err != nil {
		return errors.New("smtp_close")
	}
	return c.Quit()
}

func parseAddr(s string) (string, error) {
	if i, j := strings.LastIndex(s, "<"), strings.LastIndex(s, ">"); i >= 0 && j > i {
		return s[i+1 : j], nil
	}
	return s, nil
}
