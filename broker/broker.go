// Package broker is the credential proxy. Long-lived secrets never leave it: callers hold
// task-scoped leases and the broker connects on their behalf.
package broker

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// Connection is a target system. Secret is the decrypted credential (token or password).
type Connection struct {
	Name     string         `json:"name"`
	Kind     string         `json:"kind"` // k8s | prometheus | git
	Endpoint string         `json:"endpoint"`
	Config   map[string]any `json:"config"`
	Secret   string         `json:"-"`
}

// Scope restricts what a lease may reach.
type Scope struct {
	Namespaces []string `json:"namespaces,omitempty"`
	Repos      []string `json:"repos,omitempty"`
	Methods    []string `json:"methods"`
}

type lease struct {
	ID, TaskID, BotID, Connection string
	Scope                         Scope
	ExpiresAt                     time.Time
	Revoked                       bool
}

// Broker serves leases and proxied connections.
type Broker struct {
	pool   *pgxpool.Pool
	aead   cipher.AEAD
	mu     sync.Mutex
	tokens map[string]shortToken // lease id -> short-lived k8s token
}

type shortToken struct {
	token string
	exp   time.Time
}

// New creates a broker; key is any high-entropy string (WARDEN_BROKER_KEY).
func New(pool *pgxpool.Pool, key string) (*Broker, error) {
	if len(key) < 32 {
		return nil, errors.New("WARDEN_BROKER_KEY must be at least 32 characters")
	}
	sum := sha256.Sum256([]byte(key))
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Broker{pool: pool, aead: aead, tokens: map[string]shortToken{}}, nil
}

func (b *Broker) seal(plain string) []byte {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	return b.aead.Seal(nonce, nonce, []byte(plain), nil)
}

func (b *Broker) open(sealed []byte) (string, error) {
	if len(sealed) == 0 {
		return "", nil
	}
	n := b.aead.NonceSize()
	if len(sealed) < n {
		return "", errors.New("ciphertext too short")
	}
	plain, err := b.aead.Open(nil, sealed[:n], sealed[n:], nil)
	return string(plain), err
}

// PutConnection creates or replaces a connection, encrypting its secret.
func (b *Broker) PutConnection(ctx context.Context, c Connection) error {
	switch c.Kind {
	case "k8s", "prometheus", "git":
	default:
		return fmt.Errorf("unsupported connection kind %q", c.Kind)
	}
	if _, err := url.ParseRequestURI(c.Endpoint); err != nil {
		return fmt.Errorf("invalid endpoint: %w", err)
	}
	cfg, _ := json.Marshal(orEmpty(c.Config))
	var secret []byte
	if c.Secret != "" {
		secret = b.seal(c.Secret)
	}
	_, err := b.pool.Exec(ctx, `INSERT INTO connections(name, kind, endpoint, config, secret) VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (name) DO UPDATE SET kind=$2, endpoint=$3, config=$4, secret=$5, updated_at=now()`,
		c.Name, c.Kind, strings.TrimRight(c.Endpoint, "/"), cfg, secret)
	if err == nil {
		err = audit.Record(ctx, b.pool, audit.Entry{Actor: "system:broker", Action: "connection.put", Target: "connection:" + c.Name,
			Detail: map[string]any{"kind": c.Kind, "endpoint": c.Endpoint, "hasSecret": c.Secret != ""}})
	}
	return err
}

func orEmpty(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}

func (b *Broker) connection(ctx context.Context, name string) (*Connection, error) {
	var c Connection
	var sealed []byte
	err := b.pool.QueryRow(ctx, `SELECT name, kind, endpoint, config, secret FROM connections WHERE name=$1`, name).
		Scan(&c.Name, &c.Kind, &c.Endpoint, &c.Config, &sealed)
	if err != nil {
		return nil, httpx.Errf(http.StatusNotFound, "connection_not_found", "连接 %s 不存在", name)
	}
	if c.Secret, err = b.open(sealed); err != nil {
		return nil, fmt.Errorf("decrypt connection %s: %w", name, err)
	}
	return &c, nil
}

type leaseReq struct {
	TaskID     string `json:"taskId"`
	BotID      string `json:"botId"`
	Connection string `json:"connection"`
	Scope      Scope  `json:"scope"`
	TTLSeconds int    `json:"ttlSeconds"`
}

func (b *Broker) issue(w http.ResponseWriter, r *http.Request) error {
	var req leaseReq
	if err := httpx.Decode(r, 1<<16, &req); err != nil {
		return err
	}
	if req.TaskID == "" || req.BotID == "" {
		return httpx.Errf(http.StatusBadRequest, "bad_request", "taskId 与 botId 必填")
	}
	if _, err := b.connection(r.Context(), req.Connection); err != nil {
		return err
	}
	ttl := time.Duration(req.TTLSeconds) * time.Second
	if ttl <= 0 || ttl > time.Hour {
		ttl = 15 * time.Minute
	}
	scope, _ := json.Marshal(req.Scope)
	var id string
	exp := time.Now().Add(ttl)
	if err := b.pool.QueryRow(r.Context(), `INSERT INTO credential_leases(task_id, bot_id, connection, scope, expires_at)
		VALUES ($1,$2,$3,$4,$5) RETURNING id`, req.TaskID, req.BotID, req.Connection, scope, exp).Scan(&id); err != nil {
		return err
	}
	_ = audit.Record(r.Context(), b.pool, audit.Entry{Actor: "system:broker", Action: "lease.issue", Target: "task:" + req.TaskID,
		Detail: map[string]any{"lease": id, "connection": req.Connection, "scope": req.Scope, "expiresAt": exp}})
	httpx.JSON(w, http.StatusCreated, map[string]any{"leaseId": id, "expiresAt": exp})
	return nil
}

func (b *Broker) lease(ctx context.Context, id string) (*lease, error) {
	var l lease
	var scope []byte
	var revoked *time.Time
	err := b.pool.QueryRow(ctx, `SELECT id, task_id, bot_id, connection, scope, expires_at, revoked_at FROM credential_leases WHERE id=$1`, id).
		Scan(&l.ID, &l.TaskID, &l.BotID, &l.Connection, &scope, &l.ExpiresAt, &revoked)
	if err != nil {
		return nil, httpx.Errf(http.StatusForbidden, "lease_invalid", "凭据租约无效")
	}
	_ = json.Unmarshal(scope, &l.Scope)
	if revoked != nil || time.Now().After(l.ExpiresAt) {
		return nil, httpx.Errf(http.StatusForbidden, "lease_expired", "凭据租约已过期或被吊销")
	}
	return &l, nil
}

func (b *Broker) revoke(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		TaskID string `json:"taskId"`
	}
	if err := httpx.Decode(r, 4096, &req); err != nil {
		return err
	}
	rows, err := b.pool.Query(r.Context(), `UPDATE credential_leases SET revoked_at=now() WHERE task_id=$1 AND revoked_at IS NULL RETURNING id`, req.TaskID)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	b.mu.Lock()
	for _, id := range ids {
		delete(b.tokens, id)
	}
	b.mu.Unlock()
	if len(ids) > 0 {
		_ = audit.Record(r.Context(), b.pool, audit.Entry{Actor: "system:broker", Action: "lease.revoke", Target: "task:" + req.TaskID,
			Detail: map[string]any{"leases": ids}})
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"revoked": len(ids)})
	return nil
}

var (
	nsPath     = regexp.MustCompile(`^/apis?/(?:[a-z0-9.\-]+/)?v[0-9a-z]+/namespaces/([a-z0-9\-]+)(/.*)?$`)
	repoPath   = regexp.MustCompile(`^/repos/([A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+)(/.*)?$`)
	promPaths  = map[string]bool{"/api/v1/query": true, "/api/v1/query_range": true}
	methodName = regexp.MustCompile(`^(GET|POST|PATCH|PUT|DELETE)$`)
)

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v || x == "*" {
			return true
		}
	}
	return false
}

// checkPath enforces the lease scope for the connection kind.
func checkPath(kind string, s Scope, method, path string) error {
	if strings.Contains(path, "..") || !strings.HasPrefix(path, "/") {
		return errors.New("非法路径")
	}
	if !contains(s.Methods, method) {
		return fmt.Errorf("租约不允许 %s 方法", method)
	}
	switch kind {
	case "k8s":
		m := nsPath.FindStringSubmatch(path)
		if m == nil {
			return errors.New("只允许访问命名空间内的资源")
		}
		if !contains(s.Namespaces, m[1]) {
			return fmt.Errorf("命名空间 %s 不在租约范围内", m[1])
		}
		if strings.HasPrefix(m[2], "/secrets") {
			return errors.New("不允许读取 Secret")
		}
	case "prometheus":
		if !promPaths[path] {
			return errors.New("Prometheus 只允许 query/query_range")
		}
	case "git":
		m := repoPath.FindStringSubmatch(path)
		if m == nil || !contains(s.Repos, m[1]) {
			return errors.New("仓库不在租约范围内")
		}
	default:
		return errors.New("未知连接类型")
	}
	return nil
}

func (b *Broker) httpClient(c *Connection) (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if ca, _ := c.Config["caCert"].(string); ca != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(ca)) {
			return nil, errors.New("invalid caCert")
		}
		tlsCfg.RootCAs = pool
	}
	if skip, _ := c.Config["insecureSkipTLSVerify"].(bool); skip {
		tlsCfg.InsecureSkipVerify = true //nolint:gosec // explicit per-connection opt-in for labs
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// credential returns the Authorization header value for a lease.
func (b *Broker) credential(ctx context.Context, c *Connection, l *lease) (string, error) {
	if c.Secret == "" {
		return "", nil
	}
	switch c.Kind {
	case "k8s":
		tr, _ := c.Config["tokenRequest"].(map[string]any)
		if tr == nil {
			return "Bearer " + c.Secret, nil
		}
		b.mu.Lock()
		cached, ok := b.tokens[l.ID]
		b.mu.Unlock()
		if ok && time.Until(cached.exp) > 30*time.Second {
			return "Bearer " + cached.token, nil
		}
		ns, _ := tr["namespace"].(string)
		sa, _ := tr["serviceAccount"].(string)
		ttl := int(time.Until(l.ExpiresAt).Seconds())
		if ttl < 600 {
			ttl = 600 // Kubernetes minimum
		}
		body, _ := json.Marshal(map[string]any{"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest",
			"spec": map[string]any{"expirationSeconds": ttl}})
		client, err := b.httpClient(c)
		if err != nil {
			return "", err
		}
		req, _ := http.NewRequestWithContext(ctx, "POST", fmt.Sprintf("%s/api/v1/namespaces/%s/serviceaccounts/%s/token", c.Endpoint, ns, sa), bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+c.Secret)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		var out struct {
			Status struct {
				Token               string    `json:"token"`
				ExpirationTimestamp time.Time `json:"expirationTimestamp"`
			} `json:"status"`
		}
		if resp.StatusCode != 201 || json.NewDecoder(resp.Body).Decode(&out) != nil || out.Status.Token == "" {
			return "", fmt.Errorf("TokenRequest failed: HTTP %d", resp.StatusCode)
		}
		b.mu.Lock()
		b.tokens[l.ID] = shortToken{token: out.Status.Token, exp: out.Status.ExpirationTimestamp}
		b.mu.Unlock()
		return "Bearer " + out.Status.Token, nil
	case "git":
		return "Bearer " + c.Secret, nil
	default:
		if user, _ := c.Config["username"].(string); user != "" {
			req, _ := http.NewRequest("GET", "http://x", nil)
			req.SetBasicAuth(user, c.Secret)
			return req.Header.Get("Authorization"), nil
		}
		return "Bearer " + c.Secret, nil
	}
}

type proxyReq struct {
	LeaseID     string          `json:"leaseId"`
	Method      string          `json:"method"`
	Path        string          `json:"path"`
	Query       string          `json:"query,omitempty"`
	Body        json.RawMessage `json:"body,omitempty"`
	ContentType string          `json:"contentType,omitempty"`
}

func (b *Broker) proxy(w http.ResponseWriter, r *http.Request) error {
	var req proxyReq
	if err := httpx.Decode(r, 1<<20, &req); err != nil {
		return err
	}
	l, err := b.lease(r.Context(), req.LeaseID)
	if err != nil {
		return err
	}
	c, err := b.connection(r.Context(), l.Connection)
	if err != nil {
		return err
	}
	if !methodName.MatchString(req.Method) {
		return httpx.Errf(http.StatusBadRequest, "bad_method", "不支持的方法")
	}
	if err := checkPath(c.Kind, l.Scope, req.Method, req.Path); err != nil {
		return httpx.Errf(http.StatusForbidden, "scope_denied", "%v", err)
	}
	auth, err := b.credential(r.Context(), c, l)
	if err != nil {
		return httpx.Errf(http.StatusBadGateway, "credential_failed", "签发短期凭据失败: %v", err)
	}
	client, err := b.httpClient(c)
	if err != nil {
		return err
	}
	target := c.Endpoint + req.Path
	if req.Query != "" {
		target += "?" + req.Query
	}
	var body io.Reader
	if len(req.Body) > 0 {
		body = bytes.NewReader(req.Body)
	}
	up, err := http.NewRequestWithContext(r.Context(), req.Method, target, body)
	if err != nil {
		return err
	}
	if auth != "" {
		up.Header.Set("Authorization", auth)
	}
	up.Header.Set("Accept", "application/json")
	if req.ContentType != "" {
		up.Header.Set("Content-Type", req.ContentType)
	} else if body != nil {
		up.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(up)
	if err != nil {
		return httpx.Errf(http.StatusBadGateway, "upstream_unreachable", "无法连接 %s: %v", c.Name, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	httpx.JSON(w, http.StatusOK, map[string]any{"status": resp.StatusCode, "body": string(data)})
	return nil
}

var refPattern = regexp.MustCompile(`^[A-Za-z0-9._/\-]{1,200}$`)

func (b *Broker) gitArchive(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		LeaseID string `json:"leaseId"`
		Repo    string `json:"repo"`
		Ref     string `json:"ref"`
	}
	if err := httpx.Decode(r, 4096, &req); err != nil {
		return err
	}
	l, err := b.lease(r.Context(), req.LeaseID)
	if err != nil {
		return err
	}
	c, err := b.connection(r.Context(), l.Connection)
	if err != nil {
		return err
	}
	if c.Kind != "git" || !contains(l.Scope.Repos, req.Repo) || !repoPath.MatchString("/repos/"+req.Repo) {
		return httpx.Errf(http.StatusForbidden, "scope_denied", "仓库 %s 不在租约范围内", req.Repo)
	}
	if req.Ref != "" && (!refPattern.MatchString(req.Ref) || strings.HasPrefix(req.Ref, "-") || strings.Contains(req.Ref, "..")) {
		return httpx.Errf(http.StatusBadRequest, "bad_ref", "ref 无效")
	}
	base, _ := c.Config["cloneBase"].(string)
	if base == "" {
		base = "https://github.com"
	}
	dir, err := os.MkdirTemp("", "warden-git-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	repoDir := filepath.Join(dir, "repo")
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	globals := []string{"-c", "credential.helper=", "-c", "core.hooksPath=/dev/null"}
	if c.Secret != "" {
		globals = append(globals, "-c", "http.extraHeader=Authorization: Basic "+basic("x-access-token", c.Secret))
	}
	args := append(append([]string{}, globals...), "clone", "--quiet", "--no-tags", "--depth", "50")
	if req.Ref != "" && !strings.HasPrefix(req.Ref, "refs/pull/") {
		args = append(args, "--branch", req.Ref)
	}
	args = append(args, "--", strings.TrimRight(base, "/")+"/"+req.Repo+".git", repoDir)
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Env = []string{"GIT_TERMINAL_PROMPT=0", "HOME=" + dir, "PATH=" + os.Getenv("PATH")}
	if out, err := cmd.CombinedOutput(); err != nil {
		return httpx.Errf(http.StatusBadGateway, "clone_failed", "检出失败: %s", sanitize(string(out), c.Secret))
	}
	if strings.HasPrefix(req.Ref, "refs/pull/") {
		fetch := exec.CommandContext(ctx, "git", append(append([]string{}, globals...), "-C", repoDir, "fetch", "--quiet", "--depth", "50", "origin", req.Ref+":pr")...)
		fetch.Env = cmd.Env
		if out, err := fetch.CombinedOutput(); err != nil {
			return httpx.Errf(http.StatusBadGateway, "fetch_failed", "获取 PR 失败: %s", sanitize(string(out), c.Secret))
		}
		co := exec.CommandContext(ctx, "git", "-C", repoDir, "checkout", "--quiet", "pr")
		co.Env = cmd.Env
		if out, err := co.CombinedOutput(); err != nil {
			return httpx.Errf(http.StatusBadGateway, "checkout_failed", "%s", sanitize(string(out), c.Secret))
		}
	}
	w.Header().Set("Content-Type", "application/x-tar")
	tar := exec.CommandContext(ctx, "tar", "-C", repoDir, "-cf", "-", ".")
	tar.Stdout = w
	if err := tar.Run(); err != nil {
		return err
	}
	_ = audit.Record(context.Background(), b.pool, audit.Entry{Actor: "system:broker", Action: "git.archive", Target: "task:" + l.TaskID,
		Detail: map[string]any{"repo": req.Repo, "ref": req.Ref, "lease": l.ID}})
	return nil
}

func basic(user, pass string) string {
	req, _ := http.NewRequest("GET", "http://x", nil)
	req.SetBasicAuth(user, pass)
	return strings.TrimPrefix(req.Header.Get("Authorization"), "Basic ")
}

func sanitize(s, secret string) string {
	if secret != "" {
		s = strings.ReplaceAll(s, secret, "[REDACTED]")
	}
	if len(s) > 2000 {
		s = s[:2000]
	}
	return s
}

func (b *Broker) listConnections(w http.ResponseWriter, r *http.Request) error {
	rows, err := b.pool.Query(r.Context(), `SELECT name, kind, endpoint, config FROM connections ORDER BY name`)
	if err != nil {
		return err
	}
	var out []Connection
	for rows.Next() {
		var c Connection
		if err := rows.Scan(&c.Name, &c.Kind, &c.Endpoint, &c.Config); err != nil {
			return err
		}
		delete(c.Config, "caCert")
		out = append(out, c)
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"connections": out})
	return rows.Err()
}

// Handler returns the broker API.
func (b *Broker) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("POST /v1/leases", httpx.Handler(b.issue))
	mux.Handle("POST /v1/leases/revoke", httpx.Handler(b.revoke))
	mux.Handle("POST /v1/proxy", httpx.Handler(b.proxy))
	mux.Handle("POST /v1/git/archive", httpx.Handler(b.gitArchive))
	mux.Handle("GET /v1/connections", httpx.Handler(b.listConnections))
	return httpx.Trace(mux)
}
