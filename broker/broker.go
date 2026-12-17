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

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/envdisc"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// Connection is a target system. Secret is the decrypted credential (token or password).
type Connection struct {
	Name     string         `json:"name"`
	Kind     string         `json:"kind"` // k8s | prometheus | git | xingshu (any envdisc source kind)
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
	return b.putConnection(ctx, c, "system:broker", false)
}

// putConnection stores a connection. keepSecret preserves the stored credential when no new
// one is given (edits from the console never need to re-enter or read back the secret).
func (b *Broker) putConnection(ctx context.Context, c Connection, actor string, keepSecret bool) error {
	if _, ok := envdisc.Lookup(c.Kind); !ok {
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
	keep := keepSecret && c.Secret == ""
	_, err := b.pool.Exec(ctx, `INSERT INTO connections(name, kind, endpoint, config, secret) VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (name) DO UPDATE SET kind=$2, endpoint=$3, config=$4,
		secret=CASE WHEN $6 THEN connections.secret ELSE $5 END, updated_at=now()`,
		c.Name, c.Kind, strings.TrimRight(c.Endpoint, "/"), cfg, secret, keep)
	if err == nil {
		err = audit.Record(ctx, b.pool, audit.Entry{Actor: actor, Action: "connection.put", Target: "connection:" + c.Name,
			Detail: map[string]any{"kind": c.Kind, "endpoint": c.Endpoint, "hasSecret": c.Secret != "", "keptSecret": keep}})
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
	TaskID string `json:"taskId"`
	// PlanningRunID requests a GET-only lease for a read-only planning run instead of a task.
	PlanningRunID string `json:"planningRunId,omitempty"`
	BotID         string `json:"botId"`
	Connection    string `json:"connection"`
	Scope         Scope  `json:"scope"`
	TTLSeconds    int    `json:"ttlSeconds"`
}

func (b *Broker) issue(w http.ResponseWriter, r *http.Request) error {
	var req leaseReq
	if err := httpx.Decode(r, 1<<16, &req); err != nil {
		return err
	}
	if req.PlanningRunID != "" && req.TaskID == "" {
		return b.issuePlanning(w, r, req)
	}
	if req.TaskID == "" || req.BotID == "" {
		return httpx.Errf(http.StatusBadRequest, "bad_request", "taskId 与 botId 必填")
	}
	if !grants.IsUUID(req.TaskID) || !grants.IsUUID(req.BotID) {
		return httpx.Errf(http.StatusBadRequest, "bad_request", "taskId 与 botId 必须为 UUID")
	}
	c, err := b.connection(r.Context(), req.Connection)
	if err != nil {
		return err
	}
	// The caller's scope is only a request: it is narrowed to the task's ExecutionGrant
	// target_scope, and issuance is refused unless the grant/task/E-Stop state allows execution.
	authz, err := b.taskAuthz(r.Context(), b.pool, `(SELECT $1::uuid AS task_id, $2::uuid AS bot_id)`, req.TaskID, req.BotID)
	if err != nil {
		return err
	}
	if err := authz.check(); err != nil {
		return err
	}
	scope, err := narrowScope(req.Scope, authz.TargetScope)
	if err != nil {
		return err
	}
	if err := scopeUsable(c.Kind, scope); err != nil {
		return httpx.Errf(http.StatusForbidden, "scope_denied", "%v", err)
	}
	ttl := time.Duration(req.TTLSeconds) * time.Second
	if ttl <= 0 || ttl > time.Hour {
		ttl = 15 * time.Minute
	}
	exp := time.Now().Add(ttl)
	if authz.GrantExpiresAt != nil && authz.GrantExpiresAt.Before(exp) {
		exp = *authz.GrantExpiresAt // a lease never outlives its grant
	}
	scopeJSON, _ := json.Marshal(scope)
	var id string
	if err := b.pool.QueryRow(r.Context(), `INSERT INTO credential_leases(task_id, bot_id, connection, scope, expires_at)
		VALUES ($1,$2,$3,$4,$5) RETURNING id`, req.TaskID, req.BotID, req.Connection, scopeJSON, exp).Scan(&id); err != nil {
		return err
	}
	_ = audit.Record(r.Context(), b.pool, audit.Entry{Actor: "system:broker", Action: "lease.issue", Target: "task:" + req.TaskID,
		Detail: map[string]any{"lease": id, "connection": req.Connection, "requestedScope": req.Scope, "scope": scope, "grant": authz.GrantID, "expiresAt": exp}})
	httpx.JSON(w, http.StatusCreated, map[string]any{"leaseId": id, "expiresAt": exp, "scope": scope})
	return nil
}

// terminalTaskStatuses mirrors the terminal set used by core/tasks.Delivery and the harness.
var terminalTaskStatuses = []string{"completed", "failed", "stopped", "cancelled", "needs_human"}

// taskAuthzSQL resolves, for a (task_id, bot_id) row source "src", the bound ExecutionGrant,
// the task state, and any active E-Stop hitting the bot, its team, or global (same predicate
// as grants.ActiveEStop). Outer joins keep a row so that missing links fail closed in check().
const taskAuthzSQL = `SELECT t.id IS NOT NULL, coalesce(t.status, ''),
	coalesce(g.id::text, ''), coalesce(g.status, ''), coalesce(g.revoked_at IS NOT NULL, false),
	coalesce(g.expires_at > clock_timestamp(), false), g.expires_at, coalesce(g.target_scope, '{}'::jsonb),
	(SELECT CASE WHEN e.reason = '' THEN '已触发急停' ELSE e.reason END FROM estops e WHERE e.active AND (
		(e.scope='global') OR (e.scope='bot' AND e.target=src.bot_id::text) OR
		(e.scope='team' AND e.target=coalesce(bt.team, '') AND coalesce(bt.team, '')<>'')) LIMIT 1)
	FROM %s src
	LEFT JOIN tasks t ON t.id=src.task_id AND t.bot_id=src.bot_id
	LEFT JOIN execution_grants g ON g.id=t.grant_id AND g.task_id=t.id AND g.bot_id=src.bot_id
	LEFT JOIN bots bt ON bt.id=src.bot_id`

type taskAuthz struct {
	TaskFound      bool
	TaskStatus     string
	GrantID        string
	GrantStatus    string
	GrantRevoked   bool
	GrantLive      bool
	GrantExpiresAt *time.Time
	TargetScope    charter.Scope
	EStop          *string
}

// taskAuthz runs taskAuthzSQL over src (a subquery or table alias source yielding task_id, bot_id).
func (b *Broker) taskAuthz(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, src string, args ...any) (*taskAuthz, error) {
	var a taskAuthz
	var scope []byte
	err := q.QueryRow(ctx, fmt.Sprintf(taskAuthzSQL, src), args...).Scan(&a.TaskFound, &a.TaskStatus, &a.GrantID, &a.GrantStatus,
		&a.GrantRevoked, &a.GrantLive, &a.GrantExpiresAt, &scope, &a.EStop)
	if err != nil {
		return nil, httpx.Errf(http.StatusForbidden, "lease_invalid", "无法校验任务执行授权")
	}
	if err := json.Unmarshal(scope, &a.TargetScope); err != nil {
		return nil, httpx.Errf(http.StatusForbidden, "grant_scope_invalid", "ExecutionGrant 目标范围无法解析")
	}
	return &a, nil
}

// check fails closed unless the task is live, its ExecutionGrant is issued/active, unrevoked
// and unexpired, and no E-Stop applies.
func (a *taskAuthz) check() error {
	if a.EStop != nil {
		return grants.EStopBlockedError(*a.EStop)
	}
	if !a.TaskFound {
		return httpx.Errf(http.StatusForbidden, "task_invalid", "任务不存在或不属于该 Bot")
	}
	if a.TaskStatus == "" || containsExact(terminalTaskStatuses, a.TaskStatus) {
		return httpx.Errf(http.StatusForbidden, "task_terminal", "任务已结束（%s），不再签发或使用凭据", a.TaskStatus)
	}
	if a.GrantID == "" {
		return grants.GrantRequiredError()
	}
	if a.GrantRevoked || grants.Status(a.GrantStatus) == grants.StatusRevoked {
		return httpx.Errf(http.StatusForbidden, "grant_revoked", "ExecutionGrant 已被撤销")
	}
	if s := grants.Status(a.GrantStatus); s != grants.StatusIssued && s != grants.StatusActive {
		return httpx.Errf(http.StatusForbidden, "grant_invalid_status", "ExecutionGrant 状态无效：%s", a.GrantStatus)
	}
	if !a.GrantLive {
		return httpx.Errf(http.StatusForbidden, "grant_expired", "ExecutionGrant 已过期")
	}
	return nil
}

func containsExact(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// narrowScope intersects the requested lease scope with the grant's target scope using
// charter.Intersect, so a lease can never exceed what the ExecutionGrant authorised.
// Methods are not part of the grant scope and are kept from the request (still checked per call).
func narrowScope(req Scope, grant charter.Scope) (Scope, error) {
	for _, m := range req.Methods {
		if !methodName.MatchString(m) {
			return Scope{}, httpx.Errf(http.StatusBadRequest, "bad_scope", "不支持的方法 %q", m)
		}
	}
	got := charter.Intersect(charter.Scope{Namespaces: req.Namespaces, Repos: req.Repos},
		charter.Scope{Namespaces: grant.Namespaces, Repos: grant.Repos})
	return Scope{Namespaces: got.Namespaces, Repos: got.Repos, Methods: append([]string{}, req.Methods...)}, nil
}

// scopeUsable rejects leases whose narrowed scope grants nothing for the connection kind.
func scopeUsable(kind string, s Scope) error {
	if len(s.Methods) == 0 {
		return errors.New("租约未声明任何方法")
	}
	switch kind {
	case "k8s":
		if len(s.Namespaces) == 0 {
			return errors.New("请求的命名空间与 ExecutionGrant 目标范围无交集")
		}
	case "git":
		if len(s.Repos) == 0 {
			return errors.New("请求的仓库与 ExecutionGrant 目标范围无交集")
		}
	}
	return nil
}

func (b *Broker) lease(ctx context.Context, id string) (*lease, error) {
	if !grants.IsUUID(id) {
		return nil, httpx.Errf(http.StatusForbidden, "lease_invalid", "凭据租约无效")
	}
	var l lease
	var scope []byte
	var revoked *time.Time
	var taskID, planningRun *string
	err := b.pool.QueryRow(ctx, `SELECT id, task_id::text, planning_run_id::text, bot_id, connection, scope, expires_at, revoked_at FROM credential_leases WHERE id=$1`, id).
		Scan(&l.ID, &taskID, &planningRun, &l.BotID, &l.Connection, &scope, &l.ExpiresAt, &revoked)
	if err == nil && taskID != nil {
		l.TaskID = *taskID
	}
	if err != nil {
		return nil, httpx.Errf(http.StatusForbidden, "lease_invalid", "凭据租约无效")
	}
	if err := json.Unmarshal(scope, &l.Scope); err != nil {
		return nil, httpx.Errf(http.StatusForbidden, "lease_invalid", "凭据租约范围无法解析")
	}
	if revoked != nil || time.Now().After(l.ExpiresAt) {
		return nil, httpx.Errf(http.StatusForbidden, "lease_expired", "凭据租约已过期或被吊销")
	}
	if planningRun != nil {
		return b.planningLease(ctx, &l, *planningRun)
	}
	// Re-validate the task/grant/E-Stop state on every use (fail closed), joined from the lease row.
	authz, err := b.taskAuthz(ctx, b.pool, `(SELECT cl.task_id, cl.bot_id FROM credential_leases cl WHERE cl.id=$1 AND cl.revoked_at IS NULL AND cl.expires_at > clock_timestamp())`, id)
	if err != nil {
		return nil, err
	}
	if err := authz.check(); err != nil {
		return nil, err
	}
	// Defence in depth: the stored scope is re-narrowed to the (immutable) grant scope.
	if l.Scope, err = narrowScope(l.Scope, authz.TargetScope); err != nil {
		return nil, err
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
func checkPath(kind string, s Scope, method, rawPath string) error {
	// Upstreams decode percent-escapes before routing, so all checks run on the decoded
	// path; "..", leftover escapes (double encoding) and URL/control characters are refused.
	if strings.Contains(rawPath, "..") || !strings.HasPrefix(rawPath, "/") {
		return errors.New("非法路径")
	}
	path, err := url.PathUnescape(rawPath)
	if err != nil || strings.Contains(path, "..") || !strings.HasPrefix(path, "/") ||
		strings.ContainsAny(path, "%?#\\;") || strings.Contains(path, "//") || hasControl(path) {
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
		if err := deniedK8sSubresource(m[2]); err != nil {
			return err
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

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// k8sDeniedSubresources are subresources that mint credentials or open interactive/proxy
// channels into workloads; a lease may never reach them regardless of method.
var k8sDeniedSubresources = map[string]string{
	"exec":        "不允许 exec 进入容器",
	"attach":      "不允许 attach 到容器",
	"portforward": "不允许端口转发",
	"proxy":       "不允许经 API Server 代理访问",
	"token":       "不允许签发 ServiceAccount 令牌",
}

// deniedK8sSubresource checks the part of a namespaced path after /namespaces/<ns>.
func deniedK8sSubresource(rest string) error {
	segs := strings.Split(strings.Trim(rest, "/"), "/")
	for i, seg := range segs {
		seg = strings.ToLower(seg)
		if seg == "." {
			return errors.New("非法路径")
		}
		if i == 0 && seg == "secrets" {
			return errors.New("不允许读取 Secret")
		}
		// resource/name/subresource: anything after the resource name position is a subresource.
		if i >= 2 {
			if reason, bad := k8sDeniedSubresources[seg]; bad {
				return errors.New(reason)
			}
		}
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
		ttl := int(time.Until(l.ExpiresAt).Seconds())
		token, exp, err := b.mintK8sToken(ctx, c, tr, ttl)
		if err != nil {
			return "", err
		}
		b.mu.Lock()
		b.tokens[l.ID] = shortToken{token: token, exp: exp}
		b.mu.Unlock()
		return "Bearer " + token, nil
	case "git":
		return "Bearer " + c.Secret, nil
	default:
		return promAuth(c), nil
	}
}

// mintK8sToken exchanges the stored credential for a short-lived ServiceAccount token.
func (b *Broker) mintK8sToken(ctx context.Context, c *Connection, tr map[string]any, ttl int) (string, time.Time, error) {
	ns, _ := tr["namespace"].(string)
	sa, _ := tr["serviceAccount"].(string)
	if ttl < 600 {
		ttl = 600 // Kubernetes minimum
	}
	body, _ := json.Marshal(map[string]any{"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest",
		"spec": map[string]any{"expirationSeconds": ttl}})
	client, err := b.httpClient(c)
	if err != nil {
		return "", time.Time{}, err
	}
	req, _ := http.NewRequestWithContext(ctx, "POST", fmt.Sprintf("%s/api/v1/namespaces/%s/serviceaccounts/%s/token", c.Endpoint, ns, sa), bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+c.Secret)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", time.Time{}, err
	}
	defer resp.Body.Close()
	var out struct {
		Status struct {
			Token               string    `json:"token"`
			ExpirationTimestamp time.Time `json:"expirationTimestamp"`
		} `json:"status"`
	}
	if resp.StatusCode != 201 || json.NewDecoder(resp.Body).Decode(&out) != nil || out.Status.Token == "" {
		return "", time.Time{}, fmt.Errorf("TokenRequest failed: HTTP %d", resp.StatusCode)
	}
	return out.Status.Token, out.Status.ExpirationTimestamp, nil
}

// promAuth builds the Prometheus Authorization header (Basic when a username is configured).
func promAuth(c *Connection) string {
	if user, _ := c.Config["username"].(string); user != "" {
		req, _ := http.NewRequest("GET", "http://x", nil)
		req.SetBasicAuth(user, c.Secret)
		return req.Header.Get("Authorization")
	}
	return "Bearer " + c.Secret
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
	env := gitEnv(dir, c.Secret)
	redact := []string{c.Secret}
	if c.Secret != "" {
		redact = append(redact, basic("x-access-token", c.Secret))
	}
	args := append(append([]string{}, globals...), "clone", "--quiet", "--no-tags", "--depth", "50")
	if req.Ref != "" && !strings.HasPrefix(req.Ref, "refs/pull/") {
		args = append(args, "--branch", req.Ref)
	}
	args = append(args, "--", strings.TrimRight(base, "/")+"/"+req.Repo+".git", repoDir)
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Env = env
	if out, err := cmd.CombinedOutput(); err != nil {
		return httpx.Errf(http.StatusBadGateway, "clone_failed", "检出失败: %s", sanitize(string(out), redact...))
	}
	if strings.HasPrefix(req.Ref, "refs/pull/") {
		fetch := exec.CommandContext(ctx, "git", append(append([]string{}, globals...), "-C", repoDir, "fetch", "--quiet", "--depth", "50", "origin", req.Ref+":pr")...)
		fetch.Env = cmd.Env
		if out, err := fetch.CombinedOutput(); err != nil {
			return httpx.Errf(http.StatusBadGateway, "fetch_failed", "获取 PR 失败: %s", sanitize(string(out), redact...))
		}
		co := exec.CommandContext(ctx, "git", "-C", repoDir, "checkout", "--quiet", "pr")
		co.Env = cmd.Env
		if out, err := co.CombinedOutput(); err != nil {
			return httpx.Errf(http.StatusBadGateway, "checkout_failed", "%s", sanitize(string(out), redact...))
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

// gitEnv builds the git child environment. The credential travels as an http.extraHeader
// via GIT_CONFIG_COUNT/KEY/VALUE (git >= 2.31) so it never appears in the process argv (ps).
func gitEnv(home, secret string) []string {
	env := []string{"GIT_TERMINAL_PROMPT=0", "HOME=" + home, "PATH=" + os.Getenv("PATH")}
	if secret != "" {
		env = append(env, "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.extraHeader",
			"GIT_CONFIG_VALUE_0=Authorization: Basic "+basic("x-access-token", secret))
	}
	return env
}

// sanitize redacts every given secret form (raw token and its Basic/base64 encoding) and truncates.
func sanitize(s string, secrets ...string) string {
	for _, secret := range secrets {
		if secret != "" {
			s = strings.ReplaceAll(s, secret, "[REDACTED]")
		}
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
