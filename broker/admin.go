package broker

import (
	"bytes"
	"context"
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
	"slices"
	"strings"
	"time"

	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/envdisc"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// The admin API serves the console's environment onboarding: registering connections
// (the credential is written here and never returned), checking connectivity/read-only
// posture, and running read-only discovery. It is mounted under its own token so the tool
// gateway, which holds the lease token, cannot reach it.

var (
	connName  = regexp.MustCompile(`^[a-z0-9][a-z0-9\-]{0,62}$`)
	actorName = regexp.MustCompile(`^(user|system):[A-Za-z0-9_.@\-]{1,64}$`)
)

func scopeOf(c *Connection) envdisc.Scope {
	var sc envdisc.Scope
	raw, _ := json.Marshal(c.Config["scope"])
	_ = json.Unmarshal(raw, &sc)
	return sc
}

func validateScope(kind string, sc envdisc.Scope) error {
	src, ok := envdisc.Lookup(kind)
	if !ok {
		return fmt.Errorf("不支持的连接类型 %q", kind)
	}
	return src.ValidateScope(sc)
}

type adminPutReq struct {
	Actor      string         `json:"actor"`
	Name       string         `json:"name"`
	Kind       string         `json:"kind"`
	Endpoint   string         `json:"endpoint"`
	Config     map[string]any `json:"config"`
	Secret     string         `json:"secret"`
	KeepSecret bool           `json:"keepSecret"`
}

func checkActor(a string) error {
	if !actorName.MatchString(a) {
		return httpx.Errf(http.StatusBadRequest, "bad_actor", "缺少操作人")
	}
	return nil
}

func (b *Broker) adminPut(w http.ResponseWriter, r *http.Request) error {
	var req adminPutReq
	if err := httpx.Decode(r, 1<<17, &req); err != nil {
		return err
	}
	if err := checkActor(req.Actor); err != nil {
		return err
	}
	if !connName.MatchString(req.Name) {
		return httpx.Errf(http.StatusBadRequest, "bad_name", "连接名只能包含小写字母、数字和连字符")
	}
	u, err := url.ParseRequestURI(req.Endpoint)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http" && !(req.Kind == "git" && u.Scheme == "file")) {
		return httpx.Errf(http.StatusBadRequest, "bad_endpoint", "地址需为 http(s) URL")
	}
	if req.Config == nil {
		req.Config = map[string]any{}
	}
	c := Connection{Name: req.Name, Kind: req.Kind, Endpoint: req.Endpoint, Config: req.Config, Secret: req.Secret}
	if err := validateScope(req.Kind, scopeOf(&c)); err != nil {
		return httpx.Errf(http.StatusBadRequest, "bad_scope", "%v", err)
	}
	if req.Kind == "git" && req.Config["cloneBase"] == nil {
		req.Config["cloneBase"] = req.Endpoint
	}
	if err := b.putConnection(r.Context(), c, req.Actor, req.KeepSecret); err != nil {
		if strings.HasPrefix(err.Error(), "unsupported") || strings.HasPrefix(err.Error(), "invalid") {
			return httpx.Errf(http.StatusBadRequest, "bad_connection", "%v", err)
		}
		return err
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"name": c.Name, "hasSecret": c.Secret != "" || req.KeepSecret})
	return nil
}

type adminNameReq struct {
	Actor string `json:"actor"`
	Name  string `json:"name"`
}

// upstream performs one request to the connection with the stored credential. Only
// GET is accepted, except the k8s SelfSubjectAccessReview used for the write-permission
// probe (a non-mutating review).
func (b *Broker) upstream(ctx context.Context, c *Connection, method, path, query string, body []byte) (int, []byte, error) {
	if method != "GET" && !(c.Kind == "k8s" && method == "POST" && path == "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews") {
		return 0, nil, errors.New("发现只允许只读请求")
	}
	auth := ""
	if c.Secret != "" {
		switch c.Kind {
		case "k8s":
			if tr, _ := c.Config["tokenRequest"].(map[string]any); tr != nil {
				tok, _, err := b.mintK8sToken(ctx, c, tr, 600)
				if err != nil {
					return 0, nil, err
				}
				auth = "Bearer " + tok
			} else {
				auth = "Bearer " + c.Secret
			}
		case "prometheus":
			auth = promAuth(c)
		default:
			auth = "Bearer " + c.Secret
		}
	}
	client, err := b.httpClient(c)
	if err != nil {
		return 0, nil, err
	}
	target := c.Endpoint + path
	if query != "" {
		target += "?" + query
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, rd)
	if err != nil {
		return 0, nil, err
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("无法连接 %s：%s", c.Name, sanitize(err.Error(), c.Secret))
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	return resp.StatusCode, data, nil
}

// fetcher is the read-only access a discovery Source gets: GET on the paths the source
// declared, and shallow checkouts of repos inside the connection scope. Secrets are never
// on any source's list and the credential never leaves this process.
type fetcher struct {
	b   *Broker
	c   *Connection
	src envdisc.Source
	sc  envdisc.Scope
}

func (f fetcher) Get(ctx context.Context, path, query string) (int, []byte, error) {
	if strings.Contains(path, "..") || !f.src.ReadPath(path) {
		return 0, nil, fmt.Errorf("发现不允许访问 %s", path)
	}
	return f.b.upstream(ctx, f.c, "GET", path, query, nil)
}

func (f fetcher) Checkout(ctx context.Context, repo string) (string, func(), error) {
	if f.c.Kind != "git" || !slices.Contains(f.sc.Repos, repo) || !repoPath.MatchString("/repos/"+repo) {
		return "", nil, fmt.Errorf("仓库 %s 不在扫描范围内", repo)
	}
	dir, err := os.MkdirTemp("", "warden-disc-")
	if err != nil {
		return "", nil, err
	}
	repoDir, err := f.b.cloneShallow(ctx, f.c, repo, dir)
	if err != nil {
		os.RemoveAll(dir)
		return "", nil, err
	}
	return repoDir, func() { os.RemoveAll(dir) }, nil
}

func (b *Broker) adminDiscover(w http.ResponseWriter, r *http.Request) error {
	var req adminNameReq
	if err := httpx.Decode(r, 4096, &req); err != nil {
		return err
	}
	if err := checkActor(req.Actor); err != nil {
		return err
	}
	c, err := b.connection(r.Context(), req.Name)
	if err != nil {
		return err
	}
	src, ok := envdisc.Lookup(c.Kind)
	if !ok {
		return httpx.Errf(http.StatusBadRequest, "bad_kind", "该连接类型不支持发现")
	}
	sc := scopeOf(c)
	if err := src.ValidateScope(sc); err != nil {
		return httpx.Errf(http.StatusBadRequest, "bad_scope", "%v", err)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	res := src.Discover(ctx, fetcher{b: b, c: c, src: src, sc: sc}, envdisc.Conn{Name: c.Name, Endpoint: c.Endpoint, Config: publicConfig(c.Config), Scope: sc})
	if res.Errors == nil {
		res.Errors = []string{}
	}
	for i, e := range res.Errors {
		res.Errors[i] = sanitize(e, c.Secret, basic("x-access-token", c.Secret))
	}
	_ = audit.Record(r.Context(), b.pool, audit.Entry{Actor: "system:broker", OnBehalfOf: req.Actor, Action: "discovery.fetch", Target: "connection:" + c.Name,
		Detail: map[string]any{"kind": c.Kind, "scope": sc, "resources": len(res.Resources), "relations": len(res.Relations), "errors": len(res.Errors)}})
	httpx.JSON(w, http.StatusOK, res)
	return nil
}

// publicConfig drops config entries that may carry key material.
func publicConfig(cfg map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range cfg {
		if k != "caCert" && k != "tokenRequest" {
			out[k] = v
		}
	}
	return out
}

// cloneShallow checks out repo at depth 1 into dir/repo with the credential passed only via env.
func (b *Broker) cloneShallow(ctx context.Context, c *Connection, repo, dir string) (string, error) {
	base, _ := c.Config["cloneBase"].(string)
	if base == "" {
		base = c.Endpoint
	}
	repoDir := filepath.Join(dir, "repo")
	args := []string{"-c", "credential.helper=", "-c", "core.hooksPath=/dev/null", "-c", "protocol.ext.allow=never",
		"clone", "--quiet", "--no-tags", "--depth", "1", "--", strings.TrimRight(base, "/") + "/" + repo + ".git", repoDir}
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Env = gitEnv(dir, c.Secret)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("仓库 %s 检出失败：%s", repo, sanitize(string(out), c.Secret, basic("x-access-token", c.Secret)))
	}
	return repoDir, nil
}

// CheckResult reports connectivity and read-only posture for the onboarding wizard.
type CheckResult struct {
	Reachable    bool     `json:"reachable"`
	ReadOK       bool     `json:"readOk"`
	WriteCapable *bool    `json:"writeCapable"` // nil = could not be determined
	Warnings     []string `json:"warnings"`
	Details      []string `json:"details"`
}

func (b *Broker) adminCheck(w http.ResponseWriter, r *http.Request) error {
	var req adminNameReq
	if err := httpx.Decode(r, 4096, &req); err != nil {
		return err
	}
	if err := checkActor(req.Actor); err != nil {
		return err
	}
	c, err := b.connection(r.Context(), req.Name)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	res := CheckResult{Warnings: []string{}, Details: []string{}}
	switch c.Kind {
	case "k8s":
		b.checkK8s(ctx, c, &res)
	case "prometheus":
		b.checkProm(ctx, c, &res)
	case "git":
		b.checkGit(ctx, c, &res)
	case "xingshu":
		b.checkXingshu(ctx, c, &res)
	}
	for i := range res.Details {
		res.Details[i] = sanitize(res.Details[i], c.Secret)
	}
	_ = audit.Record(r.Context(), b.pool, audit.Entry{Actor: "system:broker", OnBehalfOf: req.Actor, Action: "connection.check", Target: "connection:" + c.Name,
		Detail: map[string]any{"reachable": res.Reachable, "readOk": res.ReadOK, "writeCapable": res.WriteCapable, "warnings": len(res.Warnings)}})
	httpx.JSON(w, http.StatusOK, res)
	return nil
}

func boolp(v bool) *bool { return &v }

func (b *Broker) checkK8s(ctx context.Context, c *Connection, res *CheckResult) {
	scope := scopeOf(c)
	st, _, err := b.upstream(ctx, c, "GET", "/version", "", nil)
	if err != nil {
		res.Details = append(res.Details, err.Error())
		return
	}
	res.Reachable = true
	ns := ""
	path := "/api/v1/namespaces"
	for _, n := range scope.Namespaces {
		if n != "*" {
			ns, path = n, "/apis/apps/v1/namespaces/"+n+"/deployments"
			break
		}
	}
	st, _, err = b.upstream(ctx, c, "GET", path, "limit=1", nil)
	res.ReadOK = err == nil && st == 200
	if !res.ReadOK {
		res.Details = append(res.Details, fmt.Sprintf("只读调用 %s 返回 HTTP %d", path, st))
	} else {
		res.Details = append(res.Details, "只读调用成功："+path)
	}
	probes := []struct{ verb, group, resource, label string }{
		{"create", "apps", "deployments", "创建工作负载"}, {"patch", "apps", "deployments", "修改工作负载"},
		{"delete", "", "pods", "删除 Pod"}, {"get", "", "secrets", "读取 Secret"},
	}
	determined := false
	writable := false
	for _, p := range probes {
		body, _ := json.Marshal(map[string]any{"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview",
			"spec": map[string]any{"resourceAttributes": map[string]any{"namespace": ns, "verb": p.verb, "group": p.group, "resource": p.resource}}})
		st, data, err := b.upstream(ctx, c, "POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", "", body)
		if err != nil || st != 201 && st != 200 {
			continue
		}
		var out struct {
			Status struct {
				Allowed bool `json:"allowed"`
			} `json:"status"`
		}
		if json.Unmarshal(data, &out) != nil {
			continue
		}
		determined = true
		if out.Status.Allowed {
			writable = true
			res.Warnings = append(res.Warnings, "该凭据可以"+p.label+"，建议改用只读账号")
		}
	}
	if determined {
		res.WriteCapable = boolp(writable)
	} else {
		res.Details = append(res.Details, "无法检测写权限（权限自检接口不可用）")
	}
}

func (b *Broker) checkProm(ctx context.Context, c *Connection, res *CheckResult) {
	st, _, err := b.upstream(ctx, c, "GET", "/api/v1/status/buildinfo", "", nil)
	if err != nil {
		res.Details = append(res.Details, err.Error())
		return
	}
	res.Reachable = true
	st, _, err = b.upstream(ctx, c, "GET", "/api/v1/targets", "state=active", nil)
	res.ReadOK = err == nil && st == 200
	if res.ReadOK {
		res.Details = append(res.Details, "只读调用成功：抓取目标列表")
	} else {
		res.Details = append(res.Details, fmt.Sprintf("读取抓取目标返回 HTTP %d", st))
	}
	st, data, err := b.upstream(ctx, c, "GET", "/api/v1/status/flags", "", nil)
	if err == nil && st == 200 {
		var out struct {
			Data map[string]string `json:"data"`
		}
		if json.Unmarshal(data, &out) == nil {
			admin := out.Data["web.enable-admin-api"] == "true"
			res.WriteCapable = boolp(admin || out.Data["web.enable-lifecycle"] == "true")
			if admin {
				res.Warnings = append(res.Warnings, "该 Prometheus 开启了管理接口（可删除数据），建议经只读代理接入")
			} else if *res.WriteCapable {
				res.Warnings = append(res.Warnings, "该 Prometheus 开启了生命周期接口（可关闭或重载），建议经只读代理接入")
			}
		}
	}
}

func (b *Broker) checkGit(ctx context.Context, c *Connection, res *CheckResult) {
	scope := scopeOf(c)
	if len(scope.Repos) == 0 {
		res.Details = append(res.Details, "未配置仓库范围")
		return
	}
	base, _ := c.Config["cloneBase"].(string)
	if base == "" {
		base = c.Endpoint
	}
	dir, err := os.MkdirTemp("", "warden-check-")
	if err != nil {
		res.Details = append(res.Details, err.Error())
		return
	}
	defer os.RemoveAll(dir)
	repo := scope.Repos[0]
	cmd := exec.CommandContext(ctx, "git", "-c", "credential.helper=", "-c", "protocol.ext.allow=never", "ls-remote", "--heads", "--", strings.TrimRight(base, "/")+"/"+repo+".git")
	cmd.Env = gitEnv(dir, c.Secret)
	if out, err := cmd.CombinedOutput(); err != nil {
		res.Details = append(res.Details, "读取仓库失败："+sanitize(string(out), c.Secret, basic("x-access-token", c.Secret)))
		return
	}
	res.Reachable, res.ReadOK = true, true
	res.Details = append(res.Details, "只读调用成功：读取 "+repo+" 分支列表")
	apiBase, _ := c.Config["apiBase"].(string)
	if apiBase == "" {
		res.Details = append(res.Details, "未配置代码托管 API 地址，无法自动检测写权限，请确认使用只读令牌")
		return
	}
	api := &Connection{Name: c.Name, Kind: "git", Endpoint: strings.TrimRight(apiBase, "/"), Config: c.Config, Secret: c.Secret}
	st, data, err := b.upstream(ctx, api, "GET", "/repos/"+repo, "", nil)
	if err != nil || st != 200 {
		res.Details = append(res.Details, fmt.Sprintf("查询仓库权限返回 HTTP %d", st))
		return
	}
	var out struct {
		Permissions map[string]bool `json:"permissions"`
	}
	if json.Unmarshal(data, &out) != nil || out.Permissions == nil {
		return
	}
	w := out.Permissions["push"] || out.Permissions["admin"] || out.Permissions["maintain"]
	res.WriteCapable = boolp(w)
	if w {
		res.Warnings = append(res.Warnings, "该令牌对仓库有写权限，建议改用只读令牌")
	}
}

func (b *Broker) checkXingshu(ctx context.Context, c *Connection, res *CheckResult) {
	st, data, err := b.upstream(ctx, c, "GET", "/api/v1/auth/me", "", nil)
	if err != nil {
		res.Details = append(res.Details, err.Error())
		return
	}
	res.Reachable = true
	var env struct {
		Code int `json:"code"`
		Data struct {
			Username    string   `json:"username"`
			Permissions []string `json:"permissions"`
		} `json:"data"`
	}
	if st != 200 || json.Unmarshal(data, &env) != nil || env.Code != 0 {
		res.Details = append(res.Details, fmt.Sprintf("星枢身份校验失败（HTTP %d），请检查 API Token", st))
		return
	}
	res.Details = append(res.Details, "星枢身份："+env.Data.Username)
	st, _, err = b.upstream(ctx, c, "GET", "/api/v1/clusters", "page=1&page_size=1", nil)
	res.ReadOK = err == nil && st == 200
	if res.ReadOK {
		res.Details = append(res.Details, "只读调用成功：集群列表")
	} else {
		res.Details = append(res.Details, fmt.Sprintf("读取集群列表返回 HTTP %d", st))
	}
	var writes []string
	for _, p := range env.Data.Permissions {
		if p == "*" || !strings.HasSuffix(p, ":read") {
			writes = append(writes, p)
		}
	}
	res.WriteCapable = boolp(len(writes) > 0)
	if len(writes) > 0 {
		if len(writes) > 5 {
			writes = append(writes[:5], "…")
		}
		res.Warnings = append(res.Warnings, "该星枢令牌带有非只读权限（"+strings.Join(writes, "、")+"），建议改用只读角色的令牌")
	}
}

// AdminHandler returns the console-facing admin API (mount under a separate token).
func (b *Broker) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("POST /v1/admin/connections", httpx.Handler(b.adminPut))
	mux.Handle("POST /v1/admin/connections/check", httpx.Handler(b.adminCheck))
	mux.Handle("POST /v1/admin/discover", httpx.Handler(b.adminDiscover))
	return mux
}

// Mount combines the lease API and, when adminToken is set, the admin API under its own token.
func (b *Broker) Mount(serviceToken, adminToken string) http.Handler {
	mux := http.NewServeMux()
	if adminToken != "" {
		mux.Handle("/v1/admin/", httpx.RequireToken(adminToken, b.AdminHandler()))
	} else {
		mux.Handle("/v1/admin/", http.NotFoundHandler())
	}
	mux.Handle("/", httpx.RequireToken(serviceToken, b.Handler()))
	return mux
}
