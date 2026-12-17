package api_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"

	"github.com/yangguangdijia/warden/core/api"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/modelgw"
	"github.com/yangguangdijia/warden/core/sso"
	"github.com/yangguangdijia/warden/core/sso/ssotest"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/testdb"
)

type ssoEnv struct {
	t     *testing.T
	pool  *pgxpool.Pool
	core  *api.Server
	srv   *httptest.Server
	idp   *ssotest.IdP
	admin *http.Client
}

const ssoTestPassword = "synthetic-test-only"

func newSSOEnv(t *testing.T) *ssoEnv {
	t.Helper()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	t.Setenv(sso.KeyEnv, base64.StdEncoding.EncodeToString(key))
	pool := testdb.Open(t)
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unexpected gateway call", http.StatusServiceUnavailable)
	}))
	t.Cleanup(gw.Close)
	core := api.New(pool, modelgw.New(pool, nil), httpx.NewClient(gw.URL, "t", time.Second), nil, false)
	srv := httptest.NewServer(core.Handler())
	t.Cleanup(srv.Close)
	e := &ssoEnv{t: t, pool: pool, core: core, srv: srv, idp: ssotest.New(t)}
	testdb.User(t, pool, "root", "", []string{"admin"}, charter.Scope{})
	testdb.User(t, pool, "bob", "ops", nil, charter.Scope{})
	hash, err := bcrypt.GenerateFromPassword([]byte(ssoTestPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(t.Context(), `UPDATE users SET password_hash=$1`, string(hash)); err != nil {
		t.Fatal(err)
	}
	e.admin = e.localLogin("root", 200, "")
	e.configure(nil)
	for _, m := range []map[string]any{
		{"group": "sre-staff", "team": "sre"},
		{"group": "sre-leads", "team": "sre", "lead": true},
		{"group": "pay-staff", "team": "pay"},
		{"group": "sec", "roles": []string{"security"}},
	} {
		e.do(e.admin, "POST", "/api/admin/sso/mappings", m, 200, "", nil)
	}
	return e
}

func jarClient() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// do sends a same-origin JSON request and checks status and error code.
func (e *ssoEnv) do(c *http.Client, method, path string, body any, status int, code string, out any) {
	e.t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, &buf)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", e.srv.URL)
	resp, err := c.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw := new(bytes.Buffer)
	_, _ = raw.ReadFrom(resp.Body)
	var fail struct {
		Error *httpx.Error `json:"error"`
	}
	_ = json.Unmarshal(raw.Bytes(), &fail)
	if resp.StatusCode != status || (code != "" && (fail.Error == nil || fail.Error.Code != code)) {
		e.t.Fatalf("%s %s: HTTP %d %s; want %d %s", method, path, resp.StatusCode, raw.String(), status, code)
	}
	if out != nil {
		if err := json.Unmarshal(raw.Bytes(), out); err != nil {
			e.t.Fatal(err)
		}
	}
}

func (e *ssoEnv) localLogin(username string, status int, code string) *http.Client {
	e.t.Helper()
	c := jarClient()
	e.do(c, "POST", "/api/login", map[string]string{"username": username, "password": ssoTestPassword}, status, code, nil)
	return c
}

func (e *ssoEnv) configure(change func(map[string]any)) {
	e.t.Helper()
	cfg := map[string]any{"enabled": true, "displayName": "企业账号", "issuer": e.idp.URL, "clientId": e.idp.ClientID,
		"clientSecret": e.idp.ClientSecret, "scopes": []string{"openid", "profile", "email"}, "claimGroups": "groups", "autoCreate": true}
	if change != nil {
		change(cfg)
	}
	e.do(e.admin, "PUT", "/api/admin/sso", cfg, 200, "", nil)
}

func (e *ssoEnv) setClaims(sub, username, email string, verified bool, groups ...string) {
	e.idp.Set(func(i *ssotest.IdP) {
		i.Claims = map[string]any{"sub": sub, "preferred_username": username, "email": email, "email_verified": verified,
			"name": username, "groups": groups}
	})
}

func location(t *testing.T, resp *http.Response) *url.URL {
	t.Helper()
	resp.Body.Close()
	if resp.StatusCode/100 != 3 {
		t.Fatalf("%s: HTTP %d, want redirect", resp.Request.URL, resp.StatusCode)
	}
	u, err := resp.Location()
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// begin runs /auth/sso/login and the IdP authorize step, returning the
// callback URL the IdP sent the browser to (not yet followed).
func (e *ssoEnv) begin(c *http.Client, next string) *url.URL {
	e.t.Helper()
	resp, err := c.Get(e.srv.URL + "/auth/sso/login?next=" + url.QueryEscape(next))
	if err != nil {
		e.t.Fatal(err)
	}
	authz := location(e.t, resp)
	if !strings.HasPrefix(authz.String(), e.idp.URL+"/authorize") {
		e.t.Fatalf("login redirected to %s", authz)
	}
	resp, err = c.Get(authz.String())
	if err != nil {
		e.t.Fatal(err)
	}
	return location(e.t, resp)
}

// finish follows the callback and returns where Warden sent the browser.
func (e *ssoEnv) finish(c *http.Client, callback *url.URL) *url.URL {
	e.t.Helper()
	resp, err := c.Get(callback.String())
	if err != nil {
		e.t.Fatal(err)
	}
	return location(e.t, resp)
}

// ssoLogin runs the whole flow; on success it returns a signed-in client.
func (e *ssoEnv) ssoLogin(wantErr string) (*http.Client, *url.URL) {
	e.t.Helper()
	c := jarClient()
	dest := e.finish(c, e.begin(c, "/#/tasks"))
	got := dest.Query().Get("sso_error")
	if got != wantErr {
		e.t.Fatalf("sso login ended at %s, want error %q", dest, wantErr)
	}
	if wantErr == "" && dest.String() != e.srv.URL+"/#/tasks" {
		e.t.Fatalf("next not kept: %s", dest)
	}
	return c, dest
}

type meView struct {
	ID        string   `json:"id"`
	Username  string   `json:"username"`
	Team      string   `json:"team"`
	Teams     []string `json:"teams"`
	LeadTeams []string `json:"leadTeams"`
	Roles     []string `json:"roles"`
}

func (e *ssoEnv) me(c *http.Client) meView {
	e.t.Helper()
	var m meView
	e.do(c, "GET", "/api/me", nil, 200, "", &m)
	return m
}

func (e *ssoEnv) auditCount(action string) int {
	e.t.Helper()
	var n int
	if err := e.pool.QueryRow(e.t.Context(), `SELECT count(*) FROM audit_log WHERE action=$1`, action).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func TestSSOStateChecks(t *testing.T) {
	e := newSSOEnv(t)
	e.setClaims("s-1", "zhang.san", "zhang@corp.example", true, "sre-staff")

	// No state cookie: the callback must not be accepted (login CSRF).
	c := jarClient()
	cb := e.begin(c, "/")
	stranger := jarClient()
	if dest := e.finish(stranger, cb); dest.Query().Get("sso_error") != "bad_state" {
		t.Fatalf("callback without cookie: %s", dest)
	}
	// Cookie that does not match the returned state.
	other := jarClient()
	_ = e.begin(other, "/")
	if dest := e.finish(other, cb); dest.Query().Get("sso_error") != "bad_state" {
		t.Fatalf("mismatched state: %s", dest)
	}
	// IdP error parameter.
	errCB, _ := url.Parse(e.srv.URL + "/auth/sso/callback?error=access_denied&state=x")
	if dest := e.finish(jarClient(), errCB); dest.Query().Get("sso_error") != "idp_error" {
		t.Fatalf("idp error: %s", dest)
	}

	// The real browser completes once; replaying the same callback (state
	// already used) with the cookie restored is refused.
	c2 := jarClient()
	cb2 := e.begin(c2, "/")
	stateCookies := c2.Jar.Cookies(cb2)
	if dest := e.finish(c2, cb2); dest.Query().Get("sso_error") != "" {
		t.Fatalf("first completion: %s", dest)
	}
	replay := jarClient()
	replay.Jar.SetCookies(cb2, stateCookies)
	if dest := e.finish(replay, cb2); dest.Query().Get("sso_error") != "bad_state" {
		t.Fatalf("replayed callback: %s", dest)
	}
	// Expired state.
	c3 := jarClient()
	cb3 := e.begin(c3, "/")
	if _, err := e.pool.Exec(t.Context(), `UPDATE sso_login_states SET expires_at=now()-interval '1 minute'`); err != nil {
		t.Fatal(err)
	}
	if dest := e.finish(c3, cb3); dest.Query().Get("sso_error") != "bad_state" {
		t.Fatalf("expired state: %s", dest)
	}
	// Open redirect: next is kept only as a same-site path.
	c4 := jarClient()
	resp, err := c4.Get(e.srv.URL + "/auth/sso/login?next=" + url.QueryEscape("//evil.example/x"))
	if err != nil {
		t.Fatal(err)
	}
	resp, err = c4.Get(location(t, resp).String())
	if err != nil {
		t.Fatal(err)
	}
	if dest := e.finish(c4, location(t, resp)); dest.String() != e.srv.URL+"/" {
		t.Fatalf("unsafe next followed: %s", dest)
	}
	if e.auditCount("sso.login_denied") < 4 {
		t.Fatal("denied logins not audited")
	}
}

func TestSSOProvisionAndGroupSync(t *testing.T) {
	e := newSSOEnv(t)
	var status struct {
		Enabled     bool   `json:"enabled"`
		DisplayName string `json:"displayName"`
	}
	e.do(jarClient(), "GET", "/api/sso/status", nil, 200, "", &status)
	if !status.Enabled || status.DisplayName != "企业账号" {
		t.Fatalf("status: %+v", status)
	}
	// The admin view never returns the client secret.
	var adminView map[string]any
	e.do(e.admin, "GET", "/api/admin/sso", nil, 200, "", &adminView)
	if raw, _ := json.Marshal(adminView); bytes.Contains(raw, []byte(e.idp.ClientSecret)) {
		t.Fatal("client secret leaked in admin view")
	}

	// First login: account created with no platform roles, team from mapping.
	e.setClaims("s-1", "Zhang.San", "zhang@corp.example", true, "sre-staff")
	c, _ := e.ssoLogin("")
	m := e.me(c)
	if m.Username != "zhang.san" || len(m.Roles) != 0 || !slices.Equal(m.Teams, []string{"sre"}) || len(m.LeadTeams) != 0 || m.Team != "sre" {
		t.Fatalf("provisioned user: %+v", m)
	}
	var src string
	if err := e.pool.QueryRow(t.Context(), `SELECT auth_source FROM users WHERE id=$1`, m.ID).Scan(&src); err != nil || src != "sso" {
		t.Fatalf("auth_source %q %v", src, err)
	}
	// Same person again: no second account.
	e.ssoLogin("")
	var n int
	_ = e.pool.QueryRow(t.Context(), `SELECT count(*) FROM users WHERE auth_source='sso'`).Scan(&n)
	if n != 1 {
		t.Fatalf("accounts after second login: %d", n)
	}

	// Groups change → teams, lead and roles follow on the next login.
	e.setClaims("s-1", "Zhang.San", "zhang@corp.example", true, "sre-leads", "pay-staff", "sec")
	c, _ = e.ssoLogin("")
	m = e.me(c)
	if !slices.Equal(m.Teams, []string{"pay", "sre"}) || !slices.Equal(m.LeadTeams, []string{"sre"}) || !slices.Equal(m.Roles, []string{"lead", "security"}) {
		t.Fatalf("after group change: %+v", m)
	}
	// A manual membership added by an admin survives sync; SSO ones are recomputed.
	e.do(e.admin, "PATCH", "/api/admin/users/"+m.ID, map[string]any{"teams": []map[string]any{{"team": "sre", "lead": true}, {"team": "pay"}, {"team": "ops"}}}, 200, "", nil)
	e.setClaims("s-1", "Zhang.San", "zhang@corp.example", true)
	c, _ = e.ssoLogin("")
	m = e.me(c)
	if len(m.Roles) != 0 || len(m.LeadTeams) != 0 {
		t.Fatalf("rights not removed with groups: %+v", m)
	}
	if !slices.Contains(m.Teams, "ops") {
		t.Fatalf("manual membership dropped: %+v", m)
	}
	if e.auditCount("sso.groups_sync") < 2 || e.auditCount("sso.user_provision") != 1 || e.auditCount("sso.login") < 4 {
		t.Fatal("sso actions not audited")
	}

	// Auto-create off: an unknown person is refused.
	e.configure(func(c map[string]any) { c["autoCreate"] = false })
	e.setClaims("s-2", "li.si", "li@corp.example", true)
	e.ssoLogin("no_account")
}

func TestSSODomainAndRequiredGroup(t *testing.T) {
	e := newSSOEnv(t)
	e.configure(func(c map[string]any) {
		c["allowedDomains"] = []string{"@Corp.Example"}
		c["requiredGroups"] = []string{"warden-users"}
	})
	e.setClaims("s-1", "eve", "eve@evil.example", true, "warden-users")
	e.ssoLogin("domain_not_allowed")
	e.setClaims("s-1", "eve", "eve@corp.example", false, "warden-users")
	e.ssoLogin("domain_not_allowed") // explicitly unverified email
	e.setClaims("s-1", "eve", "eve@corp.example", true, "sre-staff")
	e.ssoLogin("not_in_required_group")
	var n int
	_ = e.pool.QueryRow(t.Context(), `SELECT count(*) FROM users WHERE auth_source='sso'`).Scan(&n)
	if n != 0 {
		t.Fatalf("refused people got accounts: %d", n)
	}
	e.setClaims("s-1", "eve", "eve@corp.example", true, "warden-users")
	e.ssoLogin("")
}

func TestSSOOnlyAndBreakGlass(t *testing.T) {
	e := newSSOEnv(t)
	bob := e.localLogin("bob", 200, "")
	// API tokens cannot change identity settings.
	tok, err := api.CreateToken(context.Background(), e.core, "root", "test", 1)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("PUT", e.srv.URL+"/api/admin/sso", strings.NewReader(`{"enabled":false}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := new(bytes.Buffer)
	_, _ = body.ReadFrom(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body.String(), "session_required") {
		t.Fatalf("token changed sso config: %d %s", resp.StatusCode, body)
	}
	// Non-admin cannot read the settings.
	e.do(bob, "GET", "/api/admin/sso", nil, 403, "forbidden", nil)

	base := map[string]any{"enabled": true, "issuer": e.idp.URL, "clientId": e.idp.ClientID, "claimGroups": "groups", "autoCreate": true, "ssoOnly": true}
	e.do(e.admin, "PUT", "/api/admin/sso", base, 400, "break_glass_required", nil)
	base["breakGlassUsers"] = []string{"bob"} // not an admin
	e.do(e.admin, "PUT", "/api/admin/sso", base, 400, "break_glass_required", nil)
	base["breakGlassUsers"] = []string{"ROOT"}
	e.do(e.admin, "PUT", "/api/admin/sso", base, 200, "", nil)

	// Local accounts other than break-glass admins lose their sessions and cannot sign in.
	e.do(bob, "GET", "/api/me", nil, 401, "", nil)
	e.localLogin("bob", 403, "sso_only")
	e.localLogin("nobody", 403, "sso_only")
	root := e.localLogin("root", 200, "")
	if e.me(root).Username != "root" || e.me(e.admin).Username != "root" {
		t.Fatal("break-glass admin lost access")
	}
	var status struct {
		SSOOnly bool `json:"ssoOnly"`
	}
	e.do(jarClient(), "GET", "/api/sso/status", nil, 200, "", &status)
	if !status.SSOOnly {
		t.Fatal("status does not report sso only")
	}
	// SSO still works, and the setting is audited.
	e.setClaims("s-1", "zhang", "zhang@corp.example", true, "sre-staff")
	e.ssoLogin("")
	if e.auditCount("sso.config_update") < 2 {
		t.Fatal("config change not audited")
	}
	// Turning SSO off while "SSO only" is on is refused.
	base["enabled"], base["ssoOnly"] = false, true
	e.do(e.admin, "PUT", "/api/admin/sso", base, 400, "sso_only_requires_sso", nil)
}

func TestSSOManualSyncDisables(t *testing.T) {
	e := newSSOEnv(t)
	e.setClaims("s-1", "leaver", "leaver@corp.example", true, "sre-staff")
	leaver, _ := e.ssoLogin("")
	e.setClaims("s-2", "idle", "idle@corp.example", true, "sre-staff")
	idle, _ := e.ssoLogin("")
	e.setClaims("s-3", "active", "active@corp.example", true, "sre-staff")
	active, _ := e.ssoLogin("")
	leaverID, idleID := e.me(leaver).ID, e.me(idle).ID
	// The directory reports a leaver; idle has not signed in for 90 days.
	if _, err := e.pool.Exec(t.Context(), `UPDATE users SET departed_at=now() WHERE id=$1`, leaverID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(t.Context(), `UPDATE users SET last_login_at=now()-interval '90 days' WHERE id=$1`, idleID); err != nil {
		t.Fatal(err)
	}
	var preview struct {
		Candidates []sso.Candidate `json:"candidates"`
	}
	e.do(e.admin, "GET", "/api/admin/sso/sync?inactiveDays=30", nil, 200, "", &preview)
	reasons := map[string]string{}
	for _, c := range preview.Candidates {
		reasons[c.Username] = c.Reason
	}
	if len(reasons) != 2 || reasons["leaver"] != "departed" || reasons["idle"] != "inactive" {
		t.Fatalf("preview: %+v", preview.Candidates)
	}
	// Preview changes nothing.
	e.me(leaver)
	var res sso.SyncResult
	e.do(e.admin, "POST", "/api/admin/sso/sync", map[string]any{"inactiveDays": 30}, 200, "", &res)
	if len(res.Disabled) != 2 {
		t.Fatalf("sync result: %+v", res)
	}
	e.do(leaver, "GET", "/api/me", nil, 401, "", nil)
	e.do(idle, "GET", "/api/me", nil, 401, "", nil)
	e.me(active)
	e.setClaims("s-1", "leaver", "leaver@corp.example", true, "sre-staff")
	e.ssoLogin("account_disabled")
	if e.auditCount("sso.sync") != 1 {
		t.Fatal("sync not audited")
	}

	// Marking departed by hand disables at once; you cannot mark yourself.
	activeID := e.me(active).ID
	e.do(e.admin, "POST", "/api/admin/users/"+activeID+"/departed", map[string]any{"departed": true}, 200, "", nil)
	e.do(active, "GET", "/api/me", nil, 401, "", nil)
	var rootID string
	_ = e.pool.QueryRow(t.Context(), `SELECT id FROM users WHERE username='root'`).Scan(&rootID)
	e.do(e.admin, "POST", "/api/admin/users/"+rootID+"/departed", map[string]any{"departed": true}, 409, "self_disable", nil)
	e.do(e.admin, "GET", "/api/admin/sso/sync?inactiveDays=-1", nil, 400, "bad_inactive_days", nil)
	e.do(e.admin, "GET", "/scim/v2/Users", nil, 501, "scim_not_implemented", nil)
}

func (e *ssoEnv) tokenStatus(tok string) int {
	e.t.Helper()
	req, _ := http.NewRequest("GET", e.srv.URL+"/api/me", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestSSOOnlyRevokesLocalTokens(t *testing.T) {
	e := newSSOEnv(t)
	ctx := context.Background()
	bobTok, err := api.CreateToken(ctx, e.core, "bob", "ci", 30)
	if err != nil {
		t.Fatal(err)
	}
	rootTok, err := api.CreateToken(ctx, e.core, "root", "ops", 30)
	if err != nil {
		t.Fatal(err)
	}
	e.setClaims("s-1", "zhang", "zhang@corp.example", true, "sre-staff")
	e.ssoLogin("")
	ssoTok, err := api.CreateToken(ctx, e.core, "zhang", "mcp", 30)
	if err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{bobTok, rootTok, ssoTok} {
		if st := e.tokenStatus(tok); st != 200 {
			t.Fatalf("token unusable before sso only: %d", st)
		}
	}

	e.configure(func(c map[string]any) { c["ssoOnly"] = true; c["breakGlassUsers"] = []string{"root"} })
	if st := e.tokenStatus(bobTok); st != 401 {
		t.Fatalf("local token still works under sso only: %d", st)
	}
	if e.tokenStatus(rootTok) != 200 || e.tokenStatus(ssoTok) != 200 {
		t.Fatal("break-glass or sso token revoked")
	}
	if e.auditCount("sso.local_tokens_revoke") != 1 {
		t.Fatal("token revocation not audited")
	}
	var detail []byte
	if err := e.pool.QueryRow(ctx, `SELECT detail FROM audit_log WHERE action='sso.local_tokens_revoke'`).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(detail), `"bob"`) || strings.Contains(string(detail), `"root"`) {
		t.Fatalf("audit detail: %s", detail)
	}
	// No new tokens for non-break-glass local accounts while it stays on.
	if _, err := api.CreateToken(ctx, e.core, "bob", "ci", 30); err == nil {
		t.Fatal("token issued to local account under sso only")
	}
	if _, err := api.CreateToken(ctx, e.core, "zhang", "mcp2", 30); err != nil {
		t.Fatalf("sso account refused a token: %v", err)
	}
	// Saving again without changes revokes nothing new and logs nothing new.
	e.configure(func(c map[string]any) { c["ssoOnly"] = true; c["breakGlassUsers"] = []string{"root"} })
	if e.auditCount("sso.local_tokens_revoke") != 1 {
		t.Fatal("empty revocation audited")
	}
	// Turning it off again allows tokens; revoked ones stay revoked.
	e.configure(func(c map[string]any) { c["ssoOnly"] = false })
	if e.tokenStatus(bobTok) != 401 {
		t.Fatal("revoked token came back")
	}
	if _, err := api.CreateToken(ctx, e.core, "bob", "ci", 30); err != nil {
		t.Fatalf("token refused after sso only off: %v", err)
	}
}
