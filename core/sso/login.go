package sso

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/core/users"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/ids"
)

// Service runs the login flow against the stored configuration.
type Service struct {
	Pool   *pgxpool.Pool
	Client *Client
}

// New returns a service with a fresh OIDC client.
func New(pool *pgxpool.Pool) *Service { return &Service{Pool: pool, Client: NewClient()} }

// LoginError is a refused sign-in. Code is stable for the login page; Message
// is shown to the user; Detail goes to the audit log only.
type LoginError struct {
	Code, Message, Detail string
}

func (e *LoginError) Error() string { return e.Message }

func refuse(code, msg, detail string) *LoginError {
	return &LoginError{Code: code, Message: msg, Detail: detail}
}

// Begin starts an authorization-code + PKCE flow. It returns the IdP URL to
// redirect to and the state value to bind to the browser in a cookie.
func (s *Service) Begin(ctx context.Context, redirectURI, next string) (authURL, state string, err error) {
	cfg, err := LoadConfig(ctx, s.Pool)
	if err != nil {
		return "", "", err
	}
	if !cfg.Enabled {
		return "", "", refuse("sso_disabled", "企业账号登录未启用", "")
	}
	d, err := s.Client.Discover(ctx, cfg.Issuer)
	if err != nil {
		return "", "", refuse("idp_unavailable", "暂时无法连接企业身份服务，请稍后重试或联系管理员", err.Error())
	}
	state, nonce, verifier := ids.Secret(32), ids.Secret(32), ids.Secret(48)
	if _, err := s.Pool.Exec(ctx, `DELETE FROM sso_login_states WHERE expires_at < now()`); err != nil {
		return "", "", err
	}
	if _, err := s.Pool.Exec(ctx, `INSERT INTO sso_login_states(state_hash, nonce, code_verifier, next_path, expires_at)
		VALUES ($1,$2,$3,$4, now() + interval '10 minutes')`, ids.SHA256(state), nonce, verifier, SafeNext(next)); err != nil {
		return "", "", err
	}
	u, err := url.Parse(d.AuthorizationEndpoint)
	if err != nil {
		return "", "", err
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", cfg.ClientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", strings.Join(cfg.Scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", PKCEChallenge(verifier))
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u.String(), state, nil
}

// SafeNext keeps only same-site relative paths.
func SafeNext(next string) string {
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.HasPrefix(next, "/\\") || strings.ContainsAny(next, "\r\n") {
		return "/"
	}
	return next
}

// Result is a completed sign-in.
type Result struct {
	UserID, Username, Next string
	Created                bool
}

// Complete validates the callback (state bound to the browser cookie, one-time
// use, 10-minute lifetime), redeems the code, verifies the ID token and signs
// the user in, creating or syncing the account. Refusals are audited.
func (s *Service) Complete(ctx context.Context, redirectURI, code, state, cookieState string) (*Result, error) {
	if state == "" || cookieState == "" || !constEq(state, cookieState) {
		return nil, s.deny(ctx, refuse("bad_state", "登录请求已失效，请重新登录", "state 与浏览器不匹配"), "")
	}
	var nonce, verifier, next string
	var live bool
	err := s.Pool.QueryRow(ctx, `DELETE FROM sso_login_states WHERE state_hash=$1 RETURNING nonce, code_verifier, next_path, expires_at > now()`, ids.SHA256(state)).
		Scan(&nonce, &verifier, &next, &live)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, s.deny(ctx, refuse("bad_state", "登录请求已失效，请重新登录", "state 不存在或已使用"), "")
	}
	if err != nil {
		return nil, err
	}
	if !live {
		return nil, s.deny(ctx, refuse("bad_state", "登录请求已超时，请重新登录", "state 已过期"), "")
	}
	cfg, err := LoadConfig(ctx, s.Pool)
	if err != nil {
		return nil, err
	}
	if !cfg.Enabled {
		return nil, refuse("sso_disabled", "企业账号登录未启用", "")
	}
	if code == "" {
		return nil, s.deny(ctx, refuse("no_code", "企业身份服务没有完成登录", "回调缺少 code"), "")
	}
	d, err := s.Client.Discover(ctx, cfg.Issuer)
	if err != nil {
		return nil, s.deny(ctx, refuse("idp_unavailable", "暂时无法连接企业身份服务", err.Error()), "")
	}
	secret, err := openSecret(cfg.secretSealed)
	if err != nil {
		return nil, s.deny(ctx, refuse("sso_misconfigured", "企业账号登录配置有误，请联系管理员", err.Error()), "")
	}
	tok, err := s.Client.Exchange(ctx, d, cfg.ClientID, secret, code, verifier, redirectURI)
	if err != nil {
		return nil, s.deny(ctx, refuse("token_failed", "企业身份服务拒绝了登录，请重试", err.Error()), "")
	}
	claims, err := s.Client.VerifyIDToken(ctx, d, tok.IDToken, cfg.ClientID, nonce)
	if err != nil {
		return nil, s.deny(ctx, refuse("bad_token", "登录凭证校验失败，请重试", err.Error()), "")
	}
	sub := claims.String("sub")
	if d.UserinfoEndpoint != "" && tok.AccessToken != "" && needsUserinfo(cfg, claims) {
		info, err := s.Client.UserInfo(ctx, d, tok.AccessToken, sub)
		if err != nil {
			return nil, s.deny(ctx, refuse("userinfo_failed", "读取企业账号信息失败，请重试", err.Error()), sub)
		}
		for k, v := range info {
			if _, ok := claims[k]; !ok {
				claims[k] = v
			}
		}
	}
	id := Identity{Issuer: cfg.Issuer, Subject: sub, Email: strings.ToLower(strings.TrimSpace(claims.String(cfg.ClaimEmail))),
		Username: claims.String(cfg.ClaimUsername), Name: claims.String(cfg.ClaimName), Groups: claims.Strings(cfg.ClaimGroups)}
	if v, ok := claims["email_verified"].(bool); ok {
		id.EmailVerified = &v
	}
	res, err := s.SignIn(ctx, cfg, id)
	if err != nil {
		var le *LoginError
		if errors.As(err, &le) {
			return nil, s.deny(ctx, le, sub)
		}
		return nil, err
	}
	res.Next = next
	return res, nil
}

func needsUserinfo(cfg *Config, c Claims) bool {
	for _, n := range []string{cfg.ClaimUsername, cfg.ClaimEmail, cfg.ClaimGroups} {
		if n != "" && c.lookup(n) == nil {
			return true
		}
	}
	return false
}

func constEq(a, b string) bool {
	x, y := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return x == y
}

func (s *Service) deny(ctx context.Context, le *LoginError, subject string) error {
	_ = audit.Append(ctx, s.Pool, audit.Entry{Actor: "sso:" + shortHash(subject), Action: "sso.login_denied", Target: "sso:login",
		Detail: map[string]any{"code": le.Code, "reason": le.Detail}})
	return le
}

func shortHash(s string) string {
	if s == "" {
		return "anonymous"
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}

// Identity is what the IdP asserted about the person.
type Identity struct {
	Issuer, Subject, Email, Username, Name string
	EmailVerified                          *bool
	Groups                                 []string
}

var usernameBad = regexp.MustCompile(`[^a-z0-9._-]+`)

// candidateUsername derives a valid local username from the IdP claims.
func candidateUsername(id Identity) string {
	u := strings.ToLower(strings.TrimSpace(id.Username))
	if u == "" {
		u = id.Email
	}
	if at := strings.IndexByte(u, '@'); at > 0 {
		u = u[:at]
	}
	u = strings.Trim(usernameBad.ReplaceAllString(u, "-"), "-._")
	if len(u) > 56 {
		u = u[:56]
	}
	if len(u) < 2 {
		u = "sso-" + shortHash(id.Issuer+"|"+id.Subject)
	}
	return u
}

// emailAllowed applies the domain allow-list. With a list configured, the
// email must be present, not explicitly unverified, and in a listed domain.
func emailAllowed(cfg *Config, id Identity) bool {
	if len(cfg.AllowedDomains) == 0 {
		return true
	}
	if id.EmailVerified != nil && !*id.EmailVerified {
		return false
	}
	at := strings.LastIndexByte(id.Email, '@')
	return at > 0 && slices.Contains(cfg.AllowedDomains, id.Email[at+1:])
}

// mapped resolves IdP groups to memberships and platform roles.
func mapped(ctx context.Context, tx pgx.Tx, groups []string) ([]users.Membership, []string, error) {
	ms, err := ListMappings(ctx, tx)
	if err != nil {
		return nil, nil, err
	}
	teams := []users.Membership{}
	roles := []string{}
	for _, m := range ms {
		if !slices.Contains(groups, m.Group) {
			continue
		}
		if m.Team != "" {
			teams = append(teams, users.Membership{Team: m.Team, Lead: m.Lead, Source: "sso"})
		}
		for _, r := range m.Roles {
			if !slices.Contains(roles, r) {
				roles = append(roles, r)
			}
		}
	}
	slices.Sort(roles)
	teams, err = users.NormMemberships(teams)
	return teams, roles, err
}

// SignIn applies the account rules to an asserted identity: domain and
// required-group checks, first-login provisioning (no roles, read-only unless
// a group maps to more), and group → team/role sync on every login. The
// caller creates the browser session for Result.UserID.
func (s *Service) SignIn(ctx context.Context, cfg *Config, id Identity) (*Result, error) {
	if !emailAllowed(cfg, id) {
		return nil, refuse("domain_not_allowed", "该企业账号的邮箱域不在允许范围内", "email domain "+domainOf(id.Email))
	}
	if len(cfg.RequiredGroups) > 0 && !slices.ContainsFunc(cfg.RequiredGroups, func(g string) bool { return slices.Contains(id.Groups, g) }) {
		return nil, refuse("not_in_required_group", "你的企业账号未被授权使用本系统，请联系管理员", "不在必需组内")
	}
	res := &Result{}
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if err := users.ManageMemberships(ctx, tx); err != nil {
			return err
		}
		var userID string
		var disabled bool
		var departed bool
		err := tx.QueryRow(ctx, `SELECT u.id, u.disabled, u.departed_at IS NOT NULL FROM user_identities i JOIN users u ON u.id=i.user_id
			WHERE i.issuer=$1 AND i.subject=$2 FOR UPDATE OF u`, id.Issuer, id.Subject).Scan(&userID, &disabled, &departed)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			userID, err = s.provision(ctx, tx, cfg, id, res)
			if err != nil {
				return err
			}
		case err != nil:
			return err
		case disabled || departed:
			return refuse("account_disabled", "账号已停用，请联系管理员", "本地账号已停用或已标记离职")
		}
		if err := syncRights(ctx, tx, userID, id.Groups); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE user_identities SET last_login_at=now(), email=$3, groups=$4 WHERE issuer=$1 AND subject=$2`,
			id.Issuer, id.Subject, id.Email, nonNil(id.Groups)); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `UPDATE users SET last_login_at=now(), email=CASE WHEN $2<>'' THEN $2 ELSE email END WHERE id=$1 RETURNING username`,
			userID, id.Email).Scan(&res.Username); err != nil {
			return err
		}
		res.UserID = userID
		return audit.Append(ctx, tx, audit.Entry{Actor: "user:" + res.Username, Action: "sso.login", Target: "user:" + userID,
			Detail: map[string]any{"issuer": id.Issuer, "groups": nonNil(id.Groups), "created": res.Created}})
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func domainOf(email string) string {
	if at := strings.LastIndexByte(email, '@'); at >= 0 {
		return email[at+1:]
	}
	return ""
}

func (s *Service) provision(ctx context.Context, tx pgx.Tx, cfg *Config, id Identity, res *Result) (string, error) {
	// Optional link to an existing account by verified email. Break-glass
	// accounts are never linked, so the emergency path stays local.
	if cfg.LinkByEmail && id.Email != "" && id.EmailVerified != nil && *id.EmailVerified {
		var uid, uname string
		var disabled bool
		err := tx.QueryRow(ctx, `SELECT id, username, disabled FROM users WHERE lower(email)=$1 AND NOT (lower(username)=ANY($2::text[]))
			AND NOT EXISTS (SELECT 1 FROM user_identities i WHERE i.user_id=users.id AND i.issuer=$3) ORDER BY created_at LIMIT 2 FOR UPDATE`,
			id.Email, cfg.BreakGlassUsers, id.Issuer).Scan(&uid, &uname, &disabled)
		if err == nil {
			if disabled {
				return "", refuse("account_disabled", "账号已停用，请联系管理员", "关联的本地账号已停用")
			}
			if _, err := tx.Exec(ctx, `INSERT INTO user_identities(issuer, subject, user_id, email) VALUES ($1,$2,$3,$4)`, id.Issuer, id.Subject, uid, id.Email); err != nil {
				return "", err
			}
			return uid, audit.Append(ctx, tx, audit.Entry{Actor: "system:sso", Action: "sso.user_link", Target: "user:" + uid,
				Detail: map[string]any{"username": uname, "issuer": id.Issuer, "by": "email"}})
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return "", err
		}
	}
	if !cfg.AutoCreate {
		return "", refuse("no_account", "尚未为你开通账号，请联系管理员", "未开启自动建号")
	}
	base := candidateUsername(id)
	username := base
	for i := 0; ; i++ {
		var taken bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE lower(username)=$1)`, username).Scan(&taken); err != nil {
			return "", err
		}
		if !taken {
			break
		}
		if i >= 3 {
			return "", fmt.Errorf("无法为企业账号分配用户名")
		}
		suffix := shortHash(fmt.Sprintf("%s|%s|%d", id.Issuer, id.Subject, i))[:6]
		username = strings.TrimRight(base[:min(len(base), 56)], "-._") + "-" + suffix
	}
	display := strings.TrimSpace(id.Name)
	if display == "" {
		display = username
	}
	var uid string
	if err := tx.QueryRow(ctx, `INSERT INTO users(username, display_name, email, auth_source) VALUES ($1,$2,$3,'sso') RETURNING id`,
		username, display, id.Email).Scan(&uid); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO user_identities(issuer, subject, user_id, email) VALUES ($1,$2,$3,$4)`, id.Issuer, id.Subject, uid, id.Email); err != nil {
		return "", err
	}
	res.Created = true
	return uid, audit.Append(ctx, tx, audit.Entry{Actor: "system:sso", Action: "sso.user_provision", Target: "user:" + uid,
		Detail: map[string]any{"username": username, "issuer": id.Issuer}})
}

// syncRights recomputes the SSO-sourced memberships and roles from groups.
// Manually granted memberships and roles are kept. The last enabled admin is
// never demoted by a sync.
func syncRights(ctx context.Context, tx pgx.Tx, userID string, groups []string) error {
	wantTeams, wantRoles, err := mapped(ctx, tx, groups)
	if err != nil {
		return err
	}
	var roles, ssoRoles []string
	var primary string
	if err := tx.QueryRow(ctx, `SELECT roles, sso_roles, team FROM users WHERE id=$1 FOR UPDATE`, userID).Scan(&roles, &ssoRoles, &primary); err != nil {
		return err
	}
	beforeRows, err := tx.Query(ctx, `SELECT team, is_lead, source FROM user_teams WHERE user_id=$1 ORDER BY team`, userID)
	if err != nil {
		return err
	}
	var before []users.Membership
	for beforeRows.Next() {
		var m users.Membership
		if err := beforeRows.Scan(&m.Team, &m.Lead, &m.Source); err != nil {
			beforeRows.Close()
			return err
		}
		before = append(before, m)
	}
	beforeRows.Close()
	// Desired memberships: manual rows stay; sso rows follow the mapping. A
	// manual row for a mapped team keeps its source and gains lead if mapped.
	next := []users.Membership{}
	for _, m := range before {
		if m.Source == "manual" {
			if i := slices.IndexFunc(wantTeams, func(w users.Membership) bool { return w.Team == m.Team }); i >= 0 {
				m.Lead = m.Lead || wantTeams[i].Lead
			}
			next = append(next, m)
		}
	}
	for _, w := range wantTeams {
		if !slices.ContainsFunc(next, func(m users.Membership) bool { return m.Team == w.Team }) {
			next = append(next, w)
		}
	}
	next, err = users.NormMemberships(next)
	if err != nil {
		return err
	}
	for i := range next { // NormMemberships defaults source to manual; restore sso.
		if j := slices.IndexFunc(wantTeams, func(w users.Membership) bool { return w.Team == next[i].Team }); j >= 0 &&
			!slices.ContainsFunc(before, func(b users.Membership) bool { return b.Team == next[i].Team && b.Source == "manual" }) {
			next[i].Source = "sso"
		}
	}
	newRoles := []string{}
	for _, r := range roles {
		if r != "lead" && !slices.Contains(ssoRoles, r) {
			newRoles = append(newRoles, r)
		}
	}
	for _, r := range wantRoles {
		if !slices.Contains(newRoles, r) {
			newRoles = append(newRoles, r)
		}
	}
	kept := []string{}
	if slices.Contains(roles, "admin") && !slices.Contains(newRoles, "admin") {
		var others int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM users WHERE 'admin'=ANY(roles) AND NOT disabled AND id<>$1`, userID).Scan(&others); err != nil {
			return err
		}
		if others == 0 {
			newRoles = append(newRoles, "admin")
			kept = append(kept, "admin")
		}
	}
	if slices.ContainsFunc(next, func(m users.Membership) bool { return m.Lead }) {
		newRoles = append(newRoles, "lead")
	}
	slices.Sort(newRoles)
	newRoles = slices.Compact(newRoles)
	if !slices.Contains(teamsOf(next), primary) {
		primary = ""
		if len(next) > 0 {
			primary = next[0].Team
		}
	}
	if err := users.SetMemberships(ctx, tx, "system:sso", userID, next); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE user_teams SET source=$3 WHERE user_id=$1 AND team=ANY($2::text[])`, userID, teamsOf(filterSource(next, "sso")), "sso"); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE users SET roles=$2, sso_roles=$3, team=$4, updated_at=now() WHERE id=$1`, userID, newRoles, wantRoles, primary); err != nil {
		return err
	}
	changed := !slices.Equal(roles, newRoles) || !slices.EqualFunc(before, next, func(a, b users.Membership) bool { return a.Team == b.Team && a.Lead == b.Lead })
	if !changed {
		return nil
	}
	detail := map[string]any{"groups": nonNil(groups), "before": map[string]any{"roles": roles, "teams": nonNilMs(before)},
		"after": map[string]any{"roles": newRoles, "teams": next}}
	if len(kept) > 0 {
		detail["keptLastAdmin"] = true
	}
	return audit.Append(ctx, tx, audit.Entry{Actor: "system:sso", Action: "sso.groups_sync", Target: "user:" + userID, Detail: detail})
}

func nonNilMs(v []users.Membership) []users.Membership {
	if v == nil {
		return []users.Membership{}
	}
	return v
}

func teamsOf(ms []users.Membership) []string {
	out := []string{}
	for _, m := range ms {
		out = append(out, m.Team)
	}
	return out
}

func filterSource(ms []users.Membership, src string) []users.Membership {
	out := []users.Membership{}
	for _, m := range ms {
		if m.Source == src {
			out = append(out, m)
		}
	}
	return out
}
