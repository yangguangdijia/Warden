package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/sso"
	"github.com/yangguangdijia/warden/core/users"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/ids"
)

type ctxKey struct{}
type sessionKey struct{}

const cookieName = "warden_session"

// dummyHash equalises login timing for unknown usernames.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("warden-timing-equaliser"), bcrypt.DefaultCost)

func userFrom(ctx context.Context) *bots.User {
	u, _ := ctx.Value(ctxKey{}).(*bots.User)
	return u
}

// sessionFrom returns the hashed session token of a cookie-authenticated
// request, or "" for API-token requests.
func sessionFrom(ctx context.Context) string {
	s, _ := ctx.Value(sessionKey{}).(string)
	return s
}

func (s *Server) loadUser(ctx context.Context, where, arg string) (*bots.User, error) {
	u := &bots.User{}
	var scopes []byte
	err := s.pool.QueryRow(ctx, `SELECT u.id, u.username, u.display_name, u.team, u.roles, u.scopes, u.must_change_password FROM users u `+where+` AND NOT u.disabled`, arg).
		Scan(&u.ID, &u.Username, &u.DisplayName, &u.Team, &u.Roles, &scopes, &u.MustChangePassword)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(scopes, &u.Scopes)
	if err := bots.LoadTeams(ctx, s.pool, u); err != nil {
		return nil, err
	}
	return u, nil
}

// authenticate resolves a session cookie or a Bearer API token. The second
// result is the session hash for cookie sessions.
func (s *Server) authenticate(r *http.Request) (*bots.User, string) {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		hash := ids.SHA256(strings.TrimPrefix(h, "Bearer "))
		u, err := s.loadUser(r.Context(), `JOIN api_tokens t ON t.user_id=u.id WHERE t.token_hash=$1 AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > now())`, hash)
		if err == nil {
			_, _ = s.pool.Exec(r.Context(), `UPDATE api_tokens SET last_used_at=now() WHERE token_hash=$1 AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')`, hash)
			return u, ""
		}
		return nil, ""
	}
	c, err := r.Cookie(cookieName)
	if err != nil {
		return nil, ""
	}
	hash := ids.SHA256(c.Value)
	u, err := s.loadUser(r.Context(), `JOIN user_sessions x ON x.user_id=u.id WHERE x.token_hash=$1 AND x.expires_at > now()`, hash)
	if err != nil {
		return nil, ""
	}
	return u, hash
}

// sameOrigin requires cookie-authenticated writes to come from this host. A
// missing Origin falls back to Referer; with neither, the write is refused.
func (s *Server) sameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		o = r.Header.Get("Referer")
	}
	if o == "" {
		return false
	}
	u, err := url.Parse(o)
	if err != nil || u.Host == "" || !strings.EqualFold(u.Host, r.Host) {
		return false
	}
	return u.Scheme == "https" || (!s.secureCookie && u.Scheme == "http")
}

// passwordChangeAllowed lists what a session that must change its password may call.
func passwordChangeAllowed(r *http.Request) bool {
	switch r.Method + " " + r.URL.Path {
	case "GET /api/me", "POST /api/me/password":
		return true
	}
	return false
}

func (s *Server) requireUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, session := s.authenticate(r)
		if u == nil {
			httpx.Fail(w, httpx.Errf(http.StatusUnauthorized, "unauthenticated", "请先登录"))
			return
		}
		// Cookie-authenticated writes must come from our own origin (CSRF guard).
		if r.Method != http.MethodGet && r.Method != http.MethodHead && session != "" && !s.sameOrigin(r) {
			httpx.Fail(w, httpx.Errf(http.StatusForbidden, "bad_origin", "跨站请求被拒绝"))
			return
		}
		if u.MustChangePassword && !passwordChangeAllowed(r) {
			httpx.Fail(w, httpx.Errf(http.StatusForbidden, "password_change_required", "请先修改初始密码"))
			return
		}
		ctx := context.WithValue(r.Context(), ctxKey{}, u)
		ctx = context.WithValue(ctx, sessionKey{}, session)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) error {
	var req struct{ Username, Password string }
	if err := httpx.Decode(r, 4096, &req); err != nil {
		return err
	}
	if r.Header.Get("Origin") != "" && !s.sameOrigin(r) {
		return httpx.Errf(http.StatusForbidden, "bad_origin", "跨站请求被拒绝")
	}
	var id, hash string
	var isAdmin bool
	err := s.pool.QueryRow(r.Context(), `SELECT id, password_hash, 'admin'=ANY(roles) FROM users WHERE lower(username)=lower($1) AND NOT disabled`, req.Username).Scan(&id, &hash, &isAdmin)
	if allowed, aerr := s.localLoginAllowed(r, req.Username, err == nil && isAdmin); aerr != nil {
		return aerr
	} else if !allowed {
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(req.Password))
		return httpx.Errf(http.StatusForbidden, "sso_only", "已启用仅企业账号登录，请使用企业账号登录")
	}
	if err != nil || hash == "" {
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(req.Password))
		time.Sleep(300 * time.Millisecond)
		return httpx.Errf(http.StatusUnauthorized, "bad_credentials", "用户名或密码错误")
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)) != nil {
		time.Sleep(300 * time.Millisecond)
		slog.Warn("login failed", "user", id)
		return httpx.Errf(http.StatusUnauthorized, "bad_credentials", "用户名或密码错误")
	}
	token := ids.Secret(32)
	if err := pgx.BeginFunc(r.Context(), s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `DELETE FROM user_sessions WHERE expires_at < now()`); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO user_sessions(token_hash, user_id, expires_at) VALUES ($1,$2, now() + interval '12 hours')`, ids.SHA256(token), id); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE users SET last_login_at=now() WHERE id=$1`, id); err != nil {
			return err
		}
		return audit.Append(r.Context(), tx, audit.Entry{Actor: "user:" + req.Username, Action: "user.login", Target: "user:" + id})
	}); err != nil {
		return err
	}
	http.SetCookie(w, s.sessionCookie(token, 12*3600))
	httpx.JSON(w, http.StatusOK, map[string]any{"ok": true})
	return nil
}

func (s *Server) sessionCookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: cookieName, Value: value, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: s.secureCookie, MaxAge: maxAge}
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) error {
	if c, err := r.Cookie(cookieName); err == nil {
		_, _ = s.pool.Exec(r.Context(), `DELETE FROM user_sessions WHERE token_hash=$1`, ids.SHA256(c.Value))
	}
	http.SetCookie(w, s.sessionCookie("", -1))
	httpx.JSON(w, http.StatusOK, map[string]any{"ok": true})
	return nil
}

// CreateUser creates or replaces a local account (CLI break-glass and tests).
// Replacing revokes the account's sessions and tokens.
func CreateUser(ctx context.Context, s *Server, username, display, password, team string, roles []string, scopes map[string][]string) error {
	b, _ := json.Marshal(scopes)
	var scope charter.Scope
	if err := json.Unmarshal(b, &scope); err != nil {
		return err
	}
	return users.Service{Pool: s.pool}.UpsertCLI(ctx, username, display, password, team, roles, scope, true)
}

// CreateToken issues an API token for MCP/automation clients and returns it once.
func CreateToken(ctx context.Context, s *Server, username, name string, days int) (string, error) {
	token := "wdn_" + ids.Secret(32)
	if days < 1 || days > 365 {
		return "", errors.New("-days 需在 1–365 之间")
	}
	if ok, err := sso.TokenAllowed(ctx, s.pool, username); err != nil {
		return "", err
	} else if !ok {
		return "", errors.New("已启用仅企业账号登录，非应急本地账号不能签发 API 令牌")
	}
	tag, err := s.pool.Exec(ctx, `INSERT INTO api_tokens(user_id, name, token_hash, expires_at)
		SELECT id, $2, $3, now() + make_interval(days => $4) FROM users WHERE lower(username)=lower($1) AND NOT disabled`, username, name, ids.SHA256(token), days)
	if err != nil {
		return "", err
	}
	if tag.RowsAffected() == 0 {
		return "", errors.New("用户不存在或已禁用")
	}
	return token, nil
}
