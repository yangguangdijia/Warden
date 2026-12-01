package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/ids"
)

type ctxKey struct{}

const cookieName = "warden_session"

func userFrom(ctx context.Context) *bots.User {
	u, _ := ctx.Value(ctxKey{}).(*bots.User)
	return u
}

func (s *Server) loadUser(ctx context.Context, where, arg string) (*bots.User, error) {
	u := &bots.User{}
	var scopes []byte
	err := s.pool.QueryRow(ctx, `SELECT u.id, u.username, u.display_name, u.team, u.roles, u.scopes FROM users u `+where+` AND NOT u.disabled`, arg).
		Scan(&u.ID, &u.Username, &u.DisplayName, &u.Team, &u.Roles, &scopes)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(scopes, &u.Scopes)
	return u, nil
}

// authenticate resolves a session cookie or a Bearer API token.
func (s *Server) authenticate(r *http.Request) *bots.User {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		hash := ids.SHA256(strings.TrimPrefix(h, "Bearer "))
		u, err := s.loadUser(r.Context(), `JOIN api_tokens t ON t.user_id=u.id WHERE t.token_hash=$1 AND (t.expires_at IS NULL OR t.expires_at > now())`, hash)
		if err == nil {
			_, _ = s.pool.Exec(r.Context(), `UPDATE api_tokens SET last_used_at=now() WHERE token_hash=$1`, hash)
			return u
		}
		return nil
	}
	c, err := r.Cookie(cookieName)
	if err != nil {
		return nil
	}
	u, err := s.loadUser(r.Context(), `JOIN user_sessions x ON x.user_id=u.id WHERE x.token_hash=$1 AND x.expires_at > now()`, ids.SHA256(c.Value))
	if err != nil {
		return nil
	}
	return u
}

func (s *Server) requireUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := s.authenticate(r)
		if u == nil {
			httpx.Fail(w, httpx.Errf(http.StatusUnauthorized, "unauthenticated", "请先登录"))
			return
		}
		// Cookie-authenticated writes must come from our own origin (CSRF guard).
		if r.Method != http.MethodGet && r.Header.Get("Authorization") == "" {
			if o := r.Header.Get("Origin"); o != "" && !strings.HasSuffix(o, "://"+r.Host) {
				httpx.Fail(w, httpx.Errf(http.StatusForbidden, "bad_origin", "跨站请求被拒绝"))
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, u)))
	})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) error {
	var req struct{ Username, Password string }
	if err := httpx.Decode(r, 4096, &req); err != nil {
		return err
	}
	var id, hash string
	err := s.pool.QueryRow(r.Context(), `SELECT id, password_hash FROM users WHERE username=$1 AND NOT disabled`, req.Username).Scan(&id, &hash)
	if err != nil || hash == "" || bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)) != nil {
		time.Sleep(300 * time.Millisecond)
		return httpx.Errf(http.StatusUnauthorized, "bad_credentials", "用户名或密码错误")
	}
	token := ids.Secret(32)
	if _, err := s.pool.Exec(r.Context(), `INSERT INTO user_sessions(token_hash, user_id, expires_at) VALUES ($1,$2, now() + interval '12 hours')`, ids.SHA256(token), id); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: s.secureCookie, MaxAge: 12 * 3600})
	_ = audit.Record(r.Context(), s.pool, audit.Entry{Actor: "user:" + req.Username, Action: "user.login", Target: "user:" + id})
	httpx.JSON(w, http.StatusOK, map[string]any{"ok": true})
	return nil
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) error {
	if c, err := r.Cookie(cookieName); err == nil {
		_, _ = s.pool.Exec(r.Context(), `DELETE FROM user_sessions WHERE token_hash=$1`, ids.SHA256(c.Value))
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1})
	httpx.JSON(w, http.StatusOK, map[string]any{"ok": true})
	return nil
}

// CreateUser adds a local account (used by the CLI).
func CreateUser(ctx context.Context, s *Server, username, display, password, team string, roles []string, scopes map[string][]string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO users(username, display_name, password_hash, team, roles, scopes) VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (username) DO UPDATE SET display_name=$2, password_hash=$3, team=$4, roles=$5, scopes=$6`,
		username, display, string(hash), team, roles, scopes)
	if err == nil {
		err = audit.Record(ctx, s.pool, audit.Entry{Actor: "system:cli", Action: "user.upsert", Target: "user:" + username,
			Detail: map[string]any{"roles": roles, "scopes": scopes, "team": team}})
	}
	return err
}

// CreateToken issues an API token for MCP/automation clients and returns it once.
func CreateToken(ctx context.Context, s *Server, username, name string, days int) (string, error) {
	token := "wdn_" + ids.Secret(32)
	_, err := s.pool.Exec(ctx, `INSERT INTO api_tokens(user_id, name, token_hash, expires_at)
		SELECT id, $2, $3, now() + make_interval(days => $4) FROM users WHERE username=$1`, username, name, ids.SHA256(token), days)
	return token, err
}
