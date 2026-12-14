// Package users owns built-in account lifecycle: first-run admin bootstrap,
// admin-managed accounts, password changes and credential revocation.
//
// Every mutation runs in one transaction with its audit entry, so an account
// change that cannot be audited does not happen.
package users

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/ids"
)

// Password bounds. bcrypt silently truncates past 72 bytes, so longer input is
// rejected instead of being accepted with a weaker effective secret.
const (
	MinPassword = 12
	MaxPassword = 72
	bcryptCost  = 12
)

// PlatformRoles are the only roles an account can hold. "lead" (团队负责人) only
// applies to the account's own team and therefore requires a team.
var PlatformRoles = []string{"admin", "security", "auditor", "lead"}

// ValidateRoleTeam enforces role/team invariants: a team lead must belong to a team.
func ValidateRoleTeam(roles []string, team string) error {
	if slices.Contains(roles, "lead") && strings.TrimSpace(team) == "" {
		return httpx.Errf(http.StatusBadRequest, "lead_requires_team", "团队负责人必须填写所属团队")
	}
	return nil
}

var usernameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,63}$`)

// Account is the admin view of a user. It never carries a password hash.
type Account struct {
	ID                 string        `json:"id"`
	Username           string        `json:"username"`
	DisplayName        string        `json:"displayName"`
	Team               string        `json:"team"`
	Roles              []string      `json:"roles"`
	Scopes             charter.Scope `json:"scopes"`
	Disabled           bool          `json:"disabled"`
	MustChangePassword bool          `json:"mustChangePassword"`
	CreatedAt          time.Time     `json:"createdAt"`
	LastLoginAt        *time.Time    `json:"lastLoginAt,omitempty"`
}

// Spec describes a new account or a patch to one. Nil fields are unchanged.
type Spec struct {
	Username    string         `json:"username,omitempty"`
	DisplayName *string        `json:"displayName,omitempty"`
	Team        *string        `json:"team,omitempty"`
	Roles       *[]string      `json:"roles,omitempty"`
	Scopes      *charter.Scope `json:"scopes,omitempty"`
}

// Service manages accounts.
type Service struct{ Pool *pgxpool.Pool }

// ValidatePassword enforces the length policy.
func ValidatePassword(p string) error {
	if len(p) < MinPassword || len(p) > MaxPassword {
		return httpx.Errf(http.StatusBadRequest, "weak_password", "密码长度需为 %d–%d 字节", MinPassword, MaxPassword)
	}
	return nil
}

// HashPassword validates and hashes a password.
func HashPassword(p string) (string, error) {
	if err := ValidatePassword(p); err != nil {
		return "", err
	}
	b, err := bcrypt.GenerateFromPassword([]byte(p), bcryptCost)
	return string(b), err
}

// TemporaryPassword returns a random password that satisfies the policy.
func TemporaryPassword() string { return ids.Secret(18) } // 24 URL-safe chars

func normRoles(in []string) ([]string, error) {
	out := []string{}
	for _, r := range in {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if !slices.Contains(PlatformRoles, r) {
			return nil, httpx.Errf(http.StatusBadRequest, "bad_role", "未知角色：%s", r)
		}
		if !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	slices.Sort(out)
	return out, nil
}

func normScope(s charter.Scope) charter.Scope {
	clean := func(in []string) []string {
		out := []string{}
		for _, v := range in {
			if v = strings.TrimSpace(v); v != "" && !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
		return out
	}
	s.Clusters, s.Namespaces, s.Repos, s.Metrics = clean(s.Clusters), clean(s.Namespaces), clean(s.Repos), clean(s.Metrics)
	return s
}

const accountCols = `id, username, display_name, team, roles, scopes, disabled, must_change_password, created_at, last_login_at`

func scanAccount(row pgx.Row) (*Account, error) {
	a := &Account{}
	err := row.Scan(&a.ID, &a.Username, &a.DisplayName, &a.Team, &a.Roles, &a.Scopes, &a.Disabled, &a.MustChangePassword, &a.CreatedAt, &a.LastLoginAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpx.Errf(http.StatusNotFound, "user_not_found", "用户不存在")
	}
	if a.Roles == nil {
		a.Roles = []string{}
	}
	return a, err
}

// List returns every account, newest first.
func (s Service) List(ctx context.Context) ([]*Account, error) {
	rows, err := s.Pool.Query(ctx, `SELECT `+accountCols+` FROM users ORDER BY created_at DESC LIMIT 1000`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Account{}
	for rows.Next() {
		a, err := scanAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Get returns one account by id.
func (s Service) Get(ctx context.Context, id string) (*Account, error) {
	if !grants.IsUUID(id) {
		return nil, httpx.Errf(http.StatusNotFound, "user_not_found", "用户不存在")
	}
	return scanAccount(s.Pool.QueryRow(ctx, `SELECT `+accountCols+` FROM users WHERE id=$1`, id))
}

// Create adds an account with a temporary password the user must change.
// It fails if the username exists. The temporary password is returned once.
func (s Service) Create(ctx context.Context, actor string, spec Spec) (*Account, string, error) {
	username := strings.ToLower(strings.TrimSpace(spec.Username))
	if !usernameRE.MatchString(username) {
		return nil, "", httpx.Errf(http.StatusBadRequest, "bad_username", "用户名需为 2–64 位小写字母、数字或 . _ -，以字母或数字开头")
	}
	display, team, roles, scope := username, "", []string{}, charter.Scope{}
	if spec.DisplayName != nil && strings.TrimSpace(*spec.DisplayName) != "" {
		display = strings.TrimSpace(*spec.DisplayName)
	}
	if spec.Team != nil {
		team = strings.TrimSpace(*spec.Team)
	}
	if spec.Roles != nil {
		var err error
		if roles, err = normRoles(*spec.Roles); err != nil {
			return nil, "", err
		}
	}
	if spec.Scopes != nil {
		scope = normScope(*spec.Scopes)
	}
	if err := ValidateRoleTeam(roles, team); err != nil {
		return nil, "", err
	}
	temp := TemporaryPassword()
	hash, err := HashPassword(temp)
	if err != nil {
		return nil, "", err
	}
	var a *Account
	err = pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE lower(username)=$1)`, username).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return httpx.Errf(http.StatusConflict, "user_exists", "用户名已存在")
		}
		a, err = scanAccount(tx.QueryRow(ctx, `INSERT INTO users(username, display_name, password_hash, team, roles, scopes, must_change_password)
			VALUES ($1,$2,$3,$4,$5,$6,true) RETURNING `+accountCols, username, display, hash, team, roles, scope))
		if err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: actor, Action: "user.create", Target: "user:" + a.ID,
			Detail: map[string]any{"username": username, "team": team, "roles": roles, "scopes": scope}})
	})
	if err != nil {
		return nil, "", err
	}
	return a, temp, nil
}

// lockAdmins serialises changes that could remove the last enabled admin.
func lockAdmins(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(727010)`)
	return err
}

func otherAdmins(ctx context.Context, tx pgx.Tx, id string) (int, error) {
	var n int
	err := tx.QueryRow(ctx, `SELECT count(*) FROM users WHERE 'admin'=ANY(roles) AND NOT disabled AND id<>$1`, id).Scan(&n)
	return n, err
}

// revokeCredentials drops every session and API token of a user inside tx.
func revokeCredentials(ctx context.Context, tx pgx.Tx, id string, keepSession string) error {
	if _, err := tx.Exec(ctx, `DELETE FROM user_sessions WHERE user_id=$1 AND token_hash<>$2`, id, keepSession); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE api_tokens SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, id)
	return err
}

// Update patches display name, team, roles or scopes. Changing roles or scopes
// revokes the account's sessions and tokens so the new rights apply at once.
func (s Service) Update(ctx context.Context, actorID, actor, id string, spec Spec) (*Account, error) {
	var a *Account
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if err := lockAdmins(ctx, tx); err != nil {
			return err
		}
		cur, err := scanAccount(tx.QueryRow(ctx, `SELECT `+accountCols+` FROM users WHERE id::text=$1 FOR UPDATE`, id))
		if err != nil {
			return err
		}
		display, team, roles, scope := cur.DisplayName, cur.Team, cur.Roles, cur.Scopes
		if spec.DisplayName != nil && strings.TrimSpace(*spec.DisplayName) != "" {
			display = strings.TrimSpace(*spec.DisplayName)
		}
		if spec.Team != nil {
			team = strings.TrimSpace(*spec.Team)
		}
		if spec.Roles != nil {
			if roles, err = normRoles(*spec.Roles); err != nil {
				return err
			}
		}
		if spec.Scopes != nil {
			scope = normScope(*spec.Scopes)
		}
		if err := ValidateRoleTeam(roles, team); err != nil {
			return err
		}
		losesAdmin := slices.Contains(cur.Roles, "admin") && !slices.Contains(roles, "admin")
		if losesAdmin && cur.ID == actorID {
			return httpx.Errf(http.StatusConflict, "self_demotion", "不能移除自己的管理员角色")
		}
		if losesAdmin && !cur.Disabled {
			if n, err := otherAdmins(ctx, tx, cur.ID); err != nil {
				return err
			} else if n == 0 {
				return httpx.Errf(http.StatusConflict, "last_admin", "至少需要保留一名启用的管理员")
			}
		}
		a, err = scanAccount(tx.QueryRow(ctx, `UPDATE users SET display_name=$2, team=$3, roles=$4, scopes=$5, updated_at=now() WHERE id=$1 RETURNING `+accountCols,
			cur.ID, display, team, roles, scope))
		if err != nil {
			return err
		}
		rightsChanged := !slices.Equal(cur.Roles, roles) || team != cur.Team || !scopeEqual(cur.Scopes, scope)
		if rightsChanged {
			if err := revokeCredentials(ctx, tx, cur.ID, ""); err != nil {
				return err
			}
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: actor, Action: "user.update", Target: "user:" + cur.ID, Detail: map[string]any{
			"before":             map[string]any{"displayName": cur.DisplayName, "team": cur.Team, "roles": cur.Roles, "scopes": cur.Scopes},
			"after":              map[string]any{"displayName": display, "team": team, "roles": roles, "scopes": scope},
			"credentialsRevoked": rightsChanged}})
	})
	return a, err
}

func scopeEqual(a, b charter.Scope) bool {
	return slices.Equal(a.Clusters, b.Clusters) && slices.Equal(a.Namespaces, b.Namespaces) &&
		slices.Equal(a.Repos, b.Repos) && slices.Equal(a.Metrics, b.Metrics)
}

// SetDisabled disables or re-enables an account. Disabling revokes its
// sessions, API tokens and the execution grants it requested.
func (s Service) SetDisabled(ctx context.Context, actorID, actor, id string, disabled bool) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if err := lockAdmins(ctx, tx); err != nil {
			return err
		}
		cur, err := scanAccount(tx.QueryRow(ctx, `SELECT `+accountCols+` FROM users WHERE id::text=$1 FOR UPDATE`, id))
		if err != nil {
			return err
		}
		if cur.Disabled == disabled {
			return nil
		}
		detail := map[string]any{"username": cur.Username}
		if disabled {
			if cur.ID == actorID {
				return httpx.Errf(http.StatusConflict, "self_disable", "不能禁用自己的账号")
			}
			if slices.Contains(cur.Roles, "admin") {
				if n, err := otherAdmins(ctx, tx, cur.ID); err != nil {
					return err
				} else if n == 0 {
					return httpx.Errf(http.StatusConflict, "last_admin", "至少需要保留一名启用的管理员")
				}
			}
			if err := revokeCredentials(ctx, tx, cur.ID, ""); err != nil {
				return err
			}
			revoked, err := grants.RevokeByRequesterTx(ctx, tx, cur.ID, actor, "账号已禁用")
			if err != nil {
				return err
			}
			detail["revokedGrants"] = revoked
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET disabled=$2, updated_at=now() WHERE id=$1`, cur.ID, disabled); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: actor, Action: map[bool]string{true: "user.disable", false: "user.enable"}[disabled],
			Target: "user:" + cur.ID, Detail: detail})
	})
}

// ResetPassword sets a new temporary password, forces a change at next login
// and revokes existing sessions and tokens. The password is returned once.
func (s Service) ResetPassword(ctx context.Context, actor, id string) (string, error) {
	temp := TemporaryPassword()
	hash, err := HashPassword(temp)
	if err != nil {
		return "", err
	}
	err = pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var uid string
		err := tx.QueryRow(ctx, `UPDATE users SET password_hash=$2, must_change_password=true, password_changed_at=now(), updated_at=now()
			WHERE id::text=$1 RETURNING id`, id, hash).Scan(&uid)
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.Errf(http.StatusNotFound, "user_not_found", "用户不存在")
		}
		if err != nil {
			return err
		}
		if err := revokeCredentials(ctx, tx, uid, ""); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: actor, Action: "user.password_reset", Target: "user:" + uid})
	})
	if err != nil {
		return "", err
	}
	return temp, nil
}

// ChangeOwnPassword verifies the current password and sets a new one, keeping
// only the caller's current session. It clears the forced-change flag.
func (s Service) ChangeOwnPassword(ctx context.Context, userID, sessionHash, current, next string) error {
	if err := ValidatePassword(next); err != nil {
		return err
	}
	if current == next {
		return httpx.Errf(http.StatusBadRequest, "same_password", "新密码不能与当前密码相同")
	}
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var hash, username string
		if err := tx.QueryRow(ctx, `SELECT password_hash, username FROM users WHERE id=$1 AND NOT disabled FOR UPDATE`, userID).Scan(&hash, &username); err != nil {
			return httpx.Errf(http.StatusUnauthorized, "unauthenticated", "请先登录")
		}
		if hash == "" || bcrypt.CompareHashAndPassword([]byte(hash), []byte(current)) != nil {
			return httpx.Errf(http.StatusBadRequest, "bad_current_password", "当前密码不正确")
		}
		newHash, err := HashPassword(next)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET password_hash=$2, must_change_password=false, password_changed_at=now(), updated_at=now() WHERE id=$1`, userID, newHash); err != nil {
			return err
		}
		if err := revokeCredentials(ctx, tx, userID, sessionHash); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "user:" + username, Action: "user.password_change", Target: "user:" + userID})
	})
}

// UpsertCLI creates an account from the CLI, or replaces it only when update is
// true. Replacing an account revokes its sessions and tokens.
func (s Service) UpsertCLI(ctx context.Context, username, display, password, team string, roles []string, scope charter.Scope, update bool) error {
	username = strings.ToLower(strings.TrimSpace(username))
	if !usernameRE.MatchString(username) {
		return errors.New("用户名需为 2–64 位小写字母、数字或 . _ -，以字母或数字开头")
	}
	roles, err := normRoles(roles)
	if err != nil {
		return err
	}
	if err := ValidateRoleTeam(roles, team); err != nil {
		return err
	}
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	if display == "" {
		display = username
	}
	scope = normScope(scope)
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var id string
		replaced := false
		err := tx.QueryRow(ctx, `SELECT id FROM users WHERE lower(username)=$1 FOR UPDATE`, username).Scan(&id)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			if err := tx.QueryRow(ctx, `INSERT INTO users(username, display_name, password_hash, team, roles, scopes, password_changed_at)
				VALUES ($1,$2,$3,$4,$5,$6,now()) RETURNING id`, username, display, hash, team, roles, scope).Scan(&id); err != nil {
				return err
			}
		case err != nil:
			return err
		case !update:
			return errors.New("用户已存在；如需覆盖请加 -update")
		default:
			replaced = true
			if _, err := tx.Exec(ctx, `UPDATE users SET display_name=$2, password_hash=$3, team=$4, roles=$5, scopes=$6, disabled=false,
				must_change_password=false, password_changed_at=now(), updated_at=now() WHERE id=$1`, id, display, hash, team, roles, scope); err != nil {
				return err
			}
			if err := revokeCredentials(ctx, tx, id, ""); err != nil {
				return err
			}
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "system:cli", Action: map[bool]string{true: "user.replace", false: "user.create"}[replaced],
			Target: "user:" + id, Detail: map[string]any{"username": username, "team": team, "roles": roles, "scopes": scope}})
	})
}

// FindID resolves a username to an id.
func (s Service) FindID(ctx context.Context, username string) (string, error) {
	var id string
	err := s.Pool.QueryRow(ctx, `SELECT id FROM users WHERE lower(username)=lower($1)`, username).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", errors.New("用户不存在")
	}
	return id, err
}
