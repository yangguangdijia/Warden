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

// PlatformRoles are the only roles an account can hold. "lead" (团队负责人) is
// derived from team memberships: it only applies to the teams whose membership
// carries it, and an account holds it exactly when at least one membership does.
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
	Teams              []Membership  `json:"teams"`
	Roles              []string      `json:"roles"`
	Scopes             charter.Scope `json:"scopes"`
	Disabled           bool          `json:"disabled"`
	AuthSource         string        `json:"authSource"`
	DepartedAt         *time.Time    `json:"departedAt,omitempty"`
	MustChangePassword bool          `json:"mustChangePassword"`
	CreatedAt          time.Time     `json:"createdAt"`
	LastLoginAt        *time.Time    `json:"lastLoginAt,omitempty"`
}

// Spec describes a new account or a patch to one. Nil fields are unchanged.
type Spec struct {
	Username    string  `json:"username,omitempty"`
	DisplayName *string `json:"displayName,omitempty"`
	Team        *string `json:"team,omitempty"`
	// Teams replaces every membership. Team (when also given and listed) picks
	// the primary team; otherwise the first listed team is primary.
	Teams  *[]Membership  `json:"teams,omitempty"`
	Roles  *[]string      `json:"roles,omitempty"`
	Scopes *charter.Scope `json:"scopes,omitempty"`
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

// Membership is one team of an account.
type Membership struct {
	Team   string `json:"team"`
	Lead   bool   `json:"lead"`
	Source string `json:"source,omitempty"` // manual | sso
}

var teamRE = regexp.MustCompile(`^[^\s,;'"<>]{1,64}$`)

// NormMemberships trims, validates and de-duplicates memberships (a duplicate
// team keeps lead if any copy has it). The result is sorted by team.
func NormMemberships(in []Membership) ([]Membership, error) {
	out := []Membership{}
	for _, m := range in {
		m.Team = strings.TrimSpace(m.Team)
		if m.Team == "" {
			continue
		}
		if !teamRE.MatchString(m.Team) {
			return nil, httpx.Errf(http.StatusBadRequest, "bad_team", "团队名称无效：%s", m.Team)
		}
		if i := slices.IndexFunc(out, func(o Membership) bool { return o.Team == m.Team }); i >= 0 {
			out[i].Lead = out[i].Lead || m.Lead
			continue
		}
		if m.Source != "sso" {
			m.Source = "manual"
		}
		out = append(out, m)
	}
	slices.SortFunc(out, func(a, b Membership) int { return strings.Compare(a.Team, b.Team) })
	return out, nil
}

// withLeadRole makes the "lead" role mirror memberships.
func withLeadRole(roles []string, ms []Membership) []string {
	out := slices.DeleteFunc(slices.Clone(roles), func(r string) bool { return r == "lead" })
	if slices.ContainsFunc(ms, func(m Membership) bool { return m.Lead }) {
		out = append(out, "lead")
	}
	slices.Sort(out)
	return out
}

func primaryOf(ms []Membership, want string) string {
	if want != "" && slices.ContainsFunc(ms, func(m Membership) bool { return m.Team == want }) {
		return want
	}
	if len(ms) > 0 {
		return ms[0].Team
	}
	return ""
}

// SetMemberships replaces an account's memberships inside tx. Rows kept from
// SSO keep their source; new rows take the source given on the membership.
// When the account leaves its primary team, the primary team moves to one of
// the remaining teams (the first by name), or is cleared when none is left;
// the change is audited under actor.
func SetMemberships(ctx context.Context, tx pgx.Tx, actor, userID string, ms []Membership) error {
	if err := ManageMemberships(ctx, tx); err != nil {
		return err
	}
	teams := make([]string, 0, len(ms))
	for _, m := range ms {
		teams = append(teams, m.Team)
		if _, err := tx.Exec(ctx, `INSERT INTO user_teams(user_id, team, is_lead, source) VALUES ($1,$2,$3,$4)
			ON CONFLICT (user_id, team) DO UPDATE SET is_lead=EXCLUDED.is_lead`, userID, m.Team, m.Lead, m.Source); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM user_teams WHERE user_id=$1 AND NOT (team = ANY($2::text[]))`, userID, teams); err != nil {
		return err
	}
	return reassignPrimary(ctx, tx, actor, userID)
}

// reassignPrimary keeps users.team pointing at a team the account still belongs to.
func reassignPrimary(ctx context.Context, tx pgx.Tx, actor, userID string) error {
	var from, to string
	err := tx.QueryRow(ctx, `SELECT u.team, coalesce((SELECT ut.team FROM user_teams ut WHERE ut.user_id=u.id ORDER BY ut.team LIMIT 1),'')
		FROM users u WHERE u.id=$1 AND u.team<>'' AND NOT EXISTS (SELECT 1 FROM user_teams ut WHERE ut.user_id=u.id AND ut.team=u.team)`, userID).Scan(&from, &to)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE users SET team=$2, updated_at=now() WHERE id=$1`, userID, to); err != nil {
		return err
	}
	return audit.Append(ctx, tx, audit.Entry{Actor: actor, Action: "user.primary_team.reassign", Target: "user:" + userID,
		Detail: map[string]any{"from": from, "to": to}})
}

// ManageMemberships tells the users.team compatibility trigger that this
// transaction maintains user_teams itself.
func ManageMemberships(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT set_config('warden.memberships_managed', 'on', true)`)
	return err
}

func memberships(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, id string) ([]Membership, error) {
	rows, err := q.Query(ctx, `SELECT team, is_lead, source FROM user_teams WHERE user_id::text=$1 ORDER BY team`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Membership{}
	for rows.Next() {
		var m Membership
		if err := rows.Scan(&m.Team, &m.Lead, &m.Source); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func teamNames(ms []Membership) []string {
	out := []string{}
	for _, m := range ms {
		out = append(out, m.Team)
	}
	return out
}

// resolveTeams works out the memberships, primary team and roles a spec asks
// for, given the account's current state. Legacy clients send only team and
// roles (with "lead" meaning lead of that team).
func resolveTeams(spec Spec, curTeam string, cur []Membership, roles []string, rolesGiven bool) ([]Membership, string, []string, error) {
	ms := cur
	team := curTeam
	switch {
	case spec.Teams != nil:
		var err error
		if ms, err = NormMemberships(*spec.Teams); err != nil {
			return nil, "", nil, err
		}
		want := team
		if spec.Team != nil {
			want = strings.TrimSpace(*spec.Team)
		}
		team = primaryOf(ms, want)
		return ms, team, withLeadRole(roles, ms), nil
	case spec.Team != nil:
		team = strings.TrimSpace(*spec.Team)
		if err := ValidateRoleTeam(roles, team); err != nil {
			return nil, "", nil, err
		}
		if team == "" {
			return []Membership{}, "", withLeadRole(roles, nil), nil
		}
		var err error
		ms, err = NormMemberships([]Membership{{Team: team, Lead: slices.Contains(roles, "lead")}})
		return ms, team, roles, err
	case rolesGiven:
		// Roles-only patch: adding "lead" makes the primary team led; removing
		// it clears every lead flag.
		if err := ValidateRoleTeam(roles, team); err != nil {
			return nil, "", nil, err
		}
		hadLead := slices.ContainsFunc(cur, func(m Membership) bool { return m.Lead })
		wantLead := slices.Contains(roles, "lead")
		if hadLead != wantLead {
			ms = slices.Clone(cur)
			for i := range ms {
				ms[i].Lead = wantLead && ms[i].Team == team
			}
		}
		return ms, team, withLeadRole(roles, ms), nil
	}
	return ms, team, withLeadRole(roles, ms), nil
}

const accountCols = `id, username, display_name, team, roles, scopes, disabled, must_change_password, created_at, last_login_at, auth_source, departed_at`

func scanAccount(row pgx.Row) (*Account, error) {
	a := &Account{Teams: []Membership{}}
	err := row.Scan(&a.ID, &a.Username, &a.DisplayName, &a.Team, &a.Roles, &a.Scopes, &a.Disabled, &a.MustChangePassword, &a.CreatedAt, &a.LastLoginAt, &a.AuthSource, &a.DepartedAt)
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
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	all, err := s.Pool.Query(ctx, `SELECT user_id::text, team, is_lead, source FROM user_teams ORDER BY team`)
	if err != nil {
		return nil, err
	}
	defer all.Close()
	byID := map[string]*Account{}
	for _, a := range out {
		byID[a.ID] = a
	}
	for all.Next() {
		var id string
		var m Membership
		if err := all.Scan(&id, &m.Team, &m.Lead, &m.Source); err != nil {
			return nil, err
		}
		if a := byID[id]; a != nil {
			a.Teams = append(a.Teams, m)
		}
	}
	return out, all.Err()
}

// Get returns one account by id.
func (s Service) Get(ctx context.Context, id string) (*Account, error) {
	if !grants.IsUUID(id) {
		return nil, httpx.Errf(http.StatusNotFound, "user_not_found", "用户不存在")
	}
	a, err := scanAccount(s.Pool.QueryRow(ctx, `SELECT `+accountCols+` FROM users WHERE id=$1`, id))
	if err != nil {
		return nil, err
	}
	a.Teams, err = memberships(ctx, s.Pool, a.ID)
	return a, err
}

// Create adds an account with a temporary password the user must change.
// It fails if the username exists. The temporary password is returned once.
func (s Service) Create(ctx context.Context, actor string, spec Spec) (*Account, string, error) {
	username := strings.ToLower(strings.TrimSpace(spec.Username))
	if !usernameRE.MatchString(username) {
		return nil, "", httpx.Errf(http.StatusBadRequest, "bad_username", "用户名需为 2–64 位小写字母、数字或 . _ -，以字母或数字开头")
	}
	display, roles, scope := username, []string{}, charter.Scope{}
	if spec.DisplayName != nil && strings.TrimSpace(*spec.DisplayName) != "" {
		display = strings.TrimSpace(*spec.DisplayName)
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
	if spec.Teams == nil && spec.Team == nil {
		empty := ""
		spec.Team = &empty
	}
	ms, team, roles, err := resolveTeams(spec, "", []Membership{}, roles, spec.Roles != nil)
	if err != nil {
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
		if err := SetMemberships(ctx, tx, actor, a.ID, ms); err != nil {
			return err
		}
		a.Teams = ms
		return audit.Append(ctx, tx, audit.Entry{Actor: actor, Action: "user.create", Target: "user:" + a.ID,
			Detail: map[string]any{"username": username, "team": team, "teams": ms, "roles": roles, "scopes": scope}})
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
		display, roles, scope := cur.DisplayName, cur.Roles, cur.Scopes
		if spec.DisplayName != nil && strings.TrimSpace(*spec.DisplayName) != "" {
			display = strings.TrimSpace(*spec.DisplayName)
		}
		if spec.Roles != nil {
			if roles, err = normRoles(*spec.Roles); err != nil {
				return err
			}
		}
		if spec.Scopes != nil {
			scope = normScope(*spec.Scopes)
		}
		curMs, err := memberships(ctx, tx, cur.ID)
		if err != nil {
			return err
		}
		ms, team, roles, err := resolveTeams(spec, cur.Team, curMs, roles, spec.Roles != nil)
		if err != nil {
			return err
		}
		if err := SetMemberships(ctx, tx, actor, cur.ID, ms); err != nil {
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
		a.Teams = ms
		rightsChanged := !slices.Equal(cur.Roles, roles) || team != cur.Team || !membershipsEqual(curMs, ms) || !scopeEqual(cur.Scopes, scope)
		if rightsChanged {
			if err := revokeCredentials(ctx, tx, cur.ID, ""); err != nil {
				return err
			}
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: actor, Action: "user.update", Target: "user:" + cur.ID, Detail: map[string]any{
			"before":             map[string]any{"displayName": cur.DisplayName, "team": cur.Team, "teams": curMs, "roles": cur.Roles, "scopes": cur.Scopes},
			"after":              map[string]any{"displayName": display, "team": team, "teams": ms, "roles": roles, "scopes": scope},
			"credentialsRevoked": rightsChanged}})
	})
	return a, err
}

func membershipsEqual(a, b []Membership) bool {
	return slices.EqualFunc(a, b, func(x, y Membership) bool { return x.Team == y.Team && x.Lead == y.Lead })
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
		ms := []Membership{}
		if team != "" {
			ms = []Membership{{Team: team, Lead: slices.Contains(roles, "lead"), Source: "manual"}}
		}
		if err := SetMemberships(ctx, tx, "system:cli", id, ms); err != nil {
			return err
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
