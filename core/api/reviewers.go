package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/notify"
	"github.com/yangguangdijia/warden/core/plans"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/db"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// humanWrite rejects API tokens on governance writes: reviewer policy, approval groups, delegations and
// notification channels change who may authorize execution or receive notices, so only a person's own
// login session may change them.
func humanWrite(r *http.Request) error {
	if r.Method != http.MethodGet && sessionFrom(r.Context()) == "" {
		return httpx.Errf(http.StatusForbidden, "session_required", "请在本人登录会话中操作，API 令牌不能修改评审与通知设置")
	}
	return nil
}

func ledgerRole(u *bots.User) bool { return u.Has("admin") || u.Has("security") || u.Has("auditor") }

type approvalGroup struct {
	ID      string            `json:"id"`
	Name    string            `json:"name"`
	Team    string            `json:"team"`
	Members []plans.Candidate `json:"members"`
	UsedBy  int               `json:"usedBy"`
}

func (s *Server) reviewerRoutes(api *http.ServeMux) {
	notifier := notify.Service{Pool: s.pool}

	// ---- 评审策略 ----
	api.Handle("GET /api/bots/{id}/review-policy", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		botID := r.PathValue("id")
		if err := s.canSeeBot(r.Context(), u, botID); err != nil {
			return err
		}
		policy, err := plans.LoadReviewPolicy(r.Context(), s.pool, botID)
		if err != nil {
			return err
		}
		canEdit, _, err := s.canEditReviewPolicy(r.Context(), u, botID)
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"policy": policy, "canEdit": canEdit})
	}))
	api.Handle("PUT /api/bots/{id}/review-policy", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		if err := humanWrite(r); err != nil {
			return err
		}
		botID := r.PathValue("id")
		if err := s.canSeeBot(r.Context(), u, botID); err != nil {
			return err
		}
		var in plans.ReviewPolicy
		if err := httpx.Decode(r, 1<<12, &in); err != nil {
			return err
		}
		in.BotID = botID
		if err := in.Validate(); err != nil {
			return err
		}
		canEdit, team, err := s.canEditReviewPolicy(r.Context(), u, botID)
		if err != nil {
			return err
		}
		if !canEdit {
			return httpx.Errf(http.StatusForbidden, "forbidden", "只有 Bot 负责人、团队负责人或管理员能修改评审策略")
		}
		if (in.Source == plans.SourceLead || in.Source == plans.SourceGroup) && team == "" {
			return httpx.Errf(http.StatusBadRequest, "invalid_review_policy", "个人 Bot 没有团队，只能由负责人评审（本人提交时转管理员）")
		}
		err = db.Tx(r.Context(), s.pool, func(tx pgx.Tx) error {
			if in.Source == plans.SourceGroup {
				var okGroup bool
				if err := tx.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM approval_groups WHERE id::text=$1 AND team=$2)`, in.GroupID, team).Scan(&okGroup); err != nil {
					return err
				}
				if !okGroup {
					return httpx.Errf(http.StatusBadRequest, "invalid_review_policy", "审批组必须属于该 Bot 的团队")
				}
			}
			if _, err := tx.Exec(r.Context(), `INSERT INTO bot_review_policies(bot_id,reviewer_source,group_id,required_approvals,high_risk_security,remind_after_hours,escalate_after_hours,updated_by,updated_at)
				VALUES ($1,$2,NULLIF($3::text,'')::uuid,$4,$5,$6,$7,$8,now())
				ON CONFLICT (bot_id) DO UPDATE SET reviewer_source=EXCLUDED.reviewer_source, group_id=EXCLUDED.group_id, required_approvals=EXCLUDED.required_approvals,
				high_risk_security=EXCLUDED.high_risk_security, remind_after_hours=EXCLUDED.remind_after_hours, escalate_after_hours=EXCLUDED.escalate_after_hours,
				updated_by=EXCLUDED.updated_by, updated_at=now()`, botID, in.Source, in.GroupID, in.RequiredApprovals, in.HighRiskSecurity,
				in.RemindAfterHours, in.EscalateAfterHours, u.ID); err != nil {
				return err
			}
			return audit.Append(r.Context(), tx, audit.Entry{Actor: "user:" + u.Username, Action: "bot.review_policy.update", Target: "bot:" + botID,
				Detail: map[string]any{"reviewerSource": in.Source, "groupId": in.GroupID, "requiredApprovals": in.RequiredApprovals,
					"highRiskSecurity": in.HighRiskSecurity, "remindAfterHours": in.RemindAfterHours, "escalateAfterHours": in.EscalateAfterHours}})
		})
		if err != nil {
			return err
		}
		policy, err := plans.LoadReviewPolicy(r.Context(), s.pool, botID)
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"policy": policy, "canEdit": true})
	}))

	// ---- 审批组 ----
	api.Handle("GET /api/approval-groups", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		groups, err := s.listGroups(r.Context(), u)
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"groups": groups, "canManage": u.Has("admin") || len(u.LeadTeamList()) > 0})
	}))
	api.Handle("GET /api/approval-groups/candidates", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		team := strings.TrimSpace(r.URL.Query().Get("team"))
		if team == "" {
			team = u.Team
		}
		if !u.Has("admin") && !u.InTeam(team) {
			return httpx.Errf(http.StatusForbidden, "forbidden", "只能查看本团队成员")
		}
		people, err := teamMembers(r.Context(), s.pool, team)
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"members": people})
	}))
	saveGroup := func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		if err := humanWrite(r); err != nil {
			return err
		}
		var in struct {
			Name    string   `json:"name"`
			Team    string   `json:"team"`
			Members []string `json:"members"`
		}
		if err := httpx.Decode(r, 1<<14, &in); err != nil {
			return err
		}
		in.Name, in.Team = strings.TrimSpace(in.Name), strings.TrimSpace(in.Team)
		id := r.PathValue("id")
		if in.Name == "" || utf8.RuneCountInString(in.Name) > 64 || len(in.Members) > 50 {
			return httpx.Errf(http.StatusBadRequest, "invalid_group", "请填写 1–64 字的名称，成员最多 50 人")
		}
		var result approvalGroup
		err := db.Tx(r.Context(), s.pool, func(tx pgx.Tx) error {
			if id != "" {
				if err := tx.QueryRow(r.Context(), `SELECT team FROM approval_groups WHERE id::text=$1 FOR UPDATE`, id).Scan(&in.Team); err != nil {
					return httpx.Errf(http.StatusNotFound, "group_not_found", "审批组不存在")
				}
			}
			if in.Team == "" {
				in.Team = u.Team
			}
			if !u.Has("admin") && !u.LeadOf(in.Team) {
				return httpx.Errf(http.StatusForbidden, "forbidden", "只有管理员或本团队负责人能管理审批组")
			}
			if in.Team == "" {
				return httpx.Errf(http.StatusBadRequest, "invalid_group", "审批组必须属于一个团队")
			}
			var n int
			if err := tx.QueryRow(r.Context(), `SELECT count(*) FROM users WHERE id::text=ANY($1) AND EXISTS (SELECT 1 FROM user_teams ut WHERE ut.user_id=users.id AND ut.team=$2) AND NOT disabled`, in.Members, in.Team).Scan(&n); err != nil {
				return err
			}
			members := slices.Compact(slices.Sorted(slices.Values(in.Members)))
			if n != len(members) {
				return httpx.Errf(http.StatusBadRequest, "invalid_group", "审批组成员必须是本团队的有效账号")
			}
			if id == "" {
				if err := tx.QueryRow(r.Context(), `INSERT INTO approval_groups(name,team,created_by) VALUES ($1,$2,$3) RETURNING id::text`, in.Name, in.Team, u.ID).Scan(&id); err != nil {
					if strings.Contains(err.Error(), "duplicate key") {
						return httpx.Errf(http.StatusConflict, "group_exists", "本团队已有同名审批组")
					}
					return err
				}
			} else if _, err := tx.Exec(r.Context(), `UPDATE approval_groups SET name=$2, updated_at=now() WHERE id::text=$1`, id, in.Name); err != nil {
				if strings.Contains(err.Error(), "duplicate key") {
					return httpx.Errf(http.StatusConflict, "group_exists", "本团队已有同名审批组")
				}
				return err
			}
			if _, err := tx.Exec(r.Context(), `DELETE FROM approval_group_members WHERE group_id::text=$1 AND NOT (user_id::text=ANY($2))`, id, members); err != nil {
				return err
			}
			if _, err := tx.Exec(r.Context(), `INSERT INTO approval_group_members(group_id,user_id) SELECT $1::uuid, m::uuid FROM unnest($2::text[]) m ON CONFLICT DO NOTHING`, id, members); err != nil {
				return err
			}
			result = approvalGroup{ID: id, Name: in.Name, Team: in.Team}
			return audit.Append(r.Context(), tx, audit.Entry{Actor: "user:" + u.Username, Action: "approval_group.save", Target: "approval_group:" + id,
				Detail: map[string]any{"name": in.Name, "team": in.Team, "members": members}})
		})
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"group": result})
	}
	api.Handle("POST /api/approval-groups", h(saveGroup))
	api.Handle("PUT /api/approval-groups/{id}", h(saveGroup))
	api.Handle("DELETE /api/approval-groups/{id}", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		if err := humanWrite(r); err != nil {
			return err
		}
		id := r.PathValue("id")
		return okOr(w, db.Tx(r.Context(), s.pool, func(tx pgx.Tx) error {
			var team string
			var used int
			if err := tx.QueryRow(r.Context(), `SELECT g.team, (SELECT count(*) FROM bot_review_policies p WHERE p.group_id=g.id) FROM approval_groups g WHERE g.id::text=$1 FOR UPDATE`, id).Scan(&team, &used); err != nil {
				return httpx.Errf(http.StatusNotFound, "group_not_found", "审批组不存在")
			}
			if !u.Has("admin") && !u.LeadOf(team) {
				return httpx.Errf(http.StatusForbidden, "forbidden", "只有管理员或本团队负责人能管理审批组")
			}
			if used > 0 {
				return httpx.Errf(http.StatusConflict, "group_in_use", "仍有 %d 个 Bot 的评审策略在使用该审批组，请先修改策略", used)
			}
			if _, err := tx.Exec(r.Context(), `DELETE FROM approval_groups WHERE id::text=$1`, id); err != nil {
				return err
			}
			return audit.Append(r.Context(), tx, audit.Entry{Actor: "user:" + u.Username, Action: "approval_group.delete", Target: "approval_group:" + id})
		}))
	}))

	// ---- 审批代理 ----
	api.Handle("GET /api/me/delegations", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		list, err := s.listDelegations(r.Context(), u.ID)
		if err != nil {
			return err
		}
		people := []plans.Candidate{}
		for _, team := range u.MemberTeams() {
			members, err := teamMembers(r.Context(), s.pool, team)
			if err != nil {
				return err
			}
			people = append(people, members...)
		}
		candidates := []plans.Candidate{}
		seen := map[string]bool{}
		for _, p := range people {
			if p.ID == u.ID || seen[p.ID] {
				continue
			}
			seen[p.ID] = true
			if okd, err := plans.QualifiedDelegate(r.Context(), s.pool, u.ID, p.ID); err != nil {
				return err
			} else if okd {
				candidates = append(candidates, p)
			}
		}
		return ok(w, map[string]any{"delegations": list, "candidates": candidates})
	}))
	api.Handle("POST /api/me/delegations", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		if err := humanWrite(r); err != nil {
			return err
		}
		var in struct {
			DelegateID string    `json:"delegateId"`
			StartsAt   time.Time `json:"startsAt"`
			EndsAt     time.Time `json:"endsAt"`
			Reason     string    `json:"reason"`
		}
		if err := httpx.Decode(r, 1<<12, &in); err != nil {
			return err
		}
		in.Reason = strings.TrimSpace(in.Reason)
		if in.DelegateID == u.ID || !in.EndsAt.After(in.StartsAt) || in.EndsAt.Sub(in.StartsAt) > 90*24*time.Hour ||
			in.EndsAt.Before(time.Now()) || utf8.RuneCountInString(in.Reason) > 200 {
			return httpx.Errf(http.StatusBadRequest, "invalid_delegation", "请选择他人作为代理人，结束时间须晚于开始时间与当前时间，最长 90 天")
		}
		qualified, err := plans.QualifiedDelegate(r.Context(), s.pool, u.ID, in.DelegateID)
		if err != nil {
			return err
		}
		if !qualified {
			return httpx.Errf(http.StatusBadRequest, "invalid_delegate", "代理人须为同团队、有审批资格的有效账号")
		}
		var id string
		err = db.Tx(r.Context(), s.pool, func(tx pgx.Tx) error {
			if err := tx.QueryRow(r.Context(), `INSERT INTO review_delegations(user_id,delegate_id,starts_at,ends_at,reason) VALUES ($1,$2,$3,$4,$5) RETURNING id::text`,
				u.ID, in.DelegateID, in.StartsAt, in.EndsAt, in.Reason).Scan(&id); err != nil {
				return err
			}
			return audit.Append(r.Context(), tx, audit.Entry{Actor: "user:" + u.Username, Action: "review.delegation.create", Target: "delegation:" + id,
				Detail: map[string]any{"delegateId": in.DelegateID, "startsAt": in.StartsAt, "endsAt": in.EndsAt}})
		})
		if err != nil {
			return err
		}
		httpx.JSON(w, http.StatusCreated, map[string]any{"id": id})
		return nil
	}))
	api.Handle("DELETE /api/me/delegations/{id}", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		if err := humanWrite(r); err != nil {
			return err
		}
		id := r.PathValue("id")
		return okOr(w, db.Tx(r.Context(), s.pool, func(tx pgx.Tx) error {
			tag, err := tx.Exec(r.Context(), `UPDATE review_delegations SET revoked_at=now() WHERE id::text=$1 AND user_id=$2 AND revoked_at IS NULL`, id, u.ID)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return httpx.Errf(http.StatusNotFound, "delegation_not_found", "代理设置不存在")
			}
			return audit.Append(r.Context(), tx, audit.Entry{Actor: "user:" + u.Username, Action: "review.delegation.revoke", Target: "delegation:" + id})
		}))
	}))

	// ---- 通知偏好 ----
	api.Handle("GET /api/me/notify-preferences", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		prefs, options, err := notifier.Preferences(r.Context(), u.ID)
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"preferences": prefs, "channels": options, "types": notify.Types})
	}))
	api.Handle("PUT /api/me/notify-preferences", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		if err := humanWrite(r); err != nil {
			return err
		}
		var in notify.Preferences
		if err := httpx.Decode(r, 1<<12, &in); err != nil {
			return err
		}
		prefs, err := notifier.SetPreferences(r.Context(), u.ID, "user:"+u.Username, in)
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"preferences": prefs})
	}))

	// ---- 通知渠道（管理员） ----
	admin := func(fn func(http.ResponseWriter, *http.Request, *bots.User) error) http.Handler {
		return h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
			if !u.Has("admin") {
				return httpx.Errf(http.StatusForbidden, "forbidden", "需要管理员角色")
			}
			if err := humanWrite(r); err != nil {
				return err
			}
			return fn(w, r, u)
		})
	}
	api.Handle("GET /api/notify/channels", admin(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		channels, err := notifier.ListChannels(r.Context())
		if err != nil {
			return err
		}
		settings, err := notifier.Settings(r.Context())
		if err != nil {
			return err
		}
		var failed int
		_ = s.pool.QueryRow(r.Context(), `SELECT count(*) FROM notify_outbox WHERE state='failed' AND created_at>now()-interval '7 days'`).Scan(&failed)
		return ok(w, map[string]any{"channels": channels, "settings": settings, "failedLast7d": failed})
	}))
	saveChannel := func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var in notify.Channel
		if err := httpx.Decode(r, 1<<14, &in); err != nil {
			return err
		}
		in.ID = r.PathValue("id")
		channel, err := notifier.SaveChannel(r.Context(), u.ID, "user:"+u.Username, in)
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"channel": channel})
	}
	api.Handle("POST /api/notify/channels", admin(saveChannel))
	api.Handle("PUT /api/notify/channels/{id}", admin(saveChannel))
	api.Handle("DELETE /api/notify/channels/{id}", admin(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		return okOr(w, notifier.DeleteChannel(r.Context(), "user:"+u.Username, r.PathValue("id")))
	}))
	api.Handle("PUT /api/notify/settings", admin(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var in notify.Settings
		if err := httpx.Decode(r, 1<<14, &in); err != nil {
			return err
		}
		settings, err := notifier.SetSettings(r.Context(), u.ID, "user:"+u.Username, in)
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"settings": settings})
	}))

	// ---- 方案台账（admin / security / auditor 只读） ----
	api.Handle("GET /api/v3/plan-ledger", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		if !ledgerRole(u) {
			return httpx.Errf(http.StatusForbidden, "forbidden", "方案台账仅对管理员、安全与审计角色开放")
		}
		items, err := s.planLedger(r.Context(), r.URL.Query().Get("status"), limit(r, 100))
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"plans": items, "readOnly": !u.Has("admin") && !u.Has("security")})
	}))
}

func (s *Server) canEditReviewPolicy(ctx context.Context, u *bots.User, botID string) (bool, string, error) {
	var owner, team string
	if err := s.pool.QueryRow(ctx, `SELECT owner_id::text, team FROM bots WHERE id::text=$1`, botID).Scan(&owner, &team); err != nil {
		return false, "", httpx.Errf(http.StatusNotFound, "bot_not_found", "Bot 不存在或无权访问")
	}
	return u.Has("admin") || owner == u.ID || u.LeadOf(team), team, nil
}

func teamMembers(ctx context.Context, q db.Querier, team string) ([]plans.Candidate, error) {
	out := []plans.Candidate{}
	if team == "" {
		return out, nil
	}
	rows, err := q.Query(ctx, `SELECT u.id::text, u.username, CASE WHEN ut.is_lead THEN 'lead' ELSE '' END FROM users u JOIN user_teams ut ON ut.user_id=u.id AND ut.team=$1 WHERE NOT u.disabled ORDER BY u.username`, team)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var c plans.Candidate
		if err := rows.Scan(&c.ID, &c.Username, &c.Source); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Server) listGroups(ctx context.Context, u *bots.User) ([]approvalGroup, error) {
	rows, err := s.pool.Query(ctx, `SELECT g.id::text, g.name, g.team,
		COALESCE((SELECT json_agg(json_build_object('id',m.user_id::text,'username',x.username,'source',CASE WHEN x.disabled THEN 'disabled' ELSE '' END) ORDER BY x.username)
			FROM approval_group_members m JOIN users x ON x.id=m.user_id WHERE m.group_id=g.id),'[]'),
		(SELECT count(*) FROM bot_review_policies p WHERE p.group_id=g.id)
		FROM approval_groups g WHERE $1 OR g.team=ANY($2::text[]) ORDER BY g.team, g.name`, ledgerRole(u), u.MemberTeams())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []approvalGroup{}
	for rows.Next() {
		var g approvalGroup
		if err := rows.Scan(&g.ID, &g.Name, &g.Team, &g.Members, &g.UsedBy); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

type delegation struct {
	ID           string    `json:"id"`
	DelegateID   string    `json:"delegateId"`
	DelegateName string    `json:"delegateName"`
	StartsAt     time.Time `json:"startsAt"`
	EndsAt       time.Time `json:"endsAt"`
	Reason       string    `json:"reason"`
	Active       bool      `json:"active"`
	Incoming     bool      `json:"incoming"`
}

func (s *Server) listDelegations(ctx context.Context, userID string) ([]delegation, error) {
	rows, err := s.pool.Query(ctx, `SELECT d.id::text, CASE WHEN d.user_id=$1 THEN d.delegate_id ELSE d.user_id END::text,
		CASE WHEN d.user_id=$1 THEN de.username ELSE pr.username END, d.starts_at, d.ends_at, d.reason,
		now()>=d.starts_at AND now()<d.ends_at, d.delegate_id=$1
		FROM review_delegations d JOIN users de ON de.id=d.delegate_id JOIN users pr ON pr.id=d.user_id
		WHERE (d.user_id=$1 OR d.delegate_id=$1) AND d.revoked_at IS NULL AND d.ends_at>now() ORDER BY d.starts_at`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []delegation{}
	for rows.Next() {
		var d delegation
		if err := rows.Scan(&d.ID, &d.DelegateID, &d.DelegateName, &d.StartsAt, &d.EndsAt, &d.Reason, &d.Active, &d.Incoming); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

type ledgerItem struct {
	PlanID      string    `json:"planId"`
	Revision    int       `json:"revision"`
	Bot         string    `json:"bot"`
	Team        string    `json:"team"`
	RequestedBy string    `json:"requestedBy"`
	Status      string    `json:"status"`
	Input       string    `json:"input"`
	Reviewers   []string  `json:"reviewers"`
	Approvals   int       `json:"approvals"`
	Required    int       `json:"requiredApprovals"`
	DecidedBy   string    `json:"decidedBy,omitempty"`
	OnBehalfOf  string    `json:"onBehalfOf,omitempty"`
	CreatedAt   time.Time `json:"createdAt"`
	Escalated   bool      `json:"escalated"`
}

var ledgerStatuses = []string{"", "pending_review", "awaiting_reviewer", "needs_clarification", "approved", "rejected", "changes_requested", "expired"}

func (s *Server) planLedger(ctx context.Context, status string, n int) ([]ledgerItem, error) {
	if !slices.Contains(ledgerStatuses, status) {
		return nil, httpx.Errf(http.StatusBadRequest, "invalid_status", "未知的方案状态")
	}
	rows, err := s.pool.Query(ctx, `SELECT * FROM (SELECT req.plan_id::text, rev.revision, b.name, req.team, ru.username,
		CASE WHEN dec.decision='approve' THEN 'approved' WHEN dec.decision='reject' THEN 'rejected' WHEN dec.decision='return' THEN 'changes_requested'
		WHEN rev.expires_at<=clock_timestamp() THEN 'expired' ELSE rev.intake_status END AS status,
		left(rev.draft->>'input', 120),
		array(SELECT x.username FROM plan_review_assignments a JOIN users x ON x.id=a.reviewer_id WHERE a.plan_id=rev.plan_id AND a.revision=rev.revision AND a.revoked_at IS NULL ORDER BY x.username),
		(SELECT count(*) FROM plan_approvals v WHERE v.plan_id=rev.plan_id AND v.revision=rev.revision)::int,
		COALESCE(m.required_approvals,1), COALESCE(du.username,''), COALESCE(ob.username,''), rev.created_at, m.escalated_at IS NOT NULL
		FROM plan_requests req JOIN plan_revisions rev ON rev.plan_id=req.plan_id AND rev.revision=req.current_revision
		JOIN bots b ON b.id=req.bot_id JOIN users ru ON ru.id=req.requested_by
		LEFT JOIN plan_review_meta m ON m.plan_id=rev.plan_id AND m.revision=rev.revision
		LEFT JOIN plan_decisions dec ON dec.plan_id=rev.plan_id AND dec.revision=rev.revision
		LEFT JOIN users du ON du.id=dec.reviewer_id LEFT JOIN users ob ON ob.id=dec.on_behalf_of) t
		WHERE $1='' OR status=$1 ORDER BY created_at DESC LIMIT $2`, status, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ledgerItem{}
	for rows.Next() {
		var it ledgerItem
		if err := rows.Scan(&it.PlanID, &it.Revision, &it.Bot, &it.Team, &it.RequestedBy, &it.Status, &it.Input, &it.Reviewers, &it.Approvals,
			&it.Required, &it.DecidedBy, &it.OnBehalfOf, &it.CreatedAt, &it.Escalated); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// reassignAfterDisable moves pending plans off a just-disabled reviewer right away instead of waiting for
// the next scheduler tick. Failures are left to the tick.
func (s *Server) reassignAfterDisable(ctx context.Context) {
	if _, err := (plans.ReviewSweeper{Pool: s.pool}).Sweep(ctx); err != nil && !errors.Is(err, context.Canceled) {
		return
	}
}
