package plans

// 评审人解析与审批资格判断。集中在这里，方案规划部分（plans.go / Draft）不依赖本文件的细节。

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/internal/db"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// Reviewer sources stored on plan_review_assignments.source.
const (
	SourceOwner      = "owner"
	SourceLead       = "lead"
	SourceGroup      = "group"
	SourceAdmin      = "admin"
	SourceSecurity   = "security"
	SourceEscalated  = "escalated"
	SourceReassigned = "reassigned"
)

// ReviewPolicy is a Bot's reviewer policy (bot_review_policies, defaults when absent).
type ReviewPolicy struct {
	BotID              string `json:"botId"`
	Source             string `json:"reviewerSource"`
	GroupID            string `json:"groupId,omitempty"`
	GroupName          string `json:"groupName,omitempty"`
	RequiredApprovals  int    `json:"requiredApprovals"`
	HighRiskSecurity   bool   `json:"highRiskSecurity"`
	RemindAfterHours   int    `json:"remindAfterHours"`
	EscalateAfterHours int    `json:"escalateAfterHours"`
}

// DefaultReviewPolicy keeps the pre-022 behaviour: the Bot owner alone reviews.
func DefaultReviewPolicy(botID string) ReviewPolicy {
	return ReviewPolicy{BotID: botID, Source: SourceOwner, RequiredApprovals: 1, RemindAfterHours: 4, EscalateAfterHours: 24}
}

// Validate checks a policy edit.
func (p ReviewPolicy) Validate() error {
	switch p.Source {
	case SourceOwner, SourceLead:
		if p.GroupID != "" {
			return httpx.Errf(400, "invalid_review_policy", "只有选择审批组时才能指定审批组")
		}
	case SourceGroup:
		if !planIDFormat.MatchString(p.GroupID) {
			return httpx.Errf(400, "invalid_review_policy", "请选择审批组")
		}
	default:
		return httpx.Errf(400, "invalid_review_policy", "评审人来源须为 Bot 负责人、团队负责人或审批组")
	}
	if p.RequiredApprovals < 1 || p.RequiredApprovals > 2 {
		return httpx.Errf(400, "invalid_review_policy", "所需批准人数须为 1 或 2")
	}
	if p.RemindAfterHours < 1 || p.RemindAfterHours > 168 || p.EscalateAfterHours < 1 || p.EscalateAfterHours > 168 ||
		p.EscalateAfterHours <= p.RemindAfterHours {
		return httpx.Errf(400, "invalid_review_policy", "提醒与升级时间须在 1–168 小时之间，且升级晚于提醒")
	}
	return nil
}

// LoadReviewPolicy reads a Bot's policy, falling back to the default.
func LoadReviewPolicy(ctx context.Context, q db.Querier, botID string) (ReviewPolicy, error) {
	p := DefaultReviewPolicy(botID)
	var group, groupName *string
	err := q.QueryRow(ctx, `SELECT p.reviewer_source, p.group_id::text, g.name, p.required_approvals, p.high_risk_security, p.remind_after_hours, p.escalate_after_hours
		FROM bot_review_policies p LEFT JOIN approval_groups g ON g.id=p.group_id WHERE p.bot_id=$1`, botID).
		Scan(&p.Source, &group, &groupName, &p.RequiredApprovals, &p.HighRiskSecurity, &p.RemindAfterHours, &p.EscalateAfterHours)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, nil
	}
	if group != nil {
		p.GroupID = *group
	}
	if groupName != nil {
		p.GroupName = *groupName
	}
	return p, err
}

// readOnlyTools are built-in tools that never change state. Anything else (including MCP tools whose
// risk core cannot see) is treated as a change.
var readOnlyTools = map[string]bool{"metrics.query": true, "git.checkout": true, "sandbox.run": true, "bot.delegate": true}

func stepIsRead(step string) bool {
	return readOnlyTools[step] || strings.Contains(step, ".read.") || strings.HasSuffix(step, ".read") ||
		strings.Contains(step, ".get") || strings.Contains(step, ".list")
}

func mentionsProd(values ...string) bool {
	for _, value := range values {
		v := strings.ToLower(value)
		if strings.Contains(v, "prod") || strings.Contains(v, "生产") || strings.Contains(v, "线上") {
			return true
		}
	}
	return false
}

// highRiskTools are tools whose catalog risk is high; set once at start-up from the gateway catalog.
var highRiskTools atomic.Pointer[map[string]bool]

// SetHighRiskTools records the tools the gateway catalog marks as high risk. A plan that lists one of
// them is high risk regardless of environment.
func SetHighRiskTools(names []string) {
	m := make(map[string]bool, len(names))
	for _, name := range names {
		m[name] = true
	}
	highRiskTools.Store(&m)
}

func isHighRiskTool(name string) bool {
	m := highRiskTools.Load()
	return m != nil && (*m)[name]
}

// PlanRisk classifies a plan for the reviewer policy: "read" when every step only reads, "high" when a
// change targets production or a step is a high-risk tool, "change" otherwise. High-risk plans need
// two distinct approvals (four eyes).
func PlanRisk(steps []string, details Details, scope *charter.Scope) string {
	change := false
	for _, step := range steps {
		if isHighRiskTool(step) {
			return "high"
		}
		if !stepIsRead(step) {
			change = true
		}
	}
	if !change {
		return "read"
	}
	values := []string{details.Environment, details.Target}
	if scope != nil {
		values = append(values, scope.Clusters...)
		values = append(values, scope.Namespaces...)
	}
	if mentionsProd(values...) {
		return "high"
	}
	return "change"
}

// Candidate is one person a revision is assigned to.
type Candidate struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Source   string `json:"source"`
}

// Resolution is the outcome of ResolveReviewers.
type Resolution struct {
	Policy           ReviewPolicy
	Reviewers        []Candidate // regular reviewers, first is the primary reviewer stored on the revision
	Security         []Candidate // security reviewers when the plan needs one
	Fallback         string      // "", lead, group or admin when the configured source had nobody eligible
	Note             string      // human readable explanation for the fallback
	HighRisk         bool
	SecurityRequired bool
}

// Ready reports whether the revision can be reviewed at all.
func (r Resolution) Ready() bool {
	if len(r.Reviewers) < r.Policy.RequiredApprovals {
		return false
	}
	return !r.SecurityRequired || len(r.Security) > 0
}

type botFacts struct {
	team, ownerID, ownerName string
	ownerOK                  bool
}

func loadBotFacts(ctx context.Context, q db.Querier, botID, requesterID string) (botFacts, error) {
	var f botFacts
	err := q.QueryRow(ctx, `SELECT b.team, o.id::text, o.username, (NOT o.disabled AND o.id<>$2 AND b.team<>'' AND EXISTS (SELECT 1 FROM user_teams ut WHERE ut.user_id=o.id AND ut.team=b.team))
		FROM bots b JOIN users o ON o.id=b.owner_id WHERE b.id=$1`, botID, requesterID).Scan(&f.team, &f.ownerID, &f.ownerName, &f.ownerOK)
	return f, err
}

func queryCandidates(ctx context.Context, q db.Querier, source, sql string, args ...any) ([]Candidate, error) {
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Candidate
	for rows.Next() {
		c := Candidate{Source: source}
		if err := rows.Scan(&c.ID, &c.Username); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// tier returns the eligible people of one reviewer source for a Bot, never the requester or a disabled account.
func tier(ctx context.Context, q db.Querier, source string, f botFacts, groupID, requesterID string) ([]Candidate, error) {
	switch source {
	case SourceOwner:
		if f.ownerOK {
			return []Candidate{{ID: f.ownerID, Username: f.ownerName, Source: SourceOwner}}, nil
		}
		return nil, nil
	case SourceLead:
		if f.team == "" {
			return nil, nil
		}
		return queryCandidates(ctx, q, SourceLead, `SELECT id::text, username FROM users
			WHERE EXISTS (SELECT 1 FROM user_teams ut WHERE ut.user_id=users.id AND ut.team=$1 AND ut.is_lead) AND NOT disabled AND id<>$2 ORDER BY username`, f.team, requesterID)
	case SourceGroup:
		if f.team == "" || groupID == "" {
			return nil, nil
		}
		return queryCandidates(ctx, q, SourceGroup, `SELECT u.id::text, u.username FROM approval_group_members m
			JOIN approval_groups g ON g.id=m.group_id JOIN users u ON u.id=m.user_id
			WHERE g.id=$1 AND g.team=$2 AND EXISTS (SELECT 1 FROM user_teams ut WHERE ut.user_id=u.id AND ut.team=g.team) AND NOT u.disabled AND u.id<>$3 ORDER BY u.username`, groupID, f.team, requesterID)
	case SourceAdmin, SourceSecurity:
		return queryCandidates(ctx, q, source, `SELECT id::text, username FROM users
			WHERE $1=ANY(roles) AND NOT disabled AND id<>$2 ORDER BY username`, source, requesterID)
	}
	return nil, nil
}

func appendUnique(list []Candidate, more ...Candidate) []Candidate {
	for _, c := range more {
		if !slices.ContainsFunc(list, func(e Candidate) bool { return e.ID == c.ID }) {
			list = append(list, c)
		}
	}
	return list
}

var fallbackNotes = map[string]string{
	SourceLead:  "配置的评审人不可用或为发起人本人，已转给团队负责人",
	SourceGroup: "配置的评审人不可用或为发起人本人，已转给审批组",
	SourceAdmin: "团队内没有可用评审人，已转给管理员，请尽快为该 Bot 配置评审人",
}

// ResolveReviewers picks who reviews a new revision. The requester is never a reviewer; when the
// configured source has nobody (for example the owner asked for work themselves) it falls back to the
// team lead, then the policy's approval group, then admins. A policy that needs two approvals keeps
// adding fallback tiers until two distinct people are available.
func ResolveReviewers(ctx context.Context, q db.Querier, botID, requesterID string, steps []string, details Details, scope *charter.Scope) (Resolution, error) {
	policy, err := LoadReviewPolicy(ctx, q, botID)
	if err != nil {
		return Resolution{}, err
	}
	facts, err := loadBotFacts(ctx, q, botID, requesterID)
	if err != nil {
		return Resolution{}, err
	}
	res := Resolution{Policy: policy}
	res.HighRisk = PlanRisk(steps, details, scope) == "high"
	if res.HighRisk && res.Policy.RequiredApprovals < 2 {
		res.Policy.RequiredApprovals = 2
	}
	order := []string{policy.Source}
	for _, s := range []string{SourceLead, SourceGroup, SourceAdmin} {
		if s != policy.Source {
			order = append(order, s)
		}
	}
	for i, source := range order {
		if i > 0 && len(res.Reviewers) >= res.Policy.RequiredApprovals {
			break
		}
		people, err := tier(ctx, q, source, facts, policy.GroupID, requesterID)
		if err != nil {
			return Resolution{}, err
		}
		before := len(res.Reviewers)
		res.Reviewers = appendUnique(res.Reviewers, people...)
		if i > 0 && len(res.Reviewers) > before && res.Fallback == "" {
			res.Fallback = source
			res.Note = fallbackNotes[source]
		}
	}
	res.SecurityRequired = res.HighRisk && policy.HighRiskSecurity
	if res.SecurityRequired {
		if res.Security, err = tier(ctx, q, SourceSecurity, facts, "", requesterID); err != nil {
			return Resolution{}, err
		}
		if len(res.Security) == 0 {
			// 没有可用的安全人员：由管理员承担安全复核。
			admins, err := tier(ctx, q, SourceAdmin, facts, "", requesterID)
			if err != nil {
				return Resolution{}, err
			}
			for _, c := range admins {
				res.Security = append(res.Security, Candidate{ID: c.ID, Username: c.Username, Source: SourceSecurity})
			}
			note := "高风险方案需要安全复核，当前没有可用的安全人员，已转给管理员"
			if len(admins) == 0 {
				note = "高风险方案需要安全复核，但当前没有可用的安全人员或管理员"
			}
			res.Note = strings.TrimPrefix(res.Note+"；", "；") + note
		}
	}
	if len(res.Reviewers) > 0 && len(res.Reviewers) < res.Policy.RequiredApprovals && res.Note == "" {
		res.Note = "可用评审人不足所需批准人数"
	}
	return res, nil
}

// Vote is one recorded approval.
type Vote struct {
	ReviewerID   string `json:"reviewerId"`
	Username     string `json:"username,omitempty"`
	OnBehalfOf   string `json:"onBehalfOf,omitempty"`
	OnBehalfName string `json:"onBehalfOfName,omitempty"`
	AsSecurity   bool   `json:"asSecurity"`
}

// Satisfied reports whether the votes meet the requirement: required distinct regular approvals plus,
// when needed, a security approval from yet another person.
func Satisfied(votes []Vote, required int, securityRequired bool) bool {
	regular, security := 0, 0
	seen := map[string]bool{}
	for _, v := range votes {
		person := v.ReviewerID
		if seen[person] || (v.OnBehalfOf != "" && seen["principal:"+v.OnBehalfOf]) {
			continue
		}
		seen[person] = true
		if v.OnBehalfOf != "" {
			seen["principal:"+v.OnBehalfOf] = true
		}
		if v.AsSecurity {
			security++
		} else {
			regular++
		}
	}
	if !securityRequired {
		return regular+security >= required && regular >= 1
	}
	return regular >= required && security >= 1
}

// Eligibility says whether and how the acting user may decide on a revision.
type Eligibility struct {
	CanAct           bool
	Reason           string
	OnBehalfOf       string // assigned reviewer the actor acts for (delegation)
	OnBehalfName     string
	AsSecurity       bool
	Required         int
	SecurityRequired bool
	Votes            []Vote
}

// validAssignment holds when assignment a (holder u, Bot b) is active and its holder still qualifies
// for the source it was assigned through. An admin may hold a security assignment when the plan had to
// be handed to admins because no security reviewer was available.
const validAssignment = `a.revoked_at IS NULL AND NOT u.disabled AND (
		(a.source='owner' AND b.owner_id=u.id AND b.team<>'' AND EXISTS (SELECT 1 FROM user_teams ut WHERE ut.user_id=u.id AND ut.team=b.team)) OR
		(a.source='lead' AND EXISTS (SELECT 1 FROM user_teams ut WHERE ut.user_id=u.id AND ut.team=b.team AND ut.is_lead)) OR
		(a.source='group' AND EXISTS (SELECT 1 FROM user_teams ut WHERE ut.user_id=u.id AND ut.team=b.team) AND EXISTS (SELECT 1 FROM approval_group_members m JOIN approval_groups g ON g.id=m.group_id
			WHERE m.user_id=u.id AND g.team=b.team)) OR
		(a.source='admin' AND 'admin'=ANY(u.roles)) OR
		(a.source='security' AND u.roles && ARRAY['security','admin']::text[]) OR
		(a.source IN ('escalated','reassigned') AND (EXISTS (SELECT 1 FROM user_teams ut WHERE ut.user_id=u.id AND ut.team=b.team) OR 'admin'=ANY(u.roles))))`

// delegateQualifies holds when the delegate me could review this Bot's plans in their own right: owner
// of the Bot, a lead or approval group member of its team, or an admin. A delegate without that standing
// cannot approve through someone else's assignment.
const delegateQualifies = `(EXISTS (SELECT 1 FROM user_teams ut WHERE ut.user_id=me.id AND ut.team=b.team) AND b.team<>'' AND (b.owner_id=me.id OR EXISTS (SELECT 1 FROM user_teams ut WHERE ut.user_id=me.id AND ut.team=b.team AND ut.is_lead) OR EXISTS (SELECT 1 FROM approval_group_members m
		JOIN approval_groups g ON g.id=m.group_id WHERE m.user_id=me.id AND g.team=b.team))) OR 'admin'=ANY(me.roles) OR
		(a.source='security' AND 'security'=ANY(me.roles))`

// Shared by the inbox and the decision-time check, including the extra role
// requirements on delegated security and admin assignments.
const validDelegate = `d.revoked_at IS NULL AND clock_timestamp()>=d.starts_at AND clock_timestamp()<d.ends_at
		AND NOT me.disabled AND (` + delegateQualifies + `)
		AND (a.source<>'security' OR me.roles && ARRAY['security','admin']::text[]) AND (a.source<>'admin' OR 'admin'=ANY(me.roles))`

// eligibilityFor evaluates the actor against the active assignments of the locked revision.
// It re-checks every condition at decision time: an account disabled, moved team, lost its role or left
// the group since assignment can no longer decide, and a delegate must still be inside the window.
func eligibilityFor(ctx context.Context, q db.Querier, actorID string, plan *Plan, botID string) (*Eligibility, error) {
	el := &Eligibility{Required: 1}
	var remind, escalate int
	err := q.QueryRow(ctx, `SELECT required_approvals, security_required, remind_after_hours, escalate_after_hours FROM plan_review_meta WHERE plan_id=$1 AND revision=$2`,
		plan.PlanID, plan.Revision).Scan(&el.Required, &el.SecurityRequired, &remind, &escalate)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	votes, err := loadVotes(ctx, q, plan)
	if err != nil {
		return nil, err
	}
	el.Votes = votes
	if actorID == plan.RequestedBy {
		el.Reason = "发起人不能审批自己的需求"
		return el, nil
	}
	var source string
	err = q.QueryRow(ctx, `SELECT a.source FROM plan_review_assignments a JOIN users u ON u.id=a.reviewer_id JOIN bots b ON b.id=$4
		WHERE a.plan_id=$1 AND a.revision=$2 AND a.reviewer_id=$3 AND `+validAssignment+` ORDER BY a.source='security' LIMIT 1`,
		plan.PlanID, plan.Revision, actorID, botID).Scan(&source)
	if err == nil {
		el.CanAct = true
		el.AsSecurity = source == SourceSecurity
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	} else {
		// Delegation: the actor stands in for an assigned reviewer who delegated inside the window.
		err = q.QueryRow(ctx, `SELECT a.reviewer_id::text, u.username, a.source='security' FROM plan_review_assignments a
			JOIN users u ON u.id=a.reviewer_id JOIN bots b ON b.id=$4
			JOIN review_delegations d ON d.user_id=a.reviewer_id AND d.delegate_id=$3
			JOIN users me ON me.id=$3 AND `+validDelegate+`
			WHERE a.plan_id=$1 AND a.revision=$2 AND a.reviewer_id<>$5 AND `+validAssignment+`
			AND NOT EXISTS (SELECT 1 FROM plan_approvals v WHERE v.plan_id=a.plan_id AND v.revision=a.revision AND v.digest=$6 AND (v.reviewer_id=a.reviewer_id OR v.on_behalf_of=a.reviewer_id))
			ORDER BY a.source='security', u.username LIMIT 1`,
			plan.PlanID, plan.Revision, actorID, botID, plan.RequestedBy, plan.Digest).Scan(&el.OnBehalfOf, &el.OnBehalfName, &el.AsSecurity)
		if errors.Is(err, pgx.ErrNoRows) {
			el.Reason = "你不是本方案当前有效的评审人或其代理人"
			return el, nil
		}
		if err != nil {
			return nil, err
		}
		el.CanAct = true
	}
	for _, v := range votes {
		if v.ReviewerID == actorID || v.OnBehalfOf == actorID {
			el.CanAct, el.Reason = false, "你已批准过本修订，四眼原则要求另一位评审人"
		}
	}
	return el, nil
}

// loadVotes returns the approvals given for the plan's current reviewable digest; votes cast before a
// re-plan no longer count.
func loadVotes(ctx context.Context, q db.Querier, plan *Plan) ([]Vote, error) {
	rows, err := q.Query(ctx, `SELECT v.reviewer_id::text, u.username, COALESCE(v.on_behalf_of::text,''), COALESCE(p.username,''), v.as_security
		FROM plan_approvals v JOIN users u ON u.id=v.reviewer_id LEFT JOIN users p ON p.id=v.on_behalf_of
		WHERE v.plan_id=$1 AND v.revision=$2 AND v.digest=$3 ORDER BY v.approved_at`, plan.PlanID, plan.Revision, plan.Digest)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	votes := []Vote{}
	for rows.Next() {
		var v Vote
		if err := rows.Scan(&v.ReviewerID, &v.Username, &v.OnBehalfOf, &v.OnBehalfName, &v.AsSecurity); err != nil {
			return nil, err
		}
		votes = append(votes, v)
	}
	return votes, rows.Err()
}

// writeAssignments records the meta and the assignment set of a new revision.
func writeAssignments(ctx context.Context, tx pgx.Tx, plan *Plan, res Resolution) error {
	if _, err := tx.Exec(ctx, `INSERT INTO plan_review_meta(plan_id,revision,reviewer_source,fallback,note,required_approvals,high_risk,security_required,remind_after_hours,escalate_after_hours)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, plan.PlanID, plan.Revision, res.Policy.Source, res.Fallback, res.Note, res.Policy.RequiredApprovals,
		res.HighRisk, res.SecurityRequired, res.Policy.RemindAfterHours, res.Policy.EscalateAfterHours); err != nil {
		return err
	}
	if !res.Ready() {
		return nil
	}
	for _, list := range [][]Candidate{res.Reviewers, res.Security} {
		for _, c := range list {
			if _, err := tx.Exec(ctx, `INSERT INTO plan_review_assignments(plan_id,revision,reviewer_id,source) VALUES ($1,$2,$3,$4)
				ON CONFLICT (plan_id,revision,reviewer_id) DO NOTHING`, plan.PlanID, plan.Revision, c.ID, c.Source); err != nil {
				return err
			}
		}
	}
	return nil
}

// ReviewState is the reviewer view attached to a plan response.
type ReviewState struct {
	Source           string      `json:"reviewerSource"`
	Fallback         string      `json:"fallback,omitempty"`
	Note             string      `json:"note,omitempty"`
	Required         int         `json:"requiredApprovals"`
	HighRisk         bool        `json:"highRisk"`
	SecurityRequired bool        `json:"securityRequired"`
	Reviewers        []Candidate `json:"reviewers"`
	Approvals        []Vote      `json:"approvals"`
	RemindedAt       *string     `json:"remindedAt,omitempty"`
	EscalatedAt      *string     `json:"escalatedAt,omitempty"`
	CanDecide        bool        `json:"canDecide"`
	OnBehalfOf       string      `json:"onBehalfOf,omitempty"`
}

func loadReviewState(ctx context.Context, q db.Querier, viewerID string, plan *Plan) (*ReviewState, error) {
	st := &ReviewState{Required: 1, Source: SourceOwner, Reviewers: []Candidate{}}
	err := q.QueryRow(ctx, `SELECT reviewer_source, fallback, note, required_approvals, high_risk, security_required,
		to_char(reminded_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"'), to_char(escalated_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"')
		FROM plan_review_meta WHERE plan_id=$1 AND revision=$2`, plan.PlanID, plan.Revision).
		Scan(&st.Source, &st.Fallback, &st.Note, &st.Required, &st.HighRisk, &st.SecurityRequired, &st.RemindedAt, &st.EscalatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		if plan.Draft.ReviewerID != "" {
			st.Reviewers = append(st.Reviewers, Candidate{ID: plan.Draft.ReviewerID, Source: SourceOwner})
		}
		st.Approvals = []Vote{}
		st.CanDecide = plan.Status == "pending_review" && viewerID == plan.Draft.ReviewerID
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	reviewers, err := queryCandidates(ctx, q, "", `SELECT a.reviewer_id::text, u.username||'|'||a.source FROM plan_review_assignments a JOIN users u ON u.id=a.reviewer_id
		WHERE a.plan_id=$1 AND a.revision=$2 AND a.revoked_at IS NULL ORDER BY a.assigned_at, u.username`, plan.PlanID, plan.Revision)
	if err != nil {
		return nil, err
	}
	for _, c := range reviewers {
		name, source, _ := strings.Cut(c.Username, "|")
		st.Reviewers = append(st.Reviewers, Candidate{ID: c.ID, Username: name, Source: source})
	}
	if st.Approvals, err = loadVotes(ctx, q, plan); err != nil {
		return nil, err
	}
	if plan.Status == "pending_review" {
		var botID string
		if err := q.QueryRow(ctx, `SELECT bot_id::text FROM plan_requests WHERE plan_id=$1`, plan.PlanID).Scan(&botID); err != nil {
			return nil, err
		}
		el, err := eligibilityFor(ctx, q, viewerID, plan, botID)
		if err != nil {
			return nil, err
		}
		st.CanDecide, st.OnBehalfOf = el.CanAct, el.OnBehalfName
	}
	return st, nil
}

// QualifiedDelegate reports whether delegateID may stand in for userID: same team, active, and someone who
// can review in that team (team lead, approval group member, owner of a team Bot, admin or security).
func QualifiedDelegate(ctx context.Context, q db.Querier, userID, delegateID string) (bool, error) {
	var ok bool
	err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users me JOIN users d ON d.id=$2 AND NOT d.disabled
		JOIN user_teams mt ON mt.user_id=me.id JOIN user_teams dt ON dt.user_id=d.id AND dt.team=mt.team
		WHERE me.id=$1 AND d.id<>me.id AND (d.roles && ARRAY['admin','security']::text[] OR dt.is_lead
			OR EXISTS (SELECT 1 FROM approval_group_members m JOIN approval_groups g ON g.id=m.group_id WHERE m.user_id=d.id AND g.team=dt.team)
			OR EXISTS (SELECT 1 FROM bots b WHERE b.owner_id=d.id AND b.team=dt.team)))`, userID, delegateID).Scan(&ok)
	return ok, err
}
