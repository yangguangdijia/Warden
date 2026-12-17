package skills

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
)

type Service struct{ Pool *pgxpool.Pool }
type botState struct {
	ID, Owner, Status string
	Version           int
}

var nameRE = regexp.MustCompile(`^[a-z][a-z0-9-]{1,39}$`)

func privileged(u *bots.User) bool { return u.Has("admin") || u.Has("security") }
func missing() error               { return httpx.Errf(404, "not_found", "记录不存在或无权访问") }
func conflict() error {
	return httpx.Errf(409, "skill_conflict", "技能或 Bot 版本已变化，请刷新后重试")
}
func forbidden() error { return httpx.Errf(403, "forbidden", "没有执行此操作的权限") }
func notFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return missing()
	}
	return err
}

// Mutations take locks in bot -> skill order, including creation and first activation.
func loadBot(ctx context.Context, tx pgx.Tx, u *bots.User, bot string, write bool) (botState, error) {
	var b botState
	sql := `SELECT id,owner_id,status,current_version FROM bots WHERE id::text=$1 AND (owner_id=$2 OR (team<>'' AND team=ANY($3::text[])) OR $4)`
	if write {
		sql += " FOR UPDATE"
	}
	err := tx.QueryRow(ctx, sql, bot, u.ID, u.MemberTeams(), privileged(u)).Scan(&b.ID, &b.Owner, &b.Status, &b.Version)
	return b, notFound(err)
}
func record(ctx context.Context, tx pgx.Tx, u *bots.User, id, action string, details map[string]any) error {
	return audit.Append(ctx, tx, audit.Entry{Actor: "user:" + u.Username, Action: "skill." + action, Target: "skill:" + id, Detail: details})
}

type Version struct {
	ID         string     `json:"skillId"`
	Name       string     `json:"name"`
	Version    int        `json:"version"`
	Active     bool       `json:"active"`
	BotVersion int        `json:"botVersion"`
	Workflow   Workflow   `json:"workflow"`
	Evaluation Evaluation `json:"evaluation"`
	Digest     string     `json:"digest"`
	Status     string     `json:"status"`
	Proposer   string     `json:"proposer"`
	Reviewer   string     `json:"reviewer"`
	Reason     string     `json:"reason"`
	CreatedAt  time.Time  `json:"createdAt"`
	ReviewedAt *time.Time `json:"reviewedAt"`
}
type Catalog struct {
	Versions   []Version   `json:"versions"`
	Candidates []Candidate `json:"candidates"`
	BotVersion int         `json:"botVersion"`
}

func (s Service) Catalog(ctx context.Context, u *bots.User, bot string) (Catalog, error) {
	out := Catalog{Versions: []Version{}, Candidates: []Candidate{}}
	err := pgx.BeginTxFunc(ctx, s.Pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		b, err := loadBot(ctx, tx, u, bot, false)
		if err != nil {
			return err
		}
		out.BotVersion = b.Version
		rows, err := tx.Query(ctx, `SELECT k.id,k.name,v.version,coalesce(k.active_version=v.version,false),v.bot_version,v.workflow,v.evaluation,v.digest,v.status,p.username,coalesce(r.username,''),v.reason,v.created_at,v.reviewed_at FROM learned_skills k JOIN learned_skill_versions v ON v.skill_id=k.id JOIN users p ON p.id=v.proposer LEFT JOIN users r ON r.id=v.reviewer WHERE k.bot_id=$1 ORDER BY v.created_at DESC,k.id,v.version DESC LIMIT 200`, bot)
		if err != nil {
			return err
		}
		out.Versions, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Version])
		if err != nil {
			return err
		}
		out.Candidates, err = candidates(ctx, tx, bot, b.Version)
		return err
	})
	return out, err
}

type Proposal struct {
	Name    string   `json:"name"`
	TaskIDs []string `json:"taskIds"`
}
type Ref struct {
	ID      string `json:"skillId"`
	Version int    `json:"version"`
	Digest  string `json:"digest"`
}

func (s Service) Propose(ctx context.Context, u *bots.User, bot string, p Proposal) (Ref, error) {
	var out Ref
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		b, err := loadBot(ctx, tx, u, bot, true)
		if err != nil {
			return err
		}
		if b.Owner != u.ID && !u.Has("admin") {
			return forbidden()
		}
		if !nameRE.MatchString(p.Name) {
			return httpx.Errf(400, "skill_name", "名称需为 2–40 位小写英文标识")
		}
		w, ev, err := evaluate(ctx, tx, bot, b.Version, p.TaskIDs)
		if err != nil {
			return err
		}
		out.Digest = digest(bot, b.Version, w, ev)
		if _, err = tx.Exec(ctx, `INSERT INTO learned_skills(bot_id,name) VALUES ($1,$2) ON CONFLICT DO NOTHING`, bot, p.Name); err != nil {
			return err
		}
		var pending bool
		if err = tx.QueryRow(ctx, `SELECT k.id,coalesce(max(v.version),0)+1,coalesce(bool_or(v.status='pending'),false) FROM learned_skills k LEFT JOIN learned_skill_versions v ON k.id=v.skill_id WHERE k.bot_id=$1 AND k.name=$2 GROUP BY k.id`, bot, p.Name).Scan(&out.ID, &out.Version, &pending); err != nil {
			return err
		}
		if pending {
			return conflict()
		}
		if _, err = tx.Exec(ctx, `INSERT INTO learned_skill_versions(skill_id,version,bot_version,workflow,evaluation,digest,status,proposer) VALUES($1,$2,$3,$4,$5,$6,'pending',$7)`, out.ID, out.Version, b.Version, w, ev, out.Digest, u.ID); err != nil {
			return err
		}
		return record(ctx, tx, u, out.ID, "propose", map[string]any{"version": out.Version, "digest": out.Digest, "bot": bot, "evidence": p.TaskIDs})
	})
	return out, err
}

type selected struct {
	active, botVersion       int
	status, proposer, digest string
	w                        Workflow
	ev                       Evaluation
}

func selection(ctx context.Context, tx pgx.Tx, bot, id string, ver int) (selected, error) {
	var v selected
	err := tx.QueryRow(ctx, `SELECT coalesce(k.active_version,0),v.bot_version,v.status,v.proposer,v.digest,v.workflow,v.evaluation FROM learned_skills k JOIN learned_skill_versions v ON v.skill_id=k.id WHERE k.bot_id=$1 AND k.id::text=$2 AND v.version=$3 FOR UPDATE OF k,v`, bot, id, ver).Scan(&v.active, &v.botVersion, &v.status, &v.proposer, &v.digest, &v.w, &v.ev)
	return v, notFound(err)
}
func (v selected) evaluated(bot string) bool {
	return v.w.valid() && len(v.ev.Cases) >= minEvidence && v.ev.Method == "held-out-call-replay/v1" && digest(bot, v.botVersion, v.w, v.ev) == v.digest
}

type Review struct {
	Version  int    `json:"version"`
	Digest   string `json:"digest"`
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

func reasonOK(s string) bool { return len(strings.TrimSpace(s)) > 0 && len([]rune(s)) <= 500 }
func (s Service) Review(ctx context.Context, u *bots.User, bot, id string, r Review) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		b, err := loadBot(ctx, tx, u, bot, true)
		if err != nil {
			return err
		}
		if !privileged(u) {
			return forbidden()
		}
		if !slices.Contains([]string{"approve", "reject"}, r.Decision) || !reasonOK(r.Reason) {
			return httpx.Errf(400, "bad_review", "请选择同意或驳回，并填写不超过 500 字的原因")
		}
		v, err := selection(ctx, tx, bot, id, r.Version)
		if err != nil {
			return err
		}
		if v.proposer == u.ID {
			return forbidden()
		}
		if v.status != "pending" || v.digest != r.Digest {
			return conflict()
		}
		status := "rejected"
		if r.Decision == "approve" {
			if v.botVersion != b.Version || !v.evaluated(bot) {
				return conflict()
			}
			status = "approved"
			if _, err = tx.Exec(ctx, `UPDATE learned_skills SET active_version=$2 WHERE id=$1`, id, r.Version); err != nil {
				return err
			}
		}
		if _, err = tx.Exec(ctx, `UPDATE learned_skill_versions SET status=$3,reviewer=$4,reason=$5,reviewed_at=now() WHERE skill_id=$1 AND version=$2`, id, r.Version, status, u.ID, strings.TrimSpace(r.Reason)); err != nil {
			return err
		}
		return record(ctx, tx, u, id, r.Decision, map[string]any{"version": r.Version, "from": v.active, "digest": v.digest, "reason": r.Reason})
	})
}

type Rollback struct {
	From   int    `json:"from"`
	To     int    `json:"to"`
	Reason string `json:"reason"`
}

func (s Service) Rollback(ctx context.Context, u *bots.User, bot, id string, r Rollback) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		b, err := loadBot(ctx, tx, u, bot, true)
		if err != nil {
			return err
		}
		if !u.Has("admin") {
			return forbidden()
		}
		if !reasonOK(r.Reason) || r.From <= r.To || r.To < 0 {
			return httpx.Errf(400, "bad_rollback", "指定更早的已批准版本或 0（停用），并填写原因")
		}
		current, err := selection(ctx, tx, bot, id, r.From)
		if err != nil {
			return err
		}
		if current.active != r.From {
			return conflict()
		}
		if r.To > 0 {
			target, err := selection(ctx, tx, bot, id, r.To)
			if err != nil {
				return err
			}
			if target.status != "approved" || target.botVersion != b.Version || !target.evaluated(bot) {
				return conflict()
			}
		}
		if _, err = tx.Exec(ctx, `UPDATE learned_skills SET active_version=nullif($2,0) WHERE id=$1`, id, r.To); err != nil {
			return err
		}
		return record(ctx, tx, u, id, "rollback", map[string]any{"from": r.From, "to": r.To, "reason": r.Reason})
	})
}
