// core/metrics/metrics.go

// Package metrics reports efficiency numbers for the Bots a user can see.
package metrics

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
	"time"

	"github.com/yangguangdijia/warden/core/bots"
)

type Values struct {
	Completed         int      `json:"completed"`
	NeedsHuman        int      `json:"needsHuman"`
	AutoCompleted     int      `json:"autoCompleted"`
	AutoRate          *float64 `json:"autoRate"`
	AvgMinutes        *float64 `json:"avgMinutes"`
	Interventions     int      `json:"interventions"`
	ChangeOK          int      `json:"changeOK"`
	ChangeFailed      int      `json:"changeFailed"`
	ChangeCompensated int      `json:"changeCompensated"`
	ChangeSuccessRate *float64 `json:"changeSuccessRate"`
	RollbackRate      *float64 `json:"rollbackRate"`
	Blocked           int      `json:"blocked"`
	SavedHours        *float64 `json:"savedHours"`
	ModelCostCNY      float64  `json:"modelCostCNY"`
	SandboxHours      float64  `json:"sandboxHours"`
}

type BotReport struct {
	Bot         string `json:"bot"`
	DisplayName string `json:"displayName"`
	Values
}

type Report struct {
	Query Query  `json:"query"`
	From  string `json:"from"`
	To    string `json:"to"`
	Empty bool   `json:"empty"`
	Values
	ByBot []BotReport `json:"byBot"`
}

type Service struct{ Pool *pgxpool.Pool }

const visible = `(b.owner_id=$1::uuid OR (b.team<>'' AND b.team=ANY($2::text[])) OR $3)`

// Each data source uses its own event timestamp. Aggregate before joining so a task with
// several approvals or tool calls cannot multiply costs, completions or minutes saved.
const facts = `WITH vb AS (
 SELECT b.id,b.name,b.display_name,CASE WHEN (r.spec->'metrics'->>'baselineMinutes')::int > 0 THEN (r.spec->'metrics'->>'baselineMinutes')::int ELSE 30 END baseline
 FROM bots b JOIN roles r ON r.name=b.role WHERE ` + visible + ` AND ($6='' OR b.name=$6)
), finished AS (
 SELECT b.id,count(*) FILTER (WHERE t.status='completed') done,count(*) FILTER (WHERE t.status='needs_human') human,
 count(*) FILTER (WHERE t.status='completed' AND NOT EXISTS (SELECT FROM approvals a WHERE a.task_id=t.id AND a.kind='tool' AND jsonb_array_length(a.decisions)>0)) auto,
 sum(extract(epoch FROM (t.finished_at-t.created_at))/60) FILTER (WHERE t.status='completed') minutes
 FROM vb b JOIN tasks t ON t.bot_id=b.id WHERE t.finished_at >= $4 AND t.finished_at < $5 GROUP BY b.id
), calls AS (
 SELECT b.id,count(*) FILTER (WHERE c.risk IN ('high','change') AND c.status='ok') ok,
 count(*) FILTER (WHERE c.risk IN ('high','change') AND c.status='error') failed,
 count(*) FILTER (WHERE c.risk IN ('high','change') AND c.status='compensated') comp,count(*) FILTER (WHERE c.status='denied') blocked
 FROM vb b JOIN tool_calls c ON c.bot_id=b.id WHERE c.created_at >= $4 AND c.created_at < $5 GROUP BY b.id
), decisions AS (
 SELECT t.bot_id id,sum(jsonb_array_length(a.decisions)) n FROM approvals a JOIN tasks t ON t.id=a.task_id JOIN vb b ON b.id=t.bot_id
 WHERE a.kind='tool' AND a.created_at >= $4 AND a.created_at < $5 GROUP BY t.bot_id
), controls AS (
 SELECT b.id,count(*) n FROM audit_log a JOIN tasks t ON a.target='task:'||t.id::text JOIN vb b ON b.id=t.bot_id
 WHERE a.action IN ('task.pause','task.stop','task.estop') AND a.at >= $4 AND a.at < $5 GROUP BY b.id
), usage AS (
 SELECT b.id,sum(l.cost_cny) FILTER (WHERE l.kind='model') cost,sum(l.sandbox_seconds::float8)/3600 hours
 FROM vb b JOIN usage_ledger l ON b.id=l.bot_id WHERE l.at >= $4 AND l.at < $5 GROUP BY b.id
) SELECT b.name,b.display_name,coalesce(f.done,0),coalesce(f.human,0),coalesce(f.auto,0),coalesce(f.minutes,0)::float8,
 (coalesce(f.done,0)*b.baseline)::float8,coalesce(d.n,0)+coalesce(x.n,0)+coalesce(f.human,0),
 coalesce(c.ok,0),coalesce(c.failed,0),coalesce(c.comp,0),coalesce(c.blocked,0),coalesce(u.cost,0)::float8,coalesce(u.hours,0)
 FROM vb b LEFT JOIN finished f USING(id) LEFT JOIN calls c USING(id) LEFT JOIN decisions d USING(id) LEFT JOIN controls x USING(id) LEFT JOIN usage u USING(id)
 WHERE f.id IS NOT NULL OR c.id IS NOT NULL OR d.id IS NOT NULL OR x.id IS NOT NULL OR u.id IS NOT NULL ORDER BY b.name`

func (s *Service) Get(ctx context.Context, u *bots.User, q Query) (*Report, error) {
	rows, err := s.Pool.Query(ctx, facts, u.ID, u.MemberTeams(), u.Has("admin") || u.Has("security"), q.From, q.To, q.Bot)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	report := &Report{Query: q, From: q.From.Format(time.RFC3339), To: q.To.Format(time.RFC3339), ByBot: []BotReport{}}
	var total botFacts
	for rows.Next() {
		var b BotReport
		var f botFacts
		if err := rows.Scan(&b.Bot, &b.DisplayName, &f.completed, &f.needsHuman, &f.autoCompleted, &f.minutes, &f.savedMinutes, &f.interventions, &f.changeOK, &f.changeFailed, &f.changeCompensated, &f.blocked, &f.cost, &f.hours); err != nil {
			return nil, err
		}
		b.Values = f.values()
		report.ByBot = append(report.ByBot, b)
		total.completed += f.completed
		total.needsHuman += f.needsHuman
		total.autoCompleted += f.autoCompleted
		total.minutes += f.minutes
		total.savedMinutes += f.savedMinutes
		total.interventions += f.interventions
		total.changeOK += f.changeOK
		total.changeFailed += f.changeFailed
		total.changeCompensated += f.changeCompensated
		total.blocked += f.blocked
		total.cost += f.cost
		total.hours += f.hours
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	report.Values = total.values()
	report.Empty = total.completed+total.needsHuman == 0
	return report, nil
}

type botFacts struct {
	completed, needsHuman, autoCompleted, interventions int
	minutes                                             float64
	changeOK, changeFailed, changeCompensated, blocked  int
	savedMinutes, cost, hours                           float64
}

func (b *botFacts) values() Values {
	v := Values{ModelCostCNY: b.cost, SandboxHours: b.hours, Completed: b.completed, NeedsHuman: b.needsHuman, AutoCompleted: b.autoCompleted, Interventions: b.interventions,
		ChangeOK: b.changeOK, ChangeFailed: b.changeFailed, ChangeCompensated: b.changeCompensated, Blocked: b.blocked}
	if b.completed > 0 {
		rate := float64(b.autoCompleted) / float64(b.completed)
		avg := b.minutes / float64(b.completed)
		saved := b.savedMinutes / 60
		v.AutoRate, v.AvgMinutes, v.SavedHours = &rate, &avg, &saved
	}
	if n := b.changeOK + b.changeFailed + b.changeCompensated; n > 0 {
		okRate := float64(b.changeOK) / float64(n)
		rollback := float64(b.changeCompensated) / float64(n)
		v.ChangeSuccessRate, v.RollbackRate = &okRate, &rollback
	}
	return v
}
