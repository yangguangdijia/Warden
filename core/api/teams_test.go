package api_test

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/memory"
	"github.com/yangguangdijia/warden/core/plans"
	"github.com/yangguangdijia/warden/internal/testdb"
)

// One person in two teams sees both teams' Bots, tasks and plans; the lead
// role only applies to the team they lead.
func TestMultiTeamVisibility(t *testing.T) {
	e, token := newAPI(t) // alice (sre, owns order-sre), carol (sre), dave (other)
	ctx := context.Background()
	scope := charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}}
	payOwner := testdb.User(t, e.pool, "payowner", "pay", nil, scope)
	multi := testdb.User(t, e.pool, "multi", "sre", nil, scope)
	if _, err := e.pool.Exec(ctx, `UPDATE user_teams SET is_lead=true WHERE user_id=$1 AND team='sre'`, multi); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(ctx, `INSERT INTO user_teams(user_id, team) VALUES ($1,'pay')`, multi); err != nil {
		t.Fatal(err)
	}
	testdb.Bot(t, e.pool, testdb.BotSpec{Name: "pay-bot", Role: "k8s-troubleshooter", OwnerID: payOwner, Team: "pay", Trust: 2,
		Charter: testdb.NewCharter("pay-bot", "payowner", "k8s-troubleshooter", scope, []string{"k8s.read.*"})})
	if _, err := e.pool.Exec(ctx, `INSERT INTO tasks(bot_id,bot_version,requested_by,source,title,input,status)
		SELECT b.id,1,b.owner_id,'test',b.name||'-task','x','completed' FROM bots b`); err != nil {
		t.Fatal(err)
	}
	mt, carol, dave := token("multi"), token("carol"), token("dave")

	var me struct {
		Teams     []string `json:"teams"`
		LeadTeams []string `json:"leadTeams"`
	}
	e.call(t, mt, "GET", "/api/me", nil, &me)
	if !slices.Equal(me.Teams, []string{"pay", "sre"}) || !slices.Equal(me.LeadTeams, []string{"sre"}) {
		t.Fatalf("me: %+v", me)
	}
	botNames := func(tok string) []string {
		t.Helper()
		var out struct {
			Bots []map[string]any `json:"bots"`
		}
		if code := e.call(t, tok, "GET", "/api/bots", nil, &out); code != 200 {
			t.Fatalf("bots: %d", code)
		}
		names := []string{}
		for _, b := range out.Bots {
			names = append(names, b["name"].(string))
		}
		slices.Sort(names)
		return names
	}
	if got := botNames(mt); !slices.Equal(got, []string{"order-sre", "pay-bot"}) {
		t.Fatalf("multi bots: %v", got)
	}
	if got := botNames(carol); !slices.Equal(got, []string{"order-sre"}) {
		t.Fatalf("carol bots: %v", got)
	}
	if got := botNames(dave); len(got) != 0 {
		t.Fatalf("dave bots: %v", got)
	}
	taskTitles := func(tok string) []string {
		t.Helper()
		var out struct {
			Tasks []map[string]any `json:"tasks"`
		}
		e.call(t, tok, "GET", "/api/tasks", nil, &out)
		titles := []string{}
		for _, x := range out.Tasks {
			titles = append(titles, x["title"].(string))
		}
		slices.Sort(titles)
		return titles
	}
	if got := taskTitles(mt); !slices.Equal(got, []string{"order-sre-task", "pay-bot-task"}) {
		t.Fatalf("multi tasks: %v", got)
	}
	if got := taskTitles(carol); !slices.Equal(got, []string{"order-sre-task"}) {
		t.Fatalf("carol tasks: %v", got)
	}

	// Plans: the multi-team member may request work from either team's Bot.
	for _, bot := range []string{"order-sre", "pay-bot"} {
		var p plans.Plan
		in := plans.Submission{Bot: bot, Details: plans.Details{Input: "check", Target: "target", Environment: "test"}, IdempotencyKey: "multi-" + bot}
		if code := e.call(t, mt, "POST", "/api/v3/requests", in, &p); code != 201 {
			t.Fatalf("multi plan on %s: %d", bot, code)
		}
		if code := e.call(t, mt, "GET", "/api/v3/plans/"+p.PlanID, nil, nil); code != 200 {
			t.Fatalf("multi read plan on %s: %d", bot, code)
		}
		if code := e.call(t, carol, "GET", "/api/v3/plans/"+p.PlanID, nil, nil); code != 404 {
			t.Fatalf("other requester read plan on %s: %d", bot, code)
		}
	}
	in := plans.Submission{Bot: "pay-bot", Details: plans.Details{Input: "check", Target: "target", Environment: "test"}, IdempotencyKey: "carol-pay"}
	if code := e.call(t, carol, "POST", "/api/v3/requests", in, nil); code == 201 {
		t.Fatal("non-member requested work from pay-bot")
	}

	// Lead only in the team led: review sre memory, not pay memory.
	submit := func(tok, team, key string) string {
		t.Helper()
		var out struct {
			Candidate memory.Candidate `json:"candidate"`
		}
		if code := e.call(t, tok, "POST", "/api/memory/candidates", map[string]any{"scope": map[string]string{"type": "project", "id": team}, "key": key, "content": "note " + key}, &out); code != 201 {
			t.Fatalf("submit %s: %d", team, code)
		}
		return out.Candidate.ID
	}
	sreCand, payCand := submit(carol, "sre", "a"), submit(mt, "pay", "b")
	if code := e.call(t, mt, "POST", "/api/memory/candidates/"+payCand+"/approve", map[string]any{}, nil); code != 403 {
		t.Fatalf("lead of sre approved pay memory: %d", code)
	}
	if code := e.call(t, mt, "POST", "/api/memory/candidates/"+sreCand+"/approve", map[string]any{}, nil); code != 200 {
		t.Fatalf("lead of sre could not approve sre memory: %d", code)
	}
}

// Migration 024 turns each legacy users.team into a membership (lead only for
// that team), and legacy writes to users.team keep one-team semantics.
func TestLegacyTeamMigration(t *testing.T) {
	pool := testdb.Open(t)
	ctx := context.Background()
	raw, err := os.ReadFile("../../internal/db/migrations/024_sso_multi_team.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	start := strings.Index(sql, "INSERT INTO user_teams(user_id, team, is_lead)\n  SELECT")
	if start < 0 {
		t.Fatal("backfill statement not found in migration 024")
	}
	backfill := sql[start : start+strings.Index(sql[start:], ";")+1]
	// Recreate pre-024 data: accounts with only users.team.
	if _, err := pool.Exec(ctx, `ALTER TABLE users DISABLE TRIGGER users_primary_team_membership`); err != nil {
		t.Fatal(err)
	}
	lead := testdb.User(t, pool, "old-lead", "sre", []string{"lead"}, charter.Scope{})
	member := testdb.User(t, pool, "old-member", "pay", nil, charter.Scope{})
	none := testdb.User(t, pool, "old-none", "", nil, charter.Scope{})
	if _, err := pool.Exec(ctx, `DELETE FROM user_teams`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, backfill); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `ALTER TABLE users ENABLE TRIGGER users_primary_team_membership`); err != nil {
		t.Fatal(err)
	}
	type row struct {
		team   string
		lead   bool
		source string
	}
	rowsOf := func(id string) []row {
		t.Helper()
		rs, err := pool.Query(ctx, `SELECT team, is_lead, source FROM user_teams WHERE user_id=$1 ORDER BY team`, id)
		if err != nil {
			t.Fatal(err)
		}
		defer rs.Close()
		out := []row{}
		for rs.Next() {
			var r row
			if err := rs.Scan(&r.team, &r.lead, &r.source); err != nil {
				t.Fatal(err)
			}
			out = append(out, r)
		}
		return out
	}
	if got := rowsOf(lead); !slices.Equal(got, []row{{"sre", true, "manual"}}) {
		t.Fatalf("legacy lead: %+v", got)
	}
	if got := rowsOf(member); !slices.Equal(got, []row{{"pay", false, "manual"}}) {
		t.Fatalf("legacy member: %+v", got)
	}
	if got := rowsOf(none); len(got) != 0 {
		t.Fatalf("legacy no-team: %+v", got)
	}
	// Legacy write path: changing users.team moves the membership.
	if _, err := pool.Exec(ctx, `UPDATE users SET team='ops' WHERE id=$1`, member); err != nil {
		t.Fatal(err)
	}
	if got := rowsOf(member); !slices.Equal(got, []row{{"ops", false, "manual"}}) {
		t.Fatalf("legacy team change: %+v", got)
	}
}

// A Bot can only be applied for one of the applicant's own teams; admins may
// pick any team.
func TestMultiTeamApplyTeam(t *testing.T) {
	e, token := newAPI(t)
	ctx := context.Background()
	scope := charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"order"}}
	multi := testdb.User(t, e.pool, "multi", "sre", nil, scope)
	if _, err := e.pool.Exec(ctx, `INSERT INTO user_teams(user_id, team) VALUES ($1,'pay')`, multi); err != nil {
		t.Fatal(err)
	}
	testdb.User(t, e.pool, "boss", "", []string{"admin"}, scope)
	mt, dave, boss := token("multi"), token("dave"), token("boss")
	type failure struct {
		Error struct {
			Code  string `json:"code"`
			Field string `json:"field"`
		} `json:"error"`
	}
	form := func(name, team string) map[string]any {
		return map[string]any{"role": "k8s-troubleshooter", "name": name, "team": team, "clusters": []string{"lab"},
			"namespaces": []string{"order"}, "level": "L1", "justification": "排障"}
	}
	check := func(tok, path string, f map[string]any, want int, wantTeam string) {
		t.Helper()
		var out struct {
			failure
			Draft struct {
				CharterYAML string `json:"charterYAML"`
			} `json:"draft"`
			CharterYAML string `json:"charterYAML"`
		}
		code := e.call(t, tok, "POST", path, f, &out)
		if code != want {
			t.Fatalf("%s %v: HTTP %d %+v; want %d", path, f["team"], code, out.failure, want)
		}
		if want == 400 && out.Error.Field != "team" {
			t.Fatalf("%s %v: wrong field %+v", path, f["team"], out.failure)
		}
		y := out.CharterYAML + out.Draft.CharterYAML
		if wantTeam != "" && !strings.Contains(y, "team: "+wantTeam) {
			t.Fatalf("%s: charter team, want %s:\n%s", path, wantTeam, y)
		}
	}
	check(mt, "/api/applications/preview", form("multi-pay", "pay"), 200, "pay")
	check(mt, "/api/applications/preview", form("multi-def", ""), 200, "sre")
	check(mt, "/api/applications/preview", form("multi-x", "other"), 400, "")
	check(mt, "/api/applications", form("multi-x", "other"), 400, "")
	check(mt, "/api/applications", form("multi-pay", " pay "), 201, "pay")
	check(dave, "/api/applications/preview", form("dave-pay", "pay"), 400, "")
	check(boss, "/api/applications/preview", form("boss-pay", "pay"), 200, "pay")
	// A primary team the user has since left is not a valid default either.
	if _, err := e.pool.Exec(ctx, `DELETE FROM user_teams WHERE user_id=$1 AND team='sre'`, multi); err != nil {
		t.Fatal(err)
	}
	check(mt, "/api/applications/preview", form("multi-def", ""), 400, "")
	var n int
	if err := e.pool.QueryRow(ctx, `SELECT count(*) FROM bot_applications WHERE form->>'team' <> 'pay'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("refused applications stored: %d %v", n, err)
	}
}
