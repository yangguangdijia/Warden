package api_test

import (
	"context"
	"testing"
)

func TestShadowObservationGates(t *testing.T) {
	e, token := newAPI(t)
	ctx := context.Background()
	p := e.pool
	const path = "/api/bots/order-sre/shadow"
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := p.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE users SET roles=ARRAY['admin'] WHERE username IN ('alice','carol')`)
	owner, reviewer, other := token("alice"), token("carol"), token("dave")
	var bot, period, task string
	if err := p.QueryRow(ctx, `INSERT INTO shadow_periods(bot_id,version) SELECT id,1 FROM bots WHERE name='order-sre' RETURNING bot_id,id`).Scan(&bot, &period); err != nil {
		t.Fatal(err)
	}
	if err := p.QueryRow(ctx, `INSERT INTO tasks(bot_id,bot_version,requested_by,source,title,input,status) SELECT id,1,owner_id,'test','action','action','completed' FROM bots WHERE id=$1 RETURNING id`, bot).Scan(&task); err != nil {
		t.Fatal(err)
	}
	propose := func() string {
		t.Helper()
		var id string
		if err := p.QueryRow(ctx, `INSERT INTO tool_calls(task_id,step_idx,bot_id,tool,args,risk,decision,status,dry_run,shadow_period_id) VALUES($1,1,$2,'fake.change','{}','change','propose','proposed',true,$3) RETURNING id`, task, bot, period).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	inspect := func(want string) {
		t.Helper()
		var data struct{ Period struct{ Gate string } }
		if code := e.call(t, reviewer, "GET", path, nil, &data); code != 200 || data.Period.Gate != want {
			t.Fatalf("inspect %s: %d %+v", want, code, data)
		}
	}
	post := func(user, route string, body any, want int) {
		t.Helper()
		var out map[string]any
		if code := e.call(t, user, "POST", path+route, body, &out); code != want {
			t.Fatalf("%s got %d want %d: %+v", route, code, want, out)
		}
	}
	promotion := map[string]string{"periodId": period}
	inspect("waiting_for_expiry")
	post(reviewer, "/promote", promotion, 409)
	if code := e.call(t, other, "GET", path, nil, nil); code != 404 {
		t.Fatalf("visibility: %d", code)
	}
	exec(`UPDATE shadow_periods SET started_at=now()-interval '8 days', ends_at=now()-interval '1 day' WHERE id=$1`, period)
	inspect("needs_observations")
	post(reviewer, "/promote", promotion, 409)
	observation := map[string]any{"periodId": period, "toolCallId": propose(), "actualArgs": map[string]any{}, "actualTool": "none", "evidence": "operator record"}
	post(owner, "/observations", observation, 403)
	post(reviewer, "/observations", observation, 201)
	post(reviewer, "/observations", observation, 409)
	inspect("score_below_threshold")
	observation["actualTool"] = "fake.change"
	for range 4 {
		observation["toolCallId"] = propose()
		inspect("unreviewed_proposals")
		post(reviewer, "/observations", observation, 201)
	}
	page := func(query string) []string {
		t.Helper()
		var data struct {
			Proposals []struct {
				ToolCallID string `json:"toolCallId"`
				CanObserve bool   `json:"canObserve"`
			}
		}
		if code := e.call(t, reviewer, "GET", path+query, nil, &data); code != 200 {
			t.Fatalf("list %s: %d", query, code)
		}
		ids := []string{}
		for _, call := range data.Proposals {
			if call.CanObserve {
				t.Fatal("an observed proposal was open for another observation")
			}
			ids = append(ids, call.ToolCallID)
		}
		return ids
	}
	first, last := page("?limit=3"), page("?limit=3&offset=3")
	if len(first) != 3 || len(last) != 2 || len(page("?offset=5")) != 0 {
		t.Fatalf("unexpected proposal pages: %v, %v", first, last)
	}
	for _, toolCallID := range first {
		for _, nextToolCallID := range last {
			if toolCallID == nextToolCallID {
				t.Fatalf("proposal %s was on both pages", toolCallID)
			}
		}
	}
	inspect("eligible")
	post(other, "/promote", promotion, 403)
	post(reviewer, "/promote", promotion, 200)
	post(reviewer, "/promote", promotion, 409)
	inspect("promoted")
	var unchanged bool
	if err := p.QueryRow(ctx, `SELECT trust_level=2 FROM bots WHERE id=$1`, bot).Scan(&unchanged); err != nil || !unchanged {
		t.Fatalf("trust changed: %v", err)
	}
}
