package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/testdb"
)

func TestTraceTimelinePostgres(t *testing.T) {
	pool := testdb.Open(t)
	scope := charter.Scope{Clusters: []string{"lab"}}
	user := testdb.User(t, pool, "trace-user", "sre", nil, scope)
	bot := testdb.Bot(t, pool, testdb.BotSpec{Name: "trace-bot", Role: "k8s-troubleshooter", OwnerID: user, Trust: 2, Charter: testdb.NewCharter("trace-bot", "trace-user", "k8s-troubleshooter", scope, []string{"k8s.read.*"})})
	ctx := httpx.WithTraceID(context.Background(), "timeline-test")
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		grant := testdb.Grant(t, tx, bot, user, []string{"k8s.read.pods"}, scope)
		taskID, err := tasks.Insert(ctx, tx, tasks.Spec{BotID: bot, RequestedBy: user, Source: "chat", Input: "test", GrantID: grant.ID})
		if err != nil {
			return err
		}
		testdb.BindGrant(t, tx, grant, taskID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/traces?trace_id=timeline-test", nil)
	w := httptest.NewRecorder()
	if err := (&Server{pool: pool}).traceTimeline(w, req, &bots.User{Roles: []string{"auditor"}}); err != nil {
		t.Fatal(err)
	}
	var response struct {
		Entries []struct {
			Source string `json:"source"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, entry := range response.Entries {
		seen[entry.Source] = true
	}
	if !seen["audit"] || !seen["task_event"] {
		t.Fatalf("timeline missing sources: %s", w.Body.String())
	}
}
