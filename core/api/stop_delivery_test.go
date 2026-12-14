package api

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/testdb"
)

func TestStopDeliveryPostgres(t *testing.T) {
	for _, emergency := range []bool{false, true} {
		t.Run(map[bool]string{false: "stop", true: "estop"}[emergency], func(t *testing.T) {
			pool := testdb.Open(t)
			gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
			defer gw.Close()
			scope := charter.Scope{Clusters: []string{"lab"}}
			userID := testdb.User(t, pool, "trace-user", "sre", nil, scope)
			bot := testdb.Bot(t, pool, testdb.BotSpec{Name: "trace-bot", Role: "k8s-troubleshooter", OwnerID: userID, Trust: 2, Charter: testdb.NewCharter("trace-bot", "trace-user", "k8s-troubleshooter", scope, []string{"k8s.read.*"})})
			ctx := httpx.WithTraceID(context.Background(), "stop-trace")
			var id string
			if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
				var err error
				grant := testdb.Grant(t, tx, bot, userID, []string{"k8s.read.pods"}, scope)
				id, err = tasks.Insert(ctx, tx, tasks.Spec{BotID: bot, RequestedBy: userID, Source: "chat", Input: "test", GrantID: grant.ID})
				if err != nil {
					return err
				}
				testdb.BindGrant(t, tx, grant, id)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			s := &Server{pool: pool, gw: httpx.NewClient(gw.URL, "token", time.Second)}
			user := &bots.User{ID: userID, Username: "trace-user", Roles: []string{"admin"}}
			var req *http.Request
			if emergency {
				req = httptest.NewRequest("POST", "/api/estop", bytes.NewBufferString(`{"scope":"global","active":true,"reason":"test"}`))
			} else {
				req = httptest.NewRequest("POST", "/api/tasks/"+id+"/control", bytes.NewBufferString(`{"action":"stop"}`))
				req.SetPathValue("id", id)
			}
			req = req.WithContext(ctx)
			var err error
			if emergency {
				err = s.estop(httptest.NewRecorder(), req, user)
			} else {
				err = s.controlTask(httptest.NewRecorder(), req, user)
			}
			if err != nil {
				t.Fatal(err)
			}
			var events, audits int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM task_events WHERE task_id=$1 AND kind='run.delivery' AND data->>'terminal_status'='stopped' AND data->>'trace_id'='stop-trace'`, id).Scan(&events); err != nil {
				t.Fatal(err)
			}
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE target=$1 AND action='run.delivery'`, "task:"+id).Scan(&audits); err != nil {
				t.Fatal(err)
			}
			if events != 1 || audits != 1 {
				t.Fatalf("events=%d audits=%d", events, audits)
			}
		})
	}
}
