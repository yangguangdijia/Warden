package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/testdb"
)

// A task waiting for a person (needs_human) keeps its grant open; stopping it must end the
// task at once and ask the gateway to finish with "stopped" so the grant is consumed.
func TestControlStopsNeedsHumanTask(t *testing.T) {
	pool := testdb.Open(t)
	var mu sync.Mutex
	calls := map[string]string{}
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Reason string `json:"reason"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		calls[r.URL.Path] = body.Reason
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer gw.Close()
	scope := charter.Scope{Clusters: []string{"lab"}}
	owner := testdb.User(t, pool, "nh-owner", "sre", nil, scope)
	other := testdb.User(t, pool, "nh-other", "sre", nil, scope)
	bot := testdb.Bot(t, pool, testdb.BotSpec{Name: "nh-bot", Role: "k8s-troubleshooter", OwnerID: owner, Trust: 2,
		Charter: testdb.NewCharter("nh-bot", "nh-owner", "k8s-troubleshooter", scope, []string{"k8s.read.*"})})
	ctx := context.Background()
	var id string
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		grant := testdb.Grant(t, tx, bot, owner, []string{"k8s.read.pods"}, scope)
		var err error
		if id, err = tasks.Insert(ctx, tx, tasks.Spec{BotID: bot, RequestedBy: owner, Source: "chat", Input: "test", GrantID: grant.ID}); err != nil {
			return err
		}
		testdb.BindGrant(t, tx, grant, id)
		_, err = tx.Exec(ctx, `UPDATE tasks SET status='needs_human' WHERE id=$1`, id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	s := &Server{pool: pool, gw: httpx.NewClient(gw.URL, "token", time.Second)}
	control := func(user *bots.User, action string) error {
		req := httptest.NewRequest("POST", "/api/tasks/"+id+"/control", bytes.NewBufferString(`{"action":"`+action+`"}`))
		req.SetPathValue("id", id)
		return s.controlTask(httptest.NewRecorder(), req.WithContext(ctx), user)
	}
	var he *httpx.Error
	// 看不到任务的用户得到 404，与介入接口一致。
	if err := control(&bots.User{ID: other, Username: "nh-other"}, "stop"); !errors.As(err, &he) || he.Status != http.StatusNotFound {
		t.Fatalf("stranger stop: %v", err)
	}
	if err := control(&bots.User{ID: owner, Username: "nh-owner"}, "pause"); !errors.As(err, &he) || he.Code != "task_action_unavailable" {
		t.Fatalf("pause needs_human: %v", err)
	}
	if err := control(&bots.User{ID: owner, Username: "nh-owner"}, "stop"); err != nil {
		t.Fatal(err)
	}
	var status, errText string
	var finished bool
	if err := pool.QueryRow(ctx, `SELECT status, error, finished_at IS NOT NULL FROM tasks WHERE id=$1`, id).Scan(&status, &errText, &finished); err != nil ||
		status != "stopped" || errText != "人工终止" || !finished {
		t.Fatalf("task: %s %q %v %v", status, errText, finished, err)
	}
	mu.Lock()
	reason, ok := calls["/v1/tasks/"+id+"/finish"]
	_, froze := calls["/v1/tasks/"+id+"/freeze"]
	mu.Unlock()
	if !ok || reason != "stopped" || froze {
		t.Fatalf("gateway calls: %v", calls)
	}
	var audits, deliveries int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM audit_log WHERE action='task.stop' AND target=$1),
		(SELECT count(*) FROM task_events WHERE task_id=$2 AND kind='run.delivery' AND data->>'terminal_status'='stopped')`, "task:"+id, id).Scan(&audits, &deliveries); err != nil ||
		audits != 1 || deliveries != 1 {
		t.Fatalf("audits=%d deliveries=%d %v", audits, deliveries, err)
	}
	// Stopping again is refused: the task is terminal.
	if err := control(&bots.User{ID: owner, Username: "nh-owner"}, "stop"); !errors.As(err, &he) || he.Code != "task_action_unavailable" {
		t.Fatalf("second stop: %v", err)
	}
}
