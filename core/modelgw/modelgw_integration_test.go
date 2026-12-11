package modelgw_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/modelgw"
	"github.com/yangguangdijia/warden/internal/testdb"
)

func botFixture(t *testing.T, pool *pgxpool.Pool) (string, string) {
	t.Helper()
	owner := testdb.User(t, pool, "alice", "", nil, charter.Scope{})
	c := testdb.NewCharter("test-bot", "alice", "k8s-troubleshooter", charter.Scope{}, []string{"k8s.read.*"})
	bot := testdb.Bot(t, pool, testdb.BotSpec{Name: "test-bot", Role: "k8s-troubleshooter", OwnerID: owner, Charter: c})
	return bot, owner
}

func assertBudget(t *testing.T, pool *pgxpool.Pool, bot string, limit float64) {
	t.Helper()
	var spent, reserved, storedLimit float64
	err := pool.QueryRow(context.Background(), `SELECT spent_cny::float8, reserved_cny::float8, limit_cny::float8 FROM model_budgets WHERE bot_id=$1 AND month=date_trunc('month',now())::date`, bot).Scan(&spent, &reserved, &storedLimit)
	if err != nil {
		t.Fatal(err)
	}
	if storedLimit != limit || reserved != 0 || spent+reserved > storedLimit {
		t.Fatalf("spent=%v reserved=%v limit=%v, want limit=%v and no outstanding reservations", spent, reserved, storedLimit, limit)
	}
}

func provider(url string) modelgw.Provider {
	return modelgw.Provider{Name: "test", BaseURL: url, Model: "test", Tier: "small", PriceOut: 1000000}
}

func request(bot, prompt string) modelgw.Request {
	return modelgw.Request{BotID: bot, Tier: "small", MaxTokens: 1, Messages: []modelgw.Message{{Role: "user", Content: prompt}}}
}

func reply(w http.ResponseWriter, content string) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"choices":[{"message":{"role":"assistant","content":%q}}],"usage":{"prompt_tokens":0,"completion_tokens":1}}`, content)
}

func TestIntegrationConcurrentBudget(t *testing.T) {
	pool := testdb.Open(t)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		time.Sleep(200 * time.Millisecond)
		reply(w, "ok")
	}))
	defer server.Close()
	g := modelgw.New(pool, []modelgw.Provider{provider(server.URL)})
	bot, _ := botFixture(t, pool)
	start := make(chan struct{})
	var wg sync.WaitGroup
	var successes, denied, unexpected atomic.Int32
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			req := request(bot, fmt.Sprintf("concurrent-%d", i))
			req.BudgetCNY = 5
			_, err := g.Complete(context.Background(), req)
			switch {
			case err == nil:
				successes.Add(1)
			case errors.Is(err, modelgw.ErrBudget):
				denied.Add(1)
			default:
				unexpected.Add(1)
				t.Errorf("complete: %v", err)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	spent, err := g.SpentThisMonth(context.Background(), bot)
	if err != nil {
		t.Fatal(err)
	}
	assertBudget(t, pool, bot, 5)
	if unexpected.Load() != 0 || successes.Load() == 0 || denied.Load() == 0 || successes.Load()+denied.Load() != 20 || spent > 5.000001 || calls.Load() != successes.Load() {
		t.Fatalf("success=%d denied=%d unexpected=%d calls=%d spent=%v", successes.Load(), denied.Load(), unexpected.Load(), calls.Load(), spent)
	}
}

func TestIntegrationRetryAndCache(t *testing.T) {
	for _, tc := range []struct {
		name    string
		succeed bool
	}{{"retry success", true}, {"retry exhausted", false}} {
		t.Run(tc.name, func(t *testing.T) {
			pool := testdb.Open(t)
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				if n == 1 || !tc.succeed {
					http.Error(w, "rate limited", http.StatusTooManyRequests)
					return
				}
				reply(w, "ok")
			}))
			defer server.Close()
			g := modelgw.New(pool, []modelgw.Provider{provider(server.URL)})
			bot, _ := botFixture(t, pool)
			req := request(bot, tc.name)
			req.BudgetCNY = 10
			first, err := g.Complete(context.Background(), req)
			if tc.succeed {
				if err != nil || first == nil || first.Cached {
					t.Fatalf("first response=%+v err=%v", first, err)
				}
				second, err := g.Complete(context.Background(), req)
				if err != nil || second == nil || !second.Cached {
					t.Fatalf("cached response=%+v err=%v", second, err)
				}
			} else if err == nil {
				t.Fatal("expected retry exhaustion")
			}
			assertBudget(t, pool, bot, 10)
			if calls.Load() != 2 {
				t.Fatalf("provider calls=%d, want 2", calls.Load())
			}
			var total float64
			var cached, rows int
			err = pool.QueryRow(context.Background(), `SELECT coalesce(sum(cost_cny),0)::float8, count(*) FILTER (WHERE cached AND cost_cny=0), count(*) FROM usage_ledger WHERE bot_id=$1 AND kind='model'`, bot).Scan(&total, &cached, &rows)
			if err != nil {
				t.Fatal(err)
			}
			if tc.succeed && (total != 1 || cached != 1 || rows < 2) {
				t.Fatalf("total=%v cached=%d rows=%d", total, cached, rows)
			}
			if !tc.succeed && total != 0 {
				t.Fatalf("failed calls charged %v", total)
			}
		})
	}
}

func TestIntegrationTimeoutReleasesBudget(t *testing.T) {
	pool := testdb.Open(t)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			select {
			case <-r.Context().Done():
			case <-time.After(time.Second):
			}
			return
		}
		reply(w, "ok")
	}))
	defer server.Close()
	g := modelgw.New(pool, []modelgw.Provider{provider(server.URL)})
	bot, _ := botFixture(t, pool)
	req := request(bot, "timeout")
	req.BudgetCNY = 1
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := g.Complete(ctx, req); err == nil {
		t.Fatal("expected timeout")
	}
	assertBudget(t, pool, bot, 1)
	req.Messages[0].Content = "after-timeout"
	if _, err := g.Complete(context.Background(), req); err != nil {
		t.Fatalf("budget not released after timeout: %v", err)
	}
	assertBudget(t, pool, bot, 1)
	spent, err := g.SpentThisMonth(context.Background(), bot)
	if err != nil || spent != 1 {
		t.Fatalf("spent=%v err=%v", spent, err)
	}
}

func TestIntegrationExpiredReservationReclaimed(t *testing.T) {
	pool := testdb.Open(t)
	bot, _ := botFixture(t, pool)
	_, err := pool.Exec(context.Background(), `INSERT INTO model_budgets(bot_id,month,limit_cny,reserved_cny) VALUES ($1,date_trunc('month',now())::date,1,1)`, bot)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(context.Background(), `INSERT INTO model_budget_reservations(id,bot_id,month,reserved_cny,status,created_at,expires_at) VALUES (gen_random_uuid(),$1,date_trunc('month',now())::date,1,'reserved',now()-interval '10 minutes',now()-interval '5 minutes')`, bot)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reply(w, "ok") }))
	defer server.Close()
	g := modelgw.New(pool, []modelgw.Provider{provider(server.URL)})
	req := request(bot, "expired")
	req.BudgetCNY = 1
	if _, err := g.Complete(context.Background(), req); err != nil {
		t.Fatalf("expired reservation blocked request: %v", err)
	}
	assertBudget(t, pool, bot, 1)
	var expired int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM model_budget_reservations WHERE bot_id=$1 AND status='released' AND reason='expired'`, bot).Scan(&expired); err != nil || expired != 1 {
		t.Fatalf("expired reservations=%d err=%v", expired, err)
	}
	spent, err := g.SpentThisMonth(context.Background(), bot)
	if err != nil || spent != 1 {
		t.Fatalf("spent=%v err=%v", spent, err)
	}
}

func TestIntegrationTaskSnapshotIsolation(t *testing.T) {
	pool := testdb.Open(t)
	bot, owner := botFixture(t, pool)
	newTask := func() string {
		t.Helper()
		var task string
		err := pool.QueryRow(context.Background(), `INSERT INTO tasks(bot_id,bot_version,requested_by,source,title,input,status) VALUES ($1,1,$2,'test','test','test','queued') RETURNING id`, bot, owner).Scan(&task)
		if err != nil {
			t.Fatal(err)
		}
		return task
	}
	task, secondTask := newTask(), newTask()
	old := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reply(w, "old") }))
	defer old.Close()
	newer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reply(w, "new") }))
	defer newer.Close()
	g := modelgw.New(pool, []modelgw.Provider{provider(old.URL)})
	if err := g.FreezeTaskConfig(context.Background(), task); err != nil {
		t.Fatal(err)
	}
	req := request(bot, "same cache key")
	req.TaskID = task
	got, err := g.Complete(context.Background(), req)
	if err != nil || got == nil || got.Content != "old" || got.Cached {
		t.Fatalf("initial=%+v err=%v", got, err)
	}
	if _, err := g.UpdateConfig(context.Background(), []modelgw.Provider{provider(newer.URL)}); err != nil {
		t.Fatal(err)
	}
	got, err = g.Complete(context.Background(), req)
	if err != nil || got == nil || got.Content != "old" {
		t.Fatalf("frozen=%+v err=%v", got, err)
	}
	req.TaskID = secondTask
	got, err = g.Complete(context.Background(), req)
	if err != nil || got == nil || got.Content != "new" || got.Cached {
		t.Fatalf("current=%+v err=%v", got, err)
	}
}
