package modelgw_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/yangguangdijia/warden/core/modelgw"
	"github.com/yangguangdijia/warden/internal/testdb"
)

// A provider that omits usage is settled with the byte-based estimate, never for free.
func TestIntegrationMissingUsageEstimated(t *testing.T) {
	pool := testdb.Open(t)
	bot, _ := botFixture(t, pool)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/chat" {
			t.Errorf("path %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"message":{"role":"assistant","content":"four"},"done":true}`))
	}))
	defer server.Close()
	p := modelgw.Provider{Name: "local", Protocol: "ollama", BaseURL: server.URL, Model: "qwen2.5", Tier: "small", PriceIn: 1, PriceOut: 1}
	g := modelgw.New(pool, []modelgw.Provider{p})
	r, err := g.Complete(context.Background(), modelgw.Request{BotID: bot, Tier: "small", MaxTokens: 8, BudgetCNY: 10, Messages: []modelgw.Message{{Role: "user", Content: "2+2"}}})
	if err != nil || r.Content != "four" || !r.UsageEstimated || r.TokensOut != 4 || r.TokensIn <= 0 {
		t.Fatalf("%+v %v", r, err)
	}
	var in, out int
	var cost float64
	if err := pool.QueryRow(context.Background(), `SELECT tokens_in, tokens_out, cost_cny::float8 FROM usage_ledger WHERE bot_id=$1 AND ok`, bot).Scan(&in, &out, &cost); err != nil {
		t.Fatal(err)
	}
	if in != r.TokensIn || out != 4 || cost <= 0 {
		t.Fatalf("ledger in=%d out=%d cost=%v", in, out, cost)
	}
}
