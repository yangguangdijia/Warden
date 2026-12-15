package api_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/yangguangdijia/warden/core/api"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/modelgw"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/testdb"
)

func TestModelGovernancePostgres(t *testing.T) {
	pool := testdb.Open(t)
	ctx := context.Background()
	const secret = "unique-model-api-key-74f94c8a"
	auth := make(chan string, 1)
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth <- r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":0,"completion_tokens":1}}`))
	}))
	defer provider.Close()
	gateway := modelgw.New(pool, nil)
	server := api.New(pool, gateway, httpx.NewClient(provider.URL, "test", time.Second), nil, false)
	mux := server.Handler()
	tokens := map[string]string{}
	var owner string
	for _, role := range []string{"admin", "security", "auditor", "ordinary"} {
		roles := []string{}
		if role != "ordinary" {
			roles = append(roles, role)
		}
		id := testdb.User(t, pool, role, "", roles, charter.Scope{})
		if role == "admin" {
			owner = id
		}
		token, err := api.CreateToken(ctx, server, role, "test", 1)
		if err != nil {
			t.Fatal(err)
		}
		tokens[role] = token
	}
	bot := testdb.Bot(t, pool, testdb.BotSpec{Name: "governance-bot", Role: "k8s-troubleshooter", OwnerID: owner, Charter: testdb.NewCharter("governance-bot", "admin", "k8s-troubleshooter", charter.Scope{}, []string{"k8s.read.*"})})
	call := func(role, method, path string, body any, want int) []byte {
		t.Helper()
		var b bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&b).Encode(body); err != nil {
				t.Fatal(err)
			}
		}
		req := httptest.NewRequest(method, path, &b)
		req.Header.Set("Authorization", "Bearer "+tokens[role])
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		result, err := io.ReadAll(rec.Result().Body)
		if err != nil {
			t.Fatal(err)
		}
		if rec.Code != want {
			t.Fatalf("%s %s as %s: status %d, want %d: %s", method, path, role, rec.Code, want, result)
		}
		return result
	}
	config := func(key string, keep bool, model string) map[string]any {
		p := map[string]any{"name": "provider", "baseURL": provider.URL, "model": model, "tier": "small"}
		if keep {
			p["keepApiKey"] = true
		} else {
			p["apiKey"] = key
		}
		return map[string]any{"providers": []any{p}}
	}
	t.Setenv(modelgw.ConfigKeyEnv, "")
	call("admin", "PUT", "/api/models/config", config(secret, false, "first"), http.StatusConflict)
	var keylessRows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM model_configs`).Scan(&keylessRows); err != nil || keylessRows != 0 {
		t.Fatalf("keyless save persisted %d rows: %v", keylessRows, err)
	}
	t.Setenv(modelgw.ConfigKeyEnv, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{6}, 32)))
	call("admin", "PUT", "/api/models/config", config(secret, false, "first"), 200)
	checkConfig := func() {
		t.Helper()
		for _, role := range []string{"admin", "security", "auditor"} {
			b := call(role, "GET", "/api/models/config", nil, 200)
			if strings.Contains(string(b), secret) || strings.Contains(string(b), `"apiKey"`) || !strings.Contains(string(b), `"hasApiKey":true`) {
				t.Fatalf("config redaction/metadata: %s", b)
			}
		}
	}
	checkConfig()
	call("admin", "PUT", "/api/models/config", config("", true, "second"), 200)
	checkConfig()
	// A fresh gateway must load the retained credential from the persisted configuration.
	fresh := modelgw.New(pool, nil)
	if err := fresh.LoadActiveConfig(ctx); err != nil {
		t.Fatal(err)
	}
	result, err := fresh.Complete(ctx, modelgw.Request{BotID: bot, Tier: "small", MaxTokens: 1, BudgetCNY: 10, Messages: []modelgw.Message{{Role: "user", Content: "verify retained key"}}})
	if err != nil || result == nil || result.Content != "ok" {
		t.Fatalf("complete: %+v, %v", result, err)
	}
	if got := <-auth; got != "Bearer "+secret {
		t.Fatal("provider did not receive retained key")
	}

	// Presets are readable by any signed-in user; connectivity tests need admin or security
	// and reuse the saved key without ever returning it.
	if b := call("ordinary", "GET", "/api/models/presets", nil, 200); !strings.Contains(string(b), `"anthropic"`) {
		t.Fatalf("presets: %s", b)
	}
	testBody := map[string]any{"name": "provider", "baseURL": provider.URL, "model": "second"}
	call("auditor", "POST", "/api/models/test", testBody, 403)
	call("ordinary", "POST", "/api/models/test", testBody, 403)
	if b := call("security", "POST", "/api/models/test", testBody, 200); !strings.Contains(string(b), `"ok":true`) || strings.Contains(string(b), secret) {
		t.Fatalf("test: %s", b)
	}
	if got := <-auth; got != "Bearer "+secret {
		t.Fatal("connectivity test did not use saved key")
	}

	budgetPath := "/api/models/budgets/" + bot
	for _, role := range []string{"security", "auditor", "ordinary"} {
		call(role, "PUT", "/api/models/config", config("", true, "forbidden"), 403)
		call(role, "PUT", budgetPath, map[string]any{"limitCNY": 99}, 403)
	}
	call("ordinary", "GET", "/api/models/config", nil, 403)
	call("ordinary", "GET", "/api/models/budgets", nil, 403)
	call("admin", "PUT", budgetPath, map[string]any{"limitCNY": 42.5}, 200)
	for _, role := range []string{"admin", "security", "auditor"} {
		b := call(role, "GET", "/api/models/budgets", nil, 200)
		var got struct {
			Budgets []struct {
				BotID string  `json:"botId"`
				Limit float64 `json:"limitCNY"`
			} `json:"budgets"`
		}
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if len(got.Budgets) != 1 || got.Budgets[0].BotID != bot || got.Budgets[0].Limit != 42.5 {
			t.Fatalf("budget response: %s", b)
		}
	}
	var limit float64
	if err := pool.QueryRow(ctx, `SELECT limit_cny::float8 FROM model_budgets WHERE bot_id=$1 AND month=date_trunc('month',now())::date`, bot).Scan(&limit); err != nil || limit != 42.5 {
		t.Fatalf("persisted budget=%v err=%v", limit, err)
	}
	rows, err := pool.Query(ctx, `SELECT action, row_to_json(a)::text FROM audit_log a ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	counts := map[string]int{}
	for rows.Next() {
		var action, entry string
		if err := rows.Scan(&action, &entry); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(entry, secret) {
			t.Fatal("audit row contains provider credential")
		}
		counts[action]++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if counts["model.config.update"] != 2 || counts["model.budget.update"] != 1 {
		t.Fatalf("audit actions: %v", counts)
	}
}
