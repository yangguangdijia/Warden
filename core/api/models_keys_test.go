package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/modelgw"
)

func modelCall(t *testing.T, store *fakeModelGovernance, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	modelGovernanceRoutes(mux, store)
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, &bots.User{Username: "alice", Roles: []string{"admin"}}))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

func TestModelConfigKeepKeyRules(t *testing.T) {
	const secret = "sk-saved-secret-77"
	saved := []modelgw.Provider{
		{Name: "gpt", Protocol: "openai", BaseURL: "https://api.example.com/v1", Model: "m", Tier: "small", APIKey: secret},
		{Name: "local", Protocol: "ollama", BaseURL: "http://localhost:11434", Model: "q", Tier: "small", APIKey: "ollama-proxy-token"},
	}
	put := func(provider string) (int, string, int) {
		store := &fakeModelGovernance{stored: saved}
		w := modelCall(t, store, "PUT", "/api/models/config", `{"providers":[`+provider+`]}`)
		var body struct {
			Error string `json:"error"`
			Code  string `json:"code"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		code := body.Code
		if code == "" {
			code = body.Error
		}
		if strings.Contains(w.Body.String(), secret) {
			t.Fatalf("response leaked key: %s", w.Body.String())
		}
		return w.Code, w.Body.String(), store.writes
	}
	p := func(name, protocol, baseURL, extra string) string {
		return fmt.Sprintf(`{"name":%q,"protocol":%q,"baseURL":%q,"model":"m","tier":"small"%s}`, name, protocol, baseURL, extra)
	}
	// Reaches the store (the fake store then fails the write with 500).
	accepted := func(desc, provider string) {
		t.Helper()
		if code, body, writes := put(provider); writes != 1 || code == 400 {
			t.Fatalf("%s: expected acceptance, got %d %s", desc, code, body)
		}
	}
	rejected := func(desc, provider string) {
		t.Helper()
		if code, body, writes := put(provider); writes != 0 || code != 400 || !strings.Contains(body, "key_required") {
			t.Fatalf("%s: expected 400 key_required, got %d %s", desc, code, body)
		}
	}
	accepted("same protocol and baseURL keeps key", p("gpt", "openai", "https://api.example.com/v1/", `,"keepApiKey":true`))
	rejected("new baseURL", p("gpt", "openai", "https://other.example.com/v1", `,"keepApiKey":true`))
	rejected("new protocol", p("gpt", "anthropic", "https://api.example.com/v1", `,"keepApiKey":true`))
	rejected("no saved provider", p("new", "openai", "https://api.example.com/v1", `,"keepApiKey":true`))
	rejected("public openai without key", p("gpt", "openai", "https://api.example.com/v1", ``))
	accepted("explicit key", p("gpt", "openai", "https://other.example.com/v1", `,"apiKey":"sk-new"`))
	// ollama never needs or inherits a key.
	accepted("ollama without key", p("local", "ollama", "http://localhost:11434", ``))
	accepted("ollama with keepApiKey", p("local", "ollama", "http://localhost:11434", `,"keepApiKey":true`))
	// Local / in-cluster openai-compatible servers may run without a key.
	for _, base := range []string{"http://localhost:8000/v1", "http://127.0.0.1:1234/v1", "http://10.1.2.3:8000/v1", "http://172.20.0.5:8000/v1", "http://192.168.1.9:8000/v1", "http://vllm.ai.svc:8000/v1", "http://vllm.ai.svc.cluster.local/v1"} {
		accepted("local openai "+base, p("vllm", "openai", base, ``))
	}
	rejected("public IP openai without key", p("vllm", "openai", "http://8.8.8.8:8000/v1", ``))
}

func TestModelProbeOllamaNoBorrowAndAudit(t *testing.T) {
	const secret = "ollama-proxy-token-55"
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/tags" {
			_, _ = w.Write([]byte(`{"models":[{"name":"qwen"}]}`))
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()
	store := &fakeModelGovernance{stored: []modelgw.Provider{{Name: "local", Protocol: "ollama", BaseURL: srv.URL, Model: "qwen", Tier: "small", APIKey: secret}}}
	w := modelCall(t, store, "POST", "/api/models/list", `{"name":"local","protocol":"ollama","baseURL":"`+srv.URL+`"}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"ok":true`) {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}
	if gotAuth != "" {
		t.Fatalf("ollama must not borrow the saved key, sent %q", gotAuth)
	}
	if len(store.audits) != 1 {
		t.Fatalf("audits: %+v", store.audits)
	}
	a := store.audits[0]
	if a.Action != "model.list" || a.Provider != "local" || a.Actor != "alice" || a.Detail["protocol"] != "ollama" || a.Detail["result"] != "ok" || a.Detail["provider"] != "local" {
		t.Fatalf("list audit: %+v", a)
	}
	// A failing test is audited as failed, without the key or header values.
	w = modelCall(t, store, "POST", "/api/models/test", `{"name":"other","protocol":"openai","baseURL":"`+srv.URL+`/v1","model":"m","apiKey":"sk-inline-secret","headers":{"X-Trace":"trace-value-9"}}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"ok":false`) {
		t.Fatalf("test: %d %s", w.Code, w.Body.String())
	}
	if len(store.audits) != 2 {
		t.Fatalf("audits: %+v", store.audits)
	}
	a = store.audits[1]
	if a.Action != "model.test" || a.Detail["result"] != "failed" || a.Detail["protocol"] != "openai" || a.Detail["provider"] != "other" {
		t.Fatalf("test audit: %+v", a)
	}
	raw, _ := json.Marshal(store.audits)
	for _, leak := range []string{secret, "sk-inline-secret", "trace-value-9"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("audit leaked %q: %s", leak, raw)
		}
	}
}

// The handler passes one keep flag per provider: an empty key keeps the saved
// key only when keepApiKey was sent, so a keyless local endpoint without it is
// saved with its key cleared.
func TestModelConfigKeepFlags(t *testing.T) {
	saved := []modelgw.Provider{{Name: "vllm", Protocol: "openai", BaseURL: "http://127.0.0.1:8000/v1", Model: "m", Tier: "small", APIKey: "local-token"}}
	for _, tc := range []struct {
		name, body string
		keep       []bool
	}{
		{"empty key without keep clears", `{"name":"vllm","protocol":"openai","baseURL":"http://127.0.0.1:8000/v1","model":"m","tier":"small"}`, []bool{false}},
		{"empty key with keep keeps", `{"name":"vllm","protocol":"openai","baseURL":"http://127.0.0.1:8000/v1","model":"m","tier":"small","keepApiKey":true}`, []bool{true}},
		{"new key is not a keep", `{"name":"vllm","protocol":"openai","baseURL":"http://127.0.0.1:8000/v1","model":"m","tier":"small","apiKey":"new"}`, []bool{false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &fakeModelGovernance{stored: saved}
			modelCall(t, store, "PUT", "/api/models/config", `{"providers":[`+tc.body+`]}`)
			if store.writes != 1 || fmt.Sprint(store.keep) != fmt.Sprint(tc.keep) {
				t.Fatalf("writes=%d keep=%v", store.writes, store.keep)
			}
		})
	}
}
