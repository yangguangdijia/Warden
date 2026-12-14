package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/modelgw"
)

func TestModelPresetsTestAndList(t *testing.T) {
	const secret = "sk-ant-stored-secret-9f2c"
	var gotKey string
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("X-Api-Key")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == "POST" && r.URL.Path == "/v1/messages" && gotKey == secret:
			_, _ = w.Write([]byte(`{"content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":5,"output_tokens":1}}`))
		case r.Method == "GET" && r.URL.Path == "/v1/models" && gotKey == secret:
			_, _ = w.Write([]byte(`{"data":[{"id":"claude-b"},{"id":"claude-a"}]}`))
		default:
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key ` + gotKey + `"}}`))
		}
	}))
	defer provider.Close()
	store := &fakeModelGovernance{stored: []modelgw.Provider{{Name: "claude", Protocol: "anthropic", BaseURL: provider.URL + "/v1", APIKey: secret, Model: "claude-a", Tier: "large"}}}
	mux := http.NewServeMux()
	modelGovernanceRoutes(mux, store)
	call := func(method, path, body string, user *bots.User) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if user != nil {
			r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, user))
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if strings.Contains(w.Body.String(), secret) {
			t.Fatalf("%s %s leaked key: %s", method, path, w.Body.String())
		}
		return w
	}
	role := func(r ...string) *bots.User { return &bots.User{Username: "u", Roles: r} }

	if w := call("GET", "/api/models/presets", "", nil); w.Code != 401 {
		t.Fatalf("anonymous presets: %d", w.Code)
	}
	w := call("GET", "/api/models/presets", "", role())
	var presets struct {
		Protocols []string         `json:"protocols"`
		Presets   []modelgw.Preset `json:"presets"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &presets) != nil || len(presets.Presets) < 20 || len(presets.Protocols) != 5 {
		t.Fatalf("presets: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "price") {
		t.Fatal("presets must not carry prices")
	}

	saved := `{"name":"claude","protocol":"anthropic","baseURL":"` + provider.URL + `/v1","model":"claude-a"}`
	for _, u := range []*bots.User{nil, role(), role("auditor")} {
		for _, path := range []string{"/api/models/test", "/api/models/list"} {
			if w := call("POST", path, saved, u); w.Code != 403 {
				t.Fatalf("%s as %v: %d", path, u, w.Code)
			}
		}
	}
	for _, r := range []string{"admin", "security"} {
		w = call("POST", "/api/models/test", saved, role(r))
		var res modelgw.TestResult
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &res) != nil || !res.OK || res.Reply != "ok" || res.Protocol != "anthropic" || res.TokensIn != 5 {
			t.Fatalf("test as %s: %d %s", r, w.Code, w.Body.String())
		}
	}
	w = call("POST", "/api/models/list", `{"name":"claude","protocol":"anthropic","baseURL":"`+provider.URL+`/v1"}`, role("admin"))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"models":["claude-a","claude-b"]`) || !strings.Contains(w.Body.String(), `"ok":true`) {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}
	// A different base URL must not receive the saved key.
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("saved key sent to another host") }))
	defer other.Close()
	w = call("POST", "/api/models/test", `{"name":"claude","protocol":"anthropic","baseURL":"`+other.URL+`/v1","model":"m"}`, role("security"))
	if w.Code != 400 || !strings.Contains(w.Body.String(), "key_required") {
		t.Fatalf("redirected key: %d %s", w.Code, w.Body.String())
	}
	w = call("POST", "/api/models/test", `{"name":"claude","protocol":"openai","baseURL":"`+provider.URL+`/v1","model":"m"}`, role("admin"))
	if w.Code != 400 {
		t.Fatalf("protocol change kept key: %d", w.Code)
	}
	// A wrong explicit key fails with a redacted summary and the key is not echoed.
	w = call("POST", "/api/models/test", `{"name":"new","protocol":"anthropic","baseURL":"`+provider.URL+`/v1","model":"m","apiKey":"wrong-key-123456"}`, role("admin"))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"ok":false`) || !strings.Contains(w.Body.String(), "HTTP 401") || strings.Contains(w.Body.String(), "wrong-key-123456") {
		t.Fatalf("failed test: %d %s", w.Code, w.Body.String())
	}
	w = call("POST", "/api/models/list", `{"name":"new","protocol":"anthropic","baseURL":"`+provider.URL+`/v1","apiKey":"wrong-key-123456"}`, role("admin"))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"ok":false`) || !strings.Contains(w.Body.String(), `"models":[]`) || strings.Contains(w.Body.String(), "wrong-key-123456") {
		t.Fatalf("failed list: %d %s", w.Code, w.Body.String())
	}
	for _, body := range []string{`{"protocol":"anthropic","baseURL":"` + provider.URL + `"}`, `{"protocol":"azure","baseURL":"https://x.openai.azure.com","model":"m"}`, `{"baseURL":"ftp://x","model":"m"}`, `{"baseURL":"https://x","model":"m","unknown":1}`} {
		if w := call("POST", "/api/models/test", body, role("admin")); w.Code != 400 {
			t.Fatalf("invalid test body accepted: %s -> %d", body, w.Code)
		}
	}

	// PUT validation per protocol.
	put := func(p string) *httptest.ResponseRecorder {
		return call("PUT", "/api/models/config", `{"providers":[`+p+`]}`, role("admin"))
	}
	if w := put(`{"name":"az","protocol":"azure","baseURL":"https://x.openai.azure.com","model":"gpt-4o","tier":"small","apiKey":"k"}`); w.Code != 400 || !strings.Contains(w.Body.String(), "deployment") {
		t.Fatalf("azure without deployment: %d %s", w.Code, w.Body.String())
	}
	if w := put(`{"name":"o","protocol":"openai","baseURL":"https://x","model":"m","tier":"small","apiKey":"k","headers":{"Authorization":"Bearer x"}}`); w.Code != 400 {
		t.Fatalf("auth header override accepted: %d", w.Code)
	}
	if w := put(`{"name":"g","protocol":"gemini","baseURL":"https://x","model":"m","tier":"small"}`); w.Code != 400 || !strings.Contains(w.Body.String(), "key_required") {
		t.Fatalf("gemini without key: %d %s", w.Code, w.Body.String())
	}
	before := store.writes
	if w := put(`{"name":"local","protocol":"ollama","baseURL":"http://localhost:11434","model":"qwen2.5","tier":"small"}`); w.Code == 400 || store.writes != before+1 || store.providers[0].Protocol != "ollama" {
		t.Fatalf("ollama without key rejected: %d %s", w.Code, w.Body.String())
	}
	if w := put(`{"name":"az","protocol":"azure","baseURL":"https://x.openai.azure.com","model":"gpt-4o","tier":"small","apiKey":"k","deployment":"prod","apiVersion":"2024-10-21","headers":{"X-Ms-Client-Request-Id":"w"}}`); w.Code == 400 || store.providers[0].Deployment != "prod" {
		t.Fatalf("valid azure rejected: %d %s", w.Code, w.Body.String())
	}
}
