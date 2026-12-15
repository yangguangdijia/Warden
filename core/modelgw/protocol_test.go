package modelgw

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testKey = "sk-test-secret-0123456789"

type captured struct {
	method, path, query string
	header              http.Header
	body                map[string]any
}

func fakeServer(t *testing.T, status int, resp string) (*httptest.Server, *captured) {
	t.Helper()
	c := &captured{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.method, c.path, c.query, c.header = r.Method, r.URL.EscapedPath(), r.URL.RawQuery, r.Header.Clone()
		b, _ := io.ReadAll(r.Body)
		c.body = nil
		if len(b) > 0 {
			if err := json.Unmarshal(b, &c.body); err != nil {
				t.Errorf("request body not JSON: %s", b)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(resp))
	}))
	t.Cleanup(srv.Close)
	return srv, c
}

var chatReq = Request{MaxTokens: 50, JSON: true, Messages: []Message{
	{Role: "system", Content: "sys"}, {Role: "user", Content: "hi"}, {Role: "user", Content: "again"}, {Role: "assistant", Content: "yo"}, {Role: "user", Content: "q"}}}

func noAuthLeak(t *testing.T, c *captured, allowed string) {
	t.Helper()
	for _, h := range []string{"Authorization", "X-Api-Key", "Api-Key", "X-Goog-Api-Key"} {
		if h != allowed && c.header.Get(h) != "" {
			t.Fatalf("unexpected credential header %s", h)
		}
	}
	if strings.Contains(c.query, testKey) {
		t.Fatal("key leaked into URL")
	}
}

func TestOpenAIAdapter(t *testing.T) {
	srv, c := fakeServer(t, 200, `{"choices":[{"message":{"role":"assistant","content":"hello"}}],"usage":{"prompt_tokens":11,"completion_tokens":3}}`)
	p := Provider{Name: "o", BaseURL: srv.URL + "/v1/", APIKey: testKey, Model: "gpt-x", Tier: "small", Headers: map[string]string{"X-Title": "Warden"}}
	r, err := callProvider(context.Background(), newHTTPClient(0), p, chatReq, 1)
	if err != nil || r.Content != "hello" || r.TokensIn != 11 || r.TokensOut != 3 {
		t.Fatalf("%+v %v", r, err)
	}
	if c.method != "POST" || c.path != "/v1/chat/completions" || c.header.Get("Authorization") != "Bearer "+testKey || c.header.Get("X-Title") != "Warden" {
		t.Fatalf("request: %+v", c)
	}
	if c.body["model"] != "gpt-x" || c.body["max_tokens"] != float64(50) || len(c.body["messages"].([]any)) != 5 || c.body["response_format"].(map[string]any)["type"] != "json_object" {
		t.Fatalf("body: %v", c.body)
	}
	noAuthLeak(t, c, "Authorization")
}

func TestAnthropicAdapter(t *testing.T) {
	srv, c := fakeServer(t, 200, `{"content":[{"type":"thinking","thinking":"x"},{"type":"text","text":"he"},{"type":"text","text":"llo"}],"usage":{"input_tokens":20,"output_tokens":4,"cache_read_input_tokens":5}}`)
	p := Provider{Name: "a", Protocol: "anthropic", BaseURL: srv.URL + "/v1", APIKey: testKey, Model: "claude-x", Tier: "small"}
	r, err := callProvider(context.Background(), newHTTPClient(0), p, chatReq, 1)
	if err != nil || r.Content != "hello" || r.TokensIn != 25 || r.TokensOut != 4 {
		t.Fatalf("%+v %v", r, err)
	}
	if c.path != "/v1/messages" || c.header.Get("X-Api-Key") != testKey || c.header.Get("Anthropic-Version") != DefaultAnthropicVersion {
		t.Fatalf("request: %+v", c)
	}
	if !strings.HasPrefix(c.body["system"].(string), "sys") || !strings.Contains(c.body["system"].(string), "JSON") || c.body["max_tokens"] != float64(50) {
		t.Fatalf("body: %v", c.body)
	}
	msgs := c.body["messages"].([]any)
	if len(msgs) != 3 || msgs[0].(map[string]any)["content"] != "hi\n\nagain" || msgs[1].(map[string]any)["role"] != "assistant" {
		t.Fatalf("messages: %v", msgs)
	}
	noAuthLeak(t, c, "X-Api-Key")
}

func TestGeminiAdapter(t *testing.T) {
	srv, c := fakeServer(t, 200, `{"candidates":[{"content":{"role":"model","parts":[{"text":"{\"a\":"},{"text":"1}"}]}}],"usageMetadata":{"promptTokenCount":9,"candidatesTokenCount":2,"thoughtsTokenCount":3}}`)
	p := Provider{Name: "g", Protocol: "gemini", BaseURL: srv.URL + "/v1beta", APIKey: testKey, Model: "models/gemini-2.5-flash", Tier: "small"}
	r, err := callProvider(context.Background(), newHTTPClient(0), p, chatReq, 1)
	if err != nil || r.Content != `{"a":1}` || r.TokensIn != 9 || r.TokensOut != 5 {
		t.Fatalf("%+v %v", r, err)
	}
	if c.path != "/v1beta/models/gemini-2.5-flash:generateContent" || c.header.Get("X-Goog-Api-Key") != testKey || c.query != "" {
		t.Fatalf("request: %+v", c)
	}
	gen := c.body["generationConfig"].(map[string]any)
	if gen["maxOutputTokens"] != float64(50) || gen["responseMimeType"] != "application/json" {
		t.Fatalf("generationConfig: %v", gen)
	}
	contents := c.body["contents"].([]any)
	if len(contents) != 3 || contents[1].(map[string]any)["role"] != "model" {
		t.Fatalf("contents: %v", contents)
	}
	if c.body["systemInstruction"].(map[string]any)["parts"].([]any)[0].(map[string]any)["text"] != "sys" {
		t.Fatalf("system: %v", c.body)
	}
	noAuthLeak(t, c, "X-Goog-Api-Key")
}

func TestAzureAdapter(t *testing.T) {
	srv, c := fakeServer(t, 200, `{"choices":[{"message":{"role":"assistant","content":"az"}}],"usage":{"prompt_tokens":7,"completion_tokens":1}}`)
	p := Provider{Name: "z", Protocol: "azure", BaseURL: srv.URL, APIKey: testKey, Model: "gpt-4o", Deployment: "prod-4o", APIVersion: "2024-10-21", Tier: "small"}
	r, err := callProvider(context.Background(), newHTTPClient(0), p, chatReq, 1)
	if err != nil || r.Content != "az" || r.TokensIn != 7 {
		t.Fatalf("%+v %v", r, err)
	}
	if c.path != "/openai/deployments/prod-4o/chat/completions" || c.query != "api-version=2024-10-21" || c.header.Get("Api-Key") != testKey {
		t.Fatalf("request: %+v", c)
	}
	noAuthLeak(t, c, "Api-Key")
}

func TestOllamaAdapter(t *testing.T) {
	srv, c := fakeServer(t, 200, `{"model":"llama3.1","message":{"role":"assistant","content":"local"},"done":true,"prompt_eval_count":13,"eval_count":6}`)
	p := Provider{Name: "l", Protocol: "ollama", BaseURL: srv.URL, Model: "llama3.1", Tier: "small"}
	r, err := callProvider(context.Background(), newHTTPClient(0), p, chatReq, 1)
	if err != nil || r.Content != "local" || r.TokensIn != 13 || r.TokensOut != 6 {
		t.Fatalf("%+v %v", r, err)
	}
	if c.path != "/api/chat" || c.body["stream"] != false || c.body["format"] != "json" || c.body["options"].(map[string]any)["num_predict"] != float64(50) {
		t.Fatalf("request: %+v", c)
	}
	noAuthLeak(t, c, "")
}

func TestAdapterErrorsRedactKey(t *testing.T) {
	cases := map[string]string{
		"openai":    `{"error":{"message":"Incorrect API key provided: ` + testKey + `","type":"invalid_request_error"}}`,
		"anthropic": `{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key ` + testKey + `"}}`,
		"gemini":    `{"error":{"code":400,"message":"API key not valid ` + testKey + `","status":"INVALID_ARGUMENT"}}`,
		"azure":     `{"error":{"code":"401","message":"Access denied ` + testKey + `"}}`,
		"ollama":    `{"error":"model 'x' not found ` + testKey + `"}`,
	}
	for proto, body := range cases {
		srv, _ := fakeServer(t, 401, body)
		p := Provider{Name: proto, Protocol: proto, BaseURL: srv.URL, APIKey: testKey, Model: "m", Deployment: "d", APIVersion: "2024-10-21", Tier: "small"}
		_, err := callProvider(context.Background(), newHTTPClient(0), p, chatReq, 1)
		if err == nil || !strings.HasPrefix(err.Error(), "HTTP 401: ") || strings.Contains(err.Error(), testKey) || !strings.Contains(err.Error(), "***") {
			t.Fatalf("%s: %v", proto, err)
		}
		res := TestProvider(context.Background(), p)
		if res.OK || strings.Contains(res.Error, testKey) || res.Error == "" {
			t.Fatalf("%s test result: %+v", proto, res)
		}
	}
}

func TestRetryAndInvalidResponse(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(503)
			return
		}
		_, _ = w.Write([]byte(`{"content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":1,"output_tokens":1}}`))
	}))
	defer srv.Close()
	p := Provider{Name: "a", Protocol: "anthropic", BaseURL: srv.URL, APIKey: testKey, Model: "m", Tier: "small"}
	if r, err := callProvider(context.Background(), newHTTPClient(0), p, chatReq, 2); err != nil || r.Content != "ok" || calls != 2 {
		t.Fatalf("%+v %v %d", r, err, calls)
	}
	srv2, _ := fakeServer(t, 200, `{"unexpected":true}`)
	for _, proto := range Protocols {
		p := Provider{Protocol: proto, BaseURL: srv2.URL, Model: "m", Deployment: "d", APIVersion: "v1"}
		if _, err := callProvider(context.Background(), newHTTPClient(0), p, chatReq, 1); err != errInvalidResponse {
			t.Fatalf("%s: %v", proto, err)
		}
	}
}

func TestRedirectNotFollowed(t *testing.T) {
	leaked := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked = r.Header.Get("X-Api-Key") != ""
	}))
	defer target.Close()
	srv := httptest.NewServer(http.RedirectHandler(target.URL+"/steal", http.StatusTemporaryRedirect))
	defer srv.Close()
	p := Provider{Protocol: "anthropic", BaseURL: srv.URL, APIKey: testKey, Model: "m"}
	if _, err := callProvider(context.Background(), newHTTPClient(0), p, chatReq, 1); err == nil || leaked {
		t.Fatalf("redirect followed: %v leaked=%v", err, leaked)
	}
}

func TestListModels(t *testing.T) {
	cases := []struct {
		proto, path, query, resp string
		want                     string
	}{
		{"openai", "/models", "", `{"data":[{"id":"b"},{"id":"a"}]}`, "a,b"},
		{"anthropic", "/models", "limit=1000", `{"data":[{"id":"claude-x","type":"model"}]}`, "claude-x"},
		{"gemini", "/models", "pageSize=1000", `{"models":[{"name":"models/gemini-2.5-pro"}]}`, "gemini-2.5-pro"},
		{"azure", "/openai/models", "api-version=2024-10-21", `{"data":[{"id":"gpt-4o"}]}`, "gpt-4o"},
		{"ollama", "/api/tags", "", `{"models":[{"name":"qwen2.5:7b"}]}`, "qwen2.5:7b"},
	}
	for _, tc := range cases {
		srv, c := fakeServer(t, 200, tc.resp)
		p := Provider{Protocol: tc.proto, BaseURL: srv.URL, APIKey: testKey, Model: "m", Deployment: "d", APIVersion: "2024-10-21"}
		got, err := ListModels(context.Background(), p)
		if err != nil || strings.Join(got, ",") != tc.want || c.method != "GET" || c.path != tc.path || c.query != tc.query {
			t.Fatalf("%s: %v %v %+v", tc.proto, got, err, c)
		}
	}
	srv, _ := fakeServer(t, 403, `{"error":{"message":"bad key `+testKey+`"}}`)
	if _, err := ListModels(context.Background(), Provider{BaseURL: srv.URL, APIKey: testKey}); err == nil || strings.Contains(err.Error(), testKey) {
		t.Fatalf("list error: %v", err)
	}
}

func TestProtocolValidation(t *testing.T) {
	base := Provider{Name: "p", BaseURL: "https://example.com/v1", Model: "m", Tier: "small"}
	bad := []func(*Provider){
		func(p *Provider) { p.Protocol = "bogus" },
		func(p *Provider) { p.Protocol = "azure" },
		func(p *Provider) { p.Protocol = "azure"; p.Deployment = "d" },
		func(p *Provider) { p.Protocol = "azure"; p.Deployment = "a/b"; p.APIVersion = "2024-10-21" },
		func(p *Provider) { p.Headers = map[string]string{"Authorization": "x"} },
		func(p *Provider) { p.Headers = map[string]string{"x-goog-api-key": "x"} },
		func(p *Provider) { p.Headers = map[string]string{"X-Custom-Token": "x"} },
		func(p *Provider) { p.Headers = map[string]string{"Bad Header": "x"} },
		func(p *Provider) { p.Headers = map[string]string{"X-Ok": "a\r\nb"} },
	}
	for i, mut := range bad {
		p := base
		mut(&p)
		if _, err := ValidateProvider(p); err == nil {
			t.Fatalf("case %d accepted", i)
		} else if strings.Contains(err.Error(), "a\r\nb") {
			t.Fatal("value echoed")
		}
	}
	good := base
	good.Protocol = " Azure "
	good.Deployment, good.APIVersion = "prod", "2024-10-21"
	good.Headers = map[string]string{"HTTP-Referer": "https://warden.local", "X-Title": "Warden"}
	got, err := ValidateProvider(good)
	if err != nil || got.Protocol != "azure" {
		t.Fatalf("%+v %v", got, err)
	}
	if p, err := ValidateProvider(base); err != nil || p.ProtocolName() != "openai" || p.Protocol != "" {
		t.Fatalf("default protocol: %+v %v", p, err)
	}
	ps, err := ParseProviders(`[{"name":"c","protocol":"anthropic","baseURL":"https://api.anthropic.com/v1","model":"claude","tier":"large","apiKey":"k"},{"protocol":"ollama","baseURL":"http://localhost:11434","model":"qwen2.5","tier":"small"}]`)
	if err != nil || len(ps) != 2 || ps[0].ProtocolName() != "anthropic" || ps[1].Name != "qwen2.5" {
		t.Fatalf("%+v %v", ps, err)
	}
	if _, err := ParseProviders(`[{"protocol":"azure","baseURL":"https://x.openai.azure.com","model":"m","tier":"small"}]`); err == nil {
		t.Fatal("azure without deployment accepted")
	}
	// Older configurations without the new fields keep the same version hash.
	if initialVersion([]Provider{base}) != initialVersion([]Provider{{Name: "p", BaseURL: "https://example.com/v1", Model: "m", Tier: "small"}}) {
		t.Fatal("hash changed")
	}
	b, _ := json.Marshal(base)
	if strings.Contains(string(b), "protocol") || strings.Contains(string(b), "headers") {
		t.Fatalf("empty optional fields serialized: %s", b)
	}
}
