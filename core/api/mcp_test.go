package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/internal/ids"
	"github.com/yangguangdijia/warden/internal/testdb"
)

func mcpTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	handler := New(nil, nil, nil, nil, false).mcpHandler()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.Header.Get("X-Test-User")
		if name == "" {
			name = "alice"
		}
		u := &bots.User{ID: name, Username: name, Roles: []string{"member"}}
		handler.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, u)))
	}))
	t.Cleanup(ts.Close)
	return ts
}

func mcpTestConnect(t *testing.T, endpoint string) *mcp.ClientSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "warden-test", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: endpoint, DisableStandaloneSSE: true}, nil)
	if err != nil {
		t.Fatalf("connect MCP SDK client: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func TestMCPClientNegotiationAndTools(t *testing.T) {
	ts := mcpTestServer(t)
	session := mcpTestConnect(t, ts.URL)
	init := session.InitializeResult()
	if init == nil || init.ProtocolVersion == "" || init.ServerInfo == nil || init.ServerInfo.Name != "warden" || init.Capabilities == nil || init.Capabilities.Tools == nil {
		t.Fatalf("invalid initialization result: %#v", init)
	}
	result, err := session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("list tools: %v", err)
	}
	want := map[string]bool{"dispatch_mission": false, "get_mission": false, "match_bots": false, "list_bots": false, "delegate_task": false, "get_task": false, "list_approvals": false}
	for _, tool := range result.Tools {
		if _, ok := want[tool.Name]; !ok {
			t.Errorf("unexpected tool %q", tool.Name)
			continue
		}
		if want[tool.Name] {
			t.Errorf("duplicate tool %q", tool.Name)
		}
		want[tool.Name] = true
		if tool.InputSchema == nil {
			t.Errorf("tool %q has no input schema", tool.Name)
		}
	}
	for name, found := range want {
		if !found {
			t.Errorf("missing tool %q", name)
		}
	}
}

func TestMCPClientBlockedDispatchAndValidation(t *testing.T) {
	ts := mcpTestServer(t)
	session := mcpTestConnect(t, ts.URL)
	for _, name := range []string{"delegate_task", "dispatch_mission"} {
		t.Run(name, func(t *testing.T) {
			result, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: map[string]any{"bot": "order-sre", "input": "restart api"}})
			if err != nil {
				t.Fatalf("call tool: %v", err)
			}
			data, err := json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
			if !result.IsError || !strings.Contains(string(data), "direct_dispatch_blocked") {
				t.Fatalf("expected blocked dispatch: %s", data)
			}
		})
	}
	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{"delegate_task", map[string]any{"bot": "order-sre"}},
		{"dispatch_mission", map[string]any{"input": 42}},
		{"dispatch_mission", map[string]any{"input": strings.Repeat("x", 4001)}},
		{"dispatch_mission", map[string]any{"input": "test", "bots": []string{"1", "2", "3", "4", "5", "6", "7", "8", "9"}}},
	} {
		t.Run(tc.name+"_invalid", func(t *testing.T) {
			result, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: tc.name, Arguments: tc.args})
			if err == nil && (result == nil || !result.IsError) {
				t.Fatalf("invalid arguments accepted: %#v", result)
			}
		})
	}
	result, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "not_a_tool", Arguments: map[string]any{}})
	if err == nil && (result == nil || !result.IsError) {
		t.Fatalf("unknown tool accepted: %#v", result)
	}
}

func TestMCPClientReconnectAndCancellation(t *testing.T) {
	ts := mcpTestServer(t)
	first := mcpTestConnect(t, ts.URL)
	if err := first.Close(); err != nil {
		t.Fatalf("close first session: %v", err)
	}
	second := mcpTestConnect(t, ts.URL)
	if _, err := second.ListTools(context.Background(), nil); err != nil {
		t.Fatalf("list after reconnect: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := second.ListTools(ctx, nil); err == nil {
		t.Fatal("canceled request unexpectedly succeeded")
	}
	if _, err := second.ListTools(context.Background(), nil); err != nil {
		t.Fatalf("session unusable after cancellation: %v", err)
	}
}

type mcpCaptureTransport struct {
	base      http.RoundTripper
	sessionID chan string
}

func (c *mcpCaptureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := c.base.RoundTrip(r)
	if err == nil {
		if id := resp.Header.Get("Mcp-Session-Id"); id != "" {
			select {
			case c.sessionID <- id:
			default:
			}
		}
	}
	return resp, err
}

func TestMCPCrossUserSessionIsolationAndNotification(t *testing.T) {
	ts := mcpTestServer(t)
	capture := &mcpCaptureTransport{base: http.DefaultTransport, sessionID: make(chan string, 1)}
	client := mcp.NewClient(&mcp.Implementation{Name: "isolation-test", Version: "1"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: ts.URL, HTTPClient: &http.Client{Transport: capture}, DisableStandaloneSSE: true}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer session.Close()
	var id string
	select {
	case id = <-capture.sessionID:
	case <-ctx.Done():
		t.Fatal("SDK initialization did not return a session ID")
	}
	version := session.InitializeResult().ProtocolVersion
	request := func(method, user, body string) (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, ts.URL, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Test-User", user)
		req.Header.Set("Mcp-Session-Id", id)
		req.Header.Set("Mcp-Protocol-Version", version)
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(b)
	}
	for _, tc := range []struct{ method, body string }{
		{http.MethodGet, ""},
		{http.MethodPost, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`},
		{http.MethodDelete, ""},
	} {
		t.Run(tc.method, func(t *testing.T) {
			status, body := request(tc.method, "bob", tc.body)
			if status < 400 {
				t.Fatalf("cross-user session reuse accepted: status=%d body=%s", status, body)
			}
		})
	}
	if _, err := session.ListTools(ctx, nil); err != nil {
		t.Fatalf("owner session damaged by cross-user requests: %v", err)
	}
	status, body := request(http.MethodPost, "alice", `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":999,"reason":"test"}}`)
	if status != http.StatusAccepted || body != "" {
		t.Fatalf("notification: status=%d body=%q", status, body)
	}
	if _, err := session.ListTools(ctx, nil); err != nil {
		t.Fatalf("session unusable after notification: %v", err)
	}
}

func TestMCPInFlightCancellation(t *testing.T) {
	entered := make(chan struct{})
	observed := make(chan error, 1)
	release := make(chan struct{})
	middleware := func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == "tools/call" {
				close(entered)
				select {
				case <-ctx.Done():
					observed <- ctx.Err()
					return nil, ctx.Err()
				case <-release:
					return nil, errors.New("test released")
				}
			}
			return next(ctx, method, req)
		}
	}
	handler := New(nil, nil, nil, nil, false).mcpHandlerWithMiddleware(middleware)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := &bots.User{ID: "alice", Username: "alice"}
		handler.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, u)))
	}))
	defer ts.Close()
	defer close(release)
	session := mcpTestConnect(t, ts.URL)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "get_task", Arguments: map[string]any{"id": "test"}})
		result <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("tool request never entered server middleware")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("client error = %v, want context canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("client call did not cancel")
	}
	select {
	case err := <-observed:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("server context error = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server request context was not canceled")
	}
	if _, err := session.ListTools(context.Background(), nil); err != nil {
		t.Fatalf("session unusable after cancellation: %v", err)
	}
}

func TestMCPReadOnlyListBotsPostgres(t *testing.T) {
	pool := testdb.Open(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	handler := New(pool, nil, nil, nil, false).mcpHandler()
	userID := ids.UUID()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := &bots.User{ID: userID, Username: "mcp-read-test", Roles: []string{"member"}}
		handler.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, u)))
	}))
	defer ts.Close()
	session := mcpTestConnect(t, ts.URL)
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "list_bots", Arguments: map[string]any{}})
	if err != nil {
		t.Fatalf("list_bots: %v", err)
	}
	if result.IsError || len(result.Content) != 1 {
		t.Fatalf("list_bots result: %#v", result)
	}
	content, ok := result.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("list_bots content type: %T", result.Content[0])
	}
	var rows []map[string]any
	if err := json.Unmarshal([]byte(content.Text), &rows); err != nil {
		t.Fatalf("list_bots JSON: %v: %s", err, content.Text)
	}
}
