package api

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/grants"
)

// mcpTools lists only read-only tools. The retired direct-dispatch tools
// (dispatch_mission, delegate_task) are permanently blocked and not registered.
// Every handler passes the request context to the database so a client
// cancellation (notifications/cancelled or disconnect) aborts in-flight queries.
var mcpTools = []map[string]any{
	{"name": "get_mission", "description": "查看任务网络及其任务的状态和结论", "inputSchema": map[string]any{"type": "object", "required": []string{"id"},
		"properties": map[string]any{"id": map[string]any{"type": "string"}}}},
	{"name": "match_bots", "description": "预览按需求自动匹配的 Bot 及理由", "inputSchema": map[string]any{"type": "object", "required": []string{"input"},
		"properties": map[string]any{"input": map[string]any{"type": "string", "maxLength": 4000}}}},
	{"name": "list_bots", "description": "列出我可以使用的 Warden Bot", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
	{"name": "get_task", "description": "查看任务状态、结论与证据", "inputSchema": map[string]any{"type": "object", "required": []string{"id"},
		"properties": map[string]any{"id": map[string]any{"type": "string"}}}},
	{"name": "list_approvals", "description": "列出待我处理的审批（审批需在 Warden 管理端完成）", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
}

// mcpHandler relies on requireUser to authenticate every request before it reaches
// the SDK. The SDK's token identity binds each stateful session to its owner.
func (s *Server) mcpHandler() http.Handler {
	return s.mcpHandlerWithMiddleware()
}

func (s *Server) mcpHandlerWithMiddleware(middleware ...mcp.Middleware) http.Handler {
	server := mcp.NewServer(&mcp.Implementation{Name: "warden", Version: "0.2.0"}, nil)
	server.AddReceivingMiddleware(middleware...)
	for _, definition := range mcpTools {
		name := definition["name"].(string)
		tool := &mcp.Tool{Name: name, Description: definition["description"].(string), InputSchema: definition["inputSchema"]}
		mcp.AddTool(server, tool, func(ctx context.Context, req *mcp.CallToolRequest, args map[string]any) (*mcp.CallToolResult, any, error) {
			if req.Extra == nil || req.Extra.TokenInfo == nil {
				return mcpText(map[string]any{"error": "unauthenticated"}, true), nil, nil
			}
			u, _ := req.Extra.TokenInfo.Extra["user"].(*bots.User)
			if u == nil || u.ID == "" || u.ID != req.Extra.TokenInfo.UserID {
				return mcpText(map[string]any{"error": "unauthenticated"}, true), nil, nil
			}
			return s.callMCPTool(ctx, u, name, args), nil, nil
		})
	}
	transport := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{SessionTimeout: 30 * time.Minute, MaxRequestBodyBytes: 1 << 16, PropagateRequestCancellation: true})
	bridge := auth.RequireBearerToken(func(ctx context.Context, _ string, _ *http.Request) (*auth.TokenInfo, error) {
		u := userFrom(ctx)
		if u == nil || u.ID == "" {
			return nil, auth.ErrInvalidToken
		}
		return &auth.TokenInfo{UserID: u.ID, Extra: map[string]any{"user": u}}, nil
	}, &auth.RequireBearerTokenOptions{AllowMissingExpiration: true})(transport)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if userFrom(r.Context()) == nil {
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
			return
		}
		// Authentication already happened in requireUser, including cookie sessions.
		// A synthetic header lets the SDK attach its private session-owner identity.
		r = r.Clone(r.Context())
		r.Header.Set("Authorization", "Bearer authenticated")
		bridge.ServeHTTP(w, r)
	})
}

func mcpText(v any, isError bool) *mcp.CallToolResult {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "internal error"}}}
	}
	return &mcp.CallToolResult{IsError: isError, Content: []mcp.Content{&mcp.TextContent{Text: string(b)}}}
}

func (s *Server) callMCPTool(ctx context.Context, u *bots.User, name string, a map[string]any) *mcp.CallToolResult {
	str := func(k string) string { v, _ := a[k].(string); return v }
	var v any
	var err error
	switch name {
	case "dispatch_mission", "delegate_task":
		// Defense in depth: these tools are not registered, but must never dispatch.
		err = grants.DirectDispatchBlockedError("mcp." + name)
		return mcpText(map[string]any{"code": "direct_dispatch_blocked", "error": err.Error()}, true)
	case "list_bots":
		v, err = s.rows(ctx, `SELECT b.name, b.display_name, b.role, b.status, b.trust_level FROM bots b WHERE b.status='running' AND `+visibleBot, vis(u)...)
	case "get_mission":
		v, err = s.missionDetail(ctx, u, str("id"))
	case "match_bots":
		v, err = s.missions.Match(ctx, u, str("input"))
	case "get_task":
		if err = s.canSeeTask(ctx, u, str("id")); err == nil {
			v, err = s.row(ctx, `SELECT id, title, status, confidence, result, error, created_at, finished_at FROM tasks WHERE id::text=$1`, str("id"))
		}
	case "list_approvals":
		// Same visibility rule as the Web approvals list.
		v, err = s.rows(ctx, `SELECT a.id, a.title, a.kind, a.required, a.created_at FROM approvals a LEFT JOIN bots b ON b.id=a.bot_id
   WHERE a.status='pending' AND `+visibleApproval+` ORDER BY a.created_at DESC, a.id LIMIT 100`, approvalVisibility(u)...)
	}
	if err != nil {
		return mcpText(map[string]any{"error": "operation failed or resource not found"}, true)
	}
	return mcpText(v, false)
}
