package api

import (
	"encoding/json"
	"net/http"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/missions"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// MCP exposes a controlled subset over JSON-RPC 2.0 (Streamable HTTP, single response).
// There is deliberately no approve tool and no command execution: chat clients
// (e.g. LobeHub) can delegate and observe, but approvals happen in the Warden console.
var mcpTools = []map[string]any{
	{"name": "dispatch_mission", "description": "派发任务网络：指定一个或多个 Bot，或不指定时自动匹配；relay=true 时按顺序接力", "inputSchema": map[string]any{
		"type": "object", "required": []string{"input"}, "properties": map[string]any{
			"input": map[string]any{"type": "string", "maxLength": 4000},
			"bots":  map[string]any{"type": "array", "maxItems": 8, "items": map[string]any{"type": "string"}},
			"relay": map[string]any{"type": "boolean"}}}},
	{"name": "get_mission", "description": "查看任务网络及其任务的状态和结论", "inputSchema": map[string]any{"type": "object", "required": []string{"id"},
		"properties": map[string]any{"id": map[string]any{"type": "string"}}}},
	{"name": "match_bots", "description": "预览按需求自动匹配的 Bot 及理由", "inputSchema": map[string]any{"type": "object", "required": []string{"input"},
		"properties": map[string]any{"input": map[string]any{"type": "string", "maxLength": 4000}}}},
	{"name": "list_bots", "description": "列出我可以使用的 Warden Bot", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
	{"name": "delegate_task", "description": "把任务派给某个 Bot（以当前用户身份）", "inputSchema": map[string]any{"type": "object", "required": []string{"bot", "input"},
		"properties": map[string]any{"bot": map[string]any{"type": "string"}, "input": map[string]any{"type": "string", "maxLength": 4000}}}},
	{"name": "get_task", "description": "查看任务状态、结论与证据", "inputSchema": map[string]any{"type": "object", "required": []string{"id"},
		"properties": map[string]any{"id": map[string]any{"type": "string"}}}},
	{"name": "list_approvals", "description": "列出待我处理的审批（审批需在 Warden 管理端完成）", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
}

func (s *Server) mcp(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		} `json:"params"`
	}
	if err := httpx.Decode(r, 1<<16, &req); err != nil {
		return err
	}
	reply := func(result any, code int, msg string) error {
		out := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		if msg != "" {
			out["error"] = map[string]any{"code": code, "message": msg}
		} else {
			out["result"] = result
		}
		if req.ID == nil {
			w.WriteHeader(http.StatusAccepted)
			return nil
		}
		return ok(w, out)
	}
	text := func(v any, isErr bool) map[string]any {
		b, _ := json.MarshalIndent(v, "", "  ")
		return map[string]any{"content": []map[string]any{{"type": "text", "text": string(b)}}, "isError": isErr}
	}
	switch req.Method {
	case "initialize":
		return reply(map[string]any{"protocolVersion": "2025-03-26", "serverInfo": map[string]any{"name": "warden", "version": "0.2.0"},
			"capabilities": map[string]any{"tools": map[string]any{}}}, 0, "")
	case "notifications/initialized", "ping":
		return reply(map[string]any{}, 0, "")
	case "tools/list":
		return reply(map[string]any{"tools": mcpTools}, 0, "")
	case "tools/call":
	default:
		return reply(nil, -32601, "method not found")
	}
	ctx, a := r.Context(), req.Params.Arguments
	str := func(k string) string { v, _ := a[k].(string); return v }
	switch req.Params.Name {
	case "list_bots":
		list, err := s.rows(ctx, `SELECT b.name, b.display_name, b.role, b.status, b.trust_level FROM bots b WHERE b.status='running' AND `+visibleBot, vis(u)...)
		if err != nil {
			return err
		}
		return reply(text(list, false), 0, "")
	case "dispatch_mission":
		req := missions.Request{Input: str("input")}
		req.Relay, _ = a["relay"].(bool)
		if list, okList := a["bots"].([]any); okList {
			for _, v := range list {
				if name, _ := v.(string); name != "" {
					req.Tasks = append(req.Tasks, missions.Item{Bot: name})
				}
			}
		}
		m, err := s.missions.Create(ctx, u, req, "mcp")
		if err != nil {
			return reply(text(map[string]any{"error": err.Error()}, true), 0, "")
		}
		return reply(text(m, false), 0, "")
	case "get_mission":
		d, err := s.missionDetail(ctx, u, str("id"))
		if err != nil {
			return reply(text(map[string]any{"error": err.Error()}, true), 0, "")
		}
		return reply(text(d, false), 0, "")
	case "match_bots":
		list, err := s.missions.Match(ctx, u, str("input"))
		if err != nil {
			return reply(text(map[string]any{"error": err.Error()}, true), 0, "")
		}
		return reply(text(list, false), 0, "")
	case "delegate_task":
		id, err := s.CreateTask(ctx, u, str("bot"), "", str("input"), "mcp")
		if err != nil {
			return reply(text(map[string]any{"error": err.Error()}, true), 0, "")
		}
		return reply(text(map[string]any{"taskId": id, "status": "queued"}, false), 0, "")
	case "get_task":
		if err := s.canSeeTask(ctx, u, str("id")); err != nil {
			return reply(text(map[string]any{"error": err.Error()}, true), 0, "")
		}
		t, err := s.row(ctx, `SELECT id, title, status, confidence, result, error, created_at, finished_at FROM tasks WHERE id::text=$1`, str("id"))
		if err != nil {
			return err
		}
		return reply(text(t, false), 0, "")
	case "list_approvals":
		list, err := s.rows(ctx, `SELECT a.id, a.title, a.kind, a.required, a.created_at FROM approvals a LEFT JOIN bots b ON b.id=a.bot_id
			WHERE a.status='pending' AND ($1 OR b.owner_id=$2::uuid)`, u.Has("admin") || u.Has("security"), u.ID)
		if err != nil {
			return err
		}
		return reply(text(list, false), 0, "")
	}
	return reply(nil, -32602, "unknown tool")
}
