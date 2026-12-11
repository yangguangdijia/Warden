package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/memory"
	"github.com/yangguangdijia/warden/internal/httpx"
)

type memoryScope = memory.Scope

func memoryGovernor(u *bots.User) bool { return u != nil && (u.Has("admin") || u.Has("security")) }
func memoryAuditor(u *bots.User) bool  { return memoryGovernor(u) || (u != nil && u.Has("auditor")) }

func authorizeMemoryScope(ctx context.Context, u *bots.User, scope memoryScope, submit bool, canSeeBot func(context.Context, *bots.User, string) error) error {
	if u == nil || u.ID == "" {
		return httpx.Errf(http.StatusUnauthorized, "unauthenticated", "请先登录")
	}
	if scope.Type == "global" {
		if scope.ID != "global" {
			return httpx.Errf(http.StatusBadRequest, "invalid_scope", "全局作用域 ID 必须为 global")
		}
		if submit && !memoryGovernor(u) {
			return httpx.Errf(http.StatusForbidden, "forbidden", "需要管理员或安全角色")
		}
		return nil
	}
	if strings.TrimSpace(scope.ID) == "" || strings.TrimSpace(scope.ID) != scope.ID {
		return httpx.Errf(http.StatusBadRequest, "invalid_scope", "作用域 ID 无效")
	}
	switch scope.Type {
	case "user":
		if scope.ID == u.ID || memoryGovernor(u) {
			return nil
		}
	case "project":
		// Project scopes have no ACL yet, so only privileged users may access them.
		if memoryGovernor(u) {
			return nil
		}
	case "bot":
		if canSeeBot != nil {
			return canSeeBot(ctx, u, scope.ID)
		}
	default:
		return httpx.Errf(http.StatusBadRequest, "invalid_scope", "未知作用域")
	}
	return httpx.Errf(http.StatusForbidden, "forbidden", "无权访问作用域")
}
func memoryError(w http.ResponseWriter, err error) error {
	if err == nil {
		return nil
	}
	var conflict *memory.ConflictError
	if errors.As(err, &conflict) {
		httpx.JSON(w, http.StatusConflict, map[string]any{"error": map[string]any{"code": "memory_conflict", "message": "记忆键已存在", "memoryId": conflict.MemoryID}})
		return nil
	}
	switch {
	case errors.Is(err, memory.ErrInvalid):
		return httpx.Errf(http.StatusBadRequest, "invalid_memory", "记忆输入无效")
	case errors.Is(err, memory.ErrForgotten):
		return httpx.Errf(http.StatusConflict, "memory_forgotten", "记忆已被遗忘")
	case errors.Is(err, memory.ErrConflict):
		return httpx.Errf(http.StatusConflict, "memory_conflict", "记忆状态冲突")
	case errors.Is(err, pgx.ErrNoRows):
		return httpx.Errf(http.StatusNotFound, "memory_not_found", "记忆不存在")
	default:
		return err
	}
}
func requireMemoryGovernor(u *bots.User) error {
	if !memoryGovernor(u) {
		return httpx.Errf(http.StatusForbidden, "forbidden", "需要管理员或安全角色")
	}
	return nil
}
func (s *Server) memoryRoutes(api *http.ServeMux) {
	service := memory.Service{Pool: s.pool}
	api.Handle("POST /api/memory/candidates", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var req struct {
			Scope        memory.Scope `json:"scope"`
			Key          string       `json:"key"`
			Content      string       `json:"content"`
			SourceTaskID *string      `json:"sourceTaskId"`
			SourceBotID  *string      `json:"sourceBotId"`
			ExpiresAt    *time.Time   `json:"expiresAt"`
		}
		if err := httpx.Decode(r, 1<<16, &req); err != nil {
			return err
		}
		if err := authorizeMemoryScope(r.Context(), u, req.Scope, true, s.canSeeBot); err != nil {
			return err
		}
		if req.SourceTaskID != nil {
			if err := s.canSeeTask(r.Context(), u, *req.SourceTaskID); err != nil {
				return err
			}
		}
		if req.SourceBotID != nil {
			if err := s.canSeeBot(r.Context(), u, *req.SourceBotID); err != nil {
				return err
			}
		}
		c, err := service.SubmitCandidate(r.Context(), u.ID, memory.Candidate{Scope: req.Scope, Key: req.Key, Content: req.Content, SourceTaskID: req.SourceTaskID, SourceBotID: req.SourceBotID, ExpiresAt: req.ExpiresAt})
		if err != nil {
			return memoryError(w, err)
		}
		httpx.JSON(w, http.StatusCreated, map[string]any{"candidate": c})
		return nil
	}))
	api.Handle("GET /api/memory/candidates", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		if !memoryAuditor(u) {
			return httpx.Errf(http.StatusForbidden, "forbidden", "需要管理员、安全或审计角色")
		}
		list, err := s.rows(r.Context(), `SELECT id,scope_type,scope_id,mem_key AS key,content,content_sha256 AS content_hash,source_task_id,source_bot_id,submitted_by,status,expires_at,reviewed_by,reviewed_at,review_note,promoted_memory_id,created_at FROM memory_candidates ORDER BY created_at DESC,id DESC LIMIT $1`, limit(r, 100))
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"candidates": list})
	}))
	api.Handle("GET /api/memory/recall", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		scope := memory.Scope{Type: r.URL.Query().Get("scope_type"), ID: r.URL.Query().Get("scope_id")}
		if err := authorizeMemoryScope(r.Context(), u, scope, false, s.canSeeBot); err != nil {
			return err
		}
		query := strings.TrimSpace(r.URL.Query().Get("q"))
		if query != "" && s.mem0Recall != nil {
			list, disabled, reason, err := s.mem0Recall(r.Context(), scope, query, limit(r, 100))
			if err != nil {
				return memoryError(w, err)
			}
			return ok(w, map[string]any{"memories": list, "source": "mem0", "recallDisabled": disabled, "degradedReason": reason})
		}
		list, err := service.Recall(r.Context(), scope)
		if err != nil {
			return memoryError(w, err)
		}
		return ok(w, map[string]any{"memories": list, "source": "warden", "recallDisabled": false})
	}))
	api.Handle("POST /api/memory/candidates/{id}/approve", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		if err := requireMemoryGovernor(u); err != nil {
			return err
		}
		var req memory.Approval
		if err := httpx.Decode(r, 4096, &req); err != nil {
			return err
		}
		m, err := service.ApproveCandidate(r.Context(), u.ID, r.PathValue("id"), req)
		if err != nil {
			return memoryError(w, err)
		}
		return ok(w, map[string]any{"memory": m})
	}))
	api.Handle("POST /api/memory/candidates/{id}/reject", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		if err := requireMemoryGovernor(u); err != nil {
			return err
		}
		var req struct {
			Note string `json:"note"`
		}
		if err := httpx.Decode(r, 4096, &req); err != nil {
			return err
		}
		if err := service.RejectCandidate(r.Context(), u.ID, r.PathValue("id"), req.Note); err != nil {
			return memoryError(w, err)
		}
		return ok(w, map[string]any{"ok": true})
	}))
	api.Handle("POST /api/memory/{id}/forget", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		if err := requireMemoryGovernor(u); err != nil {
			return err
		}
		var req struct {
			Reason string `json:"reason"`
		}
		if err := httpx.Decode(r, 4096, &req); err != nil {
			return err
		}
		if err := service.Forget(r.Context(), u.ID, r.PathValue("id"), req.Reason); err != nil {
			return memoryError(w, err)
		}
		return ok(w, map[string]any{"ok": true})
	}))
	api.Handle("POST /api/memory/sweep-expired", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		if u == nil || !u.Has("admin") {
			return httpx.Errf(http.StatusForbidden, "forbidden", "需要管理员角色")
		}
		n, err := service.SweepExpired(r.Context(), u.ID)
		if err != nil {
			return memoryError(w, err)
		}
		return ok(w, map[string]any{"expired": n})
	}))
	api.Handle("GET /api/memory/tombstones", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		if err := requireMemoryGovernor(u); err != nil {
			return err
		}
		items, err := service.ExportTombstones(r.Context())
		if err != nil {
			return memoryError(w, err)
		}
		return ok(w, map[string]any{"tombstones": items})
	}))
	api.Handle("POST /api/memory/tombstones/apply", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		if err := requireMemoryGovernor(u); err != nil {
			return err
		}
		var req struct {
			Tombstones []memory.Tombstone `json:"tombstones"`
		}
		if err := httpx.Decode(r, 1<<20, &req); err != nil {
			return err
		}
		if req.Tombstones == nil {
			return httpx.Errf(http.StatusBadRequest, "invalid_memory", "缺少墓碑列表")
		}
		if err := service.ApplyTombstones(r.Context(), u.ID, req.Tombstones); err != nil {
			return memoryError(w, err)
		}
		return ok(w, map[string]any{"ok": true})
	}))
}
