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

// memoryAccess is what a caller wants to do with a memory scope.
type memoryAccess int

const (
	memoryRead   memoryAccess = iota // recall approved memories
	memorySubmit                     // propose a candidate (still quarantined until review)
	memoryReview                     // approve/reject candidates and forget memories
)

// memoryBotACL reuses the platform bot visibility model (visibleBot): see
// means owner, same team, or admin/security; own means the bot owner.
type memoryBotACL struct {
	see func(context.Context, *bots.User, string) error
	own func(context.Context, *bots.User, string) error
}

// authorizeMemoryScope is the single project ACL for memory:
//   - global: everyone reads; only admin/security submit or review.
//   - user: the user themself reads and submits; review is admin/security.
//   - project: the scope ID is a team. Members of that team read and submit;
//     review (approve/reject/forget) is admin/security or that team's lead.
//     Other teams cannot see it.
//   - bot: anyone who can see the bot (owner, same team, admin/security) reads
//     and submits; the bot owner and admin/security review and forget.
func authorizeMemoryScope(ctx context.Context, u *bots.User, scope memoryScope, access memoryAccess, acl memoryBotACL) error {
	if u == nil || u.ID == "" {
		return httpx.Errf(http.StatusUnauthorized, "unauthenticated", "请先登录")
	}
	if scope.Type == "global" {
		if scope.ID != "global" {
			return httpx.Errf(http.StatusBadRequest, "invalid_scope", "全局作用域 ID 必须为 global")
		}
		if access != memoryRead && !memoryGovernor(u) {
			return httpx.Errf(http.StatusForbidden, "forbidden", "需要管理员或安全角色")
		}
		return nil
	}
	if strings.TrimSpace(scope.ID) == "" || strings.TrimSpace(scope.ID) != scope.ID {
		return httpx.Errf(http.StatusBadRequest, "invalid_scope", "作用域 ID 无效")
	}
	switch scope.Type {
	case "user":
		if memoryGovernor(u) || (scope.ID == u.ID && access != memoryReview) {
			return nil
		}
	case "project":
		if memoryGovernor(u) {
			return nil
		}
		if u.Team == "" || u.Team != scope.ID {
			return httpx.Errf(http.StatusNotFound, "scope_not_found", "作用域不存在或无权访问")
		}
		if access != memoryReview || u.LeadOf(scope.ID) {
			return nil
		}
		return httpx.Errf(http.StatusForbidden, "forbidden", "仅本团队负责人、管理员或安全角色可审核团队记忆")
	case "bot":
		if acl.see == nil {
			break
		}
		if err := acl.see(ctx, u, scope.ID); err != nil {
			return err
		}
		if access != memoryReview || memoryGovernor(u) {
			return nil
		}
		if acl.own == nil {
			break
		}
		if acl.own(ctx, u, scope.ID) == nil {
			return nil
		}
		return httpx.Errf(http.StatusForbidden, "forbidden", "仅 Bot 负责人、管理员或安全角色可审核")
	default:
		return httpx.Errf(http.StatusBadRequest, "invalid_scope", "未知作用域")
	}
	return httpx.Errf(http.StatusForbidden, "forbidden", "无权访问作用域")
}

func (s *Server) memoryACL() memoryBotACL {
	return memoryBotACL{see: s.canSeeBot, own: s.ownsBot}
}

// ownsBot reports whether u is the bot's owner.
func (s *Server) ownsBot(ctx context.Context, u *bots.User, botID string) error {
	var okv bool
	_ = s.pool.QueryRow(ctx, `SELECT true FROM bots b WHERE b.id::text=$1 AND b.owner_id=$2::uuid`, botID, u.ID).Scan(&okv)
	if !okv {
		return httpx.Errf(http.StatusForbidden, "forbidden", "不是 Bot 负责人")
	}
	return nil
}

// authorizeMemoryRecord loads the scope of a stored candidate or memory and
// authorizes review on it. Callers that cannot even read the scope get 404 so
// record IDs do not leak across teams.
func (s *Server) authorizeMemoryRecord(ctx context.Context, u *bots.User, table, id string) error {
	var scope memoryScope
	q := `SELECT scope_type, scope_id FROM memory_candidates WHERE id::text=$1`
	if table == "memories" {
		q = `SELECT scope_type, scope_id FROM memories WHERE id::text=$1`
	}
	if err := s.pool.QueryRow(ctx, q, id).Scan(&scope.Type, &scope.ID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.Errf(http.StatusNotFound, "memory_not_found", "记忆不存在")
		}
		return err
	}
	if err := authorizeMemoryScope(ctx, u, scope, memoryRead, s.memoryACL()); err != nil {
		var he *httpx.Error
		if errors.As(err, &he) && he.Status == http.StatusUnauthorized {
			return err
		}
		return httpx.Errf(http.StatusNotFound, "memory_not_found", "记忆不存在")
	}
	return authorizeMemoryScope(ctx, u, scope, memoryReview, s.memoryACL())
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
		if err := authorizeMemoryScope(r.Context(), u, req.Scope, memorySubmit, s.memoryACL()); err != nil {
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
		// Auditors, admins and security see every candidate. Everyone else sees
		// what they submitted plus candidates they may review (bots they own, and
		// for a team lead the team's project scope).
		const cols = `SELECT c.id,c.scope_type,c.scope_id,c.mem_key AS key,c.content,c.content_sha256 AS content_hash,c.source_task_id,c.source_bot_id,c.submitted_by,c.status,c.expires_at,c.reviewed_by,c.reviewed_at,c.review_note,c.promoted_memory_id,c.created_at FROM memory_candidates c`
		var list []map[string]any
		var err error
		if memoryAuditor(u) {
			list, err = s.rows(r.Context(), cols+` ORDER BY c.created_at DESC,c.id DESC LIMIT $1`, limit(r, 100))
		} else {
			// Team leads also see their team's project-scope candidates, which they review.
			leadTeam := ""
			if u.LeadOf(u.Team) {
				leadTeam = u.Team
			}
			list, err = s.rows(r.Context(), cols+` WHERE c.submitted_by=$2::uuid OR (c.scope_type='bot' AND EXISTS (SELECT 1 FROM bots b WHERE b.id::text=c.scope_id AND b.owner_id=$2::uuid)) OR ($3<>'' AND c.scope_type='project' AND c.scope_id=$3) ORDER BY c.created_at DESC,c.id DESC LIMIT $1`, limit(r, 100), u.ID, leadTeam)
		}
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"candidates": list})
	}))
	api.Handle("GET /api/memory/recall", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		scope := memory.Scope{Type: r.URL.Query().Get("scope_type"), ID: r.URL.Query().Get("scope_id")}
		if err := authorizeMemoryScope(r.Context(), u, scope, memoryRead, s.memoryACL()); err != nil {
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
		if err := s.authorizeMemoryRecord(r.Context(), u, "memory_candidates", r.PathValue("id")); err != nil {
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
		if err := s.authorizeMemoryRecord(r.Context(), u, "memory_candidates", r.PathValue("id")); err != nil {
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
		if err := s.authorizeMemoryRecord(r.Context(), u, "memories", r.PathValue("id")); err != nil {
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
