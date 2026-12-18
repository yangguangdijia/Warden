package api

import (
	"net/http"
	"net/url"
	"strconv"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/plans"
	"github.com/yangguangdijia/warden/internal/httpx"
)

func (server *Server) planRoutes(mux *http.ServeMux) {
	service := plans.Service{Pool: server.pool, Gate: server.gate}
	grantStore := &grants.PGStore{Pool: server.pool, Gate: server.gate}
	mux.Handle("POST /api/v3/requests", h(func(response http.ResponseWriter, request *http.Request, user *bots.User) error {
		var input plans.Submission
		if err := httpx.Decode(request, plans.MaxRequestBody, &input); err != nil {
			return err
		}
		plan, err := service.Submit(request.Context(), user, input)
		if err != nil {
			return err
		}
		response.Header().Set("Location", "/api/v3/plans/"+plan.PlanID)
		httpx.JSON(response, http.StatusCreated, plan)
		return nil
	}))
	mux.Handle("GET /api/v3/requests", h(func(response http.ResponseWriter, request *http.Request, user *bots.User) error {
		limit := 100
		if raw := request.URL.Query().Get("limit"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 || n > 200 {
				return httpx.Errf(400, "invalid_limit", "limit 须为 1 至 200 的整数")
			}
			limit = n
		}
		items, err := service.ListMine(request.Context(), user, limit)
		if err != nil {
			return err
		}
		return ok(response, map[string]any{"requests": items})
	}))
	mux.Handle("GET /api/v3/requests/options", h(func(response http.ResponseWriter, request *http.Request, user *bots.User) error {
		options, err := service.Options(request.Context(), user, request.URL.Query().Get("bot"))
		if err != nil {
			return err
		}
		return ok(response, options)
	}))
	// Read-only: computes the effective authorization the form would request. Writes nothing.
	mux.Handle("POST /api/v3/requests/preview", h(func(response http.ResponseWriter, request *http.Request, user *bots.User) error {
		var input plans.PreviewInput
		if err := httpx.Decode(request, 1<<16, &input); err != nil {
			return err
		}
		preview, err := service.PreviewScope(request.Context(), user, input)
		if err != nil {
			return err
		}
		return ok(response, preview)
	}))
	mux.Handle("GET /api/v3/request-drafts/{id}", h(func(response http.ResponseWriter, request *http.Request, user *bots.User) error {
		draft, err := service.GetDraft(request.Context(), user, request.PathValue("id"))
		if err != nil {
			return err
		}
		return ok(response, draft)
	}))
	mux.Handle("GET /api/v3/plans/{id}/attachments/{sha}", h(func(response http.ResponseWriter, request *http.Request, user *bots.User) error {
		file, data, err := service.AttachmentContent(request.Context(), user.ID, request.PathValue("id"), request.PathValue("sha"))
		if err != nil {
			return err
		}
		contentType := "text/plain; charset=utf-8"
		if file.IsImage() {
			contentType = file.Mime
		}
		response.Header().Set("Content-Type", contentType)
		response.Header().Set("X-Content-Type-Options", "nosniff")
		response.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
		response.Header().Set("Cache-Control", "private, no-store")
		response.Header().Set("Content-Disposition", "inline; filename*=UTF-8''"+url.PathEscape(file.Name))
		_, err = response.Write(data)
		return err
	}))
	mux.Handle("GET /api/v3/plans", h(func(response http.ResponseWriter, request *http.Request, user *bots.User) error {
		limit := 50
		if request.URL.Query().Has("limit") {
			values := request.URL.Query()["limit"]
			if len(values) != 1 {
				return httpx.Errf(400, "invalid_limit", "limit 须为 1 至 100 的整数")
			}
			var err error
			limit, err = strconv.Atoi(values[0])
			if err != nil || limit < 1 || limit > 100 {
				return httpx.Errf(400, "invalid_limit", "limit 须为 1 至 100 的整数")
			}
		}
		list := service.ListPending
		if values, present := request.URL.Query()["inbox"]; present {
			if len(values) != 1 || (values[0] != "true" && values[0] != "false") {
				return httpx.Errf(400, "invalid_inbox", "inbox 须为 true 或 false")
			}
			if values[0] == "true" {
				list = service.ListReviewInbox
			}
		}
		items, more, err := list(request.Context(), user, limit)
		if err != nil {
			return err
		}
		return ok(response, map[string]any{"plans": items, "truncated": more})
	}))
	mux.Handle("GET /api/v3/plans/{id}", h(func(response http.ResponseWriter, request *http.Request, user *bots.User) error {
		revision := 0
		if request.URL.Query().Has("revision") {
			number, err := strconv.ParseInt(request.URL.Query().Get("revision"), 10, 32)
			if err != nil || number < 1 {
				return httpx.Errf(400, "invalid_revision", "revision 须为正整数")
			}
			revision = int(number)
		}
		plan, err := service.Get(request.Context(), user, request.PathValue("id"), revision)
		if err != nil {
			return err
		}
		return ok(response, plan)
	}))
	mux.Handle("POST /api/v3/plans/{id}/revisions", h(func(response http.ResponseWriter, request *http.Request, user *bots.User) error {
		var input plans.Revision
		if err := httpx.Decode(request, plans.MaxRequestBody, &input); err != nil {
			return err
		}
		plan, err := service.Revise(request.Context(), user, request.PathValue("id"), input)
		if err != nil {
			return err
		}
		httpx.JSON(response, http.StatusCreated, plan)
		return nil
	}))
	mux.Handle("POST /api/v3/plans/{id}/replan", h(func(response http.ResponseWriter, request *http.Request, user *bots.User) error {
		if request.Header.Get("Authorization") != "" {
			return httpx.Errf(403, "human_session_required", "请使用本人登录会话要求重新规划")
		}
		var input plans.Expected
		if err := httpx.Decode(request, 1<<12, &input); err != nil {
			return err
		}
		plan, err := service.Replan(request.Context(), user, request.PathValue("id"), input)
		if err != nil {
			return err
		}
		return ok(response, plan)
	}))
	mux.Handle("POST /api/v3/plans/{id}/decisions", h(func(response http.ResponseWriter, request *http.Request, user *bots.User) error {
		if request.Header.Get("Authorization") != "" {
			return httpx.Errf(403, "human_session_required", "请使用本人登录会话处理方案，API 令牌不能代表人决定")
		}
		var input plans.Decision
		if err := httpx.Decode(request, 1<<14, &input); err != nil {
			return err
		}
		plan, err := service.Decide(request.Context(), user, request.PathValue("id"), input)
		if err != nil {
			return err
		}
		return ok(response, plan)
	}))
	mux.Handle("GET /api/v3/grants/{id}", h(func(response http.ResponseWriter, request *http.Request, user *bots.User) error {
		grant, err := grantStore.Get(request.Context(), server.pool, request.PathValue("id"))
		if err != nil {
			return err
		}
		if grant.RequestedBy != user.ID && grant.IssuedByUserID != user.ID && !user.Has("admin") && !user.Has("security") {
			if err := server.canSeeBot(request.Context(), user, grant.BotID); err != nil {
				return httpx.Errf(http.StatusNotFound, "grant_not_found", "执行授权不存在")
			}
		}
		return ok(response, grant)
	}))
	mux.Handle("POST /api/v3/grants/{id}/revoke", h(func(response http.ResponseWriter, request *http.Request, user *bots.User) error {
		if request.Header.Get("Authorization") != "" {
			return httpx.Errf(http.StatusForbidden, "human_session_required", "请使用本人登录会话撤销执行授权，API 令牌不能代人操作")
		}
		var input struct {
			Reason string `json:"reason"`
		}
		if err := httpx.Decode(request, 1<<14, &input); err != nil {
			return err
		}
		existing, err := grantStore.Get(request.Context(), server.pool, request.PathValue("id"))
		if err != nil {
			return err
		}
		if existing.IssuedByUserID != user.ID && !user.Has("admin") && !user.Has("security") {
			return httpx.Errf(http.StatusForbidden, "forbidden", "只有签发负责人、管理员或安全可以撤销执行授权")
		}
		revoked, err := grantStore.Revoke(request.Context(), grants.RevokeRequest{
			GrantID: existing.ID,
			Actor:   "user:" + user.Username,
			Reason:  input.Reason,
		})
		if err != nil {
			return err
		}
		if revoked.TaskID != "" && server.gw != nil {
			_ = server.gw.Do(request.Context(), "POST", "/v1/tasks/"+revoked.TaskID+"/freeze", nil, nil)
			_ = server.gw.Do(request.Context(), "POST", "/v1/tasks/"+revoked.TaskID+"/finish", map[string]any{"reason": "grant_revoked"}, nil)
		}
		return ok(response, revoked)
	}))
}
