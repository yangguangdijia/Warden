package api

import (
	"net/http"
	"strconv"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/plans"
	"github.com/yangguangdijia/warden/internal/httpx"
)

func (server *Server) planRoutes(mux *http.ServeMux) {
	service := plans.Service{Pool: server.pool}
	mux.Handle("POST /api/v3/requests", h(func(response http.ResponseWriter, request *http.Request, user *bots.User) error {
		var input plans.Submission
		if err := httpx.Decode(request, 1<<16, &input); err != nil {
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
		if err := httpx.Decode(request, 1<<16, &input); err != nil {
			return err
		}
		plan, err := service.Revise(request.Context(), user, request.PathValue("id"), input)
		if err != nil {
			return err
		}
		httpx.JSON(response, http.StatusCreated, plan)
		return nil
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
}
