// Package api is the core HTTP API (workbench, admin console, MCP).
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/envmap"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/core/harness"
	"github.com/yangguangdijia/warden/core/memory"
	"github.com/yangguangdijia/warden/core/metrics"
	"github.com/yangguangdijia/warden/core/missions"
	"github.com/yangguangdijia/warden/core/modelgw"
	"github.com/yangguangdijia/warden/core/plans"
	"github.com/yangguangdijia/warden/core/roles"
	"github.com/yangguangdijia/warden/core/sso"
	"github.com/yangguangdijia/warden/core/tasks"
	"github.com/yangguangdijia/warden/core/users"
	"github.com/yangguangdijia/warden/core/watch"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// Server is the core API.
type Server struct {
	pool         *pgxpool.Pool
	bots         *bots.Service
	models       *modelgw.Gateway
	gw           *httpx.Client
	web          fs.FS
	missions     *missions.Service
	watch        *watch.Service
	metrics      *metrics.Service
	gate         *grants.Gate
	secureCookie bool
	mem0Recall   func(context.Context, memory.Scope, string, int) ([]memory.Memory, bool, string, error)
	bootstrap    *users.BootstrapConfig
	// live task stream (live.go); zero durations use the defaults.
	live          liveHub
	livePoll      time.Duration
	liveHeartbeat time.Duration
	sso           *sso.Service
	env           *envmap.Service
}

// SetBootstrap lets the API remove the generated first-run password file once
// the bootstrap admin has set their own password.
func (s *Server) SetBootstrap(c users.BootstrapConfig) { s.bootstrap = &c }

// New builds the API server with a fail-closed execution gate by default.
func New(pool *pgxpool.Pool, models *modelgw.Gateway, gw *httpx.Client, web fs.FS, secureCookie bool) *Server {
	return &Server{pool: pool, bots: &bots.Service{Pool: pool}, missions: &missions.Service{Pool: pool}, watch: &watch.Service{Pool: pool}, metrics: &metrics.Service{Pool: pool}, models: models, gw: gw, web: web, gate: grants.FailClosedGate(), secureCookie: secureCookie, sso: sso.New(pool), env: &envmap.Service{Pool: pool}}
}

// WithExecutionGate sets the execution authorization gate (nil defaults to fail-closed).
func (s *Server) WithExecutionGate(gate *grants.Gate) *Server {
	if gate == nil {
		gate = grants.FailClosedGate()
	}
	s.gate = gate
	return s
}

// SetMemoryRecall installs the optional semantic recall provider before serving requests.
func (s *Server) SetMemoryRecall(recall func(context.Context, memory.Scope, string, int) ([]memory.Memory, bool, string, error)) {
	s.mem0Recall = recall
}

// rows runs a query and returns each row as a JSON-friendly map.
func (s *Server) rows(ctx context.Context, sql string, args ...any) ([]map[string]any, error) {
	r, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(r, pgx.RowToMap)
	if out == nil {
		out = []map[string]any{}
	}
	for _, m := range out {
		for k, v := range m {
			if u, isUUID := v.([16]byte); isUUID {
				m[k] = fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
			}
		}
	}
	return out, err
}

func (s *Server) row(ctx context.Context, sql string, args ...any) (map[string]any, error) {
	list, err := s.rows(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, httpx.Errf(http.StatusNotFound, "not_found", "记录不存在")
	}
	return list[0], nil
}

func h(fn func(w http.ResponseWriter, r *http.Request, u *bots.User) error) http.Handler {
	return httpx.Handler(func(w http.ResponseWriter, r *http.Request) error {
		err := fn(w, r, userFrom(r.Context()))
		if blocked := releaseDenial(err); blocked != nil {
			httpx.JSON(w, http.StatusConflict, map[string]any{"error": map[string]any{
				"code": "release_blocked", "message": blocked.Error(), "release": blocked.Decision,
			}})
			return nil
		}
		return err
	})
}

func ok(w http.ResponseWriter, v any) error { httpx.JSON(w, http.StatusOK, v); return nil }

func limit(r *http.Request, def int) int {
	n, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || n <= 0 || n > 500 {
		return def
	}
	return n
}

// visibleBot: admins/security see everything; others see Bots they own or their team's Bots.
const visibleBot = `(b.owner_id=$1::uuid OR (b.team<>'' AND b.team=ANY($2::text[])) OR $3)`

func vis(u *bots.User) []any {
	return []any{u.ID, u.MemberTeams(), u.Has("admin") || u.Has("security")}
}

func (s *Server) canSeeBot(ctx context.Context, u *bots.User, botID string) error {
	var okv bool
	_ = s.pool.QueryRow(ctx, `SELECT true FROM bots b WHERE b.id::text=$4 AND `+visibleBot, append(vis(u), botID)...).Scan(&okv)
	if !okv {
		return httpx.Errf(http.StatusNotFound, "bot_not_found", "Bot 不存在或无权访问")
	}
	return nil
}

func (s *Server) canSeeTask(ctx context.Context, u *bots.User, taskID string) error {
	var botID string
	var requester string
	if err := s.pool.QueryRow(ctx, `SELECT bot_id, requested_by FROM tasks WHERE id::text=$1`, taskID).Scan(&botID, &requester); err != nil {
		return httpx.Errf(http.StatusNotFound, "task_not_found", "任务不存在")
	}
	if requester == u.ID {
		return nil
	}
	return s.canSeeBot(ctx, u, botID)
}

// Handler returns the full HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("POST /api/login", httpx.Handler(s.login))
	mux.Handle("POST /api/logout", httpx.Handler(s.logout))
	s.ssoPublicRoutes(mux)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := s.pool.Ping(r.Context()); err != nil {
			httpx.Fail(w, err)
			return
		}
		httpx.JSON(w, 200, map[string]any{"ok": true})
	})
	api := http.NewServeMux()
	s.planRoutes(api)
	s.reviewerRoutes(api)
	s.shadowRoutes(api)
	s.userRoutes(api)
	s.ssoAdminRoutes(api)
	api.Handle("GET /api/overview", h(s.overview))
	s.roleTemplateRoutes(api)
	api.Handle("GET /api/roles", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		list, err := roles.List(r.Context(), s.pool)
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"roles": list})
	}))
	api.Handle("POST /api/applications/preview", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var f bots.Form
		if err := httpx.Decode(r, 1<<16, &f); err != nil {
			return err
		}
		d, err := s.bots.Preview(r.Context(), u, f)
		if err != nil {
			return err
		}
		return ok(w, d)
	}))
	api.Handle("POST /api/applications", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var f bots.Form
		if err := httpx.Decode(r, 1<<16, &f); err != nil {
			return err
		}
		id, d, err := s.bots.Apply(r.Context(), u, f)
		if err != nil {
			return err
		}
		httpx.JSON(w, http.StatusCreated, map[string]any{"id": id, "draft": d})
		return nil
	}))
	api.Handle("GET /api/applications", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		list, err := s.rows(r.Context(), `SELECT a.id, a.status, a.form, a.draft, a.bot_id, a.created_at, u.username AS applicant
			FROM bot_applications a JOIN users u ON u.id=a.applicant WHERE a.applicant=$1 OR $2 ORDER BY a.created_at DESC LIMIT 100`, u.ID, u.Has("admin") || u.Has("security"))
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"applications": list})
	}))
	api.Handle("GET /api/bots", h(s.listBots))
	api.Handle("GET /api/bots/{id}", h(s.getBot))
	api.Handle("POST /api/bots/{id}/charter", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var req struct{ YAML, Note string }
		if err := httpx.Decode(r, 1<<16, &req); err != nil {
			return err
		}
		v, approval, err := s.bots.ProposeCharter(r.Context(), u, r.PathValue("id"), req.YAML, req.Note)
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"version": v, "approvalId": approval})
	}))
	api.Handle("POST /api/bots/{id}/rollback", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var req struct{ Version int }
		if err := httpx.Decode(r, 1024, &req); err != nil {
			return err
		}
		return okOr(w, s.bots.Rollback(r.Context(), u, r.PathValue("id"), req.Version))
	}))
	api.Handle("POST /api/bots/{id}/evals/replay", h(s.replayEval))
	api.Handle("POST /api/bots/{id}/trust", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var req struct {
			Level  int
			Reason string
		}
		if err := httpx.Decode(r, 4096, &req); err != nil {
			return err
		}
		return okOr(w, s.bots.SetTrust(r.Context(), u, r.PathValue("id"), req.Level, req.Reason))
	}))
	api.Handle("POST /api/bots/{id}/lifecycle", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var req struct{ Action string }
		if err := httpx.Decode(r, 1024, &req); err != nil {
			return err
		}
		return okOr(w, s.bots.Lifecycle(r.Context(), u, r.PathValue("id"), req.Action))
	}))
	api.Handle("GET /api/conversations", h(s.listConversations))
	api.Handle("POST /api/conversations", h(s.createConversation))
	api.Handle("GET /api/conversations/{id}", h(s.getConversation))
	api.Handle("POST /api/conversations/{id}/messages", h(s.postMessage))
	api.Handle("GET /api/tasks", h(s.listTasks))
	api.Handle("GET /api/tasks/{id}", h(s.getTask))
	api.Handle("POST /api/tasks/{id}/control", h(s.controlTask))
	api.Handle("GET /api/tasks/{id}/stream", h(s.streamTask))
	api.Handle("POST /api/tasks/{id}/intervene", h(s.interveneTask))
	api.Handle("GET /api/approvals", h(s.listApprovals))
	api.Handle("POST /api/approvals/{id}/decide", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var req struct{ Decision, Comment string }
		if err := httpx.Decode(r, 8192, &req); err != nil {
			return err
		}
		st, err := s.bots.Decide(r.Context(), u, r.PathValue("id"), req.Decision, req.Comment)
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"status": st})
	}))
	api.Handle("GET /api/tool-calls", h(s.listToolCalls))
	api.Handle("GET /api/sandboxes", h(s.listSandboxes))
	api.Handle("POST /api/sandboxes/{id}/purge", h(s.purgeSandbox))
	api.Handle("GET /api/sandbox-sessions/{id}/cast", h(s.getCast))
	api.Handle("GET /api/models", h(s.modelsUsage))
	modelGovernanceRoutes(api, modelGovernanceDB{pool: s.pool, gateway: s.models})
	api.Handle("GET /api/audit", h(s.listAudit))
	api.Handle("GET /api/traces", h(s.traceTimeline))
	api.Handle("GET /api/audit/verify", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		if !u.Has("admin") && !u.Has("security") && !u.Has("auditor") {
			return httpx.Errf(http.StatusForbidden, "forbidden", "需要管理员、安全或审计角色")
		}
		res, err := audit.Verify(r.Context(), s.pool)
		if err != nil {
			return err
		}
		return ok(w, res)
	}))
	api.Handle("GET /api/estop", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		list, err := s.rows(r.Context(), `SELECT scope, target, active, reason, actor, updated_at FROM estops ORDER BY updated_at DESC`)
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"estops": list})
	}))
	s.missionRoutes(api)
	s.memoryRoutes(api)
	s.skillRoutes(api)
	s.inboxRoutes(api)
	s.scheduleRoutes(api)
	s.envRoutes(api)
	s.watchRoutes(mux, api)
	s.insightRoutes(api)
	api.Handle("POST /api/estop", h(s.estop))
	mux.Handle("/api/", s.requireUser(api))
	mux.Handle("/mcp", s.requireUser(s.mcpHandler()))
	if s.web != nil {
		files := http.FileServerFS(s.web)
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if _, err := fs.Stat(s.web, strings.TrimPrefix(r.URL.Path, "/")); err != nil || r.URL.Path == "/" {
				r.URL.Path = "/"
			}
			w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
			w.Header().Set("X-Frame-Options", "DENY")
			files.ServeHTTP(w, r)
		})
	}
	return httpx.Trace(mux)
}

func okOr(w http.ResponseWriter, err error) error {
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"ok": true})
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	ctx := r.Context()
	stats, err := s.row(ctx, `SELECT
		(SELECT count(*) FROM bots b WHERE status<>'archived' AND `+visibleBot+`) AS bots,
		(SELECT count(*) FROM bots b WHERE status='running' AND `+visibleBot+`) AS running,
		(SELECT count(*) FROM tasks t JOIN bots b ON b.id=t.bot_id WHERE t.created_at > now()-interval '24 hours' AND `+visibleBot+`) AS tasks24h,
		(SELECT count(*) FROM tasks t JOIN bots b ON b.id=t.bot_id WHERE t.status IN ('blocked','queued','planning','running','waiting_approval') AND `+visibleBot+`) AS active,
		(SELECT count(*) FROM tasks t JOIN bots b ON b.id=t.bot_id WHERE t.status='completed' AND t.created_at > now()-interval '7 days' AND `+visibleBot+`) AS completed7d,
		(SELECT count(*) FROM tasks t JOIN bots b ON b.id=t.bot_id WHERE t.status IN ('failed','needs_human') AND t.created_at > now()-interval '7 days' AND `+visibleBot+`) AS escalated7d,
		(SELECT count(*) FROM approvals WHERE status='pending') AS pendingApprovals,
		(SELECT count(*) FROM sandboxes WHERE destroyed_at IS NULL) AS sandboxes,
		(SELECT coalesce(sum(cost_cny),0)::float8 FROM usage_ledger WHERE kind='model' AND at >= date_trunc('month', now())) AS modelCostMonth,
		(SELECT count(*) FROM missions m WHERE m.status='running' AND (m.requested_by=$1::uuid OR $3 OR EXISTS (
			SELECT 1 FROM tasks t JOIN bots b ON b.id=t.bot_id WHERE t.mission_id=m.id AND `+visibleBot+`))) AS activeMissions,
		(SELECT count(*) FROM tasks t JOIN bots b ON b.id=t.bot_id WHERE t.source='watch' AND t.created_at > now()-interval '24 hours' AND `+visibleBot+`) AS watchTasks24h,
		(SELECT count(*) FROM signals sg JOIN watches w ON w.id=sg.watch_id JOIN bots b ON b.id=w.bot_id
			WHERE sg.received_at > now()-interval '24 hours' AND (w.owner_id=$1::uuid OR b.owner_id=$1::uuid OR $3)) AS signals24h,
		(SELECT count(*) FROM estops WHERE active) AS estops`, vis(u)...)
	if err != nil {
		return err
	}
	recent, err := s.rows(ctx, `SELECT t.id, t.title, t.status, t.created_at, b.name AS bot FROM tasks t JOIN bots b ON b.id=t.bot_id WHERE `+visibleBot+` ORDER BY t.created_at DESC LIMIT 8`, vis(u)...)
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"stats": stats, "recentTasks": recent, "offlineModel": s.models.Offline()})
}

func (s *Server) listBots(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	list, err := s.rows(r.Context(), `SELECT b.id, b.name, b.display_name, b.role, b.status, b.trust_level, b.current_version, b.team, b.expires_at, o.username AS owner,
		(SELECT count(*) FROM tasks t WHERE t.bot_id=b.id) AS tasks,
		(SELECT count(*) FROM tasks t WHERE t.bot_id=b.id AND t.status='completed') AS completed,
		(SELECT coalesce(sum(cost_cny),0)::float8 FROM usage_ledger l WHERE l.bot_id=b.id AND l.at >= date_trunc('month', now())) AS cost_month
		FROM bots b JOIN users o ON o.id=b.owner_id WHERE `+visibleBot+` ORDER BY b.created_at DESC`, vis(u)...)
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"bots": list})
}

func (s *Server) getBot(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	ctx := r.Context()
	b, err := s.bots.Get(ctx, r.PathValue("id"))
	if err != nil {
		return err
	}
	if err := s.canSeeBot(ctx, u, b.ID); err != nil {
		return err
	}
	bot, err := s.row(ctx, `SELECT b.*, o.username AS owner FROM bots b JOIN users o ON o.id=b.owner_id WHERE b.id=$1`, b.ID)
	if err != nil {
		return err
	}
	versions, _ := s.rows(ctx, `SELECT v.version, v.status, v.change_note, v.created_at, v.approved_at, c.yaml, c.digest, v.prompt FROM bot_versions v JOIN charters c ON c.id=v.charter_id WHERE v.bot_id=$1 ORDER BY v.version DESC`, b.ID)
	trust, _ := s.rows(ctx, `SELECT from_level, to_level, reason, actor, created_at FROM trust_changes WHERE bot_id=$1 ORDER BY created_at DESC`, b.ID)
	tasks, _ := s.rows(ctx, `SELECT id, title, status, confidence, created_at, finished_at FROM tasks WHERE bot_id=$1 ORDER BY created_at DESC LIMIT 20`, b.ID)
	evals, _ := s.rows(ctx, `SELECT s.name, jsonb_array_length(s.cases) AS cases, (SELECT score FROM eval_runs e WHERE e.suite_id=s.id AND e.bot_id=$1 AND e.version=$3 ORDER BY e.created_at DESC LIMIT 1) AS last_score
		FROM eval_suites s WHERE s.role=$2`, b.ID, b.Role, b.Version)
	stats, _ := s.row(ctx, `SELECT
		(SELECT count(*) FROM tool_calls WHERE bot_id=$1) AS tool_calls,
		(SELECT count(*) FROM tool_calls WHERE bot_id=$1 AND status='denied') AS denied,
		(SELECT coalesce(sum(cost_cny),0)::float8 FROM usage_ledger WHERE bot_id=$1 AND kind='model' AND at >= date_trunc('month', now())) AS cost_month,
		(SELECT coalesce(sum(sandbox_seconds),0)::float8/3600 FROM usage_ledger WHERE bot_id=$1 AND kind='sandbox' AND at >= date_trunc('month', now())) AS sandbox_hours`, b.ID)
	return ok(w, map[string]any{"bot": bot, "versions": versions, "trust": trust, "tasks": tasks, "evals": evals, "stats": stats})
}

func (s *Server) listConversations(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	list, err := s.rows(r.Context(), `SELECT c.id, c.title, c.updated_at, b.name AS bot, b.display_name AS bot_display, c.bot_id FROM conversations c JOIN bots b ON b.id=c.bot_id
		WHERE c.user_id=$1 ORDER BY c.updated_at DESC LIMIT 100`, u.ID)
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"conversations": list})
}

func (s *Server) createConversation(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	var req struct{ Bot, Title string }
	if err := httpx.Decode(r, 4096, &req); err != nil {
		return err
	}
	b, err := s.bots.Get(r.Context(), req.Bot)
	if err != nil {
		return err
	}
	if err := s.canSeeBot(r.Context(), u, b.ID); err != nil {
		return err
	}
	if req.Title == "" {
		req.Title = "与 " + b.Name + " 的对话"
	}
	var id string
	if err := s.pool.QueryRow(r.Context(), `INSERT INTO conversations(bot_id, user_id, title) VALUES ($1,$2,$3) RETURNING id`, b.ID, u.ID, req.Title).Scan(&id); err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"id": id})
	return nil
}

func (s *Server) getConversation(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	conv, err := s.row(r.Context(), `SELECT c.id, c.title, c.bot_id, b.name AS bot, b.display_name AS bot_display, b.status AS bot_status FROM conversations c JOIN bots b ON b.id=c.bot_id WHERE c.id::text=$1 AND c.user_id=$2`, r.PathValue("id"), u.ID)
	if err != nil {
		return err
	}
	msgs, err := s.rows(r.Context(), `SELECT m.id, m.role, m.content, m.task_id, m.evidence, m.created_at, t.status AS task_status FROM messages m LEFT JOIN tasks t ON t.id=m.task_id WHERE m.conversation_id=$1 ORDER BY m.created_at`, conv["id"])
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"conversation": conv, "messages": msgs})
}

// CreateTask blocks direct task creation under P0 governance; all execution must flow through
// /api/v3/requests -> approval -> ExecutionGrant issuance.
func (s *Server) CreateTask(ctx context.Context, u *bots.User, botRef, convID, input, source string) (string, error) {
	return "", grants.DirectDispatchBlockedError("api.CreateTask:" + source)
}

func (s *Server) postMessage(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	var req struct{ Content string }
	if err := httpx.Decode(r, 1<<16, &req); err != nil {
		return err
	}
	return grants.DirectDispatchBlockedError("api.postMessage")
}

func (s *Server) listTasks(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	q := r.URL.Query()
	// sort=priority (task board): requirement priority, then due time, then recency.
	list, err := s.rows(r.Context(), `SELECT t.id, t.title, t.status, t.source, t.confidence, t.created_at, t.finished_at, b.name AS bot, b.id AS bot_id, u.username AS requester,
		coalesce(req.priority,'normal') AS priority, req.due_at
		FROM tasks t JOIN bots b ON b.id=t.bot_id JOIN users u ON u.id=t.requested_by
		LEFT JOIN execution_grants g ON g.task_id=t.id LEFT JOIN plan_requests req ON req.plan_id=g.plan_id
		WHERE (t.requested_by=$1::uuid OR `+visibleBot+`) AND ($4='' OR t.status=$4) AND ($5='' OR b.id::text=$5 OR b.name=$5) AND (NOT $7 OR t.requested_by=$1::uuid)
		ORDER BY CASE WHEN $8 THEN `+plans.PriorityOrderSQL+` ELSE 0 END, CASE WHEN $8 THEN req.due_at END ASC NULLS LAST, t.created_at DESC LIMIT $6`,
		u.ID, u.MemberTeams(), u.Has("admin") || u.Has("security"), q.Get("status"), q.Get("bot"), limit(r, 100), q.Get("mine") == "1", q.Get("sort") == "priority")
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"tasks": list})
}

func (s *Server) getTask(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	ctx, id := r.Context(), r.PathValue("id")
	if err := s.canSeeTask(ctx, u, id); err != nil {
		return err
	}
	task, err := s.row(ctx, `SELECT t.*, b.name AS bot, b.owner_id AS owner_id, b.team AS bot_team, u.username AS requester
		FROM tasks t JOIN bots b ON b.id=t.bot_id JOIN users u ON u.id=t.requested_by WHERE t.id::text=$1`, id)
	if err != nil {
		return err
	}
	controller := &taskForIntervention{Owner: str(task["owner_id"]), Requester: str(task["requested_by"]), Team: str(task["bot_team"])}
	task["can_control"] = canIntervene(u, controller)
	steps, _ := s.rows(ctx, `SELECT idx, title, objective, tools, criteria, status, attempts, transcript, verified, started_at, finished_at FROM task_steps WHERE task_id::text=$1 ORDER BY idx`, id)
	events, _ := s.rows(ctx, `SELECT seq, at, kind, step_idx, data FROM task_events WHERE task_id::text=$1 ORDER BY seq`, id)
	calls, _ := s.rows(ctx, `SELECT id, step_idx, tool, args, risk, decision, status, dry_run, result, error, approval_id, sandbox_id, duration_ms, created_at FROM tool_calls WHERE task_id::text=$1 ORDER BY created_at`, id)
	approvals, err := s.rows(ctx, `SELECT a.id, a.title, a.status, a.required, a.decisions, a.created_at,
		coalesce(`+visibleApproval+`, false) AS can_open FROM approvals a LEFT JOIN bots b ON b.id=a.bot_id
		WHERE a.task_id::text=$4 ORDER BY a.created_at, a.id`, append(approvalVisibility(u), id)...)
	if err != nil {
		return err
	}
	boxes, _ := s.rows(ctx, `SELECT id, level, image, status, limits, files, created_at, destroyed_at FROM sandboxes WHERE task_id::text=$1`, id)
	grantSteps, err := s.rows(ctx, grantStepsSQL, id)
	if err != nil {
		return err
	}
	sessions, _ := s.rows(ctx, `SELECT id, sandbox_id, actor, command, exit_code, duration_ms, created_at FROM sandbox_sessions WHERE task_id::text=$1 ORDER BY created_at`, id)
	usage, _ := s.row(ctx, `SELECT coalesce(sum(tokens_in),0) AS tokens_in, coalesce(sum(tokens_out),0) AS tokens_out, coalesce(sum(cost_cny),0)::float8 AS cost, count(*) FILTER (WHERE kind='model') AS model_calls FROM usage_ledger WHERE task_id::text=$1`, id)
	auditLog, _ := audit.List(ctx, s.pool, "task:"+id, 200)
	args := append(vis(u), id)
	mission, err := s.rows(ctx, `SELECT m.id, m.title, m.status FROM missions m JOIN tasks t ON t.mission_id=m.id WHERE t.id::text=$1`, id)
	if err != nil {
		return err
	}
	parent, err := s.rows(ctx, `SELECT p.id,p.title,p.status,b.name AS bot FROM tasks t JOIN tasks p ON p.id=t.delegated_by JOIN bots b ON b.id=p.bot_id WHERE t.id::text=$4 AND (p.requested_by=$1::uuid OR `+visibleBot+`)`, args...)
	if err != nil {
		return err
	}
	children, err := s.rows(ctx, `SELECT c.id,c.title,c.status,c.trust_cap,b.name AS bot FROM tasks c JOIN bots b ON b.id=c.bot_id WHERE c.delegated_by::text=$4 AND (c.requested_by=$1::uuid OR `+visibleBot+`) ORDER BY c.created_at,c.id`, args...)
	if err != nil {
		return err
	}
	signal, err := s.rows(ctx, `SELECT s.id,s.title,s.severity,s.status,s.received_at,w.name AS watch FROM signals s JOIN watches w ON w.id=s.watch_id JOIN bots b ON b.id=w.bot_id JOIN tasks t ON t.signal_id=s.id WHERE t.id::text=$3 AND ($2 OR w.owner_id=$1 OR b.owner_id=$1)`, u.ID, u.Has("admin") || u.Has("security"), id)
	if err != nil {
		return err
	}
	actions := []string{}
	status, _ := task["status"].(string)
	if task["can_control"] == true {
		control, _ := task["control"].(string)
		actions = taskActions(status, control)
	}
	live, err := s.liveState(ctx, id)
	if err != nil {
		return err
	}
	maskTranscripts(steps)
	interventions := interventionsFor(status, canIntervene(u, controller))
	trace := map[string]any{"available": canTrace(u)}
	if canTrace(u) {
		trace["traceId"] = s.taskTraceID(ctx, id)
	}
	return ok(w, map[string]any{"task": task, "actions": actions, "live": live, "interventions": interventions, "trace": trace, "mission": first(mission), "delegatedBy": first(parent), "children": children, "signal": first(signal), "steps": steps, "events": events, "toolCalls": calls, "approvals": approvals, "sandboxes": boxes, "grantSteps": grantSteps, "sessions": sessions, "usage": usage, "audit": auditLog,
		"planVsActual": planVsActual(ctx, s.pool, task["grant_id"], calls)})
}

// grantStepsSQL lists every mutating step attempt consumed under the task's
// execution grant, with the attempt ceiling the grant allows (one run plus
// max_step_retries). Visibility follows the task: callers check canSeeTask.
const grantStepsSQL = `SELECT u.grant_id, u.tool, u.attempt, u.result, u.used_at, u.result_at,
	g.max_step_retries + 1 AS max_attempts
	FROM execution_grant_uses u JOIN execution_grants g ON g.id=u.grant_id
	WHERE u.task_id::text=$1 AND u.step_kind='mutate' ORDER BY u.used_at, u.tool, u.attempt`

func first(list []map[string]any) any {
	if len(list) == 0 {
		return nil
	}
	return list[0]
}

func taskActions(status, control string) []string {
	if control != "stop" {
		switch status {
		case "queued", "planning", "running":
			if control != "pause" {
				return []string{"pause", "stop"}
			}
			return []string{"stop"}
		case "paused":
			return []string{"resume", "stop"}
		case "blocked", "waiting_approval", "needs_human":
			return []string{"stop"}
		}
	}
	return []string{}
}

func (s *Server) controlTask(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	var req struct{ Action string }
	if err := httpx.Decode(r, 1024, &req); err != nil {
		return err
	}
	ctx, id := r.Context(), r.PathValue("id")
	// A user who cannot see the task gets 404, as on the intervention endpoints.
	if err := s.canSeeTask(ctx, u, id); err != nil {
		return err
	}
	t, err := s.loadForIntervention(ctx, s.pool, id, false)
	if err != nil {
		return err
	}
	status, control := t.Status, t.Control
	// Same people as the intervention endpoints: requester, Bot owner, admin, or the Bot team's lead.
	if !canIntervene(u, t) {
		return httpx.Errf(http.StatusForbidden, "forbidden", "只有发起人、Bot 负责人、所属团队负责人或管理员能控制任务")
	}
	if req.Action != "pause" && req.Action != "resume" && req.Action != "stop" {
		return httpx.Errf(http.StatusBadRequest, "bad_action", "action 只能是 pause/resume/stop")
	}
	changed := httpx.Errf(http.StatusConflict, "task_action_unavailable", "任务状态已变化，不能执行此操作，请刷新后重试")
	if !slices.Contains(taskActions(status, control), req.Action) {
		return changed
	}
	immediateStop := req.Action == "stop" && (status == "blocked" || status == "paused" || status == "waiting_approval" || status == "queued" || status == "needs_human")
	update := `UPDATE tasks SET control=$2`
	nextControl := req.Action
	if immediateStop {
		update += `, status='stopped', error='人工终止', finished_at=now()`
	}
	if req.Action == "resume" {
		update += `, status='running', lease_owner='', lease_until=NULL`
		nextControl = ""
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if immediateStop {
			if _, err := tx.Exec(ctx, `UPDATE approvals SET status='cancelled', decided_at=now() WHERE task_id=$1 AND status='pending'`, id); err != nil {
				return err
			}
		}
		result, err := tx.Exec(ctx, update+` WHERE id=$1 AND status=$3 AND control=$4`, id, nextControl, status, control)
		if err != nil {
			return err
		}
		if result.RowsAffected() == 0 {
			return changed
		}
		if immediateStop {
			_, err = tasks.Delivery(ctx, tx, id, "stopped")
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	if immediateStop {
		_ = s.gw.Do(ctx, "POST", "/v1/tasks/"+id+"/finish", map[string]any{"reason": "stopped"}, nil)
	} else if (req.Action == "stop" || req.Action == "pause") && s.gw != nil {
		// Running task: freeze in-flight tool calls now instead of waiting for the next harness turn.
		_ = s.gw.Do(ctx, "POST", "/v1/tasks/"+id+"/freeze", nil, nil)
	}
	if req.Action == "resume" {
		if err := s.gw.Do(ctx, "POST", "/v1/tasks/"+id+"/thaw", nil, nil); err != nil {
			return err
		}
	}
	harness.Event(ctx, s.pool, id, "control", nil, map[string]any{"action": req.Action, "by": u.Username})
	_ = audit.Record(ctx, s.pool, audit.Entry{Actor: "user:" + u.Username, Action: "task." + req.Action, Target: "task:" + id})
	return ok(w, map[string]any{"ok": true})
}

const visibleApproval = `($1 OR b.owner_id=$2::uuid OR a.requested_by=$3)`

func approvalVisibility(user *bots.User) []any {
	return []any{user.Has("admin") || user.Has("security"), user.ID, user.Username}
}

func (s *Server) listApprovals(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	query := r.URL.Query()
	list, err := s.rows(r.Context(), `SELECT a.id, a.kind, a.title, a.summary, a.required, a.decisions, a.status, a.requested_by, a.created_at, a.expires_at, a.task_id, a.bot_id, b.name AS bot
		FROM approvals a LEFT JOIN bots b ON b.id=a.bot_id
		WHERE `+visibleApproval+` AND ($4='' OR a.status=$4) AND ($5='' OR a.id::text=$5) ORDER BY a.created_at DESC LIMIT $6`,
		append(approvalVisibility(u), query.Get("status"), query.Get("id"), limit(r, 100))...)
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"approvals": list})
}

func (s *Server) listToolCalls(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	list, err := s.rows(r.Context(), `SELECT c.id, c.task_id, c.tool, c.args, c.risk, c.decision, c.status, c.error, c.duration_ms, c.created_at, b.name AS bot
		FROM tool_calls c JOIN bots b ON b.id=c.bot_id WHERE `+visibleBot+` AND ($4='' OR c.status=$4) ORDER BY c.created_at DESC LIMIT $5`,
		append(vis(u), r.URL.Query().Get("status"), limit(r, 200))...)
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"toolCalls": list})
}

func (s *Server) listSandboxes(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	list, err := s.rows(r.Context(), `SELECT s.id, s.task_id, s.level, s.image, s.status, s.limits, s.files, s.created_at, s.destroyed_at, s.destroy_reason, b.name AS bot,
		(SELECT count(*) FROM sandbox_sessions x WHERE x.sandbox_id=s.id) AS sessions,
		coalesce(q.state = 'quarantined', false) AS quarantined, coalesce(q.quarantine_reason, '') AS quarantine_reason, q.quarantined_at
		FROM sandboxes s JOIN bots b ON b.id=s.bot_id LEFT JOIN sandbox_containers q ON q.sandbox_id=s.id AND q.state='quarantined' WHERE `+visibleBot+` ORDER BY s.created_at DESC LIMIT 100`, vis(u)...)
	if err != nil {
		return err
	}
	// Warm-pool containers quarantined before any sandbox claimed them (or whose
	// sandbox binding was released on quarantine) have no sandbox row; only roles
	// that may review or purge quarantined resources see them.
	warm := []map[string]any{}
	if u.Has("admin") || u.Has("security") || u.Has("auditor") {
		warm, err = s.rows(r.Context(), warmQuarantineSQL)
		if err != nil {
			return err
		}
	}
	var live map[string]any
	if s.gw != nil {
		_ = s.gw.Do(r.Context(), "GET", "/v1/sandboxes", nil, &live)
	}
	return ok(w, map[string]any{"sandboxes": list, "warmQuarantined": warm, "live": live})
}

// warmQuarantineSQL lists quarantined containers that are not bound to a
// sandbox record: their container UID is the purge key.
const warmQuarantineSQL = `SELECT q.container_uid, q.image, q.quarantine_reason, q.quarantined_at, q.created_at,
	coalesce(q.task_id::text, '') AS task_id, coalesce(b.name, '') AS bot
	FROM sandbox_containers q LEFT JOIN bots b ON b.id=q.bot_id
	WHERE q.state='quarantined' AND q.sandbox_id IS NULL ORDER BY q.quarantined_at DESC NULLS LAST, q.container_uid LIMIT 100`

// purgeSandbox releases a quarantined sandbox (by sandbox ID or container UID
// from the reconciliation report) after explicit administrator confirmation.
func (s *Server) purgeSandbox(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	if !u.Has("admin") && !u.Has("security") {
		return httpx.Errf(http.StatusForbidden, "forbidden", "需要管理员或安全角色")
	}
	var req struct {
		Confirm bool   `json:"confirm"`
		Reason  string `json:"reason"`
	}
	if err := httpx.Decode(r, 4096, &req); err != nil {
		return err
	}
	if !req.Confirm {
		return httpx.Errf(http.StatusBadRequest, "confirm_required", "删除隔离沙箱需要 confirm=true")
	}
	if s.gw == nil {
		return httpx.Errf(http.StatusServiceUnavailable, "sandbox_unavailable", "沙箱服务未配置")
	}
	id := r.PathValue("id")
	var out map[string]any
	err := s.gw.Do(r.Context(), "POST", "/v1/sandboxes/"+url.PathEscape(id)+"/purge", map[string]any{"actor": "user:" + u.Username, "reason": req.Reason}, &out)
	detail := map[string]any{"reason": req.Reason, "ok": err == nil, "result": out}
	if err != nil {
		detail["error"] = err.Error()
	}
	target := "sandbox:" + id
	if s.isWarmContainer(r.Context(), id) {
		target = "container:" + id
	}
	if aerr := audit.Record(r.Context(), s.pool, audit.Entry{Actor: "user:" + u.Username, Action: "sandbox.quarantine.purge_requested", Target: target, Detail: detail}); aerr != nil {
		slog.Error("audit sandbox purge", "sandbox", id, "err", aerr)
	}
	if err != nil {
		return err
	}
	return ok(w, out)
}

// isWarmContainer reports whether id names a container UID with no sandbox
// binding, so the purge request is audited against the container.
func (s *Server) isWarmContainer(ctx context.Context, id string) bool {
	if s.pool == nil {
		return false
	}
	var found bool
	_ = s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sandbox_containers WHERE container_uid=$1 AND sandbox_id IS NULL)`, id).Scan(&found)
	return found
}

func (s *Server) getCast(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	var taskID, cast string
	if err := s.pool.QueryRow(r.Context(), `SELECT task_id::text, recording FROM sandbox_sessions WHERE id::text=$1`, r.PathValue("id")).Scan(&taskID, &cast); err != nil {
		return httpx.Errf(http.StatusNotFound, "not_found", "录像不存在")
	}
	if err := s.canSeeTask(r.Context(), u, taskID); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/x-asciicast")
	_, err := w.Write([]byte(cast))
	return err
}

func (s *Server) modelsUsage(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	byModel, err := s.rows(r.Context(), `SELECT provider, model, tier, count(*) AS calls, count(*) FILTER (WHERE cached) AS cached, count(*) FILTER (WHERE NOT ok) AS failed,
		sum(tokens_in) AS tokens_in, sum(tokens_out) AS tokens_out, coalesce(sum(cost_cny),0)::float8 AS cost, coalesce(avg(latency_ms),0)::float8 AS avg_latency
		FROM usage_ledger WHERE kind='model' AND at >= date_trunc('month', now()) GROUP BY provider, model, tier ORDER BY cost DESC`)
	if err != nil {
		return err
	}
	byBot, err := s.rows(r.Context(), `SELECT b.name AS bot, coalesce(sum(l.cost_cny),0)::float8 AS cost, sum(l.tokens_in + l.tokens_out) AS tokens,
		coalesce(sum(l.sandbox_seconds),0)::float8/3600 AS sandbox_hours,
		(SELECT (c.spec->'budget'->>'monthlyTokensCNY')::float8 FROM bot_versions v JOIN charters c ON c.id=v.charter_id WHERE v.bot_id=b.id AND v.version=b.current_version) AS budget
		FROM bots b LEFT JOIN usage_ledger l ON l.bot_id=b.id AND l.at >= date_trunc('month', now()) WHERE `+visibleBot+` GROUP BY b.id ORDER BY cost DESC`, vis(u)...)
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"providers": s.models.Providers(), "byModel": byModel, "byBot": byBot, "offline": s.models.Offline()})
}

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	if !u.Has("admin") && !u.Has("security") && !u.Has("auditor") {
		return httpx.Errf(http.StatusForbidden, "forbidden", "需要管理员、安全或审计角色")
	}
	list, err := audit.List(r.Context(), s.pool, r.URL.Query().Get("target"), limit(r, 200))
	if err != nil {
		return err
	}
	names, err := s.memoryTargetNames(r.Context(), list)
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"entries": list, "targetNames": names})
}

// memoryTargetNames maps "memory:<id>" audit targets to the memory key. The id
// is a memory or a memory candidate ID; unknown IDs are left out so the console
// falls back to a shortened ID.
func (s *Server) memoryTargetNames(ctx context.Context, list []audit.Entry) (map[string]string, error) {
	ids := memoryTargetIDs(list)
	names := map[string]string{}
	if len(ids) == 0 {
		return names, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT id::text, mem_key FROM memories WHERE id::text = ANY($1)
		UNION ALL SELECT id::text, mem_key FROM memory_candidates WHERE id::text = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, key string
		if err := rows.Scan(&id, &key); err != nil {
			return nil, err
		}
		if _, seen := names["memory:"+id]; !seen {
			names["memory:"+id] = key
		}
	}
	return names, rows.Err()
}

func memoryTargetIDs(list []audit.Entry) []string {
	seen := map[string]bool{}
	ids := []string{}
	for _, e := range list {
		id, found := strings.CutPrefix(e.Target, "memory:")
		if !found || id == "" || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	return ids
}

func (s *Server) estop(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	var req struct {
		Scope, Target, Reason string
		Active                bool
	}
	if err := httpx.Decode(r, 4096, &req); err != nil {
		return err
	}
	ctx := r.Context()
	switch req.Scope {
	case "global":
		req.Target = "*"
		if !u.Has("admin") && !u.Has("security") {
			return httpx.Errf(http.StatusForbidden, "forbidden", "全局急停需要管理员或安全角色")
		}
	case "team":
		req.Target = strings.TrimSpace(req.Target)
		if req.Target == "" {
			return httpx.Errf(http.StatusBadRequest, "bad_target", "请指定团队")
		}
		if !u.Has("admin") && !u.Has("security") && !u.InTeam(req.Target) {
			return httpx.Errf(http.StatusForbidden, "forbidden", "只能急停自己团队")
		}
	case "bot":
		b, err := s.bots.Get(ctx, req.Target)
		if err != nil {
			return err
		}
		req.Target = b.ID
		if b.OwnerID != u.ID && !u.Has("admin") && !u.Has("security") {
			return httpx.Errf(http.StatusForbidden, "forbidden", "只有负责人、管理员或安全能急停该 Bot")
		}
	default:
		return httpx.Errf(http.StatusBadRequest, "bad_scope", "scope 只能是 global/team/bot")
	}
	// Anyone allowed to pull a stop may pull it; only admin or security may release one.
	if !req.Active && !u.Has("admin") && !u.Has("security") {
		return httpx.Errf(http.StatusForbidden, "forbidden", "解除急停需要管理员或安全角色")
	}
	stopped, failed := []string{}, []string{}
	revokedGrants := []string{}
	if err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := grants.LockEStopExclusive(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO estops(scope, target, active, reason, actor) VALUES ($1,$2,$3,$4,$5)
			ON CONFLICT (scope, target) DO UPDATE SET active=$3, reason=$4, actor=$5, updated_at=now()`, req.Scope, req.Target, req.Active, req.Reason, u.Username); err != nil {
			return err
		}
		if req.Active {
			var err error
			revokedGrants, err = grants.RevokeByEStopTx(ctx, tx, req.Scope, req.Target, "user:"+u.Username, req.Reason)
			if err != nil {
				return err
			}
			rows, err := tx.Query(ctx, `UPDATE tasks t SET control='stop' FROM bots b WHERE b.id=t.bot_id AND t.status IN ('blocked','queued','planning','running','waiting_approval','paused')
				AND ($1='global' OR ($1='bot' AND b.id::text=$2) OR ($1='team' AND $2<>'' AND b.team=$2)) RETURNING t.id::text`, req.Scope, req.Target)
			if err != nil {
				return err
			}
			stopped, err = pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return err
			}
		}
		return audit.Append(ctx, tx, audit.Entry{Actor: "user:" + u.Username, Action: map[bool]string{true: "estop.activate", false: "estop.release"}[req.Active],
			Target: req.Scope + ":" + req.Target, Detail: map[string]any{"reason": req.Reason, "tasks": stopped, "revokedGrants": revokedGrants}})
	}); err != nil {
		return err
	}
	if req.Active {
		for _, id := range stopped {
			if s.gw != nil {
				_ = s.gw.Do(ctx, "POST", "/v1/tasks/"+id+"/freeze", nil, nil)
			}
			// The stop is committed; finish every task even if one receipt fails.
			if err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
				result, err := tx.Exec(ctx, `UPDATE tasks SET status='stopped', error='急停', finished_at=now(), lease_until=NULL WHERE id=$1 AND status IN ('blocked','queued','waiting_approval','paused')`, id)
				if err != nil || result.RowsAffected() == 0 {
					return err
				}
				_, err = tasks.Delivery(ctx, tx, id, "stopped")
				return err
			}); err != nil {
				slog.Error("estop: stop task", "task", id, "err", err)
				failed = append(failed, id)
			}
			if s.gw != nil {
				_ = s.gw.Do(ctx, "POST", "/v1/tasks/"+id+"/finish", map[string]any{"reason": "estop"}, nil)
			}
		}
	}
	if len(failed) > 0 {
		_ = audit.Record(ctx, s.pool, audit.Entry{Actor: "user:" + u.Username, Action: "estop.partial", Target: req.Scope + ":" + req.Target,
			Detail: map[string]any{"failedTasks": failed}})
	}
	return ok(w, map[string]any{"ok": true, "stoppedTasks": len(stopped), "revokedGrants": len(revokedGrants), "failedTasks": len(failed)})
}

// json helper used by MCP.
func raw(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
