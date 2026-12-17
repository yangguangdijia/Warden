package api

import (
	"net/http"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/envmap"
	"github.com/yangguangdijia/warden/internal/envdisc"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// SetEnvBroker installs the broker admin client used to register connections and scan.
// Without it the environment map is read-only.
func (s *Server) SetEnvBroker(b envmap.Broker) { s.env.Broker = b }

// EnvMap exposes the environment map service (e.g. for the re-scan loop).
func (s *Server) EnvMap() *envmap.Service { return s.env }

func viewer(u *bots.User) envmap.Viewer {
	return envmap.Viewer{Name: u.Username, Team: u.Team, Privileged: u.Has("admin") || u.Has("security"), Auditor: u.Has("auditor"), Scopes: u.Scopes}
}

func filterFrom(r *http.Request) envmap.Filter {
	q := r.URL.Query()
	return envmap.Filter{Query: q.Get("query"), Env: q.Get("env"), Type: q.Get("type"), System: q.Get("system"), Namespace: q.Get("namespace"), Status: q.Get("status")}
}

type idsReq struct {
	IDs    []string `json:"ids"`
	Action string   `json:"action"`
}

func (s *Server) envRoutes(api *http.ServeMux) {
	env := s.env
	api.Handle("GET /api/envmap/sources", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		out := []map[string]string{}
		for _, k := range envdisc.Kinds() {
			src, _ := envdisc.Lookup(k)
			out = append(out, map[string]string{"kind": k, "label": src.Label()})
		}
		return ok(w, map[string]any{"sources": out, "brokerReady": env.Broker != nil})
	}))
	api.Handle("GET /api/envmap/resources", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		list, err := env.List(r.Context(), viewer(u), filterFrom(r))
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"resources": list})
	}))
	api.Handle("GET /api/envmap/graph", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		list, err := env.List(r.Context(), viewer(u), filterFrom(r))
		if err != nil {
			return err
		}
		ids := make([]string, len(list))
		for i, x := range list {
			ids[i] = x.ID
		}
		rels, err := env.Relations(r.Context(), ids)
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"resources": list, "relations": rels})
	}))
	api.Handle("GET /api/envmap/resources/{id}", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		v := viewer(u)
		res, err := env.Get(r.Context(), v, r.PathValue("id"))
		if err != nil {
			return err
		}
		changes, err := env.Changes(r.Context(), v, "all", res.ID)
		if err != nil {
			return err
		}
		tasks, err := env.RelatedTasks(r.Context(), res, func(botID, requester string) bool {
			return requester == u.ID || s.canSeeBot(r.Context(), u, botID) == nil
		})
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"resource": res, "changes": changes, "tasks": tasks})
	}))
	api.Handle("POST /api/envmap/resources/decide", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var in idsReq
		if err := httpx.Decode(r, 1<<17, &in); err != nil {
			return err
		}
		if in.Action != "confirm" && in.Action != "reject" {
			return httpx.Errf(http.StatusBadRequest, "bad_action", "操作只能是 confirm 或 reject")
		}
		n, err := env.DecideResources(r.Context(), viewer(u), in.IDs, in.Action == "confirm")
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"decided": n})
	}))
	api.Handle("POST /api/envmap/resources/edit", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var in struct {
			IDs []string `json:"ids"`
			envmap.Edit
		}
		if err := httpx.Decode(r, 1<<17, &in); err != nil {
			return err
		}
		return okOr(w, env.EditResources(r.Context(), viewer(u), in.IDs, in.Edit))
	}))
	api.Handle("GET /api/envmap/changes", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		list, err := env.Changes(r.Context(), viewer(u), r.URL.Query().Get("status"), r.URL.Query().Get("resource"))
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"changes": list})
	}))
	api.Handle("POST /api/envmap/changes/decide", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var in idsReq
		if err := httpx.Decode(r, 1<<17, &in); err != nil {
			return err
		}
		if in.Action != "accept" && in.Action != "reject" {
			return httpx.Errf(http.StatusBadRequest, "bad_action", "操作只能是 accept 或 reject")
		}
		n, err := env.DecideChanges(r.Context(), viewer(u), in.IDs, in.Action == "accept")
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"decided": n})
	}))
	api.Handle("GET /api/envmap/systems", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		list, err := env.Systems(r.Context())
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"systems": list})
	}))
	putSystem := func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var in struct {
			Name        string `json:"name"`
			Description string `json:"description"`
			Owner       string `json:"owner"`
			Team        string `json:"team"`
		}
		if err := httpx.Decode(r, 1<<16, &in); err != nil {
			return err
		}
		id, err := env.PutSystem(r.Context(), viewer(u), envmap.System{ID: r.PathValue("id"), Name: in.Name, Description: in.Description, Owner: in.Owner, Team: in.Team})
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"id": id})
	}
	api.Handle("POST /api/envmap/systems", h(putSystem))
	api.Handle("PUT /api/envmap/systems/{id}", h(putSystem))
	api.Handle("DELETE /api/envmap/systems/{id}", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		return okOr(w, env.DeleteSystem(r.Context(), viewer(u), r.PathValue("id")))
	}))
	api.Handle("GET /api/envmap/connections", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		v := viewer(u)
		if !v.Privileged && !v.Auditor {
			return httpx.Errf(http.StatusForbidden, "forbidden", "需要管理员、安全或审计角色")
		}
		list, err := env.Connections(r.Context())
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"connections": list, "brokerReady": env.Broker != nil})
	}))
	api.Handle("POST /api/envmap/connections", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var in envmap.ConnectionInput
		if err := httpx.Decode(r, 1<<17, &in); err != nil {
			return err
		}
		if !envmap.ValidConnName(in.Name) {
			return httpx.Errf(http.StatusBadRequest, "bad_name", "连接名只能包含小写字母、数字和连字符")
		}
		return okOr(w, env.PutConnection(r.Context(), viewer(u), in))
	}))
	api.Handle("POST /api/envmap/connections/{name}/check", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		out, err := env.Check(r.Context(), viewer(u), r.PathValue("name"))
		if err != nil {
			return err
		}
		return ok(w, out)
	}))
	api.Handle("POST /api/envmap/connections/{name}/scan", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		v := viewer(u)
		if !v.Privileged {
			return httpx.Errf(http.StatusForbidden, "forbidden", "需要管理员或安全角色")
		}
		trigger := "manual"
		if r.URL.Query().Get("from") == "onboarding" {
			trigger = "onboarding"
		}
		runID, stats, err := env.Scan(r.Context(), "user:"+u.Username, r.PathValue("name"), trigger)
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"run": runID, "stats": stats})
	}))
	api.Handle("POST /api/envmap/connections/{name}/schedule", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		var in struct {
			Minutes int `json:"minutes"`
		}
		if err := httpx.Decode(r, 1024, &in); err != nil {
			return err
		}
		return okOr(w, env.SetSchedule(r.Context(), viewer(u), r.PathValue("name"), in.Minutes))
	}))
	api.Handle("GET /api/envmap/runs", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		v := viewer(u)
		if !v.Privileged && !v.Auditor {
			return httpx.Errf(http.StatusForbidden, "forbidden", "需要管理员、安全或审计角色")
		}
		list, err := env.Runs(r.Context(), r.URL.Query().Get("connection"), limit(r, 50))
		if err != nil {
			return err
		}
		return ok(w, map[string]any{"runs": list})
	}))
	// Picker for the task form: confirmed, visible resources as targetScope fragments.
	api.Handle("GET /api/resources", h(func(w http.ResponseWriter, r *http.Request, u *bots.User) error {
		f := filterFrom(r)
		f.Status, f.Limit = "confirmed", 200
		list, err := env.List(r.Context(), viewer(u), f)
		if err != nil {
			return err
		}
		out := []map[string]any{}
		for _, x := range list {
			if x.Target == nil {
				continue
			}
			out = append(out, map[string]any{"id": x.ID, "type": x.Type, "name": x.Name, "namespace": x.Namespace, "cluster": x.Cluster,
				"env": x.Env, "businessSystem": x.SystemName, "ownerTeam": x.OwnerTeam, "criticality": x.Criticality,
				"target": x.Target.Label, "targetScope": x.Target.Scope, "executable": x.Target.Executable})
		}
		return ok(w, map[string]any{"resources": out})
	}))
}
