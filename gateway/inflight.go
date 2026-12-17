package gateway

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/yangguangdijia/warden/core/policy"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// errCallCancelled is the cancellation cause of a read-only call a person cancelled.
var errCallCancelled = errors.New("已被人工取消")

// inflightCall is a tool call between authorization and its result.
type inflightCall struct {
	ID, TaskID, Tool, Risk string
	Step                   int
	Started                time.Time
	cancel                 context.CancelCauseFunc // nil for mutating calls: they cannot be recalled
}

// InflightInfo is the public view of an in-flight call.
type InflightInfo struct {
	ToolCallID string    `json:"toolCallId"`
	TaskID     string    `json:"taskId"`
	Tool       string    `json:"tool"`
	Risk       string    `json:"risk"`
	StepIdx    int       `json:"stepIdx"`
	StartedAt  time.Time `json:"startedAt"`
	Cancelable bool      `json:"cancelable"`
}

type inflightSet struct {
	mu    sync.Mutex
	calls map[string]*inflightCall
}

func (s *inflightSet) add(c *inflightCall) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.calls == nil {
		s.calls = map[string]*inflightCall{}
	}
	s.calls[c.ID] = c
}

func (s *inflightSet) remove(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.calls, id)
}

func (s *inflightSet) list(taskID string) []InflightInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []InflightInfo{}
	for _, c := range s.calls {
		if c.TaskID == taskID {
			out = append(out, InflightInfo{ToolCallID: c.ID, TaskID: c.TaskID, Tool: c.Tool, Risk: c.Risk, StepIdx: c.Step, StartedAt: c.Started, Cancelable: c.cancel != nil})
		}
	}
	return out
}

// CancelResult says what a cancel request did.
type CancelResult struct {
	Cancelled bool   `json:"cancelled"`
	Tool      string `json:"tool"`
	Risk      string `json:"risk"`
	// Mutating is true when the call is a change already sent to its target: it is not
	// cancelled and must be checked by a person instead.
	Mutating bool `json:"mutating"`
}

// cancel cancels a read-only in-flight call of taskID. Mutating calls are never cancelled:
// once the change is sent the outcome can only be verified, not recalled.
func (s *inflightSet) cancelCall(taskID, id string) (CancelResult, error) {
	s.mu.Lock()
	c := s.calls[id]
	s.mu.Unlock()
	if c == nil || c.TaskID != taskID {
		return CancelResult{}, httpx.Errf(http.StatusNotFound, "call_not_running", "该工具调用已结束或不存在")
	}
	res := CancelResult{Tool: c.Tool, Risk: c.Risk}
	if c.cancel == nil {
		res.Mutating = true
		return res, nil
	}
	c.cancel(errCallCancelled)
	res.Cancelled = true
	return res, nil
}

// track registers a call that passed authorization and returns the context the tool must run
// with plus a release func. Only read-only calls get a cancellable context.
func (g *Gateway) track(ctx context.Context, t *taskCtx, req InvokeRequest, tool *Tool, id string) (context.Context, func()) {
	c := &inflightCall{ID: id, TaskID: t.ID, Tool: tool.Name, Risk: tool.Risk, Step: req.StepIdx, Started: time.Now()}
	runCtx := ctx
	var cancel context.CancelCauseFunc
	if tool.Risk == policy.RiskRead {
		runCtx, cancel = context.WithCancelCause(ctx)
		c.cancel = cancel
	}
	g.inflight.add(c)
	g.event(ctx, t.ID, "tool.start", &req.StepIdx, map[string]any{"tool": tool.Name, "toolCall": id, "risk": tool.Risk, "cancelable": c.cancel != nil})
	return runCtx, func() {
		g.inflight.remove(id)
		if cancel != nil {
			cancel(nil)
		}
	}
}

// event appends to the task timeline (best effort; the stream tolerates gaps).
func (g *Gateway) event(ctx context.Context, taskID, kind string, step *int, data map[string]any) {
	if g.pool == nil {
		return
	}
	if trace := httpx.TraceIDFromContext(ctx); trace != "" {
		if _, ok := data["trace_id"]; !ok {
			data["trace_id"] = trace
		}
	}
	_, _ = g.pool.Exec(context.WithoutCancel(ctx), `INSERT INTO task_events(task_id, kind, step_idx, data) VALUES ($1,$2,$3,$4)`, taskID, kind, step, data)
}

func (g *Gateway) inflightRoutes(mux *http.ServeMux) {
	mux.Handle("GET /v1/tasks/{id}/inflight", httpx.Handler(func(w http.ResponseWriter, r *http.Request) error {
		httpx.JSON(w, http.StatusOK, map[string]any{"calls": g.inflight.list(r.PathValue("id"))})
		return nil
	}))
	mux.Handle("POST /v1/tasks/{id}/calls/{call}/cancel", httpx.Handler(func(w http.ResponseWriter, r *http.Request) error {
		res, err := g.inflight.cancelCall(r.PathValue("id"), r.PathValue("call"))
		if err != nil {
			return err
		}
		httpx.JSON(w, http.StatusOK, res)
		return nil
	}))
}
