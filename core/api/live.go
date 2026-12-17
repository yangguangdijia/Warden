package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/redact"
)

// Runtime visibility of one task: a live "what is it doing / what is it waiting for" state and an
// SSE stream of task_events. The stream reads the durable event table (so any API instance can
// serve it and Last-Event-ID resumes exactly), woken early by PostgreSQL NOTIFY.

const (
	defaultLivePoll      = 2 * time.Second
	defaultLiveHeartbeat = 15 * time.Second
	liveMaxStream        = 30 * time.Minute
	liveBatch            = 200
)

var terminalTaskStatus = map[string]bool{"completed": true, "failed": true, "stopped": true, "cancelled": true}

// liveHub fans PostgreSQL notifications on warden_task_events out to the streams of this
// instance. One listening connection runs while at least one stream is open.
type liveHub struct {
	mu     sync.Mutex
	subs   map[string]map[chan struct{}]struct{}
	n      int
	cancel context.CancelFunc
}

func (h *liveHub) subscribe(pool *pgxpool.Pool, taskID string) (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	h.mu.Lock()
	if h.subs == nil {
		h.subs = map[string]map[chan struct{}]struct{}{}
	}
	if h.subs[taskID] == nil {
		h.subs[taskID] = map[chan struct{}]struct{}{}
	}
	h.subs[taskID][ch] = struct{}{}
	h.n++
	if h.cancel == nil && pool != nil {
		ctx, cancel := context.WithCancel(context.Background())
		h.cancel = cancel
		go h.listen(ctx, pool)
	}
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		delete(h.subs[taskID], ch)
		if len(h.subs[taskID]) == 0 {
			delete(h.subs, taskID)
		}
		h.n--
		if h.n == 0 && h.cancel != nil {
			h.cancel()
			h.cancel = nil
		}
	}
}

func (h *liveHub) wake(taskID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs[taskID] {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// listen holds one connection in LISTEN until ctx ends; on any error it reconnects. Streams keep
// polling the table meanwhile, so a broken listener only costs latency.
func (h *liveHub) listen(ctx context.Context, pool *pgxpool.Pool) {
	for ctx.Err() == nil {
		conn, err := pool.Acquire(ctx)
		if err != nil {
			if strings.Contains(err.Error(), "closed pool") {
				return
			}
			sleepCtx(ctx, 2*time.Second)
			continue
		}
		if _, err := conn.Exec(ctx, `LISTEN warden_task_events`); err == nil {
			for {
				n, err := conn.Conn().WaitForNotification(ctx)
				if err != nil {
					break
				}
				h.wake(n.Payload)
			}
		}
		// A connection interrupted mid-wait is not safe to reuse: close it instead of returning it.
		_ = conn.Conn().Close(context.Background())
		conn.Release()
		sleepCtx(ctx, time.Second)
	}
}

func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// liveState computes the task's current step and waiting reason from durable state only, so
// every instance gives the same answer.
func (s *Server) liveState(ctx context.Context, id string) (map[string]any, error) {
	var status, control, errMsg string
	var updated time.Time
	if err := s.pool.QueryRow(ctx, `SELECT status, control, coalesce(error,''), updated_at FROM tasks WHERE id::text=$1`, id).Scan(&status, &control, &errMsg, &updated); err != nil {
		return nil, httpx.Errf(http.StatusNotFound, "task_not_found", "任务不存在")
	}
	state := map[string]any{"status": status, "control": control}
	steps, err := s.rows(ctx, `SELECT idx, title, status, attempts, transcript FROM task_steps WHERE task_id::text=$1 ORDER BY idx`, id)
	if err != nil {
		return nil, err
	}
	state["totalSteps"] = len(steps)
	var current map[string]any
	for _, st := range steps {
		switch st["status"] {
		case "running", "waiting", "busy":
			current = st
		case "failed":
			if current == nil && status == "needs_human" {
				current = st
			}
		}
		if current != nil {
			break
		}
	}
	if current == nil && (status == "running" || status == "paused" || status == "needs_human") {
		for _, st := range steps {
			if st["status"] == "pending" {
				current = st
				break
			}
		}
	}
	if current != nil {
		idx, _ := current["idx"].(int32)
		state["step"] = map[string]any{"idx": idx, "number": idx + 1, "title": current["title"], "status": current["status"], "attempts": current["attempts"]}
	}
	// The latest status event tells since when the task is in its current status.
	since := updated
	var statusAt time.Time
	if err := s.pool.QueryRow(ctx, `SELECT at FROM task_events WHERE task_id::text=$1 AND kind='status' ORDER BY seq DESC LIMIT 1`, id).Scan(&statusAt); err == nil {
		since = statusAt
	}
	waiting := map[string]any{}
	switch status {
	case "queued":
		waiting["kind"], waiting["label"] = "queue", "排队"
	case "planning":
		waiting["kind"], waiting["label"], waiting["detail"] = "model", "模型", "正在生成执行计划"
	case "waiting_approval":
		waiting["kind"], waiting["label"] = "approval", "审批"
		titles, _ := s.rows(ctx, `SELECT id, title, created_at FROM approvals WHERE task_id::text=$1 AND status='pending' ORDER BY created_at`, id)
		if len(titles) > 0 {
			waiting["detail"] = titles[0]["title"]
			if at, ok := titles[0]["created_at"].(time.Time); ok {
				since = at
			}
		}
		waiting["approvals"] = titles
	case "needs_human":
		waiting["kind"], waiting["label"], waiting["detail"] = "human", "人工补充", errMsg
	case "paused":
		waiting["kind"], waiting["label"] = "paused", "人工暂停后继续"
	case "blocked":
		waiting["kind"], waiting["label"], waiting["detail"] = "blocked", "前置条件", errMsg
	case "running":
		if control == "pause" || control == "stop" {
			waiting["kind"], waiting["label"] = "control", map[string]string{"pause": "暂停生效中", "stop": "终止生效中"}[control]
			break
		}
		if current != nil && current["status"] == "busy" {
			waiting["kind"], waiting["label"] = "lock", "资源锁"
			waiting["detail"] = busyDetail(current["transcript"])
		}
		// Open tool calls: a tool.start without its end event.
		evs, _ := s.rows(ctx, `SELECT seq, at, kind, step_idx, data FROM task_events WHERE task_id::text=$1 AND kind IN ('tool.start','tool','step.start','model.step','status','intervention','tool.cancel') ORDER BY seq DESC LIMIT 60`, id)
		ended := map[string]bool{}
		var open []map[string]any
		var last time.Time
		for _, e := range evs {
			at, _ := e["at"].(time.Time)
			if at.After(last) {
				last = at
			}
			data, _ := e["data"].(map[string]any)
			call, _ := data["toolCall"].(string)
			switch e["kind"] {
			case "tool":
				ended[call] = true
			case "tool.start":
				if !ended[call] {
					open = append(open, map[string]any{"toolCall": call, "tool": data["tool"], "risk": data["risk"], "cancelable": data["cancelable"], "startedAt": at, "stepIdx": e["step_idx"]})
				}
			}
		}
		state["inflight"] = open
		if waiting["kind"] == nil {
			if len(open) > 0 {
				waiting["kind"], waiting["label"], waiting["detail"] = "tool", "工具返回", open[0]["tool"]
				if at, ok := open[0]["startedAt"].(time.Time); ok {
					since = at
				}
			} else {
				waiting["kind"], waiting["label"] = "model", "模型"
				if !last.IsZero() {
					since = last
				}
			}
		}
	}
	if waiting["kind"] != nil {
		waiting["since"] = since
		waiting["seconds"] = int(time.Since(since).Seconds())
		state["waiting"] = waiting
	}
	if state["inflight"] == nil {
		state["inflight"] = []map[string]any{}
	}
	return state, nil
}

func busyDetail(tr any) string {
	list, _ := tr.([]any)
	for i := len(list) - 1; i >= 0; i-- {
		e, _ := list[i].(map[string]any)
		if e["kind"] == "retry" || e["status"] == "busy" {
			text, _ := e["text"].(string)
			return text
		}
	}
	return ""
}

// streamTask serves GET /api/tasks/{id}/stream as Server-Sent Events.
func (s *Server) streamTask(w http.ResponseWriter, r *http.Request, u *bots.User) error {
	ctx, id := r.Context(), r.PathValue("id")
	if err := s.canSeeTask(ctx, u, id); err != nil {
		return err
	}
	var last int64
	if v := r.Header.Get("Last-Event-ID"); v != "" {
		last, _ = strconv.ParseInt(v, 10, 64)
	} else if v := r.URL.Query().Get("after"); v != "" {
		last, _ = strconv.ParseInt(v, 10, 64)
	}
	if last < 0 {
		last = 0
	}
	rc := http.NewResponseController(w)
	h := w.Header()
	h.Set("Content-Type", "text/event-stream; charset=utf-8")
	h.Set("Cache-Control", "no-cache, no-transform")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, "retry: 3000\n\n")
	wake, unsubscribe := s.live.subscribe(s.pool, id)
	defer unsubscribe()
	poll, beat := s.livePoll, s.liveHeartbeat
	if poll <= 0 {
		poll = defaultLivePoll
	}
	if beat <= 0 {
		beat = defaultLiveHeartbeat
	}
	pollT, beatT := time.NewTicker(poll), time.NewTicker(beat)
	defer pollT.Stop()
	defer beatT.Stop()
	deadline := time.NewTimer(liveMaxStream)
	defer deadline.Stop()
	lastState := ""
	send := func() (bool, error) {
		for {
			evs, err := s.rows(ctx, `SELECT seq, at, kind, step_idx, data FROM task_events WHERE task_id::text=$1 AND seq>$2 ORDER BY seq LIMIT $3`, id, last, liveBatch)
			if err != nil {
				return false, err
			}
			for _, e := range evs {
				b, _ := json.Marshal(e)
				if _, err := fmt.Fprintf(w, "id: %d\nevent: task\ndata: %s\n\n", e["seq"], b); err != nil {
					return false, err
				}
				last, _ = e["seq"].(int64)
			}
			if len(evs) < liveBatch {
				break
			}
		}
		st, err := s.liveState(ctx, id)
		if err != nil {
			return false, err
		}
		b, _ := json.Marshal(stateForCompare(st))
		if string(b) != lastState {
			lastState = string(b)
			full, _ := json.Marshal(st)
			if _, err := fmt.Fprintf(w, "event: state\ndata: %s\n\n", full); err != nil {
				return false, err
			}
		}
		if err := rc.Flush(); err != nil {
			return false, err
		}
		status, _ := st["status"].(string)
		return terminalTaskStatus[status], nil
	}
	for {
		done, err := send()
		if err != nil {
			if ctx.Err() == nil {
				slog.Debug("task stream", "task", id, "err", err)
			}
			return nil
		}
		if done {
			_, _ = fmt.Fprint(w, "event: end\ndata: {}\n\n")
			_ = rc.Flush()
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-deadline.C:
			return nil
		case <-wake:
		case <-pollT.C:
		case <-beatT.C:
			// Re-check the session and the task's visibility: a revoked session, a disabled
			// account or a lost Bot permission ends the stream.
			again, _ := s.authenticate(r)
			if again == nil || s.canSeeTask(ctx, again, id) != nil {
				_, _ = fmt.Fprint(w, "event: denied\ndata: {}\n\n")
				_ = rc.Flush()
				return nil
			}
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return nil
			}
			_ = rc.Flush()
		}
	}
}

// stateForCompare drops the ticking fields so an unchanged state is not re-sent every poll.
func stateForCompare(st map[string]any) map[string]any {
	out := make(map[string]any, len(st))
	for k, v := range st {
		out[k] = v
	}
	if w, ok := st["waiting"].(map[string]any); ok {
		c := make(map[string]any, len(w))
		for k, v := range w {
			if k != "seconds" {
				c[k] = v
			}
		}
		out["waiting"] = c
	}
	return out
}

// taskTraceID returns the trace the task was created under ("" if none).
func (s *Server) taskTraceID(ctx context.Context, id string) string {
	var trace string
	err := s.pool.QueryRow(ctx, `SELECT coalesce(data->>'trace_id','') FROM task_events WHERE task_id::text=$1 AND kind='created' ORDER BY seq LIMIT 1`, id).Scan(&trace)
	if err != nil && err != pgx.ErrNoRows {
		return ""
	}
	return trace
}

func canTrace(u *bots.User) bool { return u.Has("admin") || u.Has("security") || u.Has("auditor") }

func str(v any) string {
	s, _ := v.(string)
	return s
}

// maskTranscripts masks secret-looking values in step transcripts (tool args, model summaries,
// error text) before they reach the browser.
func maskTranscripts(steps []map[string]any) {
	for _, st := range steps {
		if tr, ok := st["transcript"]; ok && tr != nil {
			st["transcript"], _ = redact.JSON(tr)
		}
	}
}
