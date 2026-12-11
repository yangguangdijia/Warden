// Package sandboxd runs S1 hardened containers for Bot tasks.
package sandboxd

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/ids"
	"github.com/yangguangdijia/warden/internal/redact"
)

// Limits are per-sandbox resource quotas.
type Limits struct {
	MemoryMB   int     `json:"memoryMB"`
	CPUs       float64 `json:"cpus"`
	Pids       int     `json:"pids"`
	TmpMB      int     `json:"tmpMB"`
	MaxSeconds int     `json:"maxSeconds"`
}

// DefaultLimits are applied when a request leaves a field empty.
var DefaultLimits = Limits{MemoryMB: 1024, CPUs: 1, Pids: 256, TmpMB: 512, MaxSeconds: 3600}

func (l Limits) withDefaults() Limits {
	if l.MemoryMB <= 0 || l.MemoryMB > 8192 {
		l.MemoryMB = DefaultLimits.MemoryMB
	}
	if l.CPUs <= 0 || l.CPUs > 4 {
		l.CPUs = DefaultLimits.CPUs
	}
	if l.Pids <= 0 || l.Pids > 4096 {
		l.Pids = DefaultLimits.Pids
	}
	if l.TmpMB <= 0 || l.TmpMB > 4096 {
		l.TmpMB = DefaultLimits.TmpMB
	}
	if l.MaxSeconds <= 0 || l.MaxSeconds > 6*3600 {
		l.MaxSeconds = DefaultLimits.MaxSeconds
	}
	return l
}

type sandbox struct {
	ID        string    `json:"id"`
	Container string    `json:"-"`
	Volume    string    `json:"-"`
	TaskID    string    `json:"taskId"`
	BotID     string    `json:"botId"`
	Image     string    `json:"image"`
	Limits    Limits    `json:"limits"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"createdAt"`
	Execs     int       `json:"execs"`
	mu        sync.Mutex
}

type pooled struct {
	container, volume string
}

// Server is the sandbox daemon.
type Server struct {
	docker   *docker
	images   map[string]bool
	poolSize int
	mu       sync.Mutex
	boxes    map[string]*sandbox
	pool     map[string][]pooled
}

// Config for the daemon.
type Config struct {
	DockerSocket string
	Images       []string // allow-listed sandbox images
	PoolSize     int      // warm containers per image
}

// New creates the daemon.
func New(cfg Config) *Server {
	s := &Server{docker: newDocker(cfg.DockerSocket), images: map[string]bool{}, poolSize: cfg.PoolSize,
		boxes: map[string]*sandbox{}, pool: map[string][]pooled{}}
	for _, img := range cfg.Images {
		s.images[img] = true
	}
	return s
}

const labelKey = "io.warden.sandbox"

func (s *Server) newContainer(ctx context.Context, image string, l Limits, labels map[string]string) (pooled, error) {
	name := "warden-sbx-" + strings.ReplaceAll(ids.UUID(), "-", "")[:16]
	labels[labelKey] = "1"
	if err := s.docker.createVolume(ctx, name, labels); err != nil {
		return pooled{}, err
	}
	id, err := s.docker.create(ctx, name, containerSpec(image, name, l, labels))
	if err != nil {
		_ = s.docker.removeVolume(ctx, name)
		return pooled{}, err
	}
	if err := s.docker.start(ctx, id); err != nil {
		_ = s.docker.remove(ctx, id)
		_ = s.docker.removeVolume(ctx, name)
		return pooled{}, err
	}
	return pooled{container: id, volume: name}, nil
}

// Refill keeps the warm pool at the configured size; it runs in the background.
func (s *Server) Refill(ctx context.Context) {
	if s.poolSize <= 0 {
		return
	}
	for img := range s.images {
		s.mu.Lock()
		need := s.poolSize - len(s.pool[img])
		s.mu.Unlock()
		for i := 0; i < need; i++ {
			p, err := s.newContainer(ctx, img, DefaultLimits, map[string]string{"io.warden.pool": "1"})
			if err != nil {
				slog.Warn("warm pool refill failed", "image", img, "err", err)
				break
			}
			s.mu.Lock()
			s.pool[img] = append(s.pool[img], p)
			s.mu.Unlock()
		}
	}
}

// Reap destroys sandboxes that exceeded their maximum lifetime.
func (s *Server) Reap(ctx context.Context) {
	s.mu.Lock()
	var expired []*sandbox
	for _, b := range s.boxes {
		if time.Since(b.CreatedAt) > time.Duration(b.Limits.MaxSeconds)*time.Second {
			expired = append(expired, b)
		}
	}
	s.mu.Unlock()
	for _, b := range expired {
		slog.Warn("sandbox exceeded lifetime, destroying", "id", b.ID)
		s.destroy(ctx, b)
	}
}

func (s *Server) get(id string) (*sandbox, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.boxes[id]
	if b == nil {
		return nil, httpx.Errf(http.StatusNotFound, "sandbox_not_found", "沙箱 %s 不存在", id)
	}
	return b, nil
}

type createReq struct {
	TaskID string `json:"taskId"`
	BotID  string `json:"botId"`
	Image  string `json:"image"`
	Limits Limits `json:"limits"`
}

func (s *Server) create(w http.ResponseWriter, r *http.Request) error {
	var req createReq
	if err := httpx.Decode(r, 1<<16, &req); err != nil {
		return err
	}
	if !s.images[req.Image] {
		return httpx.Errf(http.StatusBadRequest, "image_not_allowed", "镜像 %s 不在沙箱白名单中", req.Image)
	}
	l := req.Limits.withDefaults()
	var p pooled
	s.mu.Lock()
	if list := s.pool[req.Image]; len(list) > 0 && l == DefaultLimits {
		p, s.pool[req.Image] = list[0], list[1:]
	}
	s.mu.Unlock()
	warm := p.container != ""
	if !warm {
		var err error
		p, err = s.newContainer(r.Context(), req.Image, l, map[string]string{"io.warden.task": req.TaskID})
		if err != nil {
			return err
		}
	}
	b := &sandbox{ID: "sbx-" + ids.UUID()[:13], Container: p.container, Volume: p.volume, TaskID: req.TaskID, BotID: req.BotID,
		Image: req.Image, Limits: l, Status: "running", CreatedAt: time.Now().UTC()}
	s.mu.Lock()
	s.boxes[b.ID] = b
	s.mu.Unlock()
	go s.Refill(context.Background())
	httpx.JSON(w, http.StatusCreated, map[string]any{"id": b.ID, "warm": warm, "limits": l, "level": "S1"})
	return nil
}

type execReq struct {
	Command    string `json:"command"`
	TimeoutSec int    `json:"timeoutSec"`
	Actor      string `json:"actor"`
}

// ExecResult is returned to the gateway.
type ExecResult struct {
	ExitCode   int    `json:"exitCode"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	DurationMs int    `json:"durationMs"`
	TimedOut   bool   `json:"timedOut"`
	Truncated  bool   `json:"truncated"`
	Redacted   bool   `json:"redacted"`
	Cast       string `json:"cast"`
}

const maxOutput = 256 << 10

func buildCast(cmd string, events [][3]any, width int) string {
	var sb strings.Builder
	hdr, _ := json.Marshal(map[string]any{"version": 2, "width": width, "height": 40, "timestamp": time.Now().Unix(),
		"env": map[string]string{"SHELL": "/bin/bash"}, "title": cmd})
	sb.Write(hdr)
	sb.WriteByte('\n')
	prompt, _ := json.Marshal([3]any{0.0, "o", "$ " + cmd + "\r\n"})
	sb.Write(prompt)
	sb.WriteByte('\n')
	for _, e := range events {
		text, _ := redact.String(e[2].(string))
		line, _ := json.Marshal([3]any{e[0], e[1], strings.ReplaceAll(text, "\n", "\r\n")})
		sb.Write(line)
		sb.WriteByte('\n')
	}
	return sb.String()
}

func (s *Server) exec(w http.ResponseWriter, r *http.Request) error {
	b, err := s.get(r.PathValue("id"))
	if err != nil {
		return err
	}
	var req execReq
	if err := httpx.Decode(r, 1<<16, &req); err != nil {
		return err
	}
	if strings.TrimSpace(req.Command) == "" || len(req.Command) > 8000 {
		return httpx.Errf(http.StatusBadRequest, "bad_command", "command 不能为空且不超过 8000 字符")
	}
	timeout := time.Duration(req.TimeoutSec) * time.Second
	if timeout <= 0 || timeout > 15*time.Minute {
		timeout = 2 * time.Minute
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.Status == "frozen" {
		if err := s.docker.unpause(r.Context(), b.Container); err != nil {
			return err
		}
		b.Status = "running"
	}
	start := time.Now()
	out, err := s.docker.exec(r.Context(), b.Container, []string{"/bin/sh", "-c", req.Command}, timeout, maxOutput)
	if err != nil {
		return err
	}
	if out.TimedOut {
		// Docker cannot kill a single exec; the sandbox is killed to stop runaway processes.
		_ = s.docker.kill(context.Background(), b.Container)
		b.Status = "killed"
	}
	b.Execs++
	stdout, h1 := redact.String(string(out.Stdout))
	stderr, h2 := redact.String(string(out.Stderr))
	res := ExecResult{ExitCode: out.ExitCode, Stdout: stdout, Stderr: stderr, DurationMs: int(time.Since(start).Milliseconds()),
		TimedOut: out.TimedOut, Truncated: out.Trunc, Redacted: h1 || h2, Cast: buildCast(req.Command, out.Events, 120)}
	if res.Redacted {
		slog.Warn("sandbox output matched secret patterns and was masked", "sandbox", b.ID, "task", b.TaskID)
	}
	httpx.JSON(w, http.StatusOK, res)
	return nil
}

func (s *Server) archive(w http.ResponseWriter, r *http.Request) error {
	b, err := s.get(r.PathValue("id"))
	if err != nil {
		return err
	}
	sub := r.URL.Query().Get("dir")
	if !regexp.MustCompile(`^[A-Za-z0-9._-]{0,64}$`).MatchString(sub) || sub == "." || sub == ".." {
		return httpx.Errf(http.StatusBadRequest, "bad_path", "dir 无效")
	}
	path := "/workspace"
	if sub != "" {
		if _, err := s.docker.exec(r.Context(), b.Container, []string{"mkdir", "-p", "/workspace/" + sub}, 10*time.Second, 1024); err != nil {
			return err
		}
		path += "/" + sub
	}
	if err := s.docker.putArchive(r.Context(), b.Container, path, http.MaxBytesReader(w, r.Body, 512<<20)); err != nil {
		return err
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"ok": true, "path": path})
	return nil
}

func (s *Server) setPaused(pause bool) http.HandlerFunc {
	return httpx.Handler(func(w http.ResponseWriter, r *http.Request) error {
		b, err := s.get(r.PathValue("id"))
		if err != nil {
			return err
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		switch {
		case pause && b.Status == "running":
			err, b.Status = s.docker.pause(r.Context(), b.Container), "frozen"
		case !pause && b.Status == "frozen":
			err, b.Status = s.docker.unpause(r.Context(), b.Container), "running"
		}
		if err != nil {
			return err
		}
		httpx.JSON(w, http.StatusOK, map[string]any{"id": b.ID, "status": b.Status})
		return nil
	})
}

func (s *Server) destroy(ctx context.Context, b *sandbox) []string {
	var files []string
	if b.Status == "frozen" {
		_ = s.docker.unpause(ctx, b.Container)
	}
	if b.Status != "killed" {
		if out, err := s.docker.exec(ctx, b.Container, []string{"/bin/sh", "-c",
			"cd /workspace && find . -path ./repo/.git -prune -o -type f -newer /proc/1/cmdline -print 2>/dev/null | head -500"}, 20*time.Second, 64<<10); err == nil {
			for _, f := range strings.Split(strings.TrimSpace(string(out.Stdout)), "\n") {
				if f != "" {
					files = append(files, f)
				}
			}
		}
	}
	if err := s.docker.remove(ctx, b.Container); err != nil {
		slog.Error("remove sandbox container", "id", b.ID, "err", err)
	}
	if err := s.docker.removeVolume(ctx, b.Volume); err != nil {
		slog.Error("remove sandbox volume", "id", b.ID, "err", err)
	}
	s.mu.Lock()
	delete(s.boxes, b.ID)
	s.mu.Unlock()
	return files
}

func (s *Server) delete(w http.ResponseWriter, r *http.Request) error {
	b, err := s.get(r.PathValue("id"))
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	files := s.destroy(r.Context(), b)
	httpx.JSON(w, http.StatusOK, map[string]any{"id": b.ID, "files": files, "seconds": time.Since(b.CreatedAt).Seconds()})
	return nil
}

func (s *Server) list(w http.ResponseWriter, r *http.Request) error {
	s.mu.Lock()
	boxes := make([]*sandbox, 0, len(s.boxes))
	for _, b := range s.boxes {
		boxes = append(boxes, b)
	}
	pool := map[string]int{}
	for img := range s.images {
		pool[img] = len(s.pool[img])
	}
	s.mu.Unlock()
	out := make([]map[string]any, 0, len(boxes))
	for _, b := range boxes {
		item := map[string]any{"id": b.ID, "taskId": b.TaskID, "botId": b.BotID, "image": b.Image, "status": b.Status,
			"createdAt": b.CreatedAt, "execs": b.Execs, "limits": b.Limits, "level": "S1"}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		if st, err := s.docker.stats(ctx, b.Container); err == nil {
			item["memoryBytes"] = st.MemoryStats.Usage
			item["pids"] = st.PidsStats.Current
		}
		cancel()
		out = append(out, item)
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"sandboxes": out, "pool": pool, "poolTarget": s.poolSize})
	return nil
}

// Cleanup removes containers left over from a previous run (no in-memory owner).
func (s *Server) Cleanup(ctx context.Context) {
	var list []struct {
		Id     string
		Labels map[string]string
		Mounts []struct{ Name string }
	}
	filters := `{"label":["` + labelKey + `=1"]}`
	if err := s.docker.json(ctx, "GET", "/containers/json?all=true&filters="+urlQuery(filters), nil, &list); err != nil {
		slog.Warn("sandbox cleanup failed", "err", err)
		return
	}
	for _, c := range list {
		_ = s.docker.remove(ctx, c.Id)
		for _, m := range c.Mounts {
			_ = s.docker.removeVolume(ctx, m.Name)
		}
	}
	if len(list) > 0 {
		slog.Info("removed orphaned sandboxes", "count", len(list))
	}
}

// Handler returns the HTTP API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("POST /v1/sandboxes", httpx.Handler(s.create))
	mux.Handle("GET /v1/sandboxes", httpx.Handler(s.list))
	mux.Handle("POST /v1/sandboxes/{id}/exec", httpx.Handler(s.exec))
	mux.Handle("PUT /v1/sandboxes/{id}/archive", httpx.Handler(s.archive))
	mux.Handle("POST /v1/sandboxes/{id}/pause", s.setPaused(true))
	mux.Handle("POST /v1/sandboxes/{id}/resume", s.setPaused(false))
	mux.Handle("DELETE /v1/sandboxes/{id}", httpx.Handler(s.delete))
	return httpx.Trace(mux)
}

// Run starts background maintenance.
func (s *Server) Run(ctx context.Context) {
	s.Cleanup(ctx)
	s.Refill(ctx)
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Reap(ctx)
			s.Refill(ctx)
		}
	}
}

func urlQuery(s string) string {
	return strings.NewReplacer(`"`, "%22", "{", "%7B", "}", "%7D", "[", "%5B", "]", "%5D", ":", "%3A", "=", "%3D", ",", "%2C").Replace(s)
}

var _ = fmt.Sprintf
