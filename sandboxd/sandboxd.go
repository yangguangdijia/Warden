// Package sandboxd runs S1 hardened containers for Bot tasks.
package sandboxd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/internal/audit"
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

type sandboxState struct {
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
	reconcileMu        sync.Mutex
	db                 *pgxpool.Pool
	docker             *docker
	client             dockerClient
	store              ownershipStore
	engineID, daemonID string
	hostLock           HostLocker
	lockPath           string
	startupMu          sync.Mutex
	started            bool
	resourceMu         sync.Mutex
	resources          map[string]*sync.Mutex
	images             map[string]bool
	poolSize           int
	mu                 sync.Mutex
	boxes              map[string]*sandboxState
	pool               map[string][]pooled
}

// Config for the daemon.
type Config struct {
	DB           *pgxpool.Pool
	DockerSocket string
	Images       []string // allow-listed sandbox images
	PoolSize     int      // warm containers per image
	LockPath     string
}

// New creates the daemon.
func New(cfg Config) *Server {
	s := &Server{db: cfg.DB, docker: newDocker(cfg.DockerSocket), images: map[string]bool{}, poolSize: cfg.PoolSize,
		boxes: map[string]*sandboxState{}, pool: map[string][]pooled{}}
	s.client = s.docker
	if cfg.DB != nil {
		s.store = &pgOwnershipStore{pool: cfg.DB}
	}
	s.lockPath = cfg.LockPath
	s.resources = map[string]*sync.Mutex{}
	for _, img := range cfg.Images {
		s.images[img] = true
	}
	return s
}

// Start must complete before the HTTP server accepts requests.
func (s *Server) Start(ctx context.Context) error {
	s.startupMu.Lock()
	defer s.startupMu.Unlock()
	if s.started {
		return fmt.Errorf("sandbox daemon already started")
	}
	if s.db == nil || s.store == nil || s.client == nil || strings.TrimSpace(s.lockPath) == "" {
		return fmt.Errorf("sandbox daemon requires database, Docker, and host lock path")
	}
	lock := NewHostLock(s.lockPath)
	if err := lock.Acquire(); err != nil {
		return err
	}
	if err := s.db.Ping(ctx); err != nil {
		_ = lock.Release()
		return fmt.Errorf("sandbox database unavailable: %w", err)
	}
	engine, err := s.client.engineInfo(ctx)
	if err != nil {
		_ = lock.Release()
		return err
	}
	s.hostLock, s.engineID, s.daemonID = lock, engine, ids.UUID()
	if _, err := s.reconcile(ctx); err != nil {
		s.hostLock = nil
		_ = lock.Release()
		return fmt.Errorf("startup reconciliation: %w", err)
	}
	s.started = true
	return nil
}

// Close releases the host lock only after requests and maintenance have stopped.
func (s *Server) Close() error {
	s.startupMu.Lock()
	defer s.startupMu.Unlock()
	if !s.started {
		return nil
	}
	s.started = false
	return s.hostLock.Release()
}

func (s *Server) ready() error {
	s.startupMu.Lock()
	defer s.startupMu.Unlock()
	if !s.started || s.store == nil || s.client == nil {
		return fmt.Errorf("sandbox daemon not started")
	}
	return nil
}

func (s *Server) resourceLock(id string) *sync.Mutex {
	s.resourceMu.Lock()
	defer s.resourceMu.Unlock()
	if s.resources == nil {
		s.resources = map[string]*sync.Mutex{}
	}
	if s.resources[id] == nil {
		s.resources[id] = &sync.Mutex{}
	}
	return s.resources[id]
}

const labelKey = "io.warden.sandbox"

func (s *Server) newContainer(ctx context.Context, image string, l Limits, sandboxID, taskID, botID string) (*ownershipRecord, error) {
	uid := "ctr-" + ids.UUID()
	name := "warden-sbx-" + strings.ReplaceAll(ids.UUID(), "-", "")
	rec := &ownershipRecord{ContainerUID: uid, EngineID: s.engineID, OwnerDaemonID: s.daemonID, VolumeName: name, Image: image, SandboxID: sandboxID, TaskID: taskID, BotID: botID, Limits: l, State: "creating", CreatedAt: time.Now().UTC()}
	if err := s.store.InsertCreating(ctx, *rec); err != nil {
		return nil, err
	}
	labels := map[string]string{labelKey: "1", "io.warden.schema": "v2", "io.warden.engine_id": s.engineID, "io.warden.daemon_id": s.daemonID, "io.warden.container_uid": uid, "io.warden.volume": name}
	// Every failure after the write-ahead row exists is cleaned up
	// deterministically: resources carrying this nonce are removed and the row
	// is finalized, or left for reconciliation when cleanup cannot finish.
	var id string
	fail := func(stage string, err error) (*ownershipRecord, error) {
		if cleanErr := s.failCreate(ctx, *rec, id, stage, err); cleanErr != nil {
			return nil, errors.Join(fmt.Errorf("sandbox %s: %w", stage, err), fmt.Errorf("cleanup: %w", cleanErr))
		}
		return nil, fmt.Errorf("sandbox %s: %w", stage, err)
	}
	if err := s.client.createVolume(ctx, name, labels); err != nil {
		return fail("create volume", err)
	}
	// Docker returns an existing volume for a duplicate name, so the labels
	// are verified before the volume is mounted.
	if err := verifyVolume(ctx, s.client, *rec, s.engineID); err != nil {
		if isVolumeIdentityError(err) {
			s.reportVolumeMismatch(ctx, *rec, err)
		}
		return fail("verify volume", err)
	}
	var err error
	id, err = s.client.create(ctx, name, containerSpec(image, name, l, labels))
	if err != nil {
		return fail("create container", err)
	}
	if err = s.client.start(ctx, id); err != nil {
		return fail("start container", err)
	}
	state := "pooled"
	if sandboxID != "" {
		state = "claimed"
	}
	if err = s.store.CompleteCreating(ctx, s.engineID, uid, id, state); err != nil {
		return fail("record ownership", err)
	}
	rec.DockerContainerID, rec.State = id, state
	return rec, nil
}

// Refill keeps the current daemon's warm pool at the configured size.
func (s *Server) Refill(ctx context.Context) {
	if err := s.ready(); err != nil {
		return
	}
	s.reconcileMu.Lock()
	defer s.reconcileMu.Unlock()
	if s.poolSize <= 0 {
		return
	}
	snap, err := s.store.Snapshot(ctx)
	if err != nil {
		slog.Warn("warm pool snapshot failed", "err", err)
		return
	}
	for image := range s.images {
		count := 0
		for _, rec := range snap.Containers {
			if rec.EngineID == s.engineID && rec.OwnerDaemonID == s.daemonID && rec.Image == image && rec.State == "pooled" {
				count++
			}
		}
		for ; count < s.poolSize; count++ {
			if _, err := s.newContainer(ctx, image, DefaultLimits, "", "", ""); err != nil {
				slog.Warn("warm pool refill failed", "image", image, "err", err)
				break
			}
		}
	}
}

// Reap destroys sandboxes that exceeded their maximum lifetime.
func (s *Server) Reap(ctx context.Context) {
	s.mu.Lock()
	var expired []string
	for _, b := range s.boxes {
		if time.Since(b.CreatedAt) > time.Duration(b.Limits.MaxSeconds)*time.Second {
			expired = append(expired, b.ID)
		}
	}
	s.mu.Unlock()
	for _, id := range expired {
		if _, _, err := s.finish(ctx, id, false); err != nil {
			slog.Warn("sandbox reap failed", "id", id, "err", err)
		}
	}
}

func (s *Server) get(id string) (*sandboxState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.boxes[id]
	if b == nil {
		return nil, httpx.Errf(http.StatusNotFound, "sandbox_not_found", "沙箱 %s 不存在", id)
	}
	return b, nil
}

type createReq struct {
	SandboxID string `json:"sandboxId"`
	TaskID    string `json:"taskId"`
	BotID     string `json:"botId"`
	Image     string `json:"image"`
	Limits    Limits `json:"limits"`
}

func (s *Server) create(w http.ResponseWriter, r *http.Request) error {
	var req createReq
	if err := httpx.Decode(r, 1<<16, &req); err != nil {
		return err
	}
	if !s.images[req.Image] {
		return httpx.Errf(http.StatusBadRequest, "image_not_allowed", "镜像 %s 不在沙箱白名单中", req.Image)
	}
	if err := s.ready(); err != nil {
		return err
	}
	id := req.SandboxID
	if id == "" {
		id = "sbx-" + ids.UUID()[:13]
	}
	s.reconcileMu.Lock()
	defer s.reconcileMu.Unlock()
	lock := s.resourceLock(id)
	lock.Lock()
	defer lock.Unlock()
	l := req.Limits.withDefaults()
	rec, err := s.store.GetBySandbox(r.Context(), id)
	if err != nil {
		return err
	}
	warm, rebuilt := false, false
	if rec != nil {
		if rec.EngineID == s.engineID && rec.State == "quarantined" {
			return quarantinedHTTP(id, nil)
		}
		if rec.State != "claimed" || rec.EngineID != s.engineID || rec.Image != req.Image || rec.TaskID != req.TaskID || rec.BotID != req.BotID || rec.Limits != l {
			return fmt.Errorf("sandbox %s cannot be claimed in state %s", id, rec.State)
		}
		if err := s.verifyClaimIdentity(r.Context(), *rec); err != nil {
			if !isVolumeIdentityError(err) {
				return err
			}
			// The task's workspace lives in this volume, so a replacement
			// would silently lose it: quarantine and let the caller decide.
			if qerr := s.quarantine(r.Context(), *rec, err, false, quarantineStageReclaim); qerr != nil {
				return errors.Join(volumeMismatchHTTP(err), qerr)
			}
			return quarantinedHTTP(id, err)
		}
	} else {
		if l == DefaultLimits {
			rec, err = s.store.ClaimPooled(r.Context(), s.engineID, s.daemonID, req.Image, id, req.TaskID, req.BotID, l)
			if err != nil {
				return err
			}
			warm = rec != nil
		}
		if rec != nil {
			if err := s.verifyClaimIdentity(r.Context(), *rec); err != nil {
				if !isVolumeIdentityError(err) {
					return err
				}
				// A warm instance holds no task state: quarantine it and
				// transparently build one fresh sandbox (new nonce, new
				// volume). newContainer verifies its own volume and cleans
				// up on failure, so there is at most one rebuild per request.
				if qerr := s.quarantine(r.Context(), *rec, err, true, quarantineStageWarm); qerr != nil {
					return errors.Join(volumeMismatchHTTP(err), qerr)
				}
				rec, warm, rebuilt = nil, false, true
			}
		}
		if rec == nil {
			rec, err = s.newContainer(r.Context(), req.Image, l, id, req.TaskID, req.BotID)
			if err != nil {
				return err
			}
		}
	}
	createdAt := rec.CreatedAt
	if rec.ClaimedAt != nil {
		createdAt = *rec.ClaimedAt
	}
	b := &sandboxState{ID: id, Container: rec.DockerContainerID, Volume: rec.VolumeName, TaskID: rec.TaskID, BotID: rec.BotID, Image: rec.Image, Limits: rec.Limits, Status: "running", CreatedAt: createdAt}
	s.mu.Lock()
	if s.boxes[id] == nil {
		s.boxes[id] = b
	}
	s.mu.Unlock()
	httpx.JSON(w, http.StatusCreated, map[string]any{"id": id, "warm": warm, "rebuilt": rebuilt, "limits": l, "level": "S1"})
	return nil
}

func (s *Server) active(ctx context.Context, id string) (*sandboxState, func(), error) {
	if err := s.ready(); err != nil {
		return nil, nil, err
	}
	lock := s.resourceLock(id)
	lock.Lock()
	rec, err := s.store.GetBySandbox(ctx, id)
	if err != nil {
		lock.Unlock()
		return nil, nil, err
	}
	if rec == nil || rec.State != "claimed" || rec.EngineID != s.engineID {
		lock.Unlock()
		return nil, nil, fmt.Errorf("sandbox %s is not claimed", id)
	}
	b, err := s.get(id)
	if err != nil {
		lock.Unlock()
		return nil, nil, err
	}
	return b, lock.Unlock, nil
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
	b, unlock, err := s.active(r.Context(), r.PathValue("id"))
	if err != nil {
		return err
	}
	defer unlock()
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
		if err := s.client.unpause(r.Context(), b.Container); err != nil {
			return err
		}
		b.Status = "running"
	}
	start := time.Now()
	out, err := s.client.exec(r.Context(), b.Container, []string{"/bin/sh", "-c", req.Command}, timeout, maxOutput)
	if err != nil {
		return err
	}
	if out.TimedOut {
		// Docker cannot kill a single exec; the sandbox is killed to stop runaway processes.
		_ = s.client.kill(context.Background(), b.Container)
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
	b, unlock, err := s.active(r.Context(), r.PathValue("id"))
	if err != nil {
		return err
	}
	defer unlock()
	sub := r.URL.Query().Get("dir")
	if !regexp.MustCompile(`^[A-Za-z0-9._-]{0,64}$`).MatchString(sub) || sub == "." || sub == ".." {
		return httpx.Errf(http.StatusBadRequest, "bad_path", "dir 无效")
	}
	path := "/workspace"
	if sub != "" {
		if _, err := s.client.exec(r.Context(), b.Container, []string{"mkdir", "-p", "/workspace/" + sub}, 10*time.Second, 1024); err != nil {
			return err
		}
		path += "/" + sub
	}
	if err := s.client.putArchive(r.Context(), b.Container, path, http.MaxBytesReader(w, r.Body, 512<<20)); err != nil {
		return err
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"ok": true, "path": path})
	return nil
}

func (s *Server) setPaused(pause bool) http.HandlerFunc {
	return httpx.Handler(func(w http.ResponseWriter, r *http.Request) error {
		b, unlock, err := s.active(r.Context(), r.PathValue("id"))
		if err != nil {
			return err
		}
		defer unlock()
		b.mu.Lock()
		defer b.mu.Unlock()
		switch {
		case pause && b.Status == "running":
			err = s.client.pause(r.Context(), b.Container)
			if err == nil {
				b.Status = "frozen"
			}
		case !pause && b.Status == "frozen":
			err = s.client.unpause(r.Context(), b.Container)
			if err == nil {
				b.Status = "running"
			}
		}
		if err != nil {
			return err
		}
		httpx.JSON(w, http.StatusOK, map[string]any{"id": b.ID, "status": b.Status})
		return nil
	})
}

func (s *Server) finish(ctx context.Context, id string, collect bool) ([]string, time.Time, error) {
	if err := s.ready(); err != nil {
		return nil, time.Time{}, err
	}
	s.reconcileMu.Lock()
	defer s.reconcileMu.Unlock()
	lock := s.resourceLock(id)
	lock.Lock()
	defer lock.Unlock()
	rec, err := s.store.GetBySandbox(ctx, id)
	if err != nil {
		return nil, time.Time{}, err
	}
	if rec == nil {
		return nil, time.Time{}, httpx.Errf(http.StatusNotFound, "sandbox_not_found", "沙箱 %s 不存在", id)
	}
	if rec.EngineID != s.engineID {
		return nil, rec.CreatedAt, fmt.Errorf("sandbox belongs to another Docker engine")
	}
	if rec.State == "destroyed" {
		return nil, rec.CreatedAt, nil
	}
	if rec.State == "quarantined" {
		// Quarantined resources are kept for review; only an administrator
		// purge removes them. The task side is done with the sandbox.
		s.mu.Lock()
		delete(s.boxes, id)
		s.mu.Unlock()
		return nil, rec.CreatedAt, nil
	}
	if rec.OwnerDaemonID != s.daemonID && (rec.State == "creating" || rec.State == "destroying") {
		return nil, rec.CreatedAt, fmt.Errorf("sandbox %s has an ambiguous predecessor operation and is quarantined", id)
	}
	if rec.State == "creating" || (rec.State == "destroying" && !rec.DeleteRetryable) {
		return nil, rec.CreatedAt, fmt.Errorf("sandbox %s has an ambiguous %s operation and is quarantined", id, rec.State)
	}
	if rec.State == "claimed" && rec.OwnerDaemonID != s.daemonID {
		ok, err := s.store.Adopt(ctx, s.engineID, rec.ContainerUID, rec.OwnerDaemonID, s.daemonID)
		if err != nil {
			return nil, rec.CreatedAt, err
		}
		if !ok {
			return nil, rec.CreatedAt, fmt.Errorf("sandbox adoption failed")
		}
	}
	ok, err := s.store.MarkDestroying(ctx, s.engineID, rec.ContainerUID)
	if err != nil {
		return nil, rec.CreatedAt, err
	}
	if !ok {
		return nil, rec.CreatedAt, fmt.Errorf("sandbox destruction transition failed")
	}
	if err := s.prepareDelete(ctx, rec, "sandbox.finish.destroyed"); err != nil {
		return nil, rec.CreatedAt, err
	}
	var files []string
	s.mu.Lock()
	box := s.boxes[id]
	s.mu.Unlock()
	if collect && rec.State != "destroying" && box != nil && box.Status == "frozen" {
		if err := s.deleteDockerCall(ctx, rec, func() error { return s.client.unpause(ctx, rec.DockerContainerID) }); err != nil {
			return nil, rec.CreatedAt, err
		}
	}
	if collect && rec.State != "destroying" && (box == nil || box.Status != "killed") && rec.DockerContainerID != "" {
		var out *execOutput
		if err := s.setDeleteRetryable(ctx, rec, false); err != nil {
			return nil, rec.CreatedAt, err
		}
		err := func() error {
			var err error
			out, err = s.client.exec(ctx, rec.DockerContainerID, []string{"/bin/sh", "-c", "cd /workspace && find . -path ./repo/.git -prune -o -type f -newer /proc/1/cmdline -print 2>/dev/null | head -500"}, 20*time.Second, 64<<10)
			return err
		}()
		if err != nil {
			return nil, rec.CreatedAt, fmt.Errorf("collect sandbox files: %w", err)
		}
		for _, f := range strings.Split(strings.TrimSpace(string(out.Stdout)), "\n") {
			if f != "" {
				files = append(files, f)
			}
		}
	}
	if rec.DockerContainerID == "" || rec.VolumeName == "" {
		return nil, rec.CreatedAt, fmt.Errorf("sandbox resource identity missing")
	}
	if err := s.deleteDockerCall(ctx, rec, func() error { return s.client.remove(ctx, rec.DockerContainerID) }); err != nil {
		return nil, rec.CreatedAt, fmt.Errorf("remove sandbox container: %w", err)
	}
	if err := s.deleteDockerCall(ctx, rec, func() error { return s.client.removeVolume(ctx, rec.VolumeName) }); err != nil {
		return nil, rec.CreatedAt, fmt.Errorf("remove sandbox volume: %w", err)
	}
	if err := s.setDeleteRetryable(ctx, rec, true); err != nil {
		return nil, rec.CreatedAt, err
	}
	if err := s.finalizeDelete(ctx, rec); err != nil {
		return nil, rec.CreatedAt, err
	}
	s.mu.Lock()
	delete(s.boxes, id)
	s.mu.Unlock()
	return files, rec.CreatedAt, nil
}

type deleteRetryStore interface {
	SetDeleteRetryable(context.Context, string, string, string, bool) error
	PrepareDelete(context.Context, string, string, string, audit.Entry) error
	MarkDestroyedAndAudit(context.Context, string, string, string) error
	TransferPooledForDeletion(context.Context, string, string, string, string) (bool, error)
}

func deletionAudit(rec *ownershipRecord, action string) audit.Entry {
	if rec.DeleteAudit != nil {
		return *rec.DeleteAudit
	}
	target := "container:" + rec.ContainerUID
	if rec.SandboxID != "" {
		target = "sandbox:" + rec.SandboxID
	}
	return audit.Entry{Actor: "system:sandboxd", Action: action, Target: target, Detail: map[string]any{"container_uid": rec.ContainerUID, "container_id": rec.DockerContainerID, "volume": rec.VolumeName, "engine_id": rec.EngineID, "owner_daemon_id": rec.OwnerDaemonID}}
}

func (s *Server) prepareDelete(ctx context.Context, rec *ownershipRecord, action string) error {
	store, ok := s.store.(deleteRetryStore)
	if !ok {
		return fmt.Errorf("ownership store does not support safe deletion")
	}
	return store.PrepareDelete(ctx, s.engineID, rec.ContainerUID, s.daemonID, deletionAudit(rec, action))
}

func (s *Server) finalizeDelete(ctx context.Context, rec *ownershipRecord) error {
	store, ok := s.store.(deleteRetryStore)
	if !ok {
		return fmt.Errorf("ownership store does not support safe deletion")
	}
	return store.MarkDestroyedAndAudit(ctx, s.engineID, rec.ContainerUID, s.daemonID)
}

func (s *Server) setDeleteRetryable(ctx context.Context, rec *ownershipRecord, retryable bool) error {
	store, ok := s.store.(deleteRetryStore)
	if !ok {
		return fmt.Errorf("ownership store does not support safe delete retry")
	}
	return store.SetDeleteRetryable(ctx, s.engineID, rec.ContainerUID, s.daemonID, retryable)
}

func (s *Server) deleteDockerCall(ctx context.Context, rec *ownershipRecord, call func() error) error {
	if err := s.setDeleteRetryable(ctx, rec, false); err != nil {
		return err
	}
	err := call()
	if err != nil && IsDeterministicDockerError(err) {
		if markErr := s.setDeleteRetryable(ctx, rec, true); markErr != nil {
			return fmt.Errorf("Docker call failed: %w; retry marker: %v", err, markErr)
		}
	}
	return err
}

func (s *Server) delete(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	files, created, err := s.finish(r.Context(), id, true)
	if err != nil {
		return err
	}
	seconds := 0.0
	if !created.IsZero() {
		seconds = time.Since(created).Seconds()
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"id": id, "files": files, "seconds": seconds})
	return nil
}

func (s *Server) list(w http.ResponseWriter, r *http.Request) error {
	s.mu.Lock()
	boxes := make([]*sandboxState, 0, len(s.boxes))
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
		if st, err := s.client.stats(ctx, b.Container); err == nil {
			item["memoryBytes"] = st.MemoryStats.Usage
			item["pids"] = st.PidsStats.Current
		}
		cancel()
		out = append(out, item)
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"sandboxes": out, "pool": pool, "poolTarget": s.poolSize})
	return nil
}

// Handler returns the HTTP API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("POST /v1/reconcile", httpx.Handler(func(w http.ResponseWriter, r *http.Request) error {
		report, err := s.ReconcileWithReport(r.Context())
		if err != nil {
			httpx.JSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "report": report})
			return nil
		}
		httpx.JSON(w, http.StatusOK, map[string]any{"ok": true, "report": report})
		return nil
	}))
	mux.Handle("POST /v1/sandboxes", httpx.Handler(s.create))
	mux.Handle("GET /v1/sandboxes", httpx.Handler(s.list))
	mux.Handle("POST /v1/sandboxes/{id}/exec", httpx.Handler(s.exec))
	mux.Handle("PUT /v1/sandboxes/{id}/archive", httpx.Handler(s.archive))
	mux.Handle("POST /v1/sandboxes/{id}/pause", s.setPaused(true))
	mux.Handle("POST /v1/sandboxes/{id}/resume", s.setPaused(false))
	mux.Handle("DELETE /v1/sandboxes/{id}", httpx.Handler(s.delete))
	mux.Handle("POST /v1/sandboxes/{id}/purge", httpx.Handler(s.purge))
	return httpx.Trace(mux)
}

// Run starts background maintenance.
func (s *Server) Run(ctx context.Context) {
	s.Refill(ctx)
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Cleanup(ctx)
			s.Reap(ctx)
			s.Refill(ctx)
		}
	}
}

func urlQuery(s string) string {
	return strings.NewReplacer(`"`, "%22", "{", "%7B", "}", "%7D", "[", "%5B", "]", "%5D", ":", "%3A", "=", "%3D", ",", "%2C").Replace(s)
}

var _ = fmt.Sprintf
