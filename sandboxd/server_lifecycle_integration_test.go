package sandboxd

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yangguangdijia/warden/internal/audit"
)

type integrationStore struct {
	ownershipStore
	mu              sync.Mutex
	record          ownershipRecord
	claims, inserts int
	states          []string
}

func (s *integrationStore) GetBySandbox(_ context.Context, id string) (*ownershipRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.record.SandboxID != id {
		return nil, nil
	}
	r := s.record
	return &r, nil
}
func (s *integrationStore) ClaimPooled(_ context.Context, engine, daemon, image, id, task, bot string, limits Limits) (*ownershipRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.claims++
	if s.record.State != "pooled" || s.record.EngineID != engine || s.record.OwnerDaemonID != daemon || s.record.Image != image {
		return nil, nil
	}
	s.record.State = "claimed"
	s.record.SandboxID = id
	s.record.TaskID = task
	s.record.BotID = bot
	s.record.Limits = limits
	r := s.record
	return &r, nil
}
func (s *integrationStore) InsertCreating(context.Context, ownershipRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inserts++
	return fmt.Errorf("unexpected create")
}
func (s *integrationStore) MarkDestroying(context.Context, string, string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.record.State = "destroying"
	s.states = append(s.states, "destroying")
	return true, nil
}
func (s *integrationStore) MarkDestroyed(context.Context, string, string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.record.State = "destroyed"
	s.states = append(s.states, "destroyed")
	return nil
}
func (s *integrationStore) PrepareDelete(_ context.Context, _, _, _ string, entry audit.Entry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.record.DeleteAudit = &entry
	return nil
}
func (s *integrationStore) SetDeleteRetryable(_ context.Context, _, _, _ string, value bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.record.DeleteRetryable = value
	return nil
}
func (s *integrationStore) MarkDestroyedAndAudit(ctx context.Context, engine, uid, daemon string) error {
	return s.MarkDestroyed(ctx, engine, uid)
}
func (s *integrationStore) TransferPooledForDeletion(context.Context, string, string, string, string) (bool, error) {
	return false, fmt.Errorf("unexpected transfer")
}
func (s *integrationStore) Snapshot(context.Context) (*ownershipSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.record
	return &ownershipSnapshot{Containers: map[string]ownershipRecord{r.ContainerUID: r}, Sandboxes: map[string]bool{r.SandboxID: true}, FinishedTasks: map[string]bool{}}, nil
}

type barrierDocker struct {
	dockerClient
	mu                     sync.Mutex
	entered, release       chan struct{}
	containers, volumes    bool
	removes, volumeRemoves int
}

func (d *barrierDocker) engineInfo(context.Context) (string, error) { return "engine", nil }
func (d *barrierDocker) exec(ctx context.Context, _ string, _ []string, _ time.Duration, _ int) (*execOutput, error) {
	close(d.entered)
	select {
	case <-d.release:
		return &execOutput{Stdout: []byte("./result.txt\n")}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func (d *barrierDocker) remove(context.Context, string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.removes++
	d.containers = false
	return nil
}
func (d *barrierDocker) removeVolume(context.Context, string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.volumeRemoves++
	d.volumes = false
	return nil
}
func (d *barrierDocker) inspectContainer(ctx context.Context, id string) (dockerContainer, error) {
	list, _ := d.listContainers(ctx)
	for _, c := range list {
		if c.ID == id {
			return c, nil
		}
	}
	return dockerContainer{}, &dockerHTTPError{status: 404}
}
func (d *barrierDocker) listContainers(context.Context) ([]dockerContainer, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.containers {
		return nil, nil
	}
	return []dockerContainer{{ID: "docker", Labels: reconcileLabels("uid"), Mounts: workspaceMounts("vol-uid")}}, nil
}
func (d *barrierDocker) listVolumes(context.Context) ([]dockerVolume, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.volumes {
		return nil, nil
	}
	return []dockerVolume{{Name: "vol-uid", Labels: reconcileLabels("uid")}}, nil
}

func (d *barrierDocker) inspectVolume(_ context.Context, name string) (dockerVolume, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.volumes || name != "vol-uid" {
		return dockerVolume{}, &dockerHTTPError{status: 404}
	}
	return dockerVolume{Name: "vol-uid", Labels: reconcileLabels("uid")}, nil
}

func TestServerFinishExtractionReconcileBarrier(t *testing.T) {
	st := &integrationStore{record: ownershipRecord{ContainerUID: "uid", EngineID: "engine", OwnerDaemonID: "now", DockerContainerID: "docker", VolumeName: "vol-uid", State: "claimed", SandboxID: "sandbox", TaskID: "task"}}
	d := &barrierDocker{entered: make(chan struct{}), release: make(chan struct{}), containers: true, volumes: true}
	s := &Server{started: true, store: st, client: d, engineID: "engine", daemonID: "now", hostLock: NewHostLock("unused"), boxes: map[string]*sandboxState{"sandbox": {ID: "sandbox", Container: "docker", Status: "running"}}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	finish := make(chan error, 1)
	go func() {
		files, _, err := s.finish(ctx, "sandbox", true)
		if err == nil && (len(files) != 1 || files[0] != "./result.txt") {
			err = fmt.Errorf("files: %v", files)
		}
		finish <- err
	}()
	select {
	case <-d.entered:
	case <-ctx.Done():
		t.Fatal("extraction not reached")
	}
	if s.reconcileMu.TryLock() {
		s.reconcileMu.Unlock()
		t.Fatal("finish did not hold reconciliation lock during extraction")
	}
	if s.resourceLock("sandbox").TryLock() {
		s.resourceLock("sandbox").Unlock()
		t.Fatal("finish did not hold sandbox lock during extraction")
	}
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() { close(started); _, err := s.ReconcileWithReport(ctx); done <- err }()
	<-started
	d.mu.Lock()
	removes := d.removes
	d.mu.Unlock()
	if removes != 0 {
		t.Fatal("deleted during extraction")
	}
	close(d.release)
	for _, ch := range []<-chan error{finish, done} {
		select {
		case err := <-ch:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("operation blocked")
		}
	}
	if _, _, err := s.finish(ctx, "sandbox", true); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.removes != 1 || d.volumeRemoves != 1 {
		t.Fatalf("removals=%d volumes=%d", d.removes, d.volumeRemoves)
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if strings.Join(st.states, ",") != "destroying,destroyed" {
		t.Fatalf("transitions=%v", st.states)
	}
}

func TestServerWarmClaimIdempotent(t *testing.T) {
	st := &integrationStore{record: ownershipRecord{ContainerUID: "uid", EngineID: "engine", OwnerDaemonID: "now", DockerContainerID: "docker", VolumeName: "vol-uid", Image: "image", State: "pooled"}}
	s := &Server{started: true, store: st, client: &barrierDocker{containers: true, volumes: true}, engineID: "engine", daemonID: "now", images: map[string]bool{"image": true}, boxes: map[string]*sandboxState{}}
	for i := 0; i < 2; i++ {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", strings.NewReader(`{"sandboxId":"sandbox","taskId":"task","botId":"bot","image":"image"}`))
		if err := s.create(w, req); err != nil {
			t.Fatal(err)
		}
		var result struct {
			ID   string `json:"id"`
			Warm bool   `json:"warm"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if result.ID != "sandbox" || result.Warm != (i == 0) {
			t.Fatalf("attempt %d: %+v", i, result)
		}
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.claims != 1 || st.inserts != 0 || st.record.SandboxID != "sandbox" || st.record.State != "claimed" || s.boxes["sandbox"].Container != "docker" {
		t.Fatalf("claims=%d inserts=%d record=%+v", st.claims, st.inserts, st.record)
	}
}

func TestServerStartupFailureGates(t *testing.T) {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, "postgres://user:pass@127.0.0.1:1/db?connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	for _, tc := range []struct {
		name   string
		server *Server
	}{
		{"missing database", New(Config{LockPath: filepath.Join(t.TempDir(), "lock")})},
		{"missing lock path", New(Config{DB: pool})},
		{"unreachable database", New(Config{DB: pool, LockPath: filepath.Join(t.TempDir(), "lock")})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			if err := tc.server.Start(ctx); err == nil {
				t.Fatal("startup unexpectedly succeeded")
			}
			if err := tc.server.ready(); err == nil {
				t.Fatal("failed startup became ready")
			}
			if tc.server.lockPath != "" {
				lock := NewHostLock(tc.server.lockPath)
				if err := lock.Acquire(); err != nil {
					t.Fatalf("startup leaked host lock: %v", err)
				}
				_ = lock.Release()
			}
		})
	}
	path := filepath.Join(t.TempDir(), "held")
	held := NewHostLock(path)
	if err := held.Acquire(); err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	s := New(Config{DB: pool, LockPath: path})
	if err := s.Start(ctx); err == nil {
		t.Fatal("startup accepted occupied lock")
	}
	if err := s.ready(); err == nil {
		t.Fatal("locked startup became ready")
	}
}
