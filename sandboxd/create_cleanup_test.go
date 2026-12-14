package sandboxd

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/db"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// memStore is an in-memory ownership store with failure injection.
type memStore struct {
	ownershipStore
	mu                             sync.Mutex
	rows                           map[string]ownershipRecord
	failComplete, failFailCreating error
	audits                         []audit.Entry
	sandboxes                      map[string]bool
}

func newMemStore() *memStore {
	return &memStore{rows: map[string]ownershipRecord{}, sandboxes: map[string]bool{}}
}
func (m *memStore) InsertCreating(_ context.Context, r ownershipRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rows[r.ContainerUID] = r
	return nil
}
func (m *memStore) CompleteCreating(_ context.Context, _, uid, id, state string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failComplete != nil {
		return m.failComplete
	}
	r := m.rows[uid]
	r.DockerContainerID, r.State = id, state
	m.rows[uid] = r
	return nil
}
func (m *memStore) GetBySandbox(_ context.Context, id string) (*ownershipRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.rows {
		if r.SandboxID == id {
			return &r, nil
		}
	}
	return nil, nil
}
func (m *memStore) ClaimPooled(_ context.Context, _, daemon, image, id, task, bot string, l Limits) (*ownershipRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for uid, r := range m.rows {
		if r.State == "pooled" && r.OwnerDaemonID == daemon && r.Image == image {
			r.State, r.SandboxID, r.TaskID, r.BotID, r.Limits = "claimed", id, task, bot, l
			m.rows[uid] = r
			return &r, nil
		}
	}
	return nil, nil
}
func (m *memStore) Adopt(_ context.Context, _, uid, _, daemon string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.rows[uid]
	r.OwnerDaemonID = daemon
	m.rows[uid] = r
	return true, nil
}
func (m *memStore) Snapshot(context.Context) (*ownershipSnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := &ownershipSnapshot{Containers: map[string]ownershipRecord{}, Sandboxes: map[string]bool{}, FinishedTasks: map[string]bool{}}
	for k, v := range m.rows {
		s.Containers[k] = v
	}
	for k, v := range m.sandboxes {
		s.Sandboxes[k] = v
	}
	return s, nil
}
func (m *memStore) FailCreating(_ context.Context, _, uid, daemon, container string, entry audit.Entry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failFailCreating != nil {
		return m.failFailCreating
	}
	r, ok := m.rows[uid]
	if !ok || r.OwnerDaemonID != daemon || (r.State != "creating" && r.State != "pooled" && r.State != "claimed") {
		return fmt.Errorf("not eligible")
	}
	r.State, r.SandboxID, r.DeleteRetryable = "destroying", "", false
	if container != "" {
		r.DockerContainerID = container
	}
	if r.DeleteAudit == nil {
		r.DeleteAudit = &entry
	}
	m.rows[uid] = r
	return nil
}
func (m *memStore) SetDeleteRetryable(_ context.Context, _, uid, daemon string, v bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.rows[uid]
	if r.State != "destroying" || r.OwnerDaemonID != daemon || r.DeleteAudit == nil {
		return fmt.Errorf("not eligible for retry marker")
	}
	r.DeleteRetryable = v
	m.rows[uid] = r
	return nil
}
func (m *memStore) PrepareDelete(context.Context, string, string, string, audit.Entry) error {
	return errors.New("unexpected PrepareDelete")
}
func (m *memStore) TransferPooledForDeletion(context.Context, string, string, string, string) (bool, error) {
	return false, errors.New("unexpected transfer")
}
func (m *memStore) MarkDestroyedAndAudit(_ context.Context, _, uid, daemon string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.rows[uid]
	if r.State != "destroying" || !r.DeleteRetryable || r.DeleteAudit == nil || r.OwnerDaemonID != daemon {
		return fmt.Errorf("not eligible for destroyed")
	}
	r.State = "destroyed"
	m.rows[uid] = r
	m.audits = append(m.audits, *r.DeleteAudit)
	return nil
}
func (m *memStore) RecordAudit(_ context.Context, e audit.Entry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audits = append(m.audits, e)
	return nil
}
func (m *memStore) only(t *testing.T) ownershipRecord {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.rows) != 1 {
		t.Fatalf("rows=%d", len(m.rows))
	}
	for _, r := range m.rows {
		return r
	}
	return ownershipRecord{}
}

var errTransport = errors.New("transport reset")

// memDocker is an in-memory Docker engine. Failures listed in fail are
// injected after the operation's side effect, modelling a request that
// completed in the engine but whose response was lost.
type memDocker struct {
	dockerClient
	mu           sync.Mutex
	containers   map[string]dockerContainer
	volumes      map[string]dockerVolume
	fail         map[string]error
	foreignLabel bool // createVolume keeps foreign labels, as for a pre-existing volume
	calls        []string
	next         int
}

func newMemDocker() *memDocker {
	return &memDocker{containers: map[string]dockerContainer{}, volumes: map[string]dockerVolume{}, fail: map[string]error{}}
}
func (d *memDocker) record(op string) error {
	d.calls = append(d.calls, op)
	return d.fail[op]
}
func (d *memDocker) engineInfo(context.Context) (string, error) { return "engine", nil }
func (d *memDocker) createVolume(_ context.Context, name string, l map[string]string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.volumes[name]; !ok {
		if d.foreignLabel {
			l = map[string]string{labelKey: "1", "io.warden.schema": "v2", "io.warden.engine_id": "engine", "io.warden.container_uid": "someone-else", "io.warden.volume": name}
		}
		d.volumes[name] = dockerVolume{Name: name, Labels: l}
	}
	return d.record("createVolume")
}
func (d *memDocker) inspectVolume(_ context.Context, name string) (dockerVolume, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.record("inspectVolume"); err != nil {
		return dockerVolume{}, err
	}
	v, ok := d.volumes[name]
	if !ok {
		return dockerVolume{}, &dockerHTTPError{status: http.StatusNotFound}
	}
	return v, nil
}
func (d *memDocker) create(_ context.Context, _ string, spec map[string]any) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.next++
	id := fmt.Sprintf("c%d", d.next)
	labels := spec["Labels"].(map[string]string)
	vol := spec["HostConfig"].(map[string]any)["Mounts"].([]map[string]any)[0]["Source"].(string)
	d.containers[id] = dockerContainer{ID: id, State: "created", Labels: labels, Mounts: workspaceMounts(vol)}
	if err := d.record("create"); err != nil {
		return "", err
	}
	return id, nil
}
func (d *memDocker) start(_ context.Context, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	c := d.containers[id]
	c.State = "running"
	d.containers[id] = c
	return d.record("start")
}
func (d *memDocker) remove(_ context.Context, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.record("remove"); err != nil {
		return err
	}
	delete(d.containers, id)
	return nil
}
func (d *memDocker) removeVolume(_ context.Context, name string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.record("removeVolume"); err != nil {
		return err
	}
	delete(d.volumes, name)
	return nil
}
func (d *memDocker) listContainers(context.Context) ([]dockerContainer, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.record("listContainers"); err != nil {
		return nil, err
	}
	out := []dockerContainer{}
	for _, c := range d.containers {
		out = append(out, c)
	}
	return out, nil
}
func (d *memDocker) listVolumes(context.Context) ([]dockerVolume, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := []dockerVolume{}
	for _, v := range d.volumes {
		out = append(out, v)
	}
	return out, nil
}
func (d *memDocker) called(op string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, c := range d.calls {
		if c == op {
			return true
		}
	}
	return false
}

func newCleanupServer(st *memStore, d *memDocker) *Server {
	return &Server{started: true, store: st, client: d, engineID: "engine", daemonID: "now", hostLock: NewHostLock("unused"), images: map[string]bool{"image": true}, boxes: map[string]*sandboxState{}}
}

func assertNoRuntime(t *testing.T, d *memDocker) {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.containers) != 0 || len(d.volumes) != 0 {
		t.Fatalf("orphans: containers=%v volumes=%v", d.containers, d.volumes)
	}
}

func TestCreateFailureCleansEveryStage(t *testing.T) {
	for _, stage := range []string{"createVolume", "create", "start", "complete"} {
		t.Run(stage, func(t *testing.T) {
			st, d := newMemStore(), newMemDocker()
			if stage == "complete" {
				st.failComplete = errors.New("db write lost")
			} else {
				d.fail[stage] = errTransport
			}
			s := newCleanupServer(st, d)
			_, err := s.newContainer(context.Background(), "image", DefaultLimits, "sbx-1", "", "")
			if err == nil {
				t.Fatal("expected failure")
			}
			assertNoRuntime(t, d)
			r := st.only(t)
			if r.State != "destroyed" || r.SandboxID != "" || r.DeleteAudit == nil || r.DeleteAudit.Action != createFailedAction || r.DeleteAudit.Detail["sandbox_id"] != "sbx-1" {
				t.Fatalf("record=%+v", r)
			}
			if len(st.audits) != 1 || st.audits[0].Action != createFailedAction {
				t.Fatalf("audits=%+v", st.audits)
			}
		})
	}
}

func TestCreateFailureCleanupFailureRetriedByReconcile(t *testing.T) {
	st, d := newMemStore(), newMemDocker()
	d.fail["start"] = errTransport
	d.fail["remove"] = errTransport
	s := newCleanupServer(st, d)
	if _, err := s.newContainer(context.Background(), "image", DefaultLimits, "sbx-1", "", ""); err == nil || !strings.Contains(err.Error(), "cleanup") {
		t.Fatalf("err=%v", err)
	}
	r := st.only(t)
	if r.State != "destroying" || r.DeleteRetryable || r.DeleteAudit == nil || r.DeleteAudit.Action != createFailedAction || len(d.containers) != 1 || len(d.volumes) != 1 {
		t.Fatalf("record=%+v containers=%d volumes=%d", r, len(d.containers), len(d.volumes))
	}
	// The sandbox ID is released so the gateway may retry the claim.
	if got, _ := st.GetBySandbox(context.Background(), "sbx-1"); got != nil {
		t.Fatalf("sandbox ID still bound: %+v", got)
	}
	delete(d.fail, "remove")
	report, err := s.ReconcileWithReport(context.Background())
	if err != nil || report.CleanedFailedCreates != 1 || report.QuarantinedUnknown != 0 {
		t.Fatalf("report=%+v err=%v", report, err)
	}
	assertNoRuntime(t, d)
	if r := st.only(t); r.State != "destroyed" {
		t.Fatalf("record=%+v", r)
	}
}

func TestCreateFailureWithDatabaseDownStillRemovesRuntime(t *testing.T) {
	st, d := newMemStore(), newMemDocker()
	st.failComplete = errors.New("db down")
	st.failFailCreating = errors.New("db down")
	s := newCleanupServer(st, d)
	if _, err := s.newContainer(context.Background(), "image", DefaultLimits, "sbx-1", "", ""); err == nil {
		t.Fatal("expected failure")
	}
	assertNoRuntime(t, d)
	if r := st.only(t); r.State != "creating" {
		t.Fatalf("record=%+v", r)
	}
	st.failComplete, st.failFailCreating = nil, nil
	report, err := s.ReconcileWithReport(context.Background())
	if err != nil || report.CleanedFailedCreates != 1 {
		t.Fatalf("report=%+v err=%v", report, err)
	}
	if r := st.only(t); r.State != "destroyed" || r.SandboxID != "" {
		t.Fatalf("record=%+v", r)
	}
}

func TestCreateFailureLateContainerDiscoveredByNonce(t *testing.T) {
	// Container creation reached the engine but the response was lost, so
	// the row has no container ID; cleanup finds it by its nonce label.
	st, d := newMemStore(), newMemDocker()
	d.fail["create"] = errTransport
	d.fail["listContainers"] = errTransport
	s := newCleanupServer(st, d)
	if _, err := s.newContainer(context.Background(), "image", DefaultLimits, "", "", ""); err == nil {
		t.Fatal("expected failure")
	}
	if r := st.only(t); r.State != "destroying" || r.DockerContainerID != "" || len(d.containers) != 1 {
		t.Fatalf("record=%+v containers=%d", r, len(d.containers))
	}
	// An unrelated container and volume must survive the retry.
	d.containers["foreign"] = dockerContainer{ID: "foreign", State: "running", Labels: reconcileLabels("other"), Mounts: workspaceMounts("vol-other")}
	d.volumes["vol-other"] = dockerVolume{Name: "vol-other", Labels: reconcileLabels("other")}
	delete(d.fail, "listContainers")
	report, err := s.ReconcileWithReport(context.Background())
	if err != nil || report.CleanedFailedCreates != 1 || report.QuarantinedUnknown != 1 {
		t.Fatalf("report=%+v err=%v", report, err)
	}
	if _, ok := d.containers["foreign"]; !ok || len(d.containers) != 1 || len(d.volumes) != 1 {
		t.Fatalf("containers=%v volumes=%v", d.containers, d.volumes)
	}
}

func TestCreateRefusesForeignVolume(t *testing.T) {
	st, d := newMemStore(), newMemDocker()
	d.foreignLabel = true
	s := newCleanupServer(st, d)
	_, err := s.newContainer(context.Background(), "image", DefaultLimits, "sbx-1", "", "")
	if err == nil || !isVolumeIdentityError(err) {
		t.Fatalf("err=%v", err)
	}
	if d.called("create") || len(d.volumes) != 1 || d.called("removeVolume") {
		t.Fatalf("foreign volume touched: calls=%v", d.calls)
	}
	r := st.only(t)
	if r.State != "destroyed" {
		t.Fatalf("record=%+v", r)
	}
	if len(st.audits) != 2 || st.audits[0].Action != volumeMismatchAction || st.audits[1].Action != createFailedAction {
		t.Fatalf("audits=%+v", st.audits)
	}
}

func claimRequest(t *testing.T, s *Server) error {
	t.Helper()
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", strings.NewReader(`{"sandboxId":"sbx-1","taskId":"task","botId":"bot","image":"image"}`))
	return s.create(w, req)
}

func TestWarmClaimRefusesUnprovenVolume(t *testing.T) {
	cases := map[string]func(d *memDocker){
		"volume labels": func(d *memDocker) {
			d.volumes["vol-uid"] = dockerVolume{Name: "vol-uid", Labels: reconcileLabels("someone-else")}
		},
		"volume missing": func(d *memDocker) { delete(d.volumes, "vol-uid") },
		"mount": func(d *memDocker) {
			c := d.containers["docker"]
			c.Mounts = workspaceMounts("vol-other")
			d.containers["docker"] = c
		},
	}
	for name, tamper := range cases {
		t.Run(name, func(t *testing.T) {
			st, d := newMemStore(), newMemDocker()
			st.rows["uid"] = ownershipRecord{ContainerUID: "uid", EngineID: "engine", OwnerDaemonID: "now", DockerContainerID: "docker", VolumeName: "vol-uid", Image: "image", State: "pooled", Limits: DefaultLimits}
			d.containers["docker"] = dockerContainer{ID: "docker", State: "running", Labels: reconcileLabels("uid"), Mounts: workspaceMounts("vol-uid")}
			d.volumes["vol-uid"] = dockerVolume{Name: "vol-uid", Labels: reconcileLabels("uid")}
			tamper(d)
			s := newCleanupServer(st, d)
			err := claimRequest(t, s)
			var he *httpx.Error
			if !errors.As(err, &he) || he.Code != "volume_identity_mismatch" {
				t.Fatalf("err=%#v", err)
			}
			if s.boxes["sbx-1"] != nil || d.called("removeVolume") || d.called("remove") {
				t.Fatalf("published or destroyed: boxes=%v calls=%v", s.boxes, d.calls)
			}
			if len(st.audits) != 1 || st.audits[0].Action != volumeMismatchAction || st.audits[0].Target != "sandbox:sbx-1" {
				t.Fatalf("audits=%+v", st.audits)
			}
			// A retry of the same claim is refused again rather than mounted.
			if err := claimRequest(t, s); !errors.As(err, &he) || s.boxes["sbx-1"] != nil {
				t.Fatalf("retry err=%v", err)
			}
		})
	}
}

func TestWarmClaimProvenVolumePublished(t *testing.T) {
	st, d := newMemStore(), newMemDocker()
	st.rows["uid"] = ownershipRecord{ContainerUID: "uid", EngineID: "engine", OwnerDaemonID: "now", DockerContainerID: "docker", VolumeName: "vol-uid", Image: "image", State: "pooled", Limits: DefaultLimits}
	d.containers["docker"] = dockerContainer{ID: "docker", State: "running", Labels: reconcileLabels("uid"), Mounts: workspaceMounts("vol-uid")}
	d.volumes["vol-uid"] = dockerVolume{Name: "vol-uid", Labels: reconcileLabels("uid")}
	s := newCleanupServer(st, d)
	if err := claimRequest(t, s); err != nil || s.boxes["sbx-1"] == nil || len(st.audits) != 0 {
		t.Fatalf("err=%v audits=%v", err, st.audits)
	}
}

func TestReconcileRefusesAdoptionWithUnprovenVolume(t *testing.T) {
	for name, vol := range map[string][]dockerVolume{"labels": {{Name: "vol-uid", Labels: reconcileLabels("other")}}, "missing": nil} {
		t.Run(name, func(t *testing.T) {
			rec := ownershipRecord{ContainerUID: "uid", EngineID: "engine", OwnerDaemonID: "old", DockerContainerID: "docker", VolumeName: "vol-uid", State: "claimed", SandboxID: "sandbox", TaskID: "task"}
			st := &reconcileStoreFake{snap: &ownershipSnapshot{Containers: map[string]ownershipRecord{"uid": rec}, Sandboxes: map[string]bool{"sandbox": false}, FinishedTasks: map[string]bool{}}}
			d := &reconcileDockerFake{containers: []dockerContainer{{ID: "docker", State: "running", Labels: reconcileLabels("uid"), Mounts: workspaceMounts("vol-uid")}}, volumes: vol}
			s := &Server{started: true, store: st, client: d, engineID: "engine", daemonID: "now", hostLock: NewHostLock("unused")}
			report, err := s.ReconcileWithReport(context.Background())
			if err != nil || report.Adopted != 0 || report.QuarantinedVolumes == 0 || s.boxes["sandbox"] != nil || st.snap.Containers["uid"].OwnerDaemonID != "old" || len(d.removed)+len(d.removedVolumes) != 0 {
				t.Fatalf("report=%+v err=%v", report, err)
			}
		})
	}
}

func TestReconcileMissingRuntimeOnlyReported(t *testing.T) {
	st, d := newMemStore(), newMemDocker()
	st.rows["uid"] = ownershipRecord{ContainerUID: "uid", EngineID: "engine", OwnerDaemonID: "old", DockerContainerID: "docker", VolumeName: "vol-uid", State: "claimed", SandboxID: "sandbox", TaskID: "task"}
	st.rows["pool"] = ownershipRecord{ContainerUID: "pool", EngineID: "engine", OwnerDaemonID: "now", DockerContainerID: "p", VolumeName: "vol-pool", State: "pooled"}
	st.sandboxes["sandbox"] = false
	s := newCleanupServer(st, d)
	report, err := s.ReconcileWithReport(context.Background())
	if err != nil || report.MissingRuntime != 2 || st.rows["uid"].State != "claimed" || st.rows["pool"].State != "pooled" || st.rows["uid"].OwnerDaemonID != "old" {
		t.Fatalf("report=%+v err=%v rows=%+v", report, err, st.rows)
	}
}

func TestReconcilePredecessorFailedCreationQuarantined(t *testing.T) {
	st, d := newMemStore(), newMemDocker()
	entry := audit.Entry{Actor: "system:sandboxd", Action: createFailedAction}
	st.rows["uid"] = ownershipRecord{ContainerUID: "uid", EngineID: "engine", OwnerDaemonID: "old", VolumeName: "vol-uid", State: "destroying", DeleteAudit: &entry, DeleteRetryable: true}
	d.containers["docker"] = dockerContainer{ID: "docker", State: "created", Labels: reconcileLabels("uid"), Mounts: workspaceMounts("vol-uid")}
	d.volumes["vol-uid"] = dockerVolume{Name: "vol-uid", Labels: reconcileLabels("uid")}
	s := newCleanupServer(st, d)
	report, err := s.ReconcileWithReport(context.Background())
	if err != nil || report.CleanedFailedCreates != 0 || d.called("remove") || d.called("removeVolume") || st.rows["uid"].State != "destroying" {
		t.Fatalf("report=%+v err=%v calls=%v", report, err, d.calls)
	}
}

func TestFailCreatingPostgres(t *testing.T) {
	url := os.Getenv("WARDEN_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("WARDEN_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err = db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	uid := fmt.Sprintf("failcreate-%d", time.Now().UnixNano())
	sbx := "sbx-" + uid
	s := &pgOwnershipStore{pool: pool}
	if err = s.InsertCreating(ctx, ownershipRecord{ContainerUID: uid, EngineID: "engine", OwnerDaemonID: "daemon", VolumeName: "vol-" + uid, Image: "image", SandboxID: sbx}); err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(ctx, `DELETE FROM sandbox_containers WHERE container_uid=$1`, uid)
	entry := audit.Entry{Actor: "system:sandboxd", Action: createFailedAction, Target: "sandbox:" + sbx}
	if err = s.FailCreating(ctx, "engine", uid, "other", "", entry); err == nil {
		t.Fatal("wrong daemon accepted")
	}
	if err = s.FailCreating(ctx, "engine", uid, "daemon", "cid", entry); err != nil {
		t.Fatal(err)
	}
	if err = s.FailCreating(ctx, "engine", uid, "daemon", "", entry); err == nil {
		t.Fatal("second transition accepted")
	}
	if r, err := s.GetBySandbox(ctx, sbx); err != nil || r != nil {
		t.Fatalf("sandbox ID not released: %+v %v", r, err)
	}
	if err = s.SetDeleteRetryable(ctx, "engine", uid, "daemon", true); err != nil {
		t.Fatal(err)
	}
	if err = s.MarkDestroyedAndAudit(ctx, "engine", uid, "daemon"); err != nil {
		t.Fatal(err)
	}
	var state, cid string
	if err = pool.QueryRow(ctx, `SELECT state,docker_container_id FROM sandbox_containers WHERE container_uid=$1`, uid).Scan(&state, &cid); err != nil || state != "destroyed" || cid != "cid" {
		t.Fatalf("state=%s cid=%s err=%v", state, cid, err)
	}
	var count int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action=$1 AND target=$2`, createFailedAction, "sandbox:"+sbx).Scan(&count); err != nil || count != 1 {
		t.Fatalf("audit count=%d err=%v", count, err)
	}
}
