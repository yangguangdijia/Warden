package sandboxd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/yangguangdijia/warden/internal/audit"
)

type reconcileStoreFake struct {
	ownershipStore
	snap     *ownershipSnapshot
	err      error
	auditErr error
	events   []string
}

func (f *reconcileStoreFake) Snapshot(context.Context) (*ownershipSnapshot, error) {
	return f.snap, f.err
}
func (f *reconcileStoreFake) MarkDestroying(_ context.Context, _ string, uid string) (bool, error) {
	r := f.snap.Containers[uid]
	r.State = "destroying"
	f.snap.Containers[uid] = r
	return true, nil
}
func (f *reconcileStoreFake) MarkDestroyed(_ context.Context, _ string, uid string) error {
	r := f.snap.Containers[uid]
	r.State = "destroyed"
	f.snap.Containers[uid] = r
	return nil
}
func (f *reconcileStoreFake) Adopt(_ context.Context, _, uid, _, daemon string) (bool, error) {
	r := f.snap.Containers[uid]
	r.OwnerDaemonID = daemon
	f.snap.Containers[uid] = r
	return true, nil
}

func (f *reconcileStoreFake) TransferPooledForDeletion(_ context.Context, _, uid, _, daemon string) (bool, error) {
	r := f.snap.Containers[uid]
	r.OwnerDaemonID = daemon
	r.State = "destroying"
	f.snap.Containers[uid] = r
	return true, nil
}
func (f *reconcileStoreFake) PrepareDelete(_ context.Context, _, uid, _ string, entry audit.Entry) error {
	r := f.snap.Containers[uid]
	if r.DeleteAudit == nil {
		r.DeleteAudit = &entry
	}
	f.snap.Containers[uid] = r
	return nil
}
func (f *reconcileStoreFake) SetDeleteRetryable(_ context.Context, _, uid, _ string, value bool) error {
	r := f.snap.Containers[uid]
	r.DeleteRetryable = value
	f.snap.Containers[uid] = r
	return nil
}
func (f *reconcileStoreFake) MarkDestroyedAndAudit(_ context.Context, _, uid, _ string) error {
	r := f.snap.Containers[uid]
	if r.DeleteAudit == nil || !r.DeleteRetryable {
		return errors.New("missing audit intent or completion")
	}
	f.events = append(f.events, r.DeleteAudit.Action)
	if f.auditErr != nil {
		return f.auditErr
	}
	r.State = "destroyed"
	f.snap.Containers[uid] = r
	return nil
}

type reconcileDockerFake struct {
	dockerClient
	containers              []dockerContainer
	volumes                 []dockerVolume
	removed, removedVolumes []string
	fail                    string
}

func (f *reconcileDockerFake) engineInfo(context.Context) (string, error) { return "engine", nil }
func (f *reconcileDockerFake) listContainers(context.Context) ([]dockerContainer, error) {
	return f.containers, nil
}
func (f *reconcileDockerFake) listVolumes(context.Context) ([]dockerVolume, error) {
	return f.volumes, nil
}
func (f *reconcileDockerFake) remove(_ context.Context, id string) error {
	f.removed = append(f.removed, id)
	if id == f.fail {
		return errors.New("failed")
	}
	return nil
}
func (f *reconcileDockerFake) removeVolume(_ context.Context, id string) error {
	f.removedVolumes = append(f.removedVolumes, id)
	return nil
}
func workspaceMounts(volume string) []dockerMount {
	return []dockerMount{{Type: "volume", Name: volume, Destination: "/workspace"}}
}
func reconcileLabels(uid string) map[string]string {
	return map[string]string{labelKey: "1", "io.warden.schema": "v2", "io.warden.engine_id": "engine", "io.warden.container_uid": uid, "io.warden.volume": "vol-" + uid}
}
func TestV3ReconcileBucketsAndPartialFailure(t *testing.T) {
	s := &reconcileStoreFake{snap: &ownershipSnapshot{Containers: map[string]ownershipRecord{}, Sandboxes: map[string]bool{}, FinishedTasks: map[string]bool{}}}
	d := &reconcileDockerFake{fail: "bad"}
	add := func(uid, state, owner string, terminal bool) {
		r := ownershipRecord{ContainerUID: uid, EngineID: "engine", OwnerDaemonID: owner, DockerContainerID: uid, VolumeName: "vol-" + uid, State: state, SandboxID: "sb-" + uid, TaskID: "task-" + uid}
		if state == "pooled" {
			r.SandboxID = ""
		}
		s.snap.Containers[uid] = r
		if terminal {
			s.snap.Sandboxes[r.SandboxID] = true
		} else {
			s.snap.Sandboxes[r.SandboxID] = false
		}
		d.containers = append(d.containers, dockerContainer{ID: uid, State: "running", Labels: reconcileLabels(uid), Mounts: workspaceMounts(r.VolumeName)})
		d.volumes = append(d.volumes, dockerVolume{Name: r.VolumeName, Labels: reconcileLabels(uid)})
	}
	add("oldcreate", "creating", "old", true)
	add("olddestroy", "destroying", "old", true)
	add("bad", "claimed", "now", true)
	add("good", "claimed", "now", true)
	add("pool", "pooled", "old", false)
	add("live", "claimed", "old", false)
	e := reconciliationEngine{store: s, docker: d, engineID: "engine", daemonID: "now", hostLockHeld: true, lock: func(string) func() { return func() {} }, adopt: func(context.Context, ownershipRecord, string) error { return nil }, audit: func(context.Context, string, ownershipRecord) error { return nil }}
	report, err := e.run(context.Background())
	if err == nil || report.QuarantinedUnconfirmed != 2 || report.Reaped != 1 || report.ReapedDeadPool != 1 || report.Adopted != 1 {
		t.Fatalf("report=%+v err=%v", report, err)
	}
	if s.snap.Containers["bad"].State != "destroying" || s.snap.Containers["oldcreate"].State != "creating" || s.snap.Containers["olddestroy"].State != "destroying" {
		t.Fatal("unsafe state transition")
	}
	for _, id := range d.removed {
		if id == "oldcreate" || id == "olddestroy" || id == "live" {
			t.Fatalf("unsafe delete %s", id)
		}
	}
}
func TestV3ReconcileFailsClosed(t *testing.T) {
	d := &reconcileDockerFake{}
	e := reconciliationEngine{store: &reconcileStoreFake{err: errors.New("db")}, docker: d, engineID: "engine", daemonID: "now", hostLockHeld: true, lock: func(string) func() { return func() {} }}
	if _, err := e.run(context.Background()); err == nil || len(d.removed) != 0 {
		t.Fatal("must fail closed")
	}
}
func TestV3OrphanVolumeQuarantine(t *testing.T) {
	s := &reconcileStoreFake{snap: &ownershipSnapshot{Containers: map[string]ownershipRecord{"a": {ContainerUID: "a", EngineID: "engine", OwnerDaemonID: "old", VolumeName: "vol-a", State: "creating"}}, Sandboxes: map[string]bool{}, FinishedTasks: map[string]bool{}}}
	d := &reconcileDockerFake{volumes: []dockerVolume{{Name: "vol-a", Labels: reconcileLabels("a")}, {Name: "vol-unknown", Labels: reconcileLabels("unknown")}}}
	e := reconciliationEngine{store: s, docker: d, engineID: "engine", daemonID: "now", hostLockHeld: true, lock: func(string) func() { return func() {} }}
	r, err := e.run(context.Background())
	if err != nil || r.QuarantinedVolumes != 2 || len(d.removedVolumes) != 0 {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestReconcileIntegrationAdoptsAndReports(t *testing.T) {
	rec := ownershipRecord{ContainerUID: "uid", EngineID: "engine", OwnerDaemonID: "old", DockerContainerID: "docker", VolumeName: "vol-uid", State: "claimed", SandboxID: "sandbox", TaskID: "task"}
	st := &reconcileStoreFake{snap: &ownershipSnapshot{Containers: map[string]ownershipRecord{"uid": rec}, Sandboxes: map[string]bool{"sandbox": false}, FinishedTasks: map[string]bool{}}}
	d := &reconcileDockerFake{containers: []dockerContainer{{ID: "docker", State: "running", Labels: reconcileLabels("uid"), Mounts: workspaceMounts("vol-uid")}}, volumes: []dockerVolume{{Name: "vol-uid", Labels: reconcileLabels("uid")}}}
	s := &Server{started: true, store: st, client: d, engineID: "engine", daemonID: "now", hostLock: NewHostLock("unused")}
	report, err := s.ReconcileWithReport(context.Background())
	if err != nil || report.Adopted != 1 || s.boxes["sandbox"] == nil || st.snap.Containers["uid"].OwnerDaemonID != "now" {
		t.Fatalf("report=%+v err=%v", report, err)
	}
}

func TestReconcileDestroyingAlwaysQuarantined(t *testing.T) {
	for _, owner := range []string{"old", "now"} {
		r := ownershipRecord{State: "destroying", OwnerDaemonID: owner}
		if got := reconcileBucket(r, &ownershipSnapshot{}, "now"); got != "unconfirmed" {
			t.Fatalf("owner=%s got=%s", owner, got)
		}
	}
}

func TestReconcileReportJSONErrors(t *testing.T) {
	b, err := json.Marshal(ReconcileReport{Errors: []error{errors.New("failure")}})
	if err != nil || !strings.Contains(string(b), `"errors":["failure"]`) {
		t.Fatalf("json=%s err=%v", b, err)
	}
}

func TestReconcileAdoptionDockerState(t *testing.T) {
	for _, tc := range []struct{ state, want string }{{"running", "running"}, {"paused", "frozen"}} {
		t.Run(tc.state, func(t *testing.T) {
			rec := ownershipRecord{ContainerUID: "uid", EngineID: "engine", OwnerDaemonID: "old", DockerContainerID: "docker", VolumeName: "vol-uid", State: "claimed", SandboxID: "sandbox", TaskID: "task"}
			st := &reconcileStoreFake{snap: &ownershipSnapshot{Containers: map[string]ownershipRecord{"uid": rec}, Sandboxes: map[string]bool{"sandbox": false}, FinishedTasks: map[string]bool{}}}
			d := &reconcileDockerFake{containers: []dockerContainer{{ID: "docker", State: tc.state, Labels: reconcileLabels("uid"), Mounts: workspaceMounts("vol-uid")}}, volumes: []dockerVolume{{Name: "vol-uid", Labels: reconcileLabels("uid")}}}
			s := &Server{started: true, store: st, client: d, engineID: "engine", daemonID: "now", hostLock: NewHostLock("unused")}
			report, err := s.ReconcileWithReport(context.Background())
			if err != nil || report.Adopted != 1 || s.boxes["sandbox"] == nil || s.boxes["sandbox"].Status != tc.want {
				t.Fatalf("report=%+v box=%+v err=%v", report, s.boxes["sandbox"], err)
			}
		})
	}
}

func TestReconcileUnknownDockerStateQuarantined(t *testing.T) {
	for _, state := range []string{"", "exited", "dead", "restarting", "unrecognized"} {
		for _, terminal := range []bool{false, true} {
			t.Run(fmt.Sprintf("%q/terminal=%t", state, terminal), func(t *testing.T) {
				rec := ownershipRecord{ContainerUID: "uid", EngineID: "engine", OwnerDaemonID: "old", DockerContainerID: "docker", VolumeName: "vol-uid", State: "claimed", SandboxID: "sandbox", TaskID: "task"}
				st := &reconcileStoreFake{snap: &ownershipSnapshot{Containers: map[string]ownershipRecord{"uid": rec}, Sandboxes: map[string]bool{"sandbox": terminal}, FinishedTasks: map[string]bool{}}}
				d := &reconcileDockerFake{containers: []dockerContainer{{ID: "docker", State: state, Labels: reconcileLabels("uid")}}, volumes: []dockerVolume{{Name: "vol-uid", Labels: reconcileLabels("uid")}}}
				s := &Server{started: true, store: st, client: d, engineID: "engine", daemonID: "now", hostLock: NewHostLock("unused")}
				report, err := s.ReconcileWithReport(context.Background())
				if err != nil || report.QuarantinedUnconfirmed != 1 || report.Adopted != 0 || len(d.removed) != 0 || len(d.removedVolumes) != 0 || st.snap.Containers["uid"].OwnerDaemonID != "old" || s.boxes["sandbox"] != nil {
					t.Fatalf("report=%+v record=%+v err=%v", report, st.snap.Containers["uid"], err)
				}
			})
		}
	}
}

func TestReconcileAuditFailurePreservesRetry(t *testing.T) {
	for _, pooled := range []bool{false, true} {
		t.Run(fmt.Sprintf("pooled=%t", pooled), func(t *testing.T) {
			r := ownershipRecord{ContainerUID: "uid", EngineID: "engine", OwnerDaemonID: "old", DockerContainerID: "docker", VolumeName: "vol-uid", State: "claimed", SandboxID: "sandbox", TaskID: "task"}
			if pooled {
				r.State = "pooled"
				r.SandboxID = ""
			}
			auditErr := errors.New("ledger unavailable")
			st := &reconcileStoreFake{snap: &ownershipSnapshot{Containers: map[string]ownershipRecord{"uid": r}, Sandboxes: map[string]bool{"sandbox": true}, FinishedTasks: map[string]bool{}}, auditErr: auditErr}
			d := &reconcileDockerFake{containers: []dockerContainer{{ID: "docker", State: "running", Labels: reconcileLabels("uid")}}, volumes: []dockerVolume{{Name: "vol-uid", Labels: reconcileLabels("uid")}}}
			e := reconciliationEngine{store: st, docker: d, engineID: "engine", daemonID: "now", hostLockHeld: true, lock: func(string) func() { return func() {} }}
			report, err := e.run(context.Background())
			want := "sandbox.reconcile.reaped"
			if pooled {
				want = "sandbox.reconcile.reaped_dead_pool"
			}
			got := st.snap.Containers["uid"]
			if !errors.Is(err, auditErr) || len(report.Errors) != 1 || got.State != "destroying" || !got.DeleteRetryable || got.DeleteAudit == nil || got.DeleteAudit.Action != want || len(d.removed) != 1 || len(d.removedVolumes) != 1 {
				t.Fatalf("report=%+v err=%v rec=%+v", report, err, got)
			}
			st.auditErr = nil
			d.containers = nil
			d.volumes = nil
			_, err = e.run(context.Background())
			if err != nil || st.snap.Containers["uid"].State != "destroyed" || len(st.events) != 2 || st.events[1] != want {
				t.Fatalf("retry err=%v rec=%+v events=%v", err, st.snap.Containers["uid"], st.events)
			}
		})
	}
}

func TestReconcileMissingAuditSupportFailsBeforeDelete(t *testing.T) {
	r := ownershipRecord{ContainerUID: "uid", EngineID: "engine", OwnerDaemonID: "now", DockerContainerID: "docker", VolumeName: "vol-uid", State: "claimed", SandboxID: "sandbox", TaskID: "task"}
	st := &ownershipOnlyStore{reconcileStoreFake: &reconcileStoreFake{snap: &ownershipSnapshot{Containers: map[string]ownershipRecord{"uid": r}, Sandboxes: map[string]bool{"sandbox": true}}}}
	d := &reconcileDockerFake{containers: []dockerContainer{{ID: "docker", State: "running", Labels: reconcileLabels("uid")}}, volumes: []dockerVolume{{Name: "vol-uid", Labels: reconcileLabels("uid")}}}
	e := reconciliationEngine{store: st, docker: d, engineID: "engine", daemonID: "now", hostLockHeld: true, lock: func(string) func() { return func() {} }}
	report, err := e.run(context.Background())
	if err == nil || len(report.Errors) != 1 || len(d.removed) != 0 || len(d.removedVolumes) != 0 {
		t.Fatalf("report=%+v err=%v", report, err)
	}
}

type ownershipOnlyStore struct {
	ownershipStore
	reconcileStoreFake *reconcileStoreFake
}

func (s *ownershipOnlyStore) Snapshot(ctx context.Context) (*ownershipSnapshot, error) {
	return s.reconcileStoreFake.Snapshot(ctx)
}
