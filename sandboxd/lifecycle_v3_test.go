package sandboxd

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

type lifecycleStore struct {
	record *ownershipRecord
	events *[]string
	fail   error
}

func (f *lifecycleStore) InsertCreating(_ context.Context, r ownershipRecord) error {
	*f.events = append(*f.events, "insert")
	f.record = &r
	return f.fail
}
func (f *lifecycleStore) CompleteCreating(_ context.Context, _, _, id, state string) error {
	*f.events = append(*f.events, "complete")
	f.record.DockerContainerID = id
	f.record.State = state
	return nil
}
func (f *lifecycleStore) ClaimPooled(context.Context, string, string, string, string, string, string, Limits) (*ownershipRecord, error) {
	return nil, nil
}
func (f *lifecycleStore) Adopt(context.Context, string, string, string, string) (bool, error) {
	return true, nil
}
func (f *lifecycleStore) GetBySandbox(context.Context, string) (*ownershipRecord, error) {
	return f.record, f.fail
}
func (f *lifecycleStore) MarkDestroying(context.Context, string, string) (bool, error) {
	*f.events = append(*f.events, "destroying")
	return true, nil
}
func (f *lifecycleStore) MarkDestroyed(context.Context, string, string) error {
	*f.events = append(*f.events, "destroyed")
	return nil
}
func (f *lifecycleStore) Snapshot(context.Context) (*ownershipSnapshot, error) { return nil, f.fail }

type lifecycleDocker struct {
	events *[]string
	labels map[string]string
	fail   error
}

func (f *lifecycleDocker) createVolume(_ context.Context, _ string, l map[string]string) error {
	*f.events = append(*f.events, "volume")
	f.labels = l
	return f.fail
}
func (f *lifecycleDocker) inspectVolume(_ context.Context, name string) (dockerVolume, error) {
	return dockerVolume{Name: name, Labels: f.labels}, nil
}
func (f *lifecycleDocker) create(context.Context, string, map[string]any) (string, error) {
	*f.events = append(*f.events, "create")
	return "docker", nil
}
func (f *lifecycleDocker) start(context.Context, string) error {
	*f.events = append(*f.events, "start")
	return nil
}
func (f *lifecycleDocker) remove(context.Context, string) error {
	*f.events = append(*f.events, "remove")
	return nil
}
func (f *lifecycleDocker) removeVolume(context.Context, string) error {
	*f.events = append(*f.events, "removeVolume")
	return nil
}
func (*lifecycleDocker) pause(context.Context, string) error                         { return nil }
func (*lifecycleDocker) unpause(context.Context, string) error                       { return nil }
func (*lifecycleDocker) kill(context.Context, string) error                          { return nil }
func (*lifecycleDocker) putArchive(context.Context, string, string, io.Reader) error { return nil }
func (*lifecycleDocker) stats(context.Context, string) (statsResult, error) {
	return statsResult{}, nil
}
func (*lifecycleDocker) exec(context.Context, string, []string, time.Duration, int) (*execOutput, error) {
	return &execOutput{}, nil
}
func (*lifecycleDocker) engineInfo(context.Context) (string, error)                { return "engine", nil }
func (*lifecycleDocker) listContainers(context.Context) ([]dockerContainer, error) { return nil, nil }
func (*lifecycleDocker) listVolumes(context.Context) ([]dockerVolume, error)       { return nil, nil }
func (*lifecycleDocker) inspectContainer(context.Context, string) (dockerContainer, error) {
	return dockerContainer{}, &dockerHTTPError{status: 404}
}

func TestLifecycleWriteAheadAndLabels(t *testing.T) {
	var events []string
	st := &lifecycleStore{events: &events}
	d := &lifecycleDocker{events: &events}
	s := &Server{store: st, client: d, engineID: "engine", daemonID: "daemon"}
	r, err := s.newContainer(context.Background(), "image", DefaultLimits, "sbx", "", "")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"insert", "volume", "create", "start", "complete"}
	for i, v := range want {
		if events[i] != v {
			t.Fatalf("events %v", events)
		}
	}
	for k, v := range map[string]string{labelKey: "1", "io.warden.schema": "v2", "io.warden.engine_id": "engine", "io.warden.daemon_id": "daemon", "io.warden.container_uid": r.ContainerUID, "io.warden.volume": r.VolumeName} {
		if d.labels[k] != v {
			t.Fatalf("label %s=%q", k, d.labels[k])
		}
	}
}
func TestLifecycleDatabaseFailureDoesNotCallDocker(t *testing.T) {
	var events []string
	st := &lifecycleStore{events: &events, fail: errors.New("db down")}
	s := &Server{store: st, client: &lifecycleDocker{events: &events}, engineID: "engine", daemonID: "daemon"}
	if _, err := s.newContainer(context.Background(), "image", DefaultLimits, "sbx", "", ""); err == nil {
		t.Fatal("expected failure")
	}
	if len(events) != 1 || events[0] != "insert" {
		t.Fatalf("events %v", events)
	}
}
func TestLifecyclePredecessorAmbiguityQuarantined(t *testing.T) {
	for _, state := range []string{"creating", "destroying"} {
		t.Run(state, func(t *testing.T) {
			var events []string
			st := &lifecycleStore{events: &events, record: &ownershipRecord{State: state, EngineID: "engine", OwnerDaemonID: "old"}}
			s := &Server{started: true, store: st, client: &lifecycleDocker{events: &events}, engineID: "engine", daemonID: "new"}
			if _, _, err := s.finish(context.Background(), "sbx", false); err == nil {
				t.Fatal("expected quarantine")
			}
			if len(events) != 0 {
				t.Fatalf("destructive calls: %v", events)
			}
		})
	}
}
