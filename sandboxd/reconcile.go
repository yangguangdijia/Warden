package sandboxd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
)

const sandboxIDLabel = "io.warden.sandbox_id"

// ReconcileReport records completed actions and objects requiring manual review.
type ReconcileReport struct {
	Reaped, ReapedDeadPool, Adopted                                                                       int
	CleanedFailedCreates, MissingRuntime                                                                  int
	QuarantinedUnconfirmed, QuarantinedUnknown, QuarantinedLegacy, QuarantinedForeign, QuarantinedVolumes int
	// QuarantinedClaims counts resources quarantined after a failed volume
	// identity check at claim time; Quarantined lists them for the purge path.
	QuarantinedClaims int
	Quarantined       []QuarantinedResource
	Errors            []error
}

type reconciliationEngine struct {
	store              ownershipStore
	docker             dockerClient
	engineID, daemonID string
	hostLockHeld       bool
	// lock serializes with lifecycle operations for the same resource.
	lock  func(string) func()
	adopt func(context.Context, ownershipRecord, string) error
	audit func(context.Context, string, ownershipRecord) error
}

func (e *reconciliationEngine) run(ctx context.Context) (ReconcileReport, error) {
	var report ReconcileReport
	fail := func(err error) { report.Errors = append(report.Errors, err) }
	if e.store == nil || e.docker == nil || e.engineID == "" || e.daemonID == "" || !e.hostLockHeld || e.lock == nil {
		err := fmt.Errorf("reconciliation requires store, Docker, identities, host lock and resource locks")
		fail(err)
		return report, err
	}
	engine, err := e.docker.engineInfo(ctx)
	if err != nil || engine != e.engineID {
		if err == nil {
			err = fmt.Errorf("Docker engine identity changed")
		}
		fail(err)
		return report, err
	}
	snapshot, err := e.store.Snapshot(ctx)
	if err != nil || snapshot == nil {
		if err == nil {
			err = fmt.Errorf("empty ownership snapshot")
		}
		fail(err)
		return report, err
	}
	containers, err := e.docker.listContainers(ctx)
	if err != nil {
		fail(err)
		return report, err
	}
	volumes, err := e.docker.listVolumes(ctx)
	if err != nil {
		fail(err)
		return report, err
	}
	// Mounts from the full inventory are retained even for quarantined objects.
	mounted := map[string]bool{}
	byUID := map[string]int{}
	for _, c := range containers {
		for _, m := range c.Mounts {
			if m.Type == "volume" && m.Name != "" {
				mounted[m.Name] = true
			}
		}
		byUID[c.Labels["io.warden.container_uid"]]++
	}
	volByName := map[string]dockerVolume{}
	for _, v := range volumes {
		volByName[v.Name] = v
	}
	processedVolume := map[string]bool{}
	// Incomplete creations owned by this daemon are retried first; their
	// resources are discovered by nonce label because the recorded container
	// ID may be empty.
	handled := map[string]bool{}
	// Claim-time quarantines keep their container and volume untouched until
	// an administrator purges them; reconciliation only reports them.
	for uid, rec := range snapshot.Containers {
		if rec.EngineID != e.engineID || rec.State != "quarantined" {
			continue
		}
		handled[uid] = true
		processedVolume[rec.VolumeName] = true
		report.QuarantinedClaims++
		report.Quarantined = append(report.Quarantined, QuarantinedResource{ContainerUID: uid, SandboxID: rec.SandboxID, ContainerID: rec.DockerContainerID, Volume: rec.VolumeName, Reason: rec.QuarantineReason, Since: rec.QuarantinedAt})
	}
	for uid, rec := range snapshot.Containers {
		if !failedCreation(rec, e.engineID, e.daemonID) {
			continue
		}
		handled[uid] = true
		processedVolume[rec.VolumeName] = true
		key := uid
		if rec.SandboxID != "" {
			key = rec.SandboxID
		}
		unlock := e.lock(key)
		if unlock == nil {
			fail(fmt.Errorf("lock %s returned nil unlock", uid))
			continue
		}
		fresh, er := e.store.Snapshot(ctx)
		if er == nil && fresh == nil {
			er = fmt.Errorf("empty ownership snapshot")
		}
		if er == nil {
			if r, ok := fresh.Containers[uid]; ok && failedCreation(r, e.engineID, e.daemonID) {
				c := createCleaner{store: e.store, docker: e.docker, engineID: e.engineID, daemonID: e.daemonID}
				er = c.cleanup(ctx, &r, "", "reconcile", fmt.Errorf("creation did not complete"))
				if er == nil {
					report.CleanedFailedCreates++
				}
			}
		}
		if er != nil {
			fail(fmt.Errorf("clean failed creation %s: %w", uid, er))
		}
		unlock()
	}
	// Records without runtime resources are reported, never rewritten: their
	// absence alone does not prove the resources were removed by Warden.
	for uid, rec := range snapshot.Containers {
		if handled[uid] || rec.EngineID != e.engineID || (rec.State != "claimed" && rec.State != "pooled") || byUID[uid] != 0 {
			continue
		}
		report.MissingRuntime++
		slog.Warn("sandbox ownership record has no runtime container", "container_uid", uid, "sandbox", rec.SandboxID, "state", rec.State, "volume_present", volByName[rec.VolumeName].Name != "")
	}
	for _, c := range containers {
		if err := ctx.Err(); err != nil {
			fail(err)
			break
		}
		if handled[c.Labels["io.warden.container_uid"]] {
			continue
		}
		l := c.Labels
		if l[labelKey] != "1" || l["io.warden.schema"] != "v2" {
			report.QuarantinedLegacy++
			continue
		}
		if l["io.warden.engine_id"] != e.engineID {
			report.QuarantinedForeign++
			continue
		}
		uid := l["io.warden.container_uid"]
		rec, ok := snapshot.Containers[uid]
		if !ok || uid == "" || rec.EngineID != e.engineID || rec.DockerContainerID != c.ID || c.ID == "" || byUID[uid] != 1 || rec.VolumeName == "" || l["io.warden.volume"] != rec.VolumeName {
			report.QuarantinedUnknown++
			continue
		}
		key := uid
		if rec.SandboxID != "" {
			key = rec.SandboxID
		}
		unlock := e.lock(key)
		if unlock == nil {
			fail(fmt.Errorf("lock %s returned nil unlock", uid))
			continue
		}
		current, se := e.store.Snapshot(ctx)
		if se != nil || current == nil {
			if se == nil {
				se = fmt.Errorf("empty ownership snapshot")
			}
			fail(fmt.Errorf("refresh %s: %w", uid, se))
			unlock()
			continue
		}
		fresh, exists := current.Containers[uid]
		if !exists || fresh.EngineID != rec.EngineID || fresh.DockerContainerID != c.ID || fresh.VolumeName != rec.VolumeName || fresh.SandboxID != rec.SandboxID {
			report.QuarantinedUnknown++
			unlock()
			continue
		}
		rec = fresh
		if c.State != "running" && c.State != "paused" {
			report.QuarantinedUnconfirmed++
			unlock()
			continue
		}
		bucket := reconcileBucket(rec, current, e.daemonID)
		switch bucket {
		case "unconfirmed":
			report.QuarantinedUnconfirmed++
		case "adopt":
			if e.adopt == nil {
				fail(fmt.Errorf("adopt callback not configured for %s", uid))
				break
			}
			// An adopted sandbox becomes usable again, so its volume must be
			// proven to carry the record's nonce and be the mounted workspace.
			if v, ok := volByName[rec.VolumeName]; !ok || volumeOwned(v, rec, e.engineID) != nil {
				report.QuarantinedVolumes++
				slog.Warn("refusing adoption: volume identity not proven", "container_uid", uid, "sandbox", rec.SandboxID, "volume", rec.VolumeName)
				break
			}
			if name, ok := workspaceMount(c); !ok || name != rec.VolumeName {
				report.QuarantinedVolumes++
				slog.Warn("refusing adoption: workspace mount does not match record", "container_uid", uid, "sandbox", rec.SandboxID, "volume", rec.VolumeName, "mounted", name)
				break
			}
			changed, er := e.store.Adopt(ctx, e.engineID, uid, rec.OwnerDaemonID, e.daemonID)
			if er != nil {
				fail(fmt.Errorf("adopt %s: %w", uid, er))
				break
			}
			if !changed {
				fail(fmt.Errorf("adopt %s: ownership changed", uid))
				break
			}
			rec.OwnerDaemonID = e.daemonID
			if er = e.adopt(ctx, rec, c.State); er != nil {
				fail(fmt.Errorf("publish adopted %s: %w", uid, er))
				break
			}
			report.Adopted++
		case "reap", "pool":
			v, hasVolume := volByName[rec.VolumeName]
			if hasVolume && !validReconcileVolume(v, rec, e.engineID) {
				report.QuarantinedVolumes++
				processedVolume[rec.VolumeName] = true
				break
			}
			shared := false
			for _, other := range containers {
				if other.ID != c.ID {
					for _, m := range other.Mounts {
						if m.Type == "volume" && m.Name == rec.VolumeName {
							shared = true
						}
					}
				}
			}
			if shared {
				report.QuarantinedVolumes++
				processedVolume[rec.VolumeName] = true
				break
			}
			processedVolume[rec.VolumeName] = true
			if er := e.deleteResource(ctx, &rec, bucket); er != nil {
				fail(fmt.Errorf("delete %s: %w", uid, er))
				break
			}
			if bucket == "pool" || (rec.DeleteAudit != nil && rec.DeleteAudit.Action == "sandbox.reconcile.reaped_dead_pool") {
				report.ReapedDeadPool++
			} else {
				report.Reaped++
			}

		}
		unlock()
	}
	for _, v := range volumes {
		if processedVolume[v.Name] {
			continue
		}
		uid := v.Labels["io.warden.container_uid"]
		rec, ok := snapshot.Containers[uid]
		if mounted[v.Name] || byUID[uid] != 0 || !ok || !validReconcileVolume(v, rec, e.engineID) {
			report.QuarantinedVolumes++
			continue
		}
		key := uid
		if rec.SandboxID != "" {
			key = rec.SandboxID
		}
		unlock := e.lock(key)
		if unlock == nil {
			fail(fmt.Errorf("lock %s returned nil unlock", uid))
			continue
		}
		fresh, er := e.store.Snapshot(ctx)
		if er != nil || fresh == nil {
			if er == nil {
				er = fmt.Errorf("empty ownership snapshot")
			}
			fail(er)
			unlock()
			continue
		}
		r, exists := fresh.Containers[uid]
		bucket := reconcileBucket(r, fresh, e.daemonID)
		if !exists || !validReconcileVolume(v, r, e.engineID) || r.SandboxID != rec.SandboxID || (bucket != "pool" && !(r.State == "destroying" && bucket == "reap")) {
			report.QuarantinedVolumes++
			unlock()
			continue
		}
		if er = e.deleteResource(ctx, &r, bucket); er != nil {
			fail(fmt.Errorf("delete %s: %w", uid, er))
		} else if bucket == "pool" || (r.DeleteAudit != nil && r.DeleteAudit.Action == "sandbox.reconcile.reaped_dead_pool") {
			report.ReapedDeadPool++
		} else {
			report.Reaped++
		}
		unlock()
	}
	// A successful removal followed by an audit failure leaves no inventory entry.
	for uid, rec := range snapshot.Containers {
		if handled[uid] || rec.State != "destroying" || rec.OwnerDaemonID != e.daemonID || !rec.DeleteRetryable || rec.DeleteAudit == nil || byUID[uid] != 0 || volByName[rec.VolumeName].Name != "" {
			continue
		}
		key := uid
		if rec.SandboxID != "" {
			key = rec.SandboxID
		}
		unlock := e.lock(key)
		if unlock == nil {
			fail(fmt.Errorf("lock %s returned nil unlock", uid))
			continue
		}
		fresh, er := e.store.Snapshot(ctx)
		if er == nil && fresh != nil {
			if r, ok := fresh.Containers[uid]; ok && r.State == "destroying" && r.OwnerDaemonID == e.daemonID && r.DeleteRetryable && r.DeleteAudit != nil {
				er = e.deleteResource(ctx, &r, "reap")
			}
		} else if er == nil {
			er = fmt.Errorf("empty ownership snapshot")
		}
		if er != nil {
			fail(fmt.Errorf("retry %s: %w", uid, er))
		}
		unlock()
	}

	return report, errors.Join(report.Errors...)
}

func (e *reconciliationEngine) deleteResource(ctx context.Context, rec *ownershipRecord, bucket string) error {
	store, ok := e.store.(deleteRetryStore)
	if !ok {
		return fmt.Errorf("ownership store does not support safe deletion")
	}
	if rec.State == "pooled" && rec.OwnerDaemonID != e.daemonID {
		ok, err := store.TransferPooledForDeletion(ctx, e.engineID, rec.ContainerUID, rec.OwnerDaemonID, e.daemonID)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("pool ownership changed")
		}
		rec.OwnerDaemonID = e.daemonID
	} else if rec.State == "claimed" && rec.OwnerDaemonID != e.daemonID {
		ok, err := e.store.Adopt(ctx, e.engineID, rec.ContainerUID, rec.OwnerDaemonID, e.daemonID)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("ownership changed")
		}
		rec.OwnerDaemonID = e.daemonID
	}
	if rec.State != "destroying" && rec.State != "pooled" {
		ok, err := e.store.MarkDestroying(ctx, e.engineID, rec.ContainerUID)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("destruction transition failed")
		}
	}
	s := &Server{store: e.store, engineID: e.engineID, daemonID: e.daemonID}
	action := "sandbox.reconcile.reaped"
	if bucket == "pool" {
		action = "sandbox.reconcile.reaped_dead_pool"
	}
	if err := s.prepareDelete(ctx, rec, action); err != nil {
		return err
	}
	if rec.DockerContainerID == "" || rec.VolumeName == "" {
		return fmt.Errorf("resource identity missing")
	}
	if err := s.deleteDockerCall(ctx, rec, func() error { return e.docker.remove(ctx, rec.DockerContainerID) }); err != nil {
		return err
	}
	if err := s.deleteDockerCall(ctx, rec, func() error { return e.docker.removeVolume(ctx, rec.VolumeName) }); err != nil {
		return err
	}
	if err := s.setDeleteRetryable(ctx, rec, true); err != nil {
		return err
	}
	return s.finalizeDelete(ctx, rec)
}

func validReconcileVolume(v dockerVolume, r ownershipRecord, engine string) bool {
	l := v.Labels
	return v.Name != "" && v.Name == r.VolumeName && r.ContainerUID != "" && r.EngineID == engine && l[labelKey] == "1" && l["io.warden.schema"] == "v2" && l["io.warden.engine_id"] == engine && l["io.warden.container_uid"] == r.ContainerUID && l["io.warden.volume"] == v.Name
}

func reconcileBucket(r ownershipRecord, s *ownershipSnapshot, daemon string) string {
	if r.OwnerDaemonID == "" {
		return "unconfirmed"
	}
	if r.State == "destroying" {
		if r.OwnerDaemonID == daemon && r.DeleteRetryable && r.DeleteAudit != nil {
			return "reap"
		}
		return "unconfirmed"
	}
	if r.OwnerDaemonID != daemon && r.State == "creating" {
		return "unconfirmed"
	}
	switch r.State {
	case "destroyed":
		return "unconfirmed"
	case "claimed":
		if (r.SandboxID != "" && s.Sandboxes[r.SandboxID]) || (r.TaskID != "" && s.FinishedTasks[r.TaskID]) {
			return "reap"
		}
		if _, ok := s.Sandboxes[r.SandboxID]; !ok || r.SandboxID == "" || r.TaskID == "" {
			return "unconfirmed"
		}
		if r.OwnerDaemonID != daemon {
			return "adopt"
		}
		return "keep"
	case "pooled":
		if r.SandboxID != "" {
			return "unconfirmed"
		}
		if r.OwnerDaemonID != daemon {
			return "pool"
		}
		return "keep"
	case "creating":
		return "keep"
	default:
		return "unconfirmed"
	}
}

// Cleanup runs reconciliation and logs any errors.
func (s *Server) Cleanup(ctx context.Context) {
	if err := s.Reconcile(ctx); err != nil {
		slog.Warn("sandbox reconciliation failed", "err", err)
	}
}

func (r ReconcileReport) MarshalJSON() ([]byte, error) {
	type alias ReconcileReport
	messages := make([]string, 0, len(r.Errors))
	for _, err := range r.Errors {
		messages = append(messages, err.Error())
	}
	return json.Marshal(struct {
		alias
		Errors []string `json:"errors"`
	}{alias(r), messages})
}
func (s *Server) Reconcile(ctx context.Context) error {
	_, err := s.ReconcileWithReport(ctx)
	return err
}
func (s *Server) ReconcileWithReport(ctx context.Context) (ReconcileReport, error) {
	if err := s.ready(); err != nil {
		return ReconcileReport{Errors: []error{err}}, err
	}
	return s.reconcile(ctx)
}
func (s *Server) reconcile(ctx context.Context) (ReconcileReport, error) {
	s.reconcileMu.Lock()
	defer s.reconcileMu.Unlock()
	e := reconciliationEngine{store: s.store, docker: s.client, engineID: s.engineID, daemonID: s.daemonID, hostLockHeld: s.hostLock != nil,
		lock: func(key string) func() { l := s.resourceLock(key); l.Lock(); return l.Unlock },
		adopt: func(_ context.Context, r ownershipRecord, dockerState string) error {
			if r.SandboxID == "" || r.DockerContainerID == "" {
				return fmt.Errorf("adopted resource missing identity")
			}
			status := "running"
			if dockerState == "paused" {
				status = "frozen"
			} else if dockerState != "running" {
				return fmt.Errorf("unsupported Docker state %q", dockerState)
			}
			createdAt := r.CreatedAt
			if r.ClaimedAt != nil {
				createdAt = *r.ClaimedAt
			}
			b := &sandboxState{ID: r.SandboxID, Container: r.DockerContainerID, Volume: r.VolumeName, TaskID: r.TaskID, BotID: r.BotID, Image: r.Image, Limits: r.Limits, Status: status, CreatedAt: createdAt}
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.boxes == nil {
				s.boxes = map[string]*sandboxState{}
			}
			s.boxes[r.SandboxID] = b
			return nil
		}}
	report, err := e.run(ctx)
	if report.QuarantinedUnconfirmed+report.QuarantinedUnknown+report.QuarantinedLegacy+report.QuarantinedForeign+report.QuarantinedVolumes+report.QuarantinedClaims+report.MissingRuntime > 0 {
		slog.Warn("sandbox resources quarantined", "report", report)
	}
	return report, err
}
