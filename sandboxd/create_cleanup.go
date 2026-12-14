package sandboxd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// createFailedAction marks deletion intents written for a creation that did
// not complete. Reconciliation retries these by label discovery because the
// recorded Docker container ID may be empty.
const createFailedAction = "sandbox.create.failed"

// volumeMismatchAction records a refused mount of a volume whose identity does
// not match the ownership record.
const volumeMismatchAction = "sandbox.volume.identity_mismatch"

const createCleanupTimeout = 30 * time.Second

type createFailureStore interface {
	FailCreating(ctx context.Context, engine, uid, daemon, container string, entry audit.Entry) error
}

type auditRecorder interface {
	RecordAudit(context.Context, audit.Entry) error
}

// errVolumeIdentity reports a volume that cannot be proven to belong to the record.
type errVolumeIdentity struct {
	volume, uid, reason string
}

func (e *errVolumeIdentity) Error() string {
	return fmt.Sprintf("volume %s is not owned by container %s: %s", e.volume, e.uid, e.reason)
}

func isVolumeIdentityError(err error) bool {
	var v *errVolumeIdentity
	return errors.As(err, &v)
}

// volumeOwned checks the Warden labels of a volume against the ownership record.
// The container UID label is the per-resource nonce written before creation.
func volumeOwned(v dockerVolume, r ownershipRecord, engine string) error {
	if !validReconcileVolume(v, r, engine) {
		return &errVolumeIdentity{volume: r.VolumeName, uid: r.ContainerUID, reason: "labels do not match ownership record"}
	}
	return nil
}

// containerOwned reports whether a Docker container carries this record's nonce.
func containerOwned(c dockerContainer, r ownershipRecord, engine string) bool {
	l := c.Labels
	return c.ID != "" && r.ContainerUID != "" && l[labelKey] == "1" && l["io.warden.schema"] == "v2" && l["io.warden.engine_id"] == engine && l["io.warden.container_uid"] == r.ContainerUID && l["io.warden.volume"] == r.VolumeName
}

// workspaceMount returns the volume a container mounts at /workspace.
func workspaceMount(c dockerContainer) (string, bool) {
	for _, m := range c.Mounts {
		if m.Destination == "/workspace" {
			return m.Name, m.Type == "volume"
		}
	}
	return "", false
}

// verifyVolume proves that the record's volume exists and carries its labels.
func verifyVolume(ctx context.Context, d dockerClient, r ownershipRecord, engine string) error {
	if r.VolumeName == "" {
		return &errVolumeIdentity{uid: r.ContainerUID, reason: "record has no volume"}
	}
	v, err := d.inspectVolume(ctx, r.VolumeName)
	if IsDockerNotFound(err) {
		return &errVolumeIdentity{volume: r.VolumeName, uid: r.ContainerUID, reason: "volume not found"}
	}
	if err != nil {
		return fmt.Errorf("inspect volume %s: %w", r.VolumeName, err)
	}
	return volumeOwned(v, r, engine)
}

// verifyClaimIdentity is required before an existing container is handed out:
// the volume must carry the record's nonce and the container must mount it.
// Only the recorded container is inspected; the engine inventory is not listed.
func (s *Server) verifyClaimIdentity(ctx context.Context, r ownershipRecord) error {
	if err := verifyVolume(ctx, s.client, r, s.engineID); err != nil {
		return err
	}
	if r.DockerContainerID == "" {
		return &errVolumeIdentity{volume: r.VolumeName, uid: r.ContainerUID, reason: "record has no container"}
	}
	c, err := s.client.inspectContainer(ctx, r.DockerContainerID)
	if IsDockerNotFound(err) {
		return &errVolumeIdentity{volume: r.VolumeName, uid: r.ContainerUID, reason: "container not found"}
	}
	if err != nil {
		return fmt.Errorf("inspect container %s: %w", r.DockerContainerID, err)
	}
	if c.ID != r.DockerContainerID || !containerOwned(c, r, s.engineID) {
		return &errVolumeIdentity{volume: r.VolumeName, uid: r.ContainerUID, reason: "container labels do not match ownership record"}
	}
	if name, ok := workspaceMount(c); !ok || name != r.VolumeName {
		return &errVolumeIdentity{volume: r.VolumeName, uid: r.ContainerUID, reason: fmt.Sprintf("container mounts %q at /workspace", name)}
	}
	return nil
}

// reportVolumeMismatch logs and, when the store supports it, audits a refused mount.
func (s *Server) reportVolumeMismatch(ctx context.Context, r ownershipRecord, cause error) {
	slog.Error("sandbox volume identity mismatch; refusing to mount", "sandbox", r.SandboxID, "container_uid", r.ContainerUID, "volume", r.VolumeName, "err", cause)
	rec, ok := s.store.(auditRecorder)
	if !ok {
		return
	}
	target := "container:" + r.ContainerUID
	if r.SandboxID != "" {
		target = "sandbox:" + r.SandboxID
	}
	entry := audit.Entry{Actor: "system:sandboxd", Action: volumeMismatchAction, Target: target, Detail: map[string]any{"container_uid": r.ContainerUID, "volume": r.VolumeName, "engine_id": r.EngineID, "reason": cause.Error()}}
	if err := rec.RecordAudit(context.WithoutCancel(ctx), entry); err != nil {
		slog.Error("audit volume identity mismatch", "container_uid", r.ContainerUID, "err", err)
	}
}

func volumeMismatchHTTP(err error) error {
	return httpx.Errf(http.StatusConflict, "volume_identity_mismatch", "沙箱卷身份核验失败: %v", err)
}

func createFailureAudit(r ownershipRecord, stage string, cause error) audit.Entry {
	target := "container:" + r.ContainerUID
	if r.SandboxID != "" {
		target = "sandbox:" + r.SandboxID
	}
	return audit.Entry{Actor: "system:sandboxd", Action: createFailedAction, Target: target, Detail: map[string]any{"container_uid": r.ContainerUID, "volume": r.VolumeName, "engine_id": r.EngineID, "owner_daemon_id": r.OwnerDaemonID, "sandbox_id": r.SandboxID, "stage": stage, "error": cause.Error()}}
}

// failCreate is called after the ownership row exists and any later creation
// step failed. It records the deletion intent, removes every resource that
// carries the record's nonce and finalizes the row as destroyed. When any
// step fails the row stays in creating/destroying for this daemon, which the
// next reconciliation pass retries.
func (s *Server) failCreate(ctx context.Context, rec ownershipRecord, containerID, stage string, cause error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), createCleanupTimeout)
	defer cancel()
	c := createCleaner{store: s.store, docker: s.client, engineID: s.engineID, daemonID: s.daemonID}
	err := c.cleanup(ctx, &rec, containerID, stage, cause)
	if err != nil {
		slog.Error("sandbox creation cleanup incomplete; left for reconciliation", "container_uid", rec.ContainerUID, "stage", stage, "err", err)
	}
	return err
}

type createCleaner struct {
	store              ownershipStore
	docker             dockerClient
	engineID, daemonID string
}

// cleanup transitions rec into an owned deletion intent (unless it already is
// one) and purges its resources. A failed DB transition still attempts the
// Docker removal so no runtime resources are left behind, but the row then
// remains 'creating' for reconciliation.
func (c createCleaner) cleanup(ctx context.Context, rec *ownershipRecord, containerID, stage string, cause error) error {
	store, ok := c.store.(createFailureStore)
	if !ok {
		return fmt.Errorf("ownership store does not support creation failure cleanup")
	}
	marked := rec.State == "destroying"
	var errs []error
	if !marked {
		entry := createFailureAudit(*rec, stage, cause)
		if err := store.FailCreating(ctx, c.engineID, rec.ContainerUID, c.daemonID, containerID, entry); err != nil {
			errs = append(errs, fmt.Errorf("record creation failure: %w", err))
		} else {
			marked = true
			rec.State, rec.SandboxID, rec.DeleteAudit = "destroying", "", &entry
			if containerID != "" {
				rec.DockerContainerID = containerID
			}
		}
	}
	if err := c.purge(ctx, rec, containerID, marked); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// purge removes containers and the volume that carry the record's nonce. A
// volume whose labels do not match is never removed.
func (c createCleaner) purge(ctx context.Context, rec *ownershipRecord, containerID string, marked bool) error {
	retry, _ := c.store.(deleteRetryStore)
	if marked && retry == nil {
		return fmt.Errorf("ownership store does not support safe deletion")
	}
	if marked {
		if err := retry.SetDeleteRetryable(ctx, c.engineID, rec.ContainerUID, c.daemonID, false); err != nil {
			return err
		}
	}
	targets := map[string]bool{}
	if containerID != "" {
		targets[containerID] = true
	}
	if rec.DockerContainerID != "" {
		targets[rec.DockerContainerID] = true
	}
	var errs []error
	containers, err := c.docker.listContainers(ctx)
	if err != nil {
		errs = append(errs, fmt.Errorf("discover containers: %w", err))
	}
	for _, ct := range containers {
		if containerOwned(ct, *rec, c.engineID) {
			targets[ct.ID] = true
		}
	}
	for id := range targets {
		if err := c.docker.remove(ctx, id); err != nil {
			errs = append(errs, fmt.Errorf("remove container %s: %w", id, err))
		}
	}
	if len(errs) == 0 {
		v, err := c.docker.inspectVolume(ctx, rec.VolumeName)
		switch {
		case IsDockerNotFound(err):
		case err != nil:
			errs = append(errs, fmt.Errorf("inspect volume %s: %w", rec.VolumeName, err))
		case volumeOwned(v, *rec, c.engineID) != nil:
			slog.Warn("volume with recorded name is not owned by failed creation; left untouched", "container_uid", rec.ContainerUID, "volume", rec.VolumeName)
		default:
			if err := c.docker.removeVolume(ctx, rec.VolumeName); err != nil {
				errs = append(errs, fmt.Errorf("remove volume %s: %w", rec.VolumeName, err))
			}
		}
	}
	if len(errs) != 0 || !marked {
		return errors.Join(errs...)
	}
	if err := retry.SetDeleteRetryable(ctx, c.engineID, rec.ContainerUID, c.daemonID, true); err != nil {
		return err
	}
	return retry.MarkDestroyedAndAudit(ctx, c.engineID, rec.ContainerUID, c.daemonID)
}

// failedCreation reports whether a record is an incomplete creation owned by
// this daemon. Creation and reconciliation are serialized by reconcileMu, so a
// 'creating' row owned by the reconciling daemon has no call in flight.
func failedCreation(r ownershipRecord, engine, daemon string) bool {
	if r.EngineID != engine || r.OwnerDaemonID != daemon {
		return false
	}
	return r.State == "creating" || (r.State == "destroying" && r.DeleteAudit != nil && r.DeleteAudit.Action == createFailedAction)
}
