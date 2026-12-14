package sandboxd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// purgeAction records an administrator-confirmed removal of quarantined resources.
const purgeAction = "sandbox.quarantine.purged"

const (
	quarantineStageWarm    = "warm_claim"
	quarantineStageReclaim = "reclaim"
)

type quarantineStore interface {
	Quarantine(ctx context.Context, engine, uid, daemon string, releaseSandbox bool, reason string, entry audit.Entry) error
	BeginPurge(ctx context.Context, engine, uid, daemon string, entry audit.Entry) error
}

// QuarantinedResource is a resource held for review after its volume identity
// could not be proven. It is released only by an administrator purge.
type QuarantinedResource struct {
	ContainerUID string     `json:"containerUid"`
	SandboxID    string     `json:"sandboxId,omitempty"`
	ContainerID  string     `json:"containerId,omitempty"`
	Volume       string     `json:"volume"`
	Reason       string     `json:"reason"`
	Since        *time.Time `json:"since,omitempty"`
}

func quarantinedHTTP(id string, cause error) error {
	msg := "沙箱 %s 卷身份核验失败，已隔离；工作区保留待安全审查，请由上层决定失败或重新审批"
	if cause != nil {
		return httpx.Errf(http.StatusConflict, "sandbox_quarantined", msg+": %v", id, cause)
	}
	return httpx.Errf(http.StatusConflict, "sandbox_quarantined", msg, id)
}

// quarantine records the resource as quarantined together with the
// identity-mismatch audit event, then stops its container. The suspect volume
// is never removed here. The container already runs with networking disabled
// (NetworkMode none), so stopping it also cuts any remaining I/O.
func (s *Server) quarantine(ctx context.Context, r ownershipRecord, cause error, releaseSandbox bool, stage string) error {
	ctx = context.WithoutCancel(ctx)
	slog.Error("sandbox volume identity mismatch; quarantining", "sandbox", r.SandboxID, "container_uid", r.ContainerUID, "volume", r.VolumeName, "stage", stage, "err", cause)
	target := "container:" + r.ContainerUID
	if r.SandboxID != "" {
		target = "sandbox:" + r.SandboxID
	}
	entry := audit.Entry{Actor: "system:sandboxd", Action: volumeMismatchAction, Target: target, Detail: map[string]any{"container_uid": r.ContainerUID, "container_id": r.DockerContainerID, "volume": r.VolumeName, "engine_id": r.EngineID, "sandbox_id": r.SandboxID, "task_id": r.TaskID, "stage": stage, "outcome": "quarantined", "reason": cause.Error()}}
	qs, ok := s.store.(quarantineStore)
	var err error
	if !ok {
		err = errors.New("ownership store does not support quarantine")
	} else {
		err = qs.Quarantine(ctx, s.engineID, r.ContainerUID, s.daemonID, releaseSandbox, cause.Error(), entry)
	}
	if err != nil {
		// The event must not be lost even when the state transition failed.
		s.reportVolumeMismatch(ctx, r, cause)
		return fmt.Errorf("quarantine %s: %w", r.ContainerUID, err)
	}
	if r.SandboxID != "" {
		s.mu.Lock()
		delete(s.boxes, r.SandboxID)
		s.mu.Unlock()
	}
	if r.DockerContainerID != "" {
		kctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		if kerr := s.client.kill(kctx, r.DockerContainerID); kerr != nil && !IsDockerNotFound(kerr) {
			slog.Warn("stop quarantined container failed; record stays quarantined", "container_uid", r.ContainerUID, "container", r.DockerContainerID, "err", kerr)
		}
		cancel()
	}
	return nil
}

// PurgeResult reports what an administrator purge removed.
type PurgeResult struct {
	ContainerUID  string `json:"containerUid"`
	VolumeRemoved bool   `json:"volumeRemoved"`
}

func purgeable(r ownershipRecord, engine, daemon string) bool {
	if r.EngineID != engine {
		return false
	}
	return r.State == "quarantined" || (r.State == "destroying" && r.OwnerDaemonID == daemon && r.DeleteAudit != nil && r.DeleteAudit.Action == purgeAction)
}

// Purge removes a quarantined resource after an administrator confirmed it.
// key is the container UID, or the sandbox ID still bound to the record.
// The volume is removed unless its labels name another live record.
func (s *Server) Purge(ctx context.Context, key, actor, reason string) (PurgeResult, error) {
	if err := s.ready(); err != nil {
		return PurgeResult{}, err
	}
	if key == "" || !strings.HasPrefix(actor, "user:") {
		return PurgeResult{}, httpx.Errf(http.StatusBadRequest, "bad_request", "需要资源标识和管理员身份")
	}
	s.reconcileMu.Lock()
	defer s.reconcileMu.Unlock()
	find := func() (*ownershipRecord, *ownershipSnapshot, error) {
		snap, err := s.store.Snapshot(ctx)
		if err != nil {
			return nil, nil, err
		}
		for _, r := range snap.Containers {
			if (r.ContainerUID == key || (r.SandboxID != "" && r.SandboxID == key)) && purgeable(r, s.engineID, s.daemonID) {
				return &r, snap, nil
			}
		}
		return nil, snap, httpx.Errf(http.StatusNotFound, "not_quarantined", "%s 不是隔离中的沙箱资源", key)
	}
	rec, _, err := find()
	if err != nil {
		return PurgeResult{}, err
	}
	lockKey := rec.ContainerUID
	if rec.SandboxID != "" {
		lockKey = rec.SandboxID
	}
	lock := s.resourceLock(lockKey)
	lock.Lock()
	defer lock.Unlock()
	rec, snap, err := find()
	if err != nil {
		return PurgeResult{}, err
	}
	res := PurgeResult{ContainerUID: rec.ContainerUID}
	if rec.State == "quarantined" {
		qs, ok := s.store.(quarantineStore)
		if !ok {
			return res, errors.New("ownership store does not support quarantine")
		}
		target := "container:" + rec.ContainerUID
		if rec.SandboxID != "" {
			target = "sandbox:" + rec.SandboxID
		}
		entry := audit.Entry{Actor: actor, Action: purgeAction, Target: target, Detail: map[string]any{"container_uid": rec.ContainerUID, "container_id": rec.DockerContainerID, "volume": rec.VolumeName, "engine_id": rec.EngineID, "sandbox_id": rec.SandboxID, "quarantine_reason": rec.QuarantineReason, "reason": reason}}
		if err := qs.BeginPurge(ctx, s.engineID, rec.ContainerUID, s.daemonID, entry); err != nil {
			return res, err
		}
		rec.State, rec.OwnerDaemonID, rec.DeleteAudit, rec.SandboxID = "destroying", s.daemonID, &entry, ""
	}
	targets := map[string]bool{}
	if rec.DockerContainerID != "" {
		targets[rec.DockerContainerID] = true
	}
	containers, err := s.client.listContainers(ctx)
	if err != nil {
		return res, fmt.Errorf("discover containers: %w", err)
	}
	for _, c := range containers {
		if containerOwned(c, *rec, s.engineID) {
			targets[c.ID] = true
		}
	}
	for id := range targets {
		if err := s.deleteDockerCall(ctx, rec, func() error { return s.client.remove(ctx, id) }); err != nil {
			return res, fmt.Errorf("remove container %s: %w", id, err)
		}
	}
	v, err := s.client.inspectVolume(ctx, rec.VolumeName)
	switch {
	case IsDockerNotFound(err):
	case err != nil:
		return res, fmt.Errorf("inspect volume %s: %w", rec.VolumeName, err)
	default:
		other := v.Labels["io.warden.container_uid"]
		if o, ok := snap.Containers[other]; other != "" && other != rec.ContainerUID && ok && o.State != "destroyed" {
			slog.Warn("quarantined volume belongs to another live record; left untouched", "container_uid", rec.ContainerUID, "volume", rec.VolumeName, "owner", other)
			break
		}
		if err := s.deleteDockerCall(ctx, rec, func() error { return s.client.removeVolume(ctx, rec.VolumeName) }); err != nil {
			return res, fmt.Errorf("remove volume %s: %w", rec.VolumeName, err)
		}
		res.VolumeRemoved = true
	}
	if err := s.setDeleteRetryable(ctx, rec, true); err != nil {
		return res, err
	}
	if err := s.finalizeDelete(ctx, rec); err != nil {
		return res, err
	}
	return res, nil
}

func (s *Server) purge(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		Actor  string `json:"actor"`
		Reason string `json:"reason"`
	}
	if err := httpx.Decode(r, 1<<14, &req); err != nil {
		return err
	}
	res, err := s.Purge(r.Context(), r.PathValue("id"), req.Actor, req.Reason)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusOK, res)
	return nil
}
