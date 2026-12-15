package sandboxd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/db"
)

type ownershipRecord struct {
	ContainerUID, EngineID, OwnerDaemonID, DockerContainerID, VolumeName, Image string
	State, SandboxID, TaskID, BotID                                             string
	Limits                                                                      Limits
	DeleteRetryable                                                             bool
	DeleteAudit                                                                 *audit.Entry
	CreatedAt, UpdatedAt                                                        time.Time
	ClaimedAt, DestroyedAt                                                      *time.Time
	QuarantineReason                                                            string
	QuarantinedAt                                                               *time.Time
}

type ownershipStore interface {
	InsertCreating(context.Context, ownershipRecord) error
	CompleteCreating(context.Context, string, string, string, string) error
	ClaimPooled(context.Context, string, string, string, string, string, string, Limits) (*ownershipRecord, error)
	Adopt(context.Context, string, string, string, string) (bool, error)
	GetBySandbox(context.Context, string) (*ownershipRecord, error)
	MarkDestroying(context.Context, string, string) (bool, error)
	MarkDestroyed(context.Context, string, string) error
	Snapshot(context.Context) (*ownershipSnapshot, error)
}

type ownershipSnapshot struct {
	Containers    map[string]ownershipRecord
	Sandboxes     map[string]bool // A present key is true only when the sandbox is destroyed.
	FinishedTasks map[string]bool
}

type pgOwnershipStore struct{ pool *pgxpool.Pool }

func (s *pgOwnershipStore) InsertCreating(ctx context.Context, r ownershipRecord) error {
	if r.EngineID == "" || r.OwnerDaemonID == "" {
		return errors.New("engine and daemon identity are required")
	}
	b, err := json.Marshal(r.Limits)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO sandbox_containers(container_uid,engine_id,owner_daemon_id,volume_name,image,state,sandbox_id,task_id,bot_id,limits) VALUES($1,$2,$3,$4,$5,'creating',NULLIF($6,''),NULLIF($7,'')::uuid,NULLIF($8,'')::uuid,$9)`, r.ContainerUID, r.EngineID, r.OwnerDaemonID, r.VolumeName, r.Image, r.SandboxID, r.TaskID, r.BotID, b)
	return err
}

func (s *pgOwnershipStore) CompleteCreating(ctx context.Context, engine, uid, container, state string) error {
	if state != "pooled" && state != "claimed" {
		return fmt.Errorf("invalid creation state %q", state)
	}
	tag, err := s.pool.Exec(ctx, `UPDATE sandbox_containers SET docker_container_id=$3,state=$4,claimed_at=CASE WHEN $4='claimed' THEN COALESCE(claimed_at,now()) ELSE claimed_at END,updated_at=now() WHERE engine_id=$1 AND container_uid=$2 AND state='creating' AND (($4='pooled' AND sandbox_id IS NULL) OR ($4='claimed' AND sandbox_id IS NOT NULL))`, engine, uid, container, state)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("container %s cannot complete creation", uid)
	}
	return nil
}

const ownershipColumns = `container_uid,engine_id,owner_daemon_id,docker_container_id,volume_name,image,state,COALESCE(sandbox_id,''),COALESCE(task_id::text,''),COALESCE(bot_id::text,''),limits,created_at,updated_at,claimed_at,destroyed_at,delete_retryable,delete_audit,quarantine_reason,quarantined_at`

func scanOwnership(row pgx.Row) (*ownershipRecord, error) {
	var r ownershipRecord
	var b, event []byte
	if err := row.Scan(&r.ContainerUID, &r.EngineID, &r.OwnerDaemonID, &r.DockerContainerID, &r.VolumeName, &r.Image, &r.State, &r.SandboxID, &r.TaskID, &r.BotID, &b, &r.CreatedAt, &r.UpdatedAt, &r.ClaimedAt, &r.DestroyedAt, &r.DeleteRetryable, &event, &r.QuarantineReason, &r.QuarantinedAt); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &r.Limits); err != nil {
		return nil, err
	}
	if len(event) != 0 {
		var e audit.Entry
		if err := json.Unmarshal(event, &e); err != nil {
			return nil, err
		}
		r.DeleteAudit = &e
	}
	return &r, nil
}

func (s *pgOwnershipStore) ClaimPooled(ctx context.Context, engine, daemon, image, id, task, bot string, limits Limits) (*ownershipRecord, error) {
	if engine == "" || daemon == "" || id == "" {
		return nil, errors.New("engine, daemon and sandbox identity are required")
	}
	b, err := json.Marshal(limits)
	if err != nil {
		return nil, err
	}
	r, err := scanOwnership(s.pool.QueryRow(ctx, `UPDATE sandbox_containers SET state='claimed',sandbox_id=$4,task_id=NULLIF($5,'')::uuid,bot_id=NULLIF($6,'')::uuid,limits=$7,claimed_at=COALESCE(claimed_at,now()),updated_at=now() WHERE container_uid=(SELECT container_uid FROM sandbox_containers WHERE engine_id=$1 AND owner_daemon_id=$2 AND image=$3 AND state='pooled' AND sandbox_id IS NULL ORDER BY created_at,container_uid FOR UPDATE SKIP LOCKED LIMIT 1) AND state='pooled' RETURNING `+ownershipColumns, engine, daemon, image, id, task, bot, b))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return r, err
}
func (s *pgOwnershipStore) Adopt(ctx context.Context, engine, uid, oldDaemon, newDaemon string) (bool, error) {
	if engine == "" || uid == "" || oldDaemon == "" || newDaemon == "" {
		return false, errors.New("engine, container and daemon identities are required")
	}
	tag, err := s.pool.Exec(ctx, `UPDATE sandbox_containers SET owner_daemon_id=$4,updated_at=now() WHERE engine_id=$1 AND container_uid=$2 AND owner_daemon_id=$3 AND state='claimed'`, engine, uid, oldDaemon, newDaemon)
	return tag.RowsAffected() == 1, err
}
func (s *pgOwnershipStore) GetBySandbox(ctx context.Context, id string) (*ownershipRecord, error) {
	r, err := scanOwnership(s.pool.QueryRow(ctx, `SELECT `+ownershipColumns+` FROM sandbox_containers WHERE sandbox_id=$1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return r, err
}
func (s *pgOwnershipStore) MarkDestroying(ctx context.Context, engine, uid string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE sandbox_containers SET state='destroying',updated_at=now() WHERE engine_id=$1 AND container_uid=$2 AND state<>'destroyed'`, engine, uid)
	return tag.RowsAffected() == 1, err
}
func (s *pgOwnershipStore) MarkDestroyed(ctx context.Context, engine, uid string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE sandbox_containers SET state='destroyed',destroyed_at=COALESCE(destroyed_at,now()),updated_at=now() WHERE engine_id=$1 AND container_uid=$2 AND state IN ('destroying','destroyed')`, engine, uid)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("container %s not eligible for destroyed transition", uid)
	}
	return nil
}

// FailCreating moves a resource whose creation failed into an owned deletion
// intent. The sandbox ID is released so the caller may retry the claim, and the
// audit event carries the original sandbox identity.
func (s *pgOwnershipStore) FailCreating(ctx context.Context, engine, uid, daemon, container string, entry audit.Entry) error {
	if engine == "" || uid == "" || daemon == "" || entry.Action == "" || entry.Actor == "" {
		return errors.New("engine, container, daemon and audit identity are required")
	}
	b, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `UPDATE sandbox_containers SET state='destroying',sandbox_id=NULL,docker_container_id=CASE WHEN $4<>'' THEN $4 ELSE docker_container_id END,delete_audit=COALESCE(delete_audit,$5::jsonb),delete_retryable=false,updated_at=now() WHERE engine_id=$1 AND container_uid=$2 AND owner_daemon_id=$3 AND state IN ('creating','pooled','claimed')`, engine, uid, daemon, container, b)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("container %s not eligible for creation failure", uid)
	}
	return nil
}

// Quarantine moves a pooled or claimed resource whose volume identity could not
// be proven into the quarantined state and appends the audit event in the same
// transaction. The runtime resources are left in place for forensics. When
// releaseSandbox is set the sandbox ID is unbound so a fresh sandbox can take it.
func (s *pgOwnershipStore) Quarantine(ctx context.Context, engine, uid, daemon string, releaseSandbox bool, reason string, entry audit.Entry) error {
	if engine == "" || uid == "" || daemon == "" || entry.Action == "" || entry.Actor == "" {
		return errors.New("engine, container, daemon and audit identity are required")
	}
	return db.Tx(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE sandbox_containers SET state='quarantined',owner_daemon_id=$3,quarantine_reason=$4,quarantined_at=now(),sandbox_id=CASE WHEN $5 THEN NULL ELSE sandbox_id END,updated_at=now() WHERE engine_id=$1 AND container_uid=$2 AND state IN ('pooled','claimed')`, engine, uid, daemon, reason, releaseSandbox)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return fmt.Errorf("container %s not eligible for quarantine", uid)
		}
		return audit.Append(ctx, tx, entry)
	})
}

// BeginPurge turns an administrator-confirmed purge of a quarantined resource
// into an owned deletion intent carrying the administrator's audit event.
func (s *pgOwnershipStore) BeginPurge(ctx context.Context, engine, uid, daemon string, entry audit.Entry) error {
	if engine == "" || uid == "" || daemon == "" || entry.Action == "" || entry.Actor == "" {
		return errors.New("engine, container, daemon and audit identity are required")
	}
	b, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `UPDATE sandbox_containers SET state='destroying',owner_daemon_id=$3,sandbox_id=NULL,delete_audit=$4::jsonb,delete_retryable=false,updated_at=now() WHERE engine_id=$1 AND container_uid=$2 AND state='quarantined'`, engine, uid, daemon, b)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("container %s is not quarantined", uid)
	}
	return nil
}

// RecordAudit appends a standalone audit event.
func (s *pgOwnershipStore) RecordAudit(ctx context.Context, entry audit.Entry) error {
	return audit.Record(ctx, s.pool, entry)
}

// TransferPooledForDeletion requires the host lock and leaves predecessor in-flight deletions quarantined.
func (s *pgOwnershipStore) TransferPooledForDeletion(ctx context.Context, engine, uid, oldDaemon, newDaemon string) (bool, error) {
	if engine == "" || uid == "" || oldDaemon == "" || newDaemon == "" || oldDaemon == newDaemon {
		return false, errors.New("distinct daemon and resource identities are required")
	}
	tag, err := s.pool.Exec(ctx, `UPDATE sandbox_containers SET owner_daemon_id=$4,state='destroying',delete_retryable=false,updated_at=now() WHERE engine_id=$1 AND container_uid=$2 AND owner_daemon_id=$3 AND state='pooled' AND sandbox_id IS NULL`, engine, uid, oldDaemon, newDaemon)
	return tag.RowsAffected() == 1, err
}

// PrepareDelete persists the event before deletion; it never replaces a previous event.
func (s *pgOwnershipStore) PrepareDelete(ctx context.Context, engine, uid, daemon string, entry audit.Entry) error {
	if engine == "" || uid == "" || daemon == "" || entry.Action == "" || entry.Actor == "" {
		return errors.New("engine, container, daemon and audit identity are required")
	}
	b, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `UPDATE sandbox_containers SET delete_audit=COALESCE(delete_audit,$4::jsonb),updated_at=now() WHERE engine_id=$1 AND container_uid=$2 AND owner_daemon_id=$3 AND state='destroying' AND (delete_audit IS NULL OR delete_audit=$4::jsonb)`, engine, uid, daemon, b)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("container %s not eligible for delete preparation", uid)
	}
	return nil
}

// SetDeleteRetryable clears the marker before every Docker call; it may be set only after a deterministic failure or confirmed completion.
func (s *pgOwnershipStore) SetDeleteRetryable(ctx context.Context, engine, uid, daemon string, retryable bool) error {
	if engine == "" || uid == "" || daemon == "" {
		return errors.New("engine, container and daemon identities are required")
	}
	tag, err := s.pool.Exec(ctx, `UPDATE sandbox_containers SET delete_retryable=$4,updated_at=now() WHERE engine_id=$1 AND container_uid=$2 AND owner_daemon_id=$3 AND state='destroying' AND delete_audit IS NOT NULL`, engine, uid, daemon, retryable)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("container %s not eligible for delete retry", uid)
	}
	return nil
}

// MarkDestroyedAndAudit consumes the persisted event in the transition transaction.
func (s *pgOwnershipStore) MarkDestroyedAndAudit(ctx context.Context, engine, uid, daemon string) error {
	if engine == "" || uid == "" || daemon == "" {
		return errors.New("engine, container and daemon identities are required")
	}
	return db.Tx(ctx, s.pool, func(tx pgx.Tx) error {
		var state, owner string
		var retryable bool
		var event []byte
		err := tx.QueryRow(ctx, `SELECT state,owner_daemon_id,delete_retryable,delete_audit FROM sandbox_containers WHERE engine_id=$1 AND container_uid=$2 FOR UPDATE`, engine, uid).Scan(&state, &owner, &retryable, &event)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("container %s not eligible for destroyed transition", uid)
		}
		if err != nil {
			return err
		}
		if owner != daemon {
			return fmt.Errorf("container %s owned by another daemon", uid)
		}
		if state == "destroyed" {
			return nil
		}
		if state != "destroying" || !retryable || len(event) == 0 {
			return fmt.Errorf("container %s not eligible for destroyed transition", uid)
		}
		var entry audit.Entry
		if err = json.Unmarshal(event, &entry); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE sandbox_containers SET state='destroyed',destroyed_at=COALESCE(destroyed_at,now()),updated_at=now(),delete_retryable=false WHERE engine_id=$1 AND container_uid=$2`, engine, uid); err != nil {
			return err
		}
		return audit.Append(ctx, tx, entry)
	})
}
func (s *pgOwnershipStore) Snapshot(ctx context.Context) (*ownershipSnapshot, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	out := &ownershipSnapshot{Containers: map[string]ownershipRecord{}, Sandboxes: map[string]bool{}, FinishedTasks: map[string]bool{}}
	rows, err := tx.Query(ctx, `SELECT `+ownershipColumns+` FROM sandbox_containers`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		r, e := scanOwnership(rows)
		if e != nil {
			rows.Close()
			return nil, e
		}
		out.Containers[r.ContainerUID] = *r
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, `SELECT id,destroyed_at IS NOT NULL FROM sandboxes`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id string
		var dead bool
		if err = rows.Scan(&id, &dead); err != nil {
			rows.Close()
			return nil, err
		}
		out.Sandboxes[id] = dead
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, `SELECT id::text FROM tasks WHERE finished_at IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		out.FinishedTasks[id] = true
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	return out, nil
}
