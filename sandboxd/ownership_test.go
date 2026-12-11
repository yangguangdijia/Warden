package sandboxd

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/db"
	"reflect"
	"testing"
	"time"
)

type ownershipTestRow struct {
	values []any
	err    error
}

func (r ownershipTestRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	for i, v := range r.values {
		reflect.ValueOf(dest[i]).Elem().Set(reflect.ValueOf(v))
	}
	return nil
}
func TestScanOwnership(t *testing.T) {
	now := time.Now().UTC()
	var destroyed *time.Time
	row := ownershipTestRow{values: []any{"ctr-1", "engine-1", "daemon-1", "docker-1", "vol-1", "image", "claimed", "sbx-1", "task-1", "bot-1", []byte(`{"memoryMB":256}`), now, now, &now, destroyed, false, []byte(nil)}}
	r, err := scanOwnership(row)
	if err != nil {
		t.Fatal(err)
	}
	if r.ContainerUID != "ctr-1" || r.EngineID != "engine-1" || r.OwnerDaemonID != "daemon-1" || r.State != "claimed" || r.SandboxID != "sbx-1" || r.Limits.MemoryMB != 256 || r.ClaimedAt == nil || !r.ClaimedAt.Equal(now) {
		t.Fatalf("unexpected record: %+v", r)
	}
	var unclaimed *time.Time
	row.values[13] = unclaimed
	if r, err := scanOwnership(row); err != nil || r.ClaimedAt != nil {
		t.Fatalf("unclaimed timestamp: record=%+v err=%v", r, err)
	}
	row.values[10] = []byte(`{bad`)
	if _, err = scanOwnership(row); err == nil {
		t.Fatal("invalid JSON accepted")
	}
	want := errors.New("scan failed")
	if _, err = scanOwnership(ownershipTestRow{err: want}); !errors.Is(err, want) {
		t.Fatalf("got %v", err)
	}
}
func TestOwnershipRejectsMissingIdentity(t *testing.T) {
	s := &pgOwnershipStore{}
	if err := s.InsertCreating(context.Background(), ownershipRecord{EngineID: "engine"}); err == nil {
		t.Fatal("missing owner accepted")
	}
	if _, err := s.ClaimPooled(context.Background(), "engine", "", "image", "sandbox", "", "", Limits{}); err == nil {
		t.Fatal("missing claim owner accepted")
	}
	if _, err := s.Adopt(context.Background(), "engine", "uid", "old", ""); err == nil {
		t.Fatal("missing adopt owner accepted")
	}
}
func TestMarkDestroyedAndAuditPostgres(t *testing.T) {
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
	uid := fmt.Sprintf("atomic-test-%d", time.Now().UnixNano())
	_, err = pool.Exec(ctx, `INSERT INTO sandbox_containers(container_uid,engine_id,owner_daemon_id,volume_name,image,state) VALUES($1,'engine','daemon','volume','image','destroying')`, uid)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(ctx, `DELETE FROM sandbox_containers WHERE container_uid=$1`, uid)
	s := &pgOwnershipStore{pool: pool}
	entry := audit.Entry{Actor: "system:sandboxd", Action: "test.destroy", Target: uid}
	if err = s.PrepareDelete(ctx, "engine", uid, "daemon", entry); err != nil {
		t.Fatal(err)
	}
	if err = s.SetDeleteRetryable(ctx, "engine", uid, "other", true); err == nil {
		t.Fatal("wrong daemon accepted")
	}
	if err = s.SetDeleteRetryable(ctx, "engine", uid, "daemon", true); err != nil {
		t.Fatal(err)
	}
	if err = s.SetDeleteRetryable(ctx, "engine", uid, "daemon", false); err != nil {
		t.Fatal(err)
	}
	var state string
	var retry bool
	check := func(wantState string, wantRetry bool) {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT state,delete_retryable FROM sandbox_containers WHERE container_uid=$1`, uid).Scan(&state, &retry); err != nil || state != wantState || retry != wantRetry {
			t.Fatalf("state=%s retry=%v err=%v", state, retry, err)
		}
	}
	check("destroying", false)
	if err = s.SetDeleteRetryable(ctx, "engine", uid, "daemon", true); err != nil {
		t.Fatal(err)
	}
	if err = s.MarkDestroyedAndAudit(ctx, "engine", uid, "other"); err == nil {
		t.Fatal("wrong daemon finalized")
	}
	check("destroying", true)
	for i := 0; i < 2; i++ {
		if err = s.MarkDestroyedAndAudit(ctx, "engine", uid, "daemon"); err != nil {
			t.Fatal(err)
		}
	}
	var count int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action=$1 AND target=$2`, entry.Action, uid).Scan(&count); err != nil || count != 1 {
		t.Fatalf("audit count=%d err=%v", count, err)
	}
	check("destroyed", false)
}
func TestCompleteCreatingRejectsInvalidState(t *testing.T) {
	s := &pgOwnershipStore{}
	for _, state := range []string{"creating", "destroying", "destroyed", "other"} {
		if err := s.CompleteCreating(context.Background(), "engine", "uid", "docker", state); err == nil {
			t.Errorf("accepted %q", state)
		}
	}
}
