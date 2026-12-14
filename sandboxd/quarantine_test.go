package sandboxd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/db"
	"github.com/yangguangdijia/warden/internal/httpx"
)

// identityTampers break one part of the claim-time identity proof.
var identityTampers = map[string]func(d *memDocker){
	"volume labels": func(d *memDocker) {
		d.volumes["vol-uid"] = dockerVolume{Name: "vol-uid", Labels: reconcileLabels("someone-else")}
	},
	"volume missing": func(d *memDocker) { delete(d.volumes, "vol-uid") },
	"mount": func(d *memDocker) {
		c := d.containers["docker"]
		c.Mounts = workspaceMounts("vol-other")
		d.containers["docker"] = c
	},
	"container labels": func(d *memDocker) {
		c := d.containers["docker"]
		c.Labels = reconcileLabels("someone-else")
		d.containers["docker"] = c
	},
	"container missing": func(d *memDocker) { delete(d.containers, "docker") },
}

func seedRuntime(st *memStore, d *memDocker, state, sandboxID string) {
	st.rows["uid"] = ownershipRecord{ContainerUID: "uid", EngineID: "engine", OwnerDaemonID: "now", DockerContainerID: "docker", VolumeName: "vol-uid", Image: "image", State: state, SandboxID: sandboxID, TaskID: "task", BotID: "bot", Limits: DefaultLimits}
	if state == "pooled" {
		r := st.rows["uid"]
		r.TaskID, r.BotID = "", ""
		st.rows["uid"] = r
	}
	d.containers["docker"] = dockerContainer{ID: "docker", State: "running", Labels: reconcileLabels("uid"), Mounts: workspaceMounts("vol-uid")}
	d.volumes["vol-uid"] = dockerVolume{Name: "vol-uid", Labels: reconcileLabels("uid")}
}

func claim(t *testing.T, s *Server) (map[string]any, error) {
	t.Helper()
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", strings.NewReader(`{"sandboxId":"sbx-1","taskId":"task","botId":"bot","image":"image"}`))
	if err := s.create(w, req); err != nil {
		return nil, err
	}
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return out, nil
}

func (d *memDocker) count(op string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, c := range d.calls {
		if c == op {
			n++
		}
	}
	return n
}

func TestWarmClaimMismatchQuarantinesAndRebuilds(t *testing.T) {
	for name, tamper := range identityTampers {
		t.Run(name, func(t *testing.T) {
			st, d := newMemStore(), newMemDocker()
			seedRuntime(st, d, "pooled", "")
			tamper(d)
			_, hadVolume := d.volumes["vol-uid"]
			s := newCleanupServer(st, d)
			out, err := claim(t, s)
			if err != nil || out["rebuilt"] != true || out["warm"] != false {
				t.Fatalf("out=%v err=%v", out, err)
			}
			old := st.rows["uid"]
			if old.State != "quarantined" || old.SandboxID != "" || old.QuarantineReason == "" {
				t.Fatalf("old=%+v", old)
			}
			fresh, _ := st.GetBySandbox(context.Background(), "sbx-1")
			if fresh == nil || fresh.ContainerUID == "uid" || fresh.State != "claimed" || fresh.VolumeName == "vol-uid" || s.boxes["sbx-1"].Container != fresh.DockerContainerID {
				t.Fatalf("fresh=%+v box=%+v", fresh, s.boxes["sbx-1"])
			}
			// The suspect volume is kept for forensics; nothing is removed.
			if _, ok := d.volumes["vol-uid"]; ok != hadVolume || d.called("remove") || d.called("removeVolume") {
				t.Fatalf("suspect resources touched: calls=%v", d.calls)
			}
			if _, ok := d.containers["docker"]; ok && d.containers["docker"].State != "exited" {
				t.Fatalf("quarantined container not stopped: %+v", d.containers["docker"])
			}
			// Claim verification inspects one container instead of listing all.
			if d.called("listContainers") || d.count("create") != 1 {
				t.Fatalf("calls=%v", d.calls)
			}
			if len(st.audits) != 1 || st.audits[0].Action != volumeMismatchAction || st.audits[0].Target != "sandbox:sbx-1" || st.audits[0].Detail["outcome"] != "quarantined" || st.audits[0].Detail["stage"] != quarantineStageWarm {
				t.Fatalf("audits=%+v", st.audits)
			}
		})
	}
}

func TestWarmClaimRebuildFailureCleansUpOnce(t *testing.T) {
	for _, mode := range []string{"start", "foreign volume"} {
		t.Run(mode, func(t *testing.T) {
			st, d := newMemStore(), newMemDocker()
			seedRuntime(st, d, "pooled", "")
			identityTampers["mount"](d)
			if mode == "start" {
				d.fail["start"] = errTransport
			} else {
				d.foreignLabel = true
			}
			s := newCleanupServer(st, d)
			if _, err := claim(t, s); err == nil {
				t.Fatal("expected failure")
			}
			if st.rows["uid"].State != "quarantined" || s.boxes["sbx-1"] != nil {
				t.Fatalf("old=%+v", st.rows["uid"])
			}
			// Exactly one rebuild attempt, cleaned up by the creation path.
			if d.count("createVolume") != 1 || len(st.rows) != 2 {
				t.Fatalf("calls=%v rows=%d", d.calls, len(st.rows))
			}
			for uid, r := range st.rows {
				if uid != "uid" && (r.State != "destroyed" || r.DeleteAudit == nil || r.DeleteAudit.Action != createFailedAction) {
					t.Fatalf("rebuild row=%+v", r)
				}
			}
			if got, _ := st.GetBySandbox(context.Background(), "sbx-1"); got != nil {
				t.Fatalf("sandbox ID still bound: %+v", got)
			}
		})
	}
}

func TestReclaimMismatchQuarantinesWithoutReplacement(t *testing.T) {
	for name, tamper := range identityTampers {
		t.Run(name, func(t *testing.T) {
			st, d := newMemStore(), newMemDocker()
			seedRuntime(st, d, "claimed", "sbx-1")
			tamper(d)
			s := newCleanupServer(st, d)
			s.boxes["sbx-1"] = &sandboxState{ID: "sbx-1"}
			_, err := claim(t, s)
			var he *httpx.Error
			if !errors.As(err, &he) || he.Code != "sandbox_quarantined" || he.Status != http.StatusConflict {
				t.Fatalf("err=%#v", err)
			}
			r := st.rows["uid"]
			if r.State != "quarantined" || r.SandboxID != "sbx-1" || len(st.rows) != 1 || d.called("createVolume") || s.boxes["sbx-1"] != nil {
				t.Fatalf("row=%+v rows=%d calls=%v", r, len(st.rows), d.calls)
			}
			if len(st.audits) != 1 || st.audits[0].Detail["stage"] != quarantineStageReclaim {
				t.Fatalf("audits=%+v", st.audits)
			}
			// Later claims keep reporting the quarantine; finish leaves it intact.
			if _, err := claim(t, s); !errors.As(err, &he) || he.Code != "sandbox_quarantined" {
				t.Fatalf("retry err=%v", err)
			}
			if _, _, err := s.finish(context.Background(), "sbx-1", true); err != nil || st.rows["uid"].State != "quarantined" || d.called("remove") || d.called("removeVolume") {
				t.Fatalf("finish err=%v row=%+v calls=%v", err, st.rows["uid"], d.calls)
			}
		})
	}
}

func TestQuarantineFailureInjection(t *testing.T) {
	t.Run("store down", func(t *testing.T) {
		st, d := newMemStore(), newMemDocker()
		seedRuntime(st, d, "pooled", "")
		identityTampers["volume labels"](d)
		st.failQuarantine = errors.New("db down")
		s := newCleanupServer(st, d)
		_, err := claim(t, s)
		var he *httpx.Error
		if !errors.As(err, &he) || he.Code != "volume_identity_mismatch" || d.called("createVolume") || d.called("kill") {
			t.Fatalf("err=%v calls=%v", err, d.calls)
		}
		// The event is still audited when the transition failed.
		if len(st.audits) != 1 || st.audits[0].Action != volumeMismatchAction {
			t.Fatalf("audits=%+v", st.audits)
		}
	})
	t.Run("kill fails", func(t *testing.T) {
		st, d := newMemStore(), newMemDocker()
		seedRuntime(st, d, "pooled", "")
		identityTampers["mount"](d)
		d.fail["kill"] = errTransport
		s := newCleanupServer(st, d)
		if out, err := claim(t, s); err != nil || out["rebuilt"] != true || st.rows["uid"].State != "quarantined" {
			t.Fatalf("out=%v err=%v", out, err)
		}
	})
	t.Run("inspect transport error", func(t *testing.T) {
		st, d := newMemStore(), newMemDocker()
		seedRuntime(st, d, "pooled", "")
		d.fail["inspectContainer"] = errTransport
		s := newCleanupServer(st, d)
		if _, err := claim(t, s); err == nil || isVolumeIdentityError(err) || st.rows["uid"].State == "quarantined" {
			t.Fatalf("err=%v row=%+v", err, st.rows["uid"])
		}
	})
}

func purgeRequest(s *Server, key, body string) (*httptest.ResponseRecorder, error) {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes/"+key+"/purge", strings.NewReader(body))
	req.SetPathValue("id", key)
	return w, s.purge(w, req)
}

func TestQuarantineReportedAndPurged(t *testing.T) {
	st, d := newMemStore(), newMemDocker()
	seedRuntime(st, d, "pooled", "")
	identityTampers["mount"](d)
	s := newCleanupServer(st, d)
	if _, err := claim(t, s); err != nil {
		t.Fatal(err)
	}
	report, err := s.ReconcileWithReport(context.Background())
	if err != nil || report.QuarantinedClaims != 1 || len(report.Quarantined) != 1 || report.Quarantined[0].ContainerUID != "uid" || report.Quarantined[0].Volume != "vol-uid" || report.Quarantined[0].Reason == "" {
		t.Fatalf("report=%+v err=%v", report, err)
	}
	if _, ok := d.containers["docker"]; !ok || d.called("remove") || d.called("removeVolume") {
		t.Fatalf("reconcile touched quarantined resources: %v", d.calls)
	}
	var he *httpx.Error
	if _, err := purgeRequest(s, "uid", `{"actor":"system:x"}`); !errors.As(err, &he) || he.Status != http.StatusBadRequest {
		t.Fatalf("non-user actor err=%v", err)
	}
	if _, err := purgeRequest(s, "nope", `{"actor":"user:admin"}`); !errors.As(err, &he) || he.Code != "not_quarantined" {
		t.Fatalf("unknown err=%v", err)
	}
	d.fail["remove"] = errTransport
	if _, err := purgeRequest(s, "uid", `{"actor":"user:admin","reason":"reviewed"}`); err == nil {
		t.Fatal("expected docker failure")
	}
	delete(d.fail, "remove")
	w, err := purgeRequest(s, "uid", `{"actor":"user:admin","reason":"reviewed"}`)
	if err != nil || !strings.Contains(w.Body.String(), `"volumeRemoved":true`) {
		t.Fatalf("purge err=%v body=%s", err, w.Body.String())
	}
	if _, ok := d.containers["docker"]; ok || d.volumes["vol-uid"].Name != "" || st.rows["uid"].State != "destroyed" {
		t.Fatalf("containers=%v volumes=%v row=%+v", d.containers, d.volumes, st.rows["uid"])
	}
	last := st.audits[len(st.audits)-1]
	if last.Action != purgeAction || last.Actor != "user:admin" || last.Detail["reason"] != "reviewed" {
		t.Fatalf("audit=%+v", last)
	}
	// The fresh sandbox built for the request is untouched.
	if fresh, _ := st.GetBySandbox(context.Background(), "sbx-1"); fresh == nil || fresh.State != "claimed" {
		t.Fatalf("fresh=%+v", fresh)
	}
}

func TestPurgeKeepsVolumeOfAnotherLiveRecord(t *testing.T) {
	st, d := newMemStore(), newMemDocker()
	seedRuntime(st, d, "claimed", "sbx-1")
	// The recorded volume name now carries a different live sandbox's nonce.
	st.rows["other"] = ownershipRecord{ContainerUID: "other", EngineID: "engine", OwnerDaemonID: "now", VolumeName: "vol-uid", State: "claimed", SandboxID: "sbx-2"}
	identityTampers["volume labels"](d)
	d.volumes["vol-uid"] = dockerVolume{Name: "vol-uid", Labels: reconcileLabels("other")}
	s := newCleanupServer(st, d)
	if _, err := claim(t, s); err == nil {
		t.Fatal("expected quarantine")
	}
	w, err := purgeRequest(s, "sbx-1", `{"actor":"user:sec"}`)
	if err != nil || !strings.Contains(w.Body.String(), `"volumeRemoved":false`) || d.volumes["vol-uid"].Name == "" || st.rows["uid"].State != "destroyed" {
		t.Fatalf("err=%v body=%s volumes=%v", err, w.Body.String(), d.volumes)
	}
}

func TestDockerInspectContainer(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1.43/containers/abc/json" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `{"Id":"abc","Created":"2023-11-14T22:13:20.5Z","State":{"Status":"running"},"Config":{"Labels":{"io.warden.container_uid":"ctr-1"}},"Mounts":[{"Type":"volume","Name":"vol-1","Destination":"/workspace"}]}`)
	}))
	defer server.Close()
	d := &docker{http: &http.Client{Transport: rewriteTransport{base: server.URL}}}
	c, err := d.inspectContainer(context.Background(), "abc")
	if err != nil || c.ID != "abc" || c.State != "running" || c.Labels["io.warden.container_uid"] != "ctr-1" || c.Created.IsZero() {
		t.Fatalf("c=%+v err=%v", c, err)
	}
	if name, ok := workspaceMount(c); !ok || name != "vol-1" {
		t.Fatalf("mount=%s %v", name, ok)
	}
	if _, err := d.inspectContainer(context.Background(), "missing"); !IsDockerNotFound(err) {
		t.Fatalf("missing err=%v", err)
	}
}

func TestQuarantinePostgres(t *testing.T) {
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
	uid := fmt.Sprintf("quarantine-%d", time.Now().UnixNano())
	sbx := "sbx-" + uid
	s := &pgOwnershipStore{pool: pool}
	if err = s.InsertCreating(ctx, ownershipRecord{ContainerUID: uid, EngineID: "engine", OwnerDaemonID: "daemon", VolumeName: "vol-" + uid, Image: "image", SandboxID: sbx}); err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(ctx, `DELETE FROM sandbox_containers WHERE container_uid=$1`, uid)
	entry := audit.Entry{Actor: "system:sandboxd", Action: volumeMismatchAction, Target: "sandbox:" + sbx}
	if err = s.Quarantine(ctx, "engine", uid, "daemon", true, "mount", entry); err == nil {
		t.Fatal("creating row quarantined")
	}
	if err = s.CompleteCreating(ctx, "engine", uid, "cid", "claimed"); err != nil {
		t.Fatal(err)
	}
	if err = s.Quarantine(ctx, "engine", uid, "daemon", false, "mount", entry); err != nil {
		t.Fatal(err)
	}
	r, err := s.GetBySandbox(ctx, sbx)
	if err != nil || r == nil || r.State != "quarantined" || r.QuarantineReason != "mount" || r.QuarantinedAt == nil {
		t.Fatalf("row=%+v err=%v", r, err)
	}
	var count int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action=$1 AND target=$2`, volumeMismatchAction, "sandbox:"+sbx).Scan(&count); err != nil || count != 1 {
		t.Fatalf("audit count=%d err=%v", count, err)
	}
	purge := audit.Entry{Actor: "user:admin", Action: purgeAction, Target: "sandbox:" + sbx}
	if err = s.BeginPurge(ctx, "engine", uid, "daemon2", purge); err != nil {
		t.Fatal(err)
	}
	if err = s.BeginPurge(ctx, "engine", uid, "daemon2", purge); err == nil {
		t.Fatal("second purge accepted")
	}
	if err = s.SetDeleteRetryable(ctx, "engine", uid, "daemon2", true); err != nil {
		t.Fatal(err)
	}
	if err = s.MarkDestroyedAndAudit(ctx, "engine", uid, "daemon2"); err != nil {
		t.Fatal(err)
	}
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action=$1 AND target=$2 AND actor='user:admin'`, purgeAction, "sandbox:"+sbx).Scan(&count); err != nil || count != 1 {
		t.Fatalf("purge audit count=%d err=%v", count, err)
	}
}
