package api_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/testdb"
)

func getJSON(t *testing.T, client *http.Client, url string, want int, out any) {
	t.Helper()
	resp, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != want {
		t.Fatalf("GET %s: status %d, want %d", url, resp.StatusCode, want)
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatal(err)
		}
	}
}

func addOutsider(t *testing.T, f *planFixture) *http.Client {
	t.Helper()
	testdb.User(t, f.pool, "outsider", "elsewhere", nil, charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"demo"}})
	if _, err := f.pool.Exec(t.Context(), `UPDATE users SET password_hash=(SELECT password_hash FROM users WHERE username='admin') WHERE username='outsider'`); err != nil {
		t.Fatal(err)
	}
	return f.login(t, "outsider")
}

// Task detail lists each mutating step attempt under the task's grant with the
// grant's attempt ceiling, and only to users who can see the task.
func TestTaskDetailGrantSteps(t *testing.T) {
	f, owner, requester := grantPGFixture(t)
	approved := grantPGApprove(t, f, owner, grantPGSubmit(t, f, requester, "grant-steps"))
	var retries int
	if err := f.pool.QueryRow(t.Context(), `SELECT max_step_retries FROM execution_grants WHERE id::text=$1`, approved.Grant.ID).Scan(&retries); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		inv, result string
		attempt     int
	}{{"inv-1", "failed", 1}, {"inv-2", "succeeded", 2}} {
		if _, err := f.pool.Exec(t.Context(), `INSERT INTO execution_grant_uses(grant_id, invocation_id, task_id, tool, step_kind, attempt, result) VALUES ($1,$2,$3,'k8s.restart.deploy','mutate',$4,$5)`,
			approved.Grant.ID, row.inv, approved.TaskID, row.attempt, row.result); err != nil {
			t.Fatal(err)
		}
	}
	var detail struct {
		GrantSteps []struct {
			Tool        string `json:"tool"`
			Attempt     int    `json:"attempt"`
			Result      string `json:"result"`
			MaxAttempts int    `json:"max_attempts"`
		} `json:"grantSteps"`
	}
	getJSON(t, requester, f.server.URL+"/api/tasks/"+approved.TaskID, 200, &detail)
	if len(detail.GrantSteps) != 2 || detail.GrantSteps[0].Attempt != 1 || detail.GrantSteps[0].Result != "failed" ||
		detail.GrantSteps[1].Attempt != 2 || detail.GrantSteps[1].Result != "succeeded" || detail.GrantSteps[1].MaxAttempts != retries+1 {
		t.Fatalf("grant steps: %+v (retries %d)", detail.GrantSteps, retries)
	}
	outsider := addOutsider(t, f)
	resp, err := outsider.Get(f.server.URL + "/api/tasks/" + approved.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == 200 {
		t.Fatal("task detail with grant steps must follow task visibility")
	}
}

// Warm-pool containers quarantined without a sandbox ID are listed for review
// roles only, and a purge by container UID is audited against the container.
func TestWarmQuarantineListAndPurgeAudit(t *testing.T) {
	f := newPlanFixture(t)
	if _, err := f.pool.Exec(t.Context(), `INSERT INTO sandbox_containers(container_uid,engine_id,owner_daemon_id,volume_name,image,state,quarantine_reason,quarantined_at) VALUES ('c-warm-1','engine-1','sandboxd-1','wv-warm-1','warden/sbx:1','quarantined','预热容器卷标签不匹配',now())`); err != nil {
		t.Fatal(err)
	}
	var list struct {
		Warm []struct {
			UID    string `json:"container_uid"`
			Image  string `json:"image"`
			Reason string `json:"quarantine_reason"`
		} `json:"warmQuarantined"`
	}
	admin := f.login(t, "admin")
	getJSON(t, admin, f.server.URL+"/api/sandboxes", 200, &list)
	if len(list.Warm) != 1 || list.Warm[0].UID != "c-warm-1" || list.Warm[0].Image != "warden/sbx:1" || list.Warm[0].Reason == "" {
		t.Fatalf("warm quarantine: %+v", list.Warm)
	}
	list.Warm = nil
	getJSON(t, f.login(t, "requester"), f.server.URL+"/api/sandboxes", 200, &list)
	if len(list.Warm) != 0 {
		t.Fatalf("non-review role sees warm quarantine: %+v", list.Warm)
	}
	if status, _, err := f.call(admin, "POST", "/api/sandboxes/c-warm-1/purge", "", map[string]any{"confirm": true, "reason": "取证完成"}); err != nil || status == 200 {
		// The synthetic sandbox service refuses every call, so the purge fails after auditing.
		t.Fatalf("purge: %d %v", status, err)
	}
	var target string
	if err := f.pool.QueryRow(t.Context(), `SELECT target FROM audit_log WHERE action='sandbox.quarantine.purge_requested' ORDER BY seq DESC LIMIT 1`).Scan(&target); err != nil {
		t.Fatal(err)
	}
	if target != "container:c-warm-1" {
		t.Fatalf("purge audit target %q", target)
	}
}

// The audit list resolves memory targets to their key; unknown IDs are omitted.
func TestAuditMemoryTargetNames(t *testing.T) {
	f := newPlanFixture(t)
	var id string
	if err := f.pool.QueryRow(t.Context(), `INSERT INTO memory_candidates(scope_type,scope_id,mem_key,content,content_sha256) VALUES ('bot','b','runbook.order-db','x','h') RETURNING id::text`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"memory:" + id, "memory:00000000-0000-0000-0000-000000000001"} {
		if err := audit.Record(t.Context(), f.pool, audit.Entry{Actor: "user:admin", Action: "memory.submit", Target: target}); err != nil {
			t.Fatal(err)
		}
	}
	var out struct {
		TargetNames map[string]string `json:"targetNames"`
	}
	getJSON(t, f.login(t, "admin"), f.server.URL+"/api/audit?limit=10", 200, &out)
	if out.TargetNames["memory:"+id] != "runbook.order-db" || len(out.TargetNames) != 1 {
		t.Fatalf("target names: %+v", out.TargetNames)
	}
}
