package api_test

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/plans"
)

func (fixture *planFixture) getJSON(test *testing.T, client *http.Client, path string, status int, out any) {
	test.Helper()
	response, err := client.Get(fixture.server.URL + path)
	if err != nil {
		test.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != status {
		test.Fatalf("GET %s: HTTP %d %s; want %d", path, response.StatusCode, body, status)
	}
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			test.Fatalf("GET %s: %v %s", path, err, body)
		}
	}
}

func (fixture *planFixture) postJSON(test *testing.T, client *http.Client, path string, body any, status int, out any) {
	test.Helper()
	payload, _ := json.Marshal(body)
	request, _ := http.NewRequest("POST", fixture.server.URL+path, strings.NewReader(string(payload)))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", fixture.server.URL)
	response, err := client.Do(request)
	if err != nil {
		test.Fatal(err)
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(response.Body)
	if response.StatusCode != status {
		test.Fatalf("POST %s: HTTP %d %s; want %d", path, response.StatusCode, raw, status)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			test.Fatalf("POST %s: %v %s", path, err, raw)
		}
	}
}

func (fixture *planFixture) count(test *testing.T, query string, args ...any) int {
	test.Helper()
	var n int
	if err := fixture.pool.QueryRow(test.Context(), query, args...).Scan(&n); err != nil {
		test.Fatal(err)
	}
	return n
}

// C7: a requirement carries priority, due time, links and attachments; text attachments are
// served redacted, images as stored with defensive headers; only plan viewers can read them.
func TestV3RequestMetadataAndAttachments(test *testing.T) {
	f := newPlanFixture(test)
	requester, owner := f.login(test, "requester"), f.login(test, "owner")
	teammate, admin := f.login(test, "teammate"), f.login(test, "admin")
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	png := "\x89PNG\r\n\x1a\n" + strings.Repeat("\x00", 24)
	due := time.Now().Add(36 * time.Hour).UTC().Truncate(time.Second)
	input := plans.Submission{Bot: "plan-demo", IdempotencyKey: "meta-one", Steps: []string{"k8s.read.pods"},
		TargetScope: &charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"demo"}},
		Details: plans.Details{Input: "排查 demo 命名空间 Pod 重启", Target: "demo", Environment: "test", Priority: "urgent", DueAt: &due,
			Links: []string{"https://jira.example.com/browse/OPS-7"},
			Attachments: []plans.Attachment{
				{Name: "app.log", Mime: "text/plain", Content: b64("ERROR boom\ndb password=hunter2\n")},
				{Name: "shot.png", Mime: "image/png", Content: b64(png)},
			}}}
	plan := f.check(test, requester, "POST", "/api/v3/requests", input, 201, "")
	d := plan.Draft
	if d.Priority != "urgent" || d.DueAt == nil || !d.DueAt.Equal(due) || len(d.Links) != 1 || len(d.Attachments) != 2 {
		test.Fatalf("metadata: %+v", d)
	}
	var textSHA, imageSHA string
	for _, a := range d.Attachments {
		if a.Content != "" || len(a.SHA256) != 64 {
			test.Fatalf("attachment echoed content or lacks fingerprint: %+v", a)
		}
		if a.Name == "app.log" {
			textSHA = a.SHA256
		} else {
			imageSHA = a.SHA256
		}
	}
	// Replaying the same submission is idempotent; the stored request carries the metadata.
	if again := f.check(test, requester, "POST", "/api/v3/requests", input, 201, ""); again.PlanID != plan.PlanID {
		test.Fatalf("replay created %s, want %s", again.PlanID, plan.PlanID)
	}
	if n := f.count(test, `SELECT count(*) FROM plan_attachments WHERE plan_id=$1`, plan.PlanID); n != 2 {
		test.Fatalf("stored attachments: %d", n)
	}

	read := func(client *http.Client, sha string) (*http.Response, string) {
		test.Helper()
		response, err := client.Get(f.server.URL + "/api/v3/plans/" + plan.PlanID + "/attachments/" + sha)
		if err != nil {
			test.Fatal(err)
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(response.Body)
		return response, string(body)
	}
	for _, client := range []*http.Client{requester, owner} {
		response, body := read(client, textSHA)
		if response.StatusCode != 200 || strings.Contains(body, "hunter2") || !strings.Contains(body, "password=***") || !strings.Contains(body, "ERROR boom") ||
			!strings.HasPrefix(response.Header.Get("Content-Type"), "text/plain") || response.Header.Get("X-Content-Type-Options") != "nosniff" ||
			!strings.Contains(response.Header.Get("Content-Security-Policy"), "sandbox") || response.Header.Get("Cache-Control") != "private, no-store" {
			test.Fatalf("text attachment: %d %v %q", response.StatusCode, response.Header, body)
		}
	}
	if response, body := read(requester, imageSHA); response.StatusCode != 200 || body != png || response.Header.Get("Content-Type") != "image/png" {
		test.Fatalf("image attachment: %d %v", response.StatusCode, response.Header)
	}
	for name, client := range map[string]*http.Client{"teammate": teammate, "admin": admin} {
		if response, body := read(client, textSHA); response.StatusCode != 404 || strings.Contains(body, "hunter2") {
			test.Fatalf("%s read attachment: %d %q", name, response.StatusCode, body)
		}
	}
	if response, _ := read(requester, strings.Repeat("0", 64)); response.StatusCode != 404 {
		test.Fatalf("missing attachment: %d", response.StatusCode)
	}

	// Revisions may reference stored attachments by fingerprint only; unknown ones are refused.
	revision := plans.Revision{Expected: plans.Expected{Revision: plan.Revision, Digest: plan.Digest}, Steps: d.Steps, TargetScope: d.TargetScope,
		Details: plans.Details{Input: d.Input, Target: d.Target, Environment: d.Environment, Priority: "high",
			Attachments: []plans.Attachment{{Name: "app.log", SHA256: textSHA}}}}
	revised := f.check(test, requester, "POST", "/api/v3/plans/"+plan.PlanID+"/revisions", revision, 201, "")
	if revised.Draft.Priority != "high" || len(revised.Draft.Attachments) != 1 || revised.Draft.Attachments[0].Mime != "text/plain" {
		test.Fatalf("revised: %+v", revised.Draft)
	}
	revision.Expected = plans.Expected{Revision: revised.Revision, Digest: revised.Digest}
	revision.Attachments = []plans.Attachment{{Name: "ghost.log", SHA256: strings.Repeat("a", 64)}}
	f.check(test, requester, "POST", "/api/v3/plans/"+plan.PlanID+"/revisions", revision, 400, "invalid_request")

	// Invalid metadata is rejected before anything is stored.
	bad := input
	bad.IdempotencyKey = "meta-bad"
	bad.Links = []string{"javascript:alert(1)"}
	f.check(test, requester, "POST", "/api/v3/requests", bad, 400, "invalid_request")
	bad.Links, bad.Priority = nil, "p0"
	f.check(test, requester, "POST", "/api/v3/requests", bad, 400, "invalid_request")
	if n := f.count(test, `SELECT count(*) FROM plan_requests`); n != 1 {
		test.Fatalf("requests after invalid submissions: %d", n)
	}
	f.assertNoExecution(test)
}

// Form options and the authorization preview are read-only and limited to usable Bots.
func TestV3RequestOptionsAndPreview(test *testing.T) {
	f := newPlanFixture(test)
	requester, owner, admin := f.login(test, "requester"), f.login(test, "owner"), f.login(test, "admin")

	var options plans.FormOptions
	f.getJSON(test, requester, "/api/v3/requests/options", 200, &options)
	if len(options.Bots) != 1 || options.Bots[0].Name != "plan-demo" || !options.Bots[0].HasReviewer || options.Tools != nil ||
		!slices.Equal(options.Priorities, plans.Priorities) || options.Connections == nil {
		test.Fatalf("options: %+v", options)
	}
	f.getJSON(test, requester, "/api/v3/requests/options?bot=plan-demo", 200, &options)
	if len(options.Tools) == 0 || options.Scope == nil || !slices.Contains(options.Scope.Clusters, "lab") {
		test.Fatalf("bot options: %+v", options)
	}
	// Connections show only name and kind; address, config and secret stay on the server.
	if _, err := f.pool.Exec(test.Context(), `INSERT INTO connections(name, kind, endpoint, config, secret)
		VALUES ('order-db', 'postgres', 'postgres://10.0.0.8:5432/orders', '{"env":"prod","user":"svc"}', 'fake-secret')`); err != nil {
		test.Fatal(err)
	}
	var raw struct {
		Connections []map[string]any `json:"connections"`
	}
	f.getJSON(test, requester, "/api/v3/requests/options", 200, &raw)
	if len(raw.Connections) != 1 || len(raw.Connections[0]) != 2 || raw.Connections[0]["name"] != "order-db" || raw.Connections[0]["kind"] != "postgres" {
		test.Fatalf("connections expose more than name and kind: %+v", raw.Connections)
	}
	var adminOptions plans.FormOptions
	f.getJSON(test, admin, "/api/v3/requests/options", 200, &adminOptions)
	if len(adminOptions.Bots) != 0 {
		test.Fatalf("other team sees bots: %+v", adminOptions.Bots)
	}
	f.getJSON(test, admin, "/api/v3/requests/options?bot=plan-demo", 404, nil)

	before := f.count(test, `SELECT count(*) FROM audit_log`)
	var preview plans.Preview
	f.postJSON(test, requester, "/api/v3/requests/preview", plans.PreviewInput{Bot: "plan-demo", Environment: "test",
		Steps:       []string{"k8s.read.pods", "k8s.restart", "k8s.read.*", "k8s.read.pods"},
		TargetScope: &charter.Scope{Clusters: []string{"lab", "prod-cn"}, Namespaces: []string{"demo"}}}, 200, &preview)
	verdict := map[string]plans.ToolVerdict{}
	for _, v := range preview.Tools {
		verdict[v.Name] = v
	}
	if len(preview.Tools) != 3 || !verdict["k8s.read.pods"].Allowed || verdict["k8s.restart"].Allowed || verdict["k8s.read.*"].Allowed ||
		verdict["k8s.read.*"].Reason == "" || preview.Reviewer != "owner" {
		test.Fatalf("preview tools: %+v reviewer=%q", preview.Tools, preview.Reviewer)
	}
	if !slices.Equal(preview.EffectiveScope.Clusters, []string{"lab"}) || !slices.Contains(preview.Dropped["clusters"], "prod-cn") || len(preview.Warnings) == 0 {
		test.Fatalf("preview scope: %+v dropped=%v warnings=%v", preview.EffectiveScope, preview.Dropped, preview.Warnings)
	}
	// No target scope: effective scope is empty and the form is warned.
	preview = plans.Preview{}
	f.postJSON(test, requester, "/api/v3/requests/preview", plans.PreviewInput{Bot: "plan-demo", Steps: []string{"k8s.read.pods"}}, 200, &preview)
	if len(preview.EffectiveScope.Clusters) != 0 || len(preview.Warnings) == 0 {
		test.Fatalf("preview without scope: %+v", preview)
	}
	// The owner cannot review their own requirement.
	preview = plans.Preview{}
	f.postJSON(test, owner, "/api/v3/requests/preview", plans.PreviewInput{Bot: "plan-demo", Steps: []string{"k8s.read.pods"}}, 200, &preview)
	if preview.Reviewer != "" || preview.ReviewerNote == "" {
		test.Fatalf("owner preview: %+v", preview)
	}
	f.postJSON(test, admin, "/api/v3/requests/preview", plans.PreviewInput{Bot: "plan-demo"}, 404, nil)
	if after := f.count(test, `SELECT count(*) FROM audit_log`); after != before || f.count(test, `SELECT count(*) FROM plan_requests`) != 0 {
		test.Fatalf("preview wrote: audits %d→%d", before, after)
	}
	f.assertNoExecution(test)
}

// "My requests" lists only the caller's own requirements, open ones by priority then due time.
func TestV3MyRequests(test *testing.T) {
	f := newPlanFixture(test)
	requester, teammate := f.login(test, "requester"), f.login(test, "teammate")
	submit := func(key, priority string, due *time.Time) plans.Plan {
		return f.check(test, requester, "POST", "/api/v3/requests", plans.Submission{Bot: "plan-demo", IdempotencyKey: key,
			Details: plans.Details{Input: "需求 " + key, Target: "demo", Environment: "test", Priority: priority, DueAt: due}}, 201, "")
	}
	soon, later := time.Now().Add(2*time.Hour), time.Now().Add(48*time.Hour)
	low := submit("mine-low", "low", nil)
	urgentLate := submit("mine-urgent-late", "urgent", &later)
	urgentSoon := submit("mine-urgent-soon", "urgent", &soon)
	normal := submit("mine-normal", "", nil)
	var mine struct {
		Requests []plans.RequestSummary `json:"requests"`
	}
	f.getJSON(test, requester, "/api/v3/requests", 200, &mine)
	order := []string{}
	for _, r := range mine.Requests {
		order = append(order, r.PlanID)
	}
	if want := []string{urgentSoon.PlanID, urgentLate.PlanID, normal.PlanID, low.PlanID}; !slices.Equal(order, want) {
		test.Fatalf("order: %v want %v (%+v)", order, want, mine.Requests)
	}
	if mine.Requests[2].Priority != "normal" || mine.Requests[0].Bot != "plan-demo" || mine.Requests[0].Status == "" {
		test.Fatalf("summary: %+v", mine.Requests)
	}
	f.getJSON(test, requester, "/api/v3/requests?limit=2", 200, &mine)
	if len(mine.Requests) != 2 {
		test.Fatalf("limit: %d", len(mine.Requests))
	}
	f.getJSON(test, requester, "/api/v3/requests?limit=0", 400, nil)
	f.getJSON(test, teammate, "/api/v3/requests", 200, &mine)
	if len(mine.Requests) != 0 {
		test.Fatalf("teammate sees others' requests: %+v", mine.Requests)
	}
}

// An IM draft can be opened and consumed only by its owner, exactly once.
func TestV3RequestDraftConsumption(test *testing.T) {
	f := newPlanFixture(test)
	requester, teammate := f.login(test, "requester"), f.login(test, "teammate")
	var requesterID string
	if err := f.pool.QueryRow(test.Context(), `SELECT id::text FROM users WHERE username='requester'`).Scan(&requesterID); err != nil {
		test.Fatal(err)
	}
	newDraft := func(input string) string {
		test.Helper()
		var id string
		if err := pgx.BeginFunc(test.Context(), f.pool, func(tx pgx.Tx) error {
			var err error
			id, err = plans.CreateDraftTx(test.Context(), tx, requesterID, "requester", input, plans.Source{Kind: "im", Ref: "om_1", Label: "飞书"})
			return err
		}); err != nil {
			test.Fatal(err)
		}
		return id
	}
	id := newDraft("排查订单服务 5xx")
	var draft plans.RequestDraft
	f.getJSON(test, requester, "/api/v3/request-drafts/"+id, 200, &draft)
	if draft.Input != "排查订单服务 5xx" || draft.Source.Kind != "im" {
		test.Fatalf("draft: %+v", draft)
	}
	f.getJSON(test, teammate, "/api/v3/request-drafts/"+id, 404, nil)
	f.getJSON(test, requester, "/api/v3/request-drafts/not-a-uuid", 404, nil)

	submission := plans.Submission{Bot: "plan-demo", DraftID: id, IdempotencyKey: "draft-teammate",
		Details: plans.Details{Input: draft.Input, Target: "demo", Environment: "test"}}
	// Someone else cannot consume the draft; nothing is created.
	f.check(test, teammate, "POST", "/api/v3/requests", submission, 409, "draft_unavailable")
	if n := f.count(test, `SELECT count(*) FROM plan_requests`); n != 0 {
		test.Fatalf("teammate consumption created %d requests", n)
	}
	submission.IdempotencyKey = "draft-owner"
	plan := f.check(test, requester, "POST", "/api/v3/requests", submission, 201, "")
	if plan.Draft.Source == nil || plan.Draft.Source.Kind != "im" || plan.Draft.Source.Ref != "om_1" {
		test.Fatalf("source not carried: %+v", plan.Draft.Source)
	}
	var consumedBy string
	if err := f.pool.QueryRow(test.Context(), `SELECT coalesce(plan_id::text,'') FROM request_drafts WHERE id=$1 AND consumed_at IS NOT NULL`, id).Scan(&consumedBy); err != nil || consumedBy != plan.PlanID {
		test.Fatalf("draft consumed: %q %v", consumedBy, err)
	}
	// Replaying the same submission is idempotent; a new submission cannot reuse the draft.
	if again := f.check(test, requester, "POST", "/api/v3/requests", submission, 201, ""); again.PlanID != plan.PlanID {
		test.Fatalf("replay: %s", again.PlanID)
	}
	submission.IdempotencyKey = "draft-reuse"
	f.check(test, requester, "POST", "/api/v3/requests", submission, 409, "draft_unavailable")
	f.getJSON(test, requester, "/api/v3/request-drafts/"+id, 404, nil)

	// Expired drafts are unavailable.
	expired := newDraft("过期草稿")
	if _, err := f.pool.Exec(test.Context(), `UPDATE request_drafts SET expires_at=clock_timestamp()-interval '1 minute' WHERE id=$1`, expired); err != nil {
		test.Fatal(err)
	}
	f.getJSON(test, requester, "/api/v3/request-drafts/"+expired, 404, nil)
	submission.DraftID, submission.IdempotencyKey = expired, "draft-expired"
	f.check(test, requester, "POST", "/api/v3/requests", submission, 409, "draft_unavailable")
	if n := f.count(test, `SELECT count(*) FROM plan_requests`); n != 1 {
		test.Fatalf("requests: %d", n)
	}
	f.assertNoExecution(test)
}
