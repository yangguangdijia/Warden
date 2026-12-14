package plans

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yangguangdijia/warden/core/bots"
	"github.com/yangguangdijia/warden/core/charter"
	"github.com/yangguangdijia/warden/core/grants"
	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/ids"
)

type fakeDecisionRow struct {
	PlanID     string
	Revision   int
	ReviewerID string
	Key        string
	Decision   string
	Reason     string
	At         time.Time

	OptionsDigest *string
}

type fakeTaskRow struct {
	ID      string
	GrantID string
	BotID   string
	Input   string
}

type fakeNotice struct {
	Recipient string
	Action    string
	PlanID    string
	TaskID    string
}

type fakeApprovalStore struct {
	mu           sync.Mutex
	gate         *grants.Gate
	grantsStore  *grants.MemoryStore
	plan         *Plan
	botTeam      string
	botRunning   bool
	botOwnerID   string
	botVersion   int
	charterObj   *charter.Charter
	ownerScope   charter.Scope
	reqScope     charter.Scope
	activeEStop  string
	now          time.Time
	decisions    map[string]fakeDecisionRow // key: planID|reviewerID|idemKey
	decByPlanRev map[string]fakeDecisionRow // key: planID#rev
	tasks        map[string]fakeTaskRow
	notices      []fakeNotice
	audits       []string
	failStep     string // "decision" | "grant" | "enqueue" | "bind" | "audit"
}

func newFakeApprovalStore(t *testing.T, gate *grants.Gate) (*fakeApprovalStore, *bots.User, *bots.User) {
	t.Helper()
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	owner := &bots.User{ID: ids.UUID(), Username: "owner", Team: "orders"}
	requester := &bots.User{ID: ids.UUID(), Username: "requester", Team: "orders"}
	scope := charter.Scope{Clusters: []string{"lab"}, Namespaces: []string{"demo"}}
	c := &charter.Charter{
		APIVersion: "warden/v1",
		Kind:       "Charter",
		Metadata:   charter.Metadata{Name: "plan-demo", Owner: "owner", Team: "orders"},
		Spec: charter.Spec{
			Role:     "k8s-troubleshooter",
			Scope:    scope,
			Autonomy: charter.Autonomy{Level: "L2", MaxLevel: "L2"},
			Tools:    charter.Tools{Allow: []string{"k8s.read.*"}},
			Risk:     charter.Risk{Change: "require_approval", High: "require_approval"},
			Sandbox:  charter.Sandbox{MaxLevel: "S1"},
		},
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	botID := ids.UUID()
	planID := ids.UUID()
	reqID := ids.UUID()
	draft := Draft{
		Details:       Details{Input: "核对订单 Pod 状态", Target: "lab/demo", Environment: "staging"},
		Bot:           "plan-demo",
		BotID:         botID,
		BotVersion:    1,
		CharterDigest: c.Digest(),
		ReviewerID:    owner.ID,
		Questions:     []string{},
		Steps:         []string{"k8s.read.pods"},
		TargetScope:   &scope,
	}
	expiresAt := now.Add(24 * time.Hour)
	digest, err := digestOf(reqID, planID, requester.ID, 1, expiresAt, draft)
	if err != nil {
		t.Fatal(err)
	}
	gs := grants.NewMemoryStore(gate)
	gs.Now = func() time.Time { return now }
	return &fakeApprovalStore{
		gate:        gate,
		grantsStore: gs,
		plan: &Plan{
			RequestID:   reqID,
			PlanID:      planID,
			RequestedBy: requester.ID,
			Revision:    1,
			Digest:      digest,
			Status:      "pending_review",
			ExpiresAt:   expiresAt,
			Draft:       draft,
		},
		botTeam:      "orders",
		botRunning:   true,
		botOwnerID:   owner.ID,
		botVersion:   1,
		charterObj:   c,
		ownerScope:   scope,
		reqScope:     scope,
		now:          now,
		decisions:    map[string]fakeDecisionRow{},
		decByPlanRev: map[string]fakeDecisionRow{},
		tasks:        map[string]fakeTaskRow{},
	}, owner, requester
}

func (s *fakeApprovalStore) clonePlan() *Plan {
	cp := *s.plan
	cp.Draft.Questions = slices.Clone(s.plan.Draft.Questions)
	cp.Draft.Steps = slices.Clone(s.plan.Draft.Steps)
	if s.plan.Review != nil {
		r := *s.plan.Review
		cp.Review = &r
	}
	if s.plan.Grant != nil {
		g := *s.plan.Grant
		cp.Grant = &g
	}
	if !s.now.Before(cp.ExpiresAt) && cp.Review == nil {
		cp.Status = "expired"
	}
	return &cp
}

func (s *fakeApprovalStore) coordinator() ApproveCoordinator {
	return ApproveCoordinator{
		Gate: s.gate,
		Run: func(ctx context.Context, fn func(tx ApprovalTx) error) error {
			s.mu.Lock()
			defer s.mu.Unlock()
			// Snapshot for full ACID rollback on any error.
			planSnap := s.clonePlan()
			grantsSnap := s.grantsStore.Snapshot()
			decSnap := make(map[string]fakeDecisionRow, len(s.decisions))
			for k, v := range s.decisions {
				decSnap[k] = v
			}
			revSnap := make(map[string]fakeDecisionRow, len(s.decByPlanRev))
			for k, v := range s.decByPlanRev {
				revSnap[k] = v
			}
			taskSnap := make(map[string]fakeTaskRow, len(s.tasks))
			for k, v := range s.tasks {
				taskSnap[k] = v
			}
			noticeSnap := slices.Clone(s.notices)
			auditSnap := slices.Clone(s.audits)

			tx := &fakeTx{store: s}
			if err := fn(tx); err != nil {
				s.plan = planSnap
				s.grantsStore.Restore(grantsSnap)
				s.decisions = decSnap
				s.decByPlanRev = revSnap
				s.tasks = taskSnap
				s.notices = noticeSnap
				s.audits = auditSnap
				return err
			}
			return nil
		},
	}
}

type fakeTx struct {
	store        *fakeApprovalStore
	pendingGrant *grants.ExecutionGrant
	pendingReq   grants.IssueRequest
	pendingTeam  string
}

func (tx *fakeTx) LoadForApproval(ctx context.Context, actor *bots.User, planID string) (*ApprovalContext, error) {
	if planID != tx.store.plan.PlanID {
		return nil, httpx.Errf(http.StatusNotFound, "plan_not_found", "方案不存在")
	}
	return &ApprovalContext{
		Plan:           tx.store.clonePlan(),
		BotTeam:        tx.store.botTeam,
		BotRunning:     tx.store.botRunning,
		BotOwnerID:     tx.store.botOwnerID,
		CurrentVersion: tx.store.botVersion,
		Charter:        tx.store.charterObj,
		OwnerScope:     tx.store.ownerScope,
		RequesterScope: tx.store.reqScope,
		ActiveEStop:    tx.store.activeEStop,
		Now:            tx.store.now,
	}, nil
}

func (tx *fakeTx) FindDecisionByKey(ctx context.Context, planID, reviewerID, key string) (*Plan, DecisionRecord, bool, error) {
	row, ok := tx.store.decisions[planID+"|"+reviewerID+"|"+key]
	if !ok {
		return nil, DecisionRecord{}, false, nil
	}
	return tx.store.clonePlan(), DecisionRecord{PlanID: row.PlanID, Revision: row.Revision, ReviewerID: row.ReviewerID, Key: row.Key,
		Decision: row.Decision, Reason: row.Reason, OptionsDigest: row.OptionsDigest}, true, nil
}

func (tx *fakeTx) RecordDecision(ctx context.Context, rec DecisionRecord) error {
	if tx.store.failStep == "decision" {
		return errors.New("injected decision error")
	}
	planID, revision, reviewerID, key, decision, reason := rec.PlanID, rec.Revision, rec.ReviewerID, rec.Key, rec.Decision, rec.Reason
	row := fakeDecisionRow{PlanID: planID, Revision: revision, ReviewerID: reviewerID, Key: key, Decision: decision, Reason: reason, At: tx.store.now, OptionsDigest: rec.OptionsDigest}
	tx.store.decisions[planID+"|"+reviewerID+"|"+key] = row
	tx.store.decByPlanRev[planID+"#"+string(rune('0'+revision))] = row
	tx.store.plan.Review = &Review{Decision: decision, Reason: reason, By: reviewerID, At: tx.store.now}
	switch decision {
	case "approve":
		tx.store.plan.Status = "approved"
	case "reject":
		tx.store.plan.Status = "rejected"
	case "return":
		tx.store.plan.Status = "changes_requested"
	}
	return nil
}

func (tx *fakeTx) IssueGrant(ctx context.Context, team string, req grants.IssueRequest) (*grants.ExecutionGrant, error) {
	if tx.store.failStep == "grant" {
		return nil, errors.New("injected grant error")
	}
	g, err := grants.ValidateIssue(req)
	if err != nil {
		return nil, err
	}
	tx.pendingReq = req
	tx.pendingTeam = team
	tx.pendingGrant = g
	return g, nil
}

func (tx *fakeTx) EnqueueTask(ctx context.Context, plan *Plan, grant *grants.ExecutionGrant, actor *bots.User) (string, error) {
	if tx.store.failStep == "enqueue" {
		return "", errors.New("injected enqueue error")
	}
	taskID := ids.UUID()
	issued, err := tx.store.grantsStore.IssueAndBind(tx.pendingTeam, tx.pendingReq, func(g *grants.ExecutionGrant) (string, error) {
		tx.store.tasks[taskID] = fakeTaskRow{ID: taskID, GrantID: g.ID, BotID: plan.Draft.BotID, Input: plan.Draft.Input}
		return taskID, nil
	})
	if err != nil {
		return "", err
	}
	*grant = *issued
	tx.store.plan.Grant = issued
	tx.store.plan.TaskID = taskID
	return taskID, nil
}

func (tx *fakeTx) BindGrantTask(ctx context.Context, grant *grants.ExecutionGrant, taskID string) error {
	if tx.store.failStep == "bind" {
		return errors.New("injected bind error")
	}
	return nil
}

func (tx *fakeTx) RecordAuditAndNotice(ctx context.Context, actor *bots.User, action, recipient, message string, plan *Plan) error {
	if tx.store.failStep == "audit" {
		return errors.New("injected audit error")
	}
	tx.store.notices = append(tx.store.notices, fakeNotice{Recipient: recipient, Action: action, PlanID: plan.PlanID, TaskID: plan.TaskID})
	tx.store.audits = append(tx.store.audits, action+":"+plan.PlanID)
	return nil
}

func (tx *fakeTx) ReloadPlan(ctx context.Context, actor *bots.User, planID string) (*Plan, error) {
	return tx.store.clonePlan(), nil
}

func TestReviewedGrantBounds(t *testing.T) {
	for _, tc := range []struct {
		name      string
		steps     []string
		requested []string
		code      string
	}{
		{"missing", nil, []string{"k8s.read.pods"}, "invalid_grant_allowlist"},
		{"wildcard reviewed", []string{"k8s.read.*"}, nil, "invalid_grant_allowlist"},
		{"unreviewed", []string{"k8s.read.pods"}, []string{"k8s.read.deployments"}, "unreviewed_grant_step"},
		{"wildcard override", []string{"k8s.read.pods"}, []string{"k8s.read.*"}, "unreviewed_grant_step"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, owner, _ := newFakeApprovalStore(t, grants.NewGate(true))
			store.plan.Draft.Steps = tc.steps
			_, err := store.coordinator().Decide(context.Background(), owner, store.plan.PlanID, Decision{Expected: Expected{Revision: 1, Digest: store.plan.Digest}, Decision: "approve", IdempotencyKey: "reviewed", Grant: &GrantOptions{StepAllowlist: tc.requested}})
			if he, ok := err.(*httpx.Error); !ok || he.Code != tc.code {
				t.Fatalf("expected %s, got %v", tc.code, err)
			}
			if len(store.decisions) != 0 || store.grantsStore.Count() != 0 || len(store.tasks) != 0 {
				t.Fatal("rejection leaked state")
			}
		})
	}
	t.Run("unknown scope remains empty", func(t *testing.T) {
		store, owner, _ := newFakeApprovalStore(t, grants.NewGate(true))
		store.plan.Draft.TargetScope = nil
		p, err := store.coordinator().Decide(context.Background(), owner, store.plan.PlanID, Decision{Expected: Expected{Revision: 1, Digest: store.plan.Digest}, Decision: "approve", IdempotencyKey: "scope", Grant: &GrantOptions{TargetScope: &charter.Scope{Clusters: []string{"*"}, Namespaces: []string{"*"}}}})
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Grant.TargetScope.Clusters) != 0 || len(p.Grant.TargetScope.Namespaces) != 0 {
			t.Fatalf("scope widened: %+v", p.Grant.TargetScope)
		}
	})
}

func TestApproveFailClosedDefault(t *testing.T) {
	store, owner, _ := newFakeApprovalStore(t, grants.FailClosedGate())
	coord := store.coordinator()
	_, err := coord.Decide(context.Background(), owner, store.plan.PlanID, Decision{
		Expected:       Expected{Revision: 1, Digest: store.plan.Digest},
		Decision:       "approve",
		IdempotencyKey: "approve-closed",
	})
	he, ok := err.(*httpx.Error)
	if !ok || he.Status != 409 || he.Code != "execution_grant_unavailable" {
		t.Fatalf("expected 409 execution_grant_unavailable, got %v", err)
	}
	if len(store.decisions) != 0 || store.grantsStore.Count() != 0 || len(store.tasks) != 0 || len(store.audits) != 0 {
		t.Fatalf("fail-closed approve leaked state: dec=%d grants=%d tasks=%d audits=%d",
			len(store.decisions), store.grantsStore.Count(), len(store.tasks), len(store.audits))
	}
}

func TestAtomicApproveGrantEnqueue(t *testing.T) {
	store, owner, _ := newFakeApprovalStore(t, grants.NewGate(true))
	coord := store.coordinator()
	plan, err := coord.Decide(context.Background(), owner, store.plan.PlanID, Decision{
		Expected:       Expected{Revision: 1, Digest: store.plan.Digest},
		Decision:       "approve",
		Reason:         "核对范围与步骤无误",
		IdempotencyKey: "approve-1",
	})
	if err != nil {
		t.Fatalf("approve failed: %v", err)
	}
	if plan.Status != "approved" || plan.Grant == nil || plan.TaskID == "" || plan.Grant.TaskID != plan.TaskID {
		t.Fatalf("unexpected approved plan: %+v", plan)
	}
	if store.grantsStore.Count() != 1 || len(store.tasks) != 1 || len(store.decisions) != 1 || len(store.notices) != 1 {
		t.Fatalf("counts mismatch: grants=%d tasks=%d dec=%d notices=%d",
			store.grantsStore.Count(), len(store.tasks), len(store.decisions), len(store.notices))
	}
}

func TestAtomicRollbackOnEveryStepFailure(t *testing.T) {
	for _, step := range []string{"decision", "grant", "enqueue", "bind", "audit"} {
		t.Run("fail_"+step, func(t *testing.T) {
			store, owner, _ := newFakeApprovalStore(t, grants.NewGate(true))
			store.failStep = step
			coord := store.coordinator()
			_, err := coord.Decide(context.Background(), owner, store.plan.PlanID, Decision{
				Expected:       Expected{Revision: 1, Digest: store.plan.Digest},
				Decision:       "approve",
				IdempotencyKey: "approve-rollback-" + step,
			})
			if err == nil {
				t.Fatalf("expected failure on step %s", step)
			}
			if store.plan.Status != "pending_review" || store.plan.Review != nil || store.plan.Grant != nil || store.plan.TaskID != "" {
				t.Fatalf("plan state not rolled back on %s: %+v", step, store.plan)
			}
			if len(store.decisions) != 0 || store.grantsStore.Count() != 0 || len(store.tasks) != 0 || len(store.notices) != 0 || len(store.audits) != 0 {
				t.Fatalf("transaction leak on %s: dec=%d grants=%d tasks=%d notices=%d audits=%d",
					step, len(store.decisions), store.grantsStore.Count(), len(store.tasks), len(store.notices), len(store.audits))
			}
		})
	}
}

func TestConcurrentApproveOnlyIssuesOnceAndIdempotency(t *testing.T) {
	t.Run("same idempotency key deduplicates", func(t *testing.T) {
		store, owner, _ := newFakeApprovalStore(t, grants.NewGate(true))
		coord := store.coordinator()
		const workers = 16
		var wg sync.WaitGroup
		results := make(chan *Plan, workers)
		errs := make(chan error, workers)
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				p, err := coord.Decide(context.Background(), owner, store.plan.PlanID, Decision{
					Expected:       Expected{Revision: 1, Digest: store.plan.Digest},
					Decision:       "approve",
					Reason:         "ok",
					IdempotencyKey: "same-key",
				})
				if err != nil {
					errs <- err
					return
				}
				results <- p
			}()
		}
		wg.Wait()
		close(results)
		close(errs)
		for err := range errs {
			t.Fatalf("unexpected concurrent error: %v", err)
		}
		var firstGrant, firstTask string
		for p := range results {
			if firstGrant == "" {
				firstGrant, firstTask = p.Grant.ID, p.TaskID
			} else if p.Grant.ID != firstGrant || p.TaskID != firstTask {
				t.Fatalf("duplicate grant/task issued: %s/%s vs %s/%s", p.Grant.ID, p.TaskID, firstGrant, firstTask)
			}
		}
		if store.grantsStore.Count() != 1 || len(store.tasks) != 1 {
			t.Fatalf("expected 1 grant and 1 task, got %d/%d", store.grantsStore.Count(), len(store.tasks))
		}
		// Different payload with same key must conflict.
		_, err := coord.Decide(context.Background(), owner, store.plan.PlanID, Decision{
			Expected:       Expected{Revision: 1, Digest: store.plan.Digest},
			Decision:       "approve",
			Reason:         "different reason",
			IdempotencyKey: "same-key",
		})
		if he, ok := err.(*httpx.Error); !ok || he.Code != "key_conflict" {
			t.Fatalf("expected key_conflict, got %v", err)
		}
	})

	t.Run("distinct keys allow only one winner", func(t *testing.T) {
		store, owner, _ := newFakeApprovalStore(t, grants.NewGate(true))
		coord := store.coordinator()
		const workers = 16
		var wg sync.WaitGroup
		var okCount, closedCount atomic.Int32
		for i := range workers {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				_, err := coord.Decide(context.Background(), owner, store.plan.PlanID, Decision{
					Expected:       Expected{Revision: 1, Digest: store.plan.Digest},
					Decision:       "approve",
					IdempotencyKey: "key-" + string(rune('a'+idx)),
				})
				if err == nil {
					okCount.Add(1)
				} else if he, ok := err.(*httpx.Error); ok && he.Code == "plan_closed" {
					closedCount.Add(1)
				} else {
					t.Errorf("unexpected error: %v", err)
				}
			}(i)
		}
		wg.Wait()
		if okCount.Load() != 1 || closedCount.Load() != workers-1 || store.grantsStore.Count() != 1 || len(store.tasks) != 1 {
			t.Fatalf("concurrency violation: ok=%d closed=%d grants=%d tasks=%d",
				okCount.Load(), closedCount.Load(), store.grantsStore.Count(), len(store.tasks))
		}
	})
}

func TestApproveRejectsUnauthorizedStaleExpiredBotChangedEStopRedline(t *testing.T) {
	ctx := context.Background()

	t.Run("self approval forbidden", func(t *testing.T) {
		store, _, requester := newFakeApprovalStore(t, grants.NewGate(true))
		_, err := store.coordinator().Decide(ctx, requester, store.plan.PlanID, Decision{
			Expected: Expected{Revision: 1, Digest: store.plan.Digest}, Decision: "approve", IdempotencyKey: "self-1",
		})
		if he, ok := err.(*httpx.Error); !ok || he.Code != "not_reviewer" {
			t.Fatalf("expected not_reviewer, got %v", err)
		}
	})

	t.Run("stale digest rejected", func(t *testing.T) {
		store, owner, _ := newFakeApprovalStore(t, grants.NewGate(true))
		_, err := store.coordinator().Decide(ctx, owner, store.plan.PlanID, Decision{
			Expected: Expected{Revision: 1, Digest: ids.SHA256("stale")}, Decision: "approve", IdempotencyKey: "stale-1",
		})
		if he, ok := err.(*httpx.Error); !ok || he.Code != "stale_plan" {
			t.Fatalf("expected stale_plan, got %v", err)
		}
	})

	t.Run("expired plan rejected", func(t *testing.T) {
		store, owner, _ := newFakeApprovalStore(t, grants.NewGate(true))
		store.now = store.plan.ExpiresAt.Add(time.Minute)
		_, err := store.coordinator().Decide(ctx, owner, store.plan.PlanID, Decision{
			Expected: Expected{Revision: 1, Digest: store.plan.Digest}, Decision: "approve", IdempotencyKey: "exp-1",
		})
		if he, ok := err.(*httpx.Error); !ok || he.Code != "plan_closed" {
			t.Fatalf("expected plan_closed, got %v", err)
		}
	})

	t.Run("bot paused or version changed rejected", func(t *testing.T) {
		store, owner, _ := newFakeApprovalStore(t, grants.NewGate(true))
		store.botRunning = false
		_, err := store.coordinator().Decide(ctx, owner, store.plan.PlanID, Decision{
			Expected: Expected{Revision: 1, Digest: store.plan.Digest}, Decision: "approve", IdempotencyKey: "bot-1",
		})
		if he, ok := err.(*httpx.Error); !ok || he.Code != "bot_unavailable" {
			t.Fatalf("expected bot_unavailable, got %v", err)
		}
	})

	t.Run("active E-Stop blocks approval", func(t *testing.T) {
		store, owner, _ := newFakeApprovalStore(t, grants.NewGate(true))
		store.activeEStop = "prod incident"
		_, err := store.coordinator().Decide(ctx, owner, store.plan.PlanID, Decision{
			Expected: Expected{Revision: 1, Digest: store.plan.Digest}, Decision: "approve", IdempotencyKey: "estop-1",
		})
		if he, ok := err.(*httpx.Error); !ok || he.Code != "estop_active" {
			t.Fatalf("expected estop_active, got %v", err)
		}
		if store.grantsStore.Count() != 0 || len(store.tasks) != 0 {
			t.Fatalf("E-Stop leaked grant/task")
		}
	})

	t.Run("redline tool in grant allowlist rejected atomically", func(t *testing.T) {
		store, owner, _ := newFakeApprovalStore(t, grants.NewGate(true))
		_, err := store.coordinator().Decide(ctx, owner, store.plan.PlanID, Decision{
			Expected:       Expected{Revision: 1, Digest: store.plan.Digest},
			Decision:       "approve",
			IdempotencyKey: "redline-1",
			Grant:          &GrantOptions{StepAllowlist: []string{"k8s.read.secrets"}},
		})
		if he, ok := err.(*httpx.Error); !ok || he.Code != "unreviewed_grant_step" {
			t.Fatalf("expected redline_denied, got %v", err)
		}
		if len(store.decisions) != 0 || store.grantsStore.Count() != 0 || len(store.tasks) != 0 {
			t.Fatalf("redline rejection did not roll back decision/grant/task")
		}
	})
}

func TestReplayWithChangedGrantOptionsConflicts(t *testing.T) {
	store, owner, _ := newFakeApprovalStore(t, grants.NewGate(true))
	coord := store.coordinator()
	steps := append([]string(nil), store.plan.Draft.Steps...)
	decision := func(opts *GrantOptions) Decision {
		return Decision{Expected: Expected{Revision: 1, Digest: store.plan.Digest}, Decision: "approve", Reason: "ok",
			IdempotencyKey: "replay-opts", Grant: opts}
	}
	first, err := coord.Decide(context.Background(), owner, store.plan.PlanID, decision(&GrantOptions{StepAllowlist: steps, MaxExecutions: 1, TTLSeconds: 600}))
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	// Same options (TTL spelled identically, allowlist reordered/duplicated as a set) replay the original result.
	reordered := append(append([]string(nil), steps...), steps[0])
	slices.Reverse(reordered)
	again, err := coord.Decide(context.Background(), owner, store.plan.PlanID, decision(&GrantOptions{StepAllowlist: reordered, MaxExecutions: 1, TTLSeconds: 600}))
	if err != nil || again.TaskID != first.TaskID {
		t.Fatalf("identical replay must return original: %v", err)
	}
	for name, opts := range map[string]*GrantOptions{
		"maxExecutions": {StepAllowlist: steps, MaxExecutions: 2, TTLSeconds: 600},
		"ttl":           {StepAllowlist: steps, MaxExecutions: 1, TTLSeconds: 900},
		"scope":         {StepAllowlist: steps, MaxExecutions: 1, TTLSeconds: 600, TargetScope: &charter.Scope{Clusters: []string{"lab"}}},
		"defaults":      nil,
	} {
		_, err := coord.Decide(context.Background(), owner, store.plan.PlanID, decision(opts))
		var he *httpx.Error
		if !errors.As(err, &he) || he.Code != "grant_replay_mismatch" || he.Status != http.StatusConflict {
			t.Fatalf("%s: expected 409 grant_replay_mismatch, got %v", name, err)
		}
	}
	if store.grantsStore.Count() != 1 || len(store.tasks) != 1 {
		t.Fatalf("replay must not issue again: grants=%d tasks=%d", store.grantsStore.Count(), len(store.tasks))
	}
}

func TestLegacyDecisionReplayFallback(t *testing.T) {
	existing := &Plan{Grant: &grants.ExecutionGrant{StepAllowlist: []string{"a", "b"}, MaxExecutions: 2}}
	if !legacyReplayMatches(existing, nil) || !legacyReplayMatches(existing, &GrantOptions{StepAllowlist: []string{"b", "a"}, MaxExecutions: 2}) {
		t.Fatal("legacy replay with matching provable options must pass")
	}
	if legacyReplayMatches(existing, &GrantOptions{StepAllowlist: []string{"a"}}) || legacyReplayMatches(existing, &GrantOptions{MaxExecutions: 3}) {
		t.Fatal("legacy replay with different allowlist or maxExecutions must fail")
	}
}

func TestCanonicalDigests(t *testing.T) {
	d1, _ := GrantOptionsDigest(nil)
	d2, _ := GrantOptionsDigest(&GrantOptions{TTLSeconds: int(grants.DefaultTTL.Seconds())})
	d3, _ := GrantOptionsDigest(&GrantOptions{StepAllowlist: []string{}})
	if d1 != d2 || d1 != d3 {
		t.Fatal("default-equivalent options must share a digest")
	}
	s1, _ := GrantOptionsDigest(&GrantOptions{TargetScope: &charter.Scope{Clusters: []string{"b", "a"}}})
	s2, _ := GrantOptionsDigest(&GrantOptions{TargetScope: &charter.Scope{Clusters: []string{"a", "b", "a"}}})
	s3, _ := GrantOptionsDigest(&GrantOptions{TargetScope: &charter.Scope{}})
	if s1 != s2 || s1 == s3 || s3 == d1 {
		t.Fatal("scope lists are sets; explicit empty scope differs from absent scope")
	}
	details := Details{Input: "x"}
	scopeA := &charter.Scope{Namespaces: []string{"n2", "n1"}}
	scopeB := &charter.Scope{Namespaces: []string{"n1", "n2"}}
	a, _ := submissionDigest("bot", details, []string{"s1", "s2"}, scopeA)
	b, _ := submissionDigest("bot", details, []string{"s1", "s2"}, scopeB)
	c, _ := submissionDigest("bot", details, []string{"s2", "s1"}, scopeB)
	if a != b || a == c {
		t.Fatal("scope order must not matter, step order must")
	}
	legacy, _ := legacySubmissionDigest("bot", details, []string{"s1", "s2"}, scopeA)
	if legacy == a {
		t.Fatal("v2 digest expected to differ from legacy encoding")
	}
	for _, stored := range []string{a, legacy} {
		if ok, err := submissionMatches(stored, "bot", details, []string{"s1", "s2"}, scopeA); err != nil || !ok {
			t.Fatalf("stored digest %s must verify", stored)
		}
	}
	if ok, _ := submissionMatches(legacy, "bot", details, []string{"s2", "s1"}, scopeA); ok {
		t.Fatal("different steps must not match")
	}
}
