package grants

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/yangguangdijia/warden/internal/httpx"
	"github.com/yangguangdijia/warden/internal/ids"
)

// AuditRecord captures an in-memory hash-chained audit record for deterministic contract tests.
type AuditRecord struct {
	Seq      int64
	At       time.Time
	Actor    string
	Action   string
	Target   string
	Detail   map[string]any
	PrevHash string
	Hash     string
}

type estopEntry struct {
	Scope  string
	Target string
	Active bool
	Reason string
}

// MemoryStore is an in-memory ACID transactional store for ExecutionGrants, E-Stops,
// invocation replay tracking, and hash-chained audit logs. Used in unit/contract tests
// when a live PostgreSQL instance is unavailable.
type MemoryStore struct {
	mu           sync.Mutex
	Gate         *Gate
	Now          func() time.Time
	grants       map[string]*ExecutionGrant
	byPlanRev    map[string]string
	byPlanKey    map[string]string
	byTask       map[string]string
	planDigests  map[string]string
	usedInvokes  map[string]bool
	steps        map[string][]memStepUse
	estops       map[string]estopEntry
	audits       []AuditRecord
	FailOnIssue  error
	FailOnBind   error
	FailOnAudit  error
	FailOnRevoke error
}

// NewMemoryStore initializes a MemoryStore with the supplied execution gate (nil => fail-closed).
func NewMemoryStore(gate *Gate) *MemoryStore {
	return &MemoryStore{
		Gate:        gate,
		Now:         func() time.Time { return time.Now().UTC() },
		grants:      map[string]*ExecutionGrant{},
		byPlanRev:   map[string]string{},
		byPlanKey:   map[string]string{},
		byTask:      map[string]string{},
		planDigests: map[string]string{},
		usedInvokes: map[string]bool{},
		steps:       map[string][]memStepUse{},
		estops:      map[string]estopEntry{},
	}
}

// memStepUse is one mutating attempt recorded in the in-memory store.
type memStepUse struct {
	Invocation string
	Attempt    int
	Result     StepResult
}

func (m *MemoryStore) now() time.Time {
	if m.Now != nil {
		return m.Now().UTC()
	}
	return time.Now().UTC()
}

func cloneGrant(g *ExecutionGrant) *ExecutionGrant {
	if g == nil {
		return nil
	}
	cp := *g
	cp.StepAllowlist = slices.Clone(g.StepAllowlist)
	cp.TargetScope.Clusters = slices.Clone(g.TargetScope.Clusters)
	cp.TargetScope.Namespaces = slices.Clone(g.TargetScope.Namespaces)
	cp.TargetScope.Repos = slices.Clone(g.TargetScope.Repos)
	cp.TargetScope.Metrics = slices.Clone(g.TargetScope.Metrics)
	if g.ActivatedAt != nil {
		t := *g.ActivatedAt
		cp.ActivatedAt = &t
	}
	if g.ConsumedAt != nil {
		t := *g.ConsumedAt
		cp.ConsumedAt = &t
	}
	if g.RevokedAt != nil {
		t := *g.RevokedAt
		cp.RevokedAt = &t
	}
	return &cp
}

// MemorySnapshot captures store state for atomic rollback in transactional tests.
type MemorySnapshot struct {
	grants      map[string]*ExecutionGrant
	byPlanRev   map[string]string
	byPlanKey   map[string]string
	byTask      map[string]string
	planDigests map[string]string
	usedInvokes map[string]bool
	steps       map[string][]memStepUse
	estops      map[string]estopEntry
	audits      []AuditRecord
}

// Snapshot copies the current in-memory state (caller must not hold m.mu).
func (m *MemoryStore) Snapshot() MemorySnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.snapshotLocked()
}

func (m *MemoryStore) snapshotLocked() MemorySnapshot {
	s := MemorySnapshot{
		grants:      make(map[string]*ExecutionGrant, len(m.grants)),
		byPlanRev:   make(map[string]string, len(m.byPlanRev)),
		byPlanKey:   make(map[string]string, len(m.byPlanKey)),
		byTask:      make(map[string]string, len(m.byTask)),
		planDigests: make(map[string]string, len(m.planDigests)),
		usedInvokes: make(map[string]bool, len(m.usedInvokes)),
		steps:       make(map[string][]memStepUse, len(m.steps)),
		estops:      make(map[string]estopEntry, len(m.estops)),
		audits:      slices.Clone(m.audits),
	}
	for k, v := range m.grants {
		s.grants[k] = cloneGrant(v)
	}
	for k, v := range m.byPlanRev {
		s.byPlanRev[k] = v
	}
	for k, v := range m.byPlanKey {
		s.byPlanKey[k] = v
	}
	for k, v := range m.byTask {
		s.byTask[k] = v
	}
	for k, v := range m.planDigests {
		s.planDigests[k] = v
	}
	for k, v := range m.usedInvokes {
		s.usedInvokes[k] = v
	}
	for k, v := range m.steps {
		s.steps[k] = slices.Clone(v)
	}
	for k, v := range m.estops {
		s.estops[k] = v
	}
	return s
}

// Restore rolls the store back to a previously taken snapshot.
func (m *MemoryStore) Restore(s MemorySnapshot) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.restoreLocked(s)
}

func (m *MemoryStore) restoreLocked(s MemorySnapshot) {
	m.grants = s.grants
	m.byPlanRev = s.byPlanRev
	m.byPlanKey = s.byPlanKey
	m.byTask = s.byTask
	m.planDigests = s.planDigests
	m.usedInvokes = s.usedInvokes
	m.steps = s.steps
	m.estops = s.estops
	m.audits = s.audits
}

func (m *MemoryStore) appendAuditLocked(actor, action, target string, detail map[string]any) (int64, error) {
	if m.FailOnAudit != nil {
		return 0, m.FailOnAudit
	}
	prev := strings.Repeat("0", 64)
	var seq int64 = 1
	if n := len(m.audits); n > 0 {
		prev = m.audits[n-1].Hash
		seq = m.audits[n-1].Seq + 1
	}
	at := m.now()
	rec := AuditRecord{
		Seq:      seq,
		At:       at,
		Actor:    actor,
		Action:   action,
		Target:   target,
		Detail:   detail,
		PrevHash: prev,
		Hash:     ids.SHA256(fmt.Sprintf("%d|%s|%s|%s|%s|%s", seq, at.Format(time.RFC3339Nano), actor, action, target, prev)),
	}
	m.audits = append(m.audits, rec)
	return seq, nil
}

// Audits returns a copy of all recorded audit entries.
func (m *MemoryStore) Audits() []AuditRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.audits)
}

// SetPlanDigest registers the immutable digest for a plan revision (for tamper checks).
func (m *MemoryStore) SetPlanDigest(planID string, revision int, digest string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.planDigests[fmt.Sprintf("%s#%d", planID, revision)] = digest
}

// SetEStop activates or releases an E-Stop and optionally revokes matching active/issued grants.
func (m *MemoryStore) SetEStop(scope, target string, active bool, reason, actor string, botTeams map[string]string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.estops[scope+":"+target] = estopEntry{Scope: scope, Target: target, Active: active, Reason: reason}
	var revoked []string
	if active {
		now := m.now()
		for _, g := range m.grants {
			if g.Status.IsTerminal() {
				continue
			}
			team := ""
			if botTeams != nil {
				team = botTeams[g.BotID]
			}
			matched := scope == "global" || (scope == "bot" && g.BotID == target) || (scope == "team" && team != "" && team == target)
			if matched {
				g.Status = StatusRevoked
				g.RevokedAt = &now
				g.RevokedBy = actor
				g.RevokeReason = "急停联动撤销：" + reason
				revoked = append(revoked, g.ID)
			}
		}
	}
	return revoked
}

func (m *MemoryStore) activeEStopLocked(botID, team string) string {
	for _, e := range m.estops {
		if !e.Active {
			continue
		}
		if e.Scope == "global" || (e.Scope == "bot" && e.Target == botID) || (e.Scope == "team" && team != "" && e.Target == team) {
			if strings.TrimSpace(e.Reason) == "" {
				return "已触发急停"
			}
			return e.Reason
		}
	}
	return ""
}

// IssueAndBind atomically issues a grant and binds a task (or rolls back completely on error).
func (m *MemoryStore) IssueAndBind(team string, req IssueRequest, enqueueFn func(grant *ExecutionGrant) (string, error)) (*ExecutionGrant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	snap := m.snapshotLocked()
	rollback := func(err error) (*ExecutionGrant, error) {
		m.restoreLocked(snap)
		return nil, err
	}
	if !m.Gate.Enabled() {
		return rollback(ExecutionDisabledError())
	}
	if stop := m.activeEStopLocked(req.BotID, team); stop != "" {
		return rollback(EStopBlockedError(stop))
	}
	if req.Now.IsZero() {
		req.Now = m.now()
	}
	planKey := fmt.Sprintf("%s|%s|%s", req.PlanID, req.IssuedByUserID, req.IdempotencyKey)
	if existingID, ok := m.byPlanKey[planKey]; ok {
		existing := m.grants[existingID]
		if existing.Revision != req.Revision || existing.Digest != req.Digest {
			return rollback(httpx.Errf(http.StatusConflict, "key_conflict", "幂等键已用于不同决策"))
		}
		if existing.optionsDigest != req.OptionsDigest {
			return rollback(ReplayMismatchError())
		}
		return cloneGrant(existing), nil
	}
	planRevKey := fmt.Sprintf("%s#%d", req.PlanID, req.Revision)
	if _, exists := m.byPlanRev[planRevKey]; exists {
		return rollback(httpx.Errf(http.StatusConflict, "plan_closed", "该方案版本已签发过 ExecutionGrant"))
	}
	grant, err := ValidateIssue(req)
	if err != nil {
		return rollback(err)
	}
	if m.FailOnIssue != nil {
		return rollback(m.FailOnIssue)
	}
	grant.ID = ids.UUID()
	m.grants[grant.ID] = grant
	m.byPlanRev[planRevKey] = grant.ID
	m.byPlanKey[planKey] = grant.ID
	m.planDigests[planRevKey] = grant.Digest

	taskID, err := enqueueFn(cloneGrant(grant))
	if err != nil {
		return rollback(err)
	}
	if !IsUUID(taskID) {
		return rollback(httpx.Errf(http.StatusBadRequest, "invalid_task", "无效的任务标识"))
	}
	if m.FailOnBind != nil {
		return rollback(m.FailOnBind)
	}
	if _, used := m.byTask[taskID]; used {
		return rollback(httpx.Errf(http.StatusConflict, "task_already_bound", "任务已绑定其他授权"))
	}
	grant.TaskID = taskID
	m.byTask[taskID] = grant.ID

	seq, err := m.appendAuditLocked(grant.IssuedBy, "grant.issue", "grant:"+grant.ID, map[string]any{
		"planId": grant.PlanID, "revision": grant.Revision, "digest": grant.Digest, "taskId": taskID,
	})
	if err != nil {
		return rollback(err)
	}
	grant.AuditSeq = seq
	return cloneGrant(grant), nil
}

// Get returns a copy of a grant by ID.
func (m *MemoryStore) Get(grantID string) (*ExecutionGrant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[grantID]
	if !ok {
		return nil, httpx.Errf(http.StatusNotFound, "grant_not_found", "执行授权不存在")
	}
	return cloneGrant(g), nil
}

// Count returns the number of stored grants.
func (m *MemoryStore) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.grants)
}

// Authorize implements Authorizer with full ACID semantics and replay protection.
func (m *MemoryStore) Authorize(ctx context.Context, req AuthorizeRequest) (AuthorizeResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.Gate.Enabled() {
		return AuthorizeResult{Allowed: false, Code: "execution_disabled", Reason: "执行授权门禁默认关闭（fail-closed）"}, nil
	}
	if req.Now.IsZero() {
		req.Now = m.now()
	}
	if stop := m.activeEStopLocked(req.BotID, req.Team); stop != "" {
		return Evaluate(m.Gate, nil, req, stop), nil
	}
	grantID := req.GrantID
	if grantID == "" && req.TaskID != "" {
		grantID = m.byTask[req.TaskID]
	}
	g := m.grants[grantID]
	if g == nil {
		return Evaluate(m.Gate, nil, req, ""), nil
	}
	planRevKey := fmt.Sprintf("%s#%d", g.PlanID, g.Revision)
	if storedDigest, ok := m.planDigests[planRevKey]; ok {
		if req.ExpectedDigest == "" {
			req.ExpectedDigest = storedDigest
		} else if req.ExpectedDigest != storedDigest {
			return AuthorizeResult{Allowed: false, Code: "grant_digest_mismatch", Reason: "期望摘要与方案修订记录不一致", Grant: cloneGrant(g)}, nil
		}
	}
	res := Evaluate(m.Gate, cloneGrant(g), req, "")
	if !res.Allowed {
		if res.Code == "grant_expired" && !g.Status.IsTerminal() {
			g.Status = StatusExpired
		}
		res.Grant = cloneGrant(g)
		return res, nil
	}
	if req.Consume {
		if req.InvocationID != "" && m.usedInvokes[g.ID+"|"+req.InvocationID] {
			return AuthorizeResult{Allowed: false, Code: "grant_replay", Reason: fmt.Sprintf("检测到重复消费调用 %s，已阻断重放", req.InvocationID), Grant: cloneGrant(g)}, nil
		}
		readOnly := IsReadOnly(req.Tool)
		stepKey := g.ID + "|step|" + req.Tool.Name
		attempt := 0
		if !readOnly {
			prior := make([]StepAttempt, 0, len(m.steps[stepKey]))
			for _, u := range m.steps[stepKey] {
				prior = append(prior, StepAttempt{Attempt: u.Attempt, Result: u.Result})
			}
			var code, reason string
			attempt, code, reason = NextStepAttempt(req.Tool.Name, prior, g.MaxStepRetries)
			if code != "" {
				return AuthorizeResult{Allowed: false, Code: code, Reason: reason, Grant: cloneGrant(g)}, nil
			}
		}
		invocation := req.InvocationID
		if invocation == "" {
			invocation = "auto:" + ids.UUID()
		}
		m.usedInvokes[g.ID+"|"+invocation] = true
		if readOnly {
			if g.Status == StatusIssued {
				t := req.Now.UTC()
				g.Status = StatusActive
				g.ActivatedAt = &t
			}
			res.Grant = cloneGrant(g)
			return res, nil
		}
		m.steps[stepKey] = append(m.steps[stepKey], memStepUse{Invocation: invocation, Attempt: attempt, Result: StepPending})
		if attempt > 1 {
			if _, err := m.appendAuditLocked("bot:"+req.BotID, "grant.step_retry", "grant:"+g.ID, map[string]any{
				"taskId": g.TaskID, "tool": req.Tool.Name, "attempt": attempt, "maxStepRetries": g.MaxStepRetries, "invocationId": invocation}); err != nil {
				return AuthorizeResult{}, err
			}
		}
		res.Attempt = attempt
		res.InvocationID = invocation
		g.ExecutionsUsed++
		t := req.Now.UTC()
		if g.ActivatedAt == nil {
			g.ActivatedAt = &t
		}
		if g.ExecutionsUsed >= g.MaxExecutions {
			g.Status = StatusConsumed
			g.ConsumedAt = &t
		} else {
			g.Status = StatusActive
		}
	} else if g.Status == StatusIssued {
		t := req.Now.UTC()
		g.Status = StatusActive
		g.ActivatedAt = &t
	}
	res.Grant = cloneGrant(g)
	return res, nil
}

// RecordStepResult settles a pending mutating attempt with its reported outcome.
func (m *MemoryStore) RecordStepResult(ctx context.Context, req StepResultRequest) error {
	if !req.Result.Valid() {
		return httpx.Errf(http.StatusBadRequest, "invalid_step_result", "无效的步骤执行结果 %q", req.Result)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	prefix := req.GrantID + "|step|"
	for key, uses := range m.steps {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		for i, u := range uses {
			if u.Invocation != req.InvocationID {
				continue
			}
			if u.Result == req.Result {
				return nil
			}
			if u.Result != StepPending {
				return httpx.Errf(http.StatusConflict, "step_result_settled", "变更步骤第 %d 次执行结果已记录为 %s，不可更改", u.Attempt, u.Result)
			}
			uses[i].Result = req.Result
			if u.Attempt > 1 || req.Result != StepSucceeded {
				actor := req.Actor
				if actor == "" {
					actor = "system"
				}
				if _, err := m.appendAuditLocked(actor, "grant.step_result", "grant:"+req.GrantID, map[string]any{
					"tool": strings.TrimPrefix(key, prefix), "attempt": u.Attempt, "result": string(req.Result), "invocationId": req.InvocationID, "detail": req.Detail}); err != nil {
					return err
				}
			}
			return nil
		}
	}
	return httpx.Errf(http.StatusNotFound, "grant_use_not_found", "未找到对应的变更步骤执行记录")
}

// CompleteTaskGrant marks the task's grant consumed so it cannot be replayed.
func (m *MemoryStore) CompleteTaskGrant(ctx context.Context, taskID, actor, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.byTask[taskID]
	if !ok {
		return nil
	}
	g := m.grants[id]
	if g == nil || g.Status.IsTerminal() {
		return nil
	}
	now := m.now()
	g.Status = StatusConsumed
	g.ConsumedAt = &now
	if actor == "" {
		actor = "system:harness"
	}
	_, err := m.appendAuditLocked(actor, "grant.consume", "grant:"+g.ID, map[string]any{"taskId": taskID, "reason": reason})
	return err
}

// Revoke transitions a non-terminal grant to StatusRevoked and appends an audit entry.
func (m *MemoryStore) Revoke(ctx context.Context, req RevokeRequest) (*ExecutionGrant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[req.GrantID]
	if !ok {
		return nil, httpx.Errf(http.StatusNotFound, "grant_not_found", "执行授权不存在")
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if req.Reason == "" {
		return nil, httpx.Errf(http.StatusBadRequest, "invalid_reason", "撤销执行授权必须填写原因")
	}
	if g.Status == StatusRevoked {
		return cloneGrant(g), nil
	}
	if !CanTransition(g.Status, StatusRevoked) {
		return nil, httpx.Errf(http.StatusConflict, "grant_terminal", "执行授权已处于终态 %s，不能撤销", g.Status)
	}
	if m.FailOnRevoke != nil {
		return nil, m.FailOnRevoke
	}
	snap := m.snapshotLocked()
	now := req.Now.UTC()
	if now.IsZero() {
		now = m.now()
	}
	g.Status = StatusRevoked
	g.RevokedAt = &now
	g.RevokedBy = req.Actor
	g.RevokeReason = req.Reason
	if _, err := m.appendAuditLocked(req.Actor, "grant.revoke", "grant:"+g.ID, map[string]any{
		"planId": g.PlanID, "revision": g.Revision, "taskId": g.TaskID, "reason": req.Reason,
	}); err != nil {
		m.restoreLocked(snap)
		return nil, err
	}
	return cloneGrant(g), nil
}
