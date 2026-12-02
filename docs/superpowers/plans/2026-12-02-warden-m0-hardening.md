# Warden M0 Contract Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn the development branch’s Go M0 rewrite into a reviewable, verifiable implementation of the explicit M0 contract in `Warden-方案设计-v1.docx`, while preserving the existing branch architecture and leaving M1–M3 features as documented follow-ups.

**Architecture:** Keep the current single Go binary with role-based subcommands and the existing `core`, `gateway`, `broker`, `sandboxd`, `web`, and `roles` boundaries. Harden the trust boundary at the HTTP/API edges, make approval and task lifecycle behavior testable, and add an end-to-end disposable deployment check without introducing NATS, MinIO, Watcher, Gym, Critic, skills compilation, or multi-Bot orchestration in this PR.

**Tech Stack:** Go 1.26, `net/http`, PostgreSQL/pgx, Docker Compose, Docker Engine API, JSON Schema, YAML role/Charter definitions.

**Spec:** `Warden-方案设计-v1.docx`, sections 4, 5, 6, 7, 8, 12, 13, 14, 16, 17; repository contracts in `docs/architecture.md` and `docs/security.md`.

## Global Constraints

- Models emit only tool-call intent; all side effects pass through the gateway.
- Every change/high-risk action requires policy evaluation, a dry-run plan, approval binding, CAS execution, verification, and compensation where defined.
- Bot scope cannot exceed owner scope, and requester scope is checked on every invocation.
- No long-lived credential enters core, gateway, or sandbox; broker owns connection secrets and task leases.
- M0 provides S1 only: read-only root, no network, dropped capabilities, no-new-privileges, non-root, quotas, timeout, redaction, and recording.
- Audit records are append-only and hash-chain verifiable.
- Do not add M1/M2/M3 features to this PR; record them as follow-up work in the final report.
- Do not modify unrelated legacy files or restore the removed Node prototype.

---

### Task 1: Establish the M0 review gate and integration fixtures

**Files:**
- Create: `test/m0_contract_test.go`
- Modify: `README.md`
- Modify: `docs/architecture.md`

**Interfaces:**
- Consumes existing Go package tests and the documented `go test ./...` command.
- Produces a disposable, deterministic contract test that verifies the branch’s public M0 guarantees without requiring production credentials.

- [ ] **Step 1: Write failing contract assertions**

Add tests that assert the documented non-negotiable behavior at package boundaries: unknown tools are rejected, malformed tool arguments do not execute, L1 change tools are proposal-only, approvals are one-shot, and redaction removes secret-shaped output. Use package-level pure helpers where possible and keep database-dependent assertions behind `WARDEN_TEST_DATABASE_URL`.

- [ ] **Step 2: Run the focused tests and record failures**

Run: `go test ./test ./gateway ./core/policy ./internal/redact -count=1`

Expected: the new tests identify any contract gap with a concrete failure rather than relying on a manual demo.

- [ ] **Step 3: Document the test prerequisites**

Update README development instructions with the exact commands for pure tests and the optional disposable PostgreSQL integration test. State that a full Compose run is required for gateway/broker/sandbox integration.

- [ ] **Step 4: Run the focused tests again**

Run: `go test ./test ./gateway ./core/policy ./internal/redact -count=1`

Expected: existing behavior remains green; any newly exposed defect becomes a later task.

- [ ] **Step 5: Commit the test gate**

```bash
git add test/m0_contract_test.go README.md docs/architecture.md
git commit -m "test: add M0 contract verification gate"
```

### Task 2: Harden service-to-service authentication and request identity

**Files:**
- Modify: `internal/httpx/httpx.go`
- Modify: `cmd/warden/main.go`
- Modify: `core/api/server.go`
- Modify: `broker/broker.go`
- Modify: `sandboxd/sandboxd.go`
- Test: `core/api/auth_test.go`
- Test: `internal/httpx/httpx_test.go`

**Interfaces:**
- Consumes the existing `httpx.Client`, `httpx.Handler`, and bearer-token environment configuration.
- Produces consistent authentication middleware for core, gateway, broker, and sandboxd, with no fallback token in production mode and tests proving unauthorized requests do not reach handlers.

- [ ] **Step 1: Write failing auth tests**

Test missing, malformed, wrong, and correct bearer tokens for each internal service. Test that a missing configured token fails startup in non-lab mode, while the explicit lab/demo mode can use its documented local defaults.

- [ ] **Step 2: Run the auth tests to verify the gap**

Run: `go test ./core/api ./internal/httpx -run 'Test.*Auth|Test.*Token' -count=1`

Expected: failures identify inconsistent middleware or permissive defaults.

- [ ] **Step 3: Implement one shared constant-time bearer check**

Add a small `httpx` authentication wrapper that reads the configured expected token, parses exactly one bearer credential, compares with constant-time equality, returns `401` without invoking the wrapped handler, and rejects an empty expected token unless the caller explicitly enables demo mode.

- [ ] **Step 4: Apply the wrapper to all internal routes**

Wrap gateway, broker, and sandboxd HTTP handlers at construction time. Keep the browser-facing core session/API authentication separate so browser cookies are not accepted on internal service endpoints.

- [ ] **Step 5: Run focused and full tests**

Run: `go test ./core/api ./internal/httpx ./broker ./sandboxd ./gateway -count=1`; then `go test ./...`.

Expected: all tests pass and unauthorized requests are rejected before database or Docker work.

- [ ] **Step 6: Commit the authentication boundary**

```bash
git add internal/httpx core/api cmd/warden broker sandboxd
git commit -m "security: enforce service bearer authentication"
```

### Task 3: Make approval consumption and plan invalidation atomic

**Files:**
- Modify: `gateway/gateway.go`
- Modify: `core/bots/approvals.go`
- Modify: `internal/db/migrations/001_init.sql`
- Test: `gateway/approval_test.go`

**Interfaces:**
- Consumes `gateway.Digest`, `Gateway.Invoke`, and existing approval persistence.
- Produces one-use approval consumption that checks task, digest, required approver role, expiry, and current plan precondition inside one transaction.

- [ ] **Step 1: Write failing concurrency and stale-plan tests**

Cover two simultaneous invocations using the same approval, a changed resource version after approval, an expired approval, and an approval for a different Bot version. Assert exactly one invocation can consume the approval and stale plans never execute.

- [ ] **Step 2: Run the tests and verify the current behavior**

Run: `go test ./gateway -run 'TestApproval|TestDigest|TestConcurrent' -count=1`

Expected: any race or non-atomic transition is visible as a deterministic failed assertion.

- [ ] **Step 3: Implement transactional consumption**

Use a database transaction with `SELECT ... FOR UPDATE`, verify all binding fields and expiry, transition `approved` to `consumed` exactly once, and commit before the side-effecting tool runs. Return a conflict/denial result for every second or stale consumer.

- [ ] **Step 4: Re-plan immediately before execution**

For approved change calls, invoke the tool planner again, recompute the digest from the fresh precondition, and consume only the matching approval. Do not execute the previously displayed plan when the target state has changed.

- [ ] **Step 5: Run focused, race, and full tests**

Run: `go test ./gateway -run 'TestApproval|TestDigest|TestConcurrent' -race -count=1`; then `go test ./...`.

Expected: one-use approvals remain correct under the race detector and all existing gateway behavior remains green.

- [ ] **Step 6: Commit approval correctness**

```bash
git add gateway core/bots internal/db/migrations/001_init.sql
git commit -m "fix: make tool approvals atomic and plan-bound"
```

### Task 4: Close sandbox lifecycle and archive safety gaps

**Files:**
- Modify: `sandboxd/sandboxd.go`
- Modify: `sandboxd/docker.go`
- Test: `sandboxd/sandboxd_test.go`
- Modify: `docs/security.md`

**Interfaces:**
- Consumes the existing S1 sandbox HTTP API and Docker wrapper.
- Produces strict task ownership checks, bounded command/timeout inputs, safe archive paths, deterministic cleanup, and tests that can run without a live Docker daemon by using a fake Docker implementation.

- [ ] **Step 1: Write failing lifecycle tests**

Test that a sandbox ID cannot be used by another task, a destroyed sandbox cannot be executed or archived, timeout kills the container, archive paths cannot escape `/workspace`, and cleanup removes the volume even after container removal reports an error.

- [ ] **Step 2: Run focused tests**

Run: `go test ./sandboxd -run 'TestSandbox|TestArchive|TestTimeout' -count=1`

Expected: failures expose any missing ownership or cleanup enforcement.

- [ ] **Step 3: Implement ownership and lifecycle guards**

Carry task ID through every gateway-to-sandbox request and reject mismatches. Make terminal states immutable, make destroy idempotent, and ensure reaper/freeze/finish paths cannot race with exec into a freed container.

- [ ] **Step 4: Implement archive validation and limits**

Validate each path component, reject absolute paths and traversal, cap archive size before Docker receives it, and avoid shell interpolation for all generated paths and commands.

- [ ] **Step 5: Run focused and full tests**

Run: `go test ./sandboxd -race -count=1`; then `go test ./...`.

Expected: lifecycle tests pass without a Docker daemon and the complete test suite remains green.

- [ ] **Step 6: Commit sandbox hardening**

```bash
git add sandboxd docs/security.md
git commit -m "security: tighten S1 sandbox lifecycle boundaries"
```

### Task 5: Add end-to-end disposable Compose verification

**Files:**
- Create: `test/compose_smoke.ps1`
- Create: `test/compose_smoke.sh`
- Modify: `deploy/compose.yml`
- Modify: `deploy/.env.example`
- Modify: `README.md`

**Interfaces:**
- Consumes the documented Compose services and health endpoints.
- Produces a repeatable smoke test that starts only disposable services, checks authentication and service reachability, exercises the lab flow, and always tears down its project.

- [ ] **Step 1: Write the smoke test assertions**

The script must use a unique Compose project name, create a temporary env file from the example, wait for core/gateway/broker/sandboxd health, verify unauthenticated internal requests fail, create a lab user/connection, submit one read-only task, and check that a task event and audit record are visible.

- [ ] **Step 2: Run the smoke test before implementation changes**

Run: `pwsh -File test/compose_smoke.ps1` on Windows or `sh test/compose_smoke.sh` on Linux.

Expected: the script reports each failing prerequisite explicitly and exits nonzero if Docker is unavailable; it must still tear down its Compose project.

- [ ] **Step 3: Fix only deployment defects found by the smoke test**

Correct health checks, service dependencies, environment wiring, and documented ports. Do not add unrelated infrastructure or production credentials to the repository.

- [ ] **Step 4: Run the smoke test and full Go suite**

Run: `pwsh -File test/compose_smoke.ps1`; then `go test ./...`.

Expected: the disposable deployment completes the documented read-only flow and the Go suite passes.

- [ ] **Step 5: Commit deployment verification**

```bash
git add test/compose_smoke.ps1 test/compose_smoke.sh deploy/compose.yml deploy/.env.example README.md
git commit -m "test: add disposable M0 compose smoke test"
```

### Task 6: Final review, DeepSeek comparison, and PR preparation

**Files:**
- Modify: `docs/architecture.md`
- Modify: `README.md`
- Create: `docs/roadmap-m1-m3.md`

**Interfaces:**
- Consumes all verified M0 changes and the design document.
- Produces an explicit gap register for M1–M3 and a short comparison of reusable agent patterns, without importing vendor-specific or unverified claims into the runtime.

- [ ] **Step 1: Record deferred work**

Document Watcher/event subscriptions, Gym and shadow mode, Critic, skills compilation, multi-Bot orchestration, NATS/MinIO, OIDC/LDAP, egress proxy, S2/S3, eBPF, and human takeover as separate follow-up milestones with acceptance criteria.

- [ ] **Step 2: Add the DeepSeek-inspired pattern assessment**

Only adopt generic patterns that fit Warden’s trust model: explicit task decomposition, tool-use loops, state/working-memory compression, structured verification, model routing, and human escalation. Keep Warden’s stricter properties: gateway-only side effects, policy decisions outside the model, least privilege, approval binding, audit, and sandboxing.

- [ ] **Step 3: Run the final verification set**

Run: `gofmt -w` on changed Go files; `go vet ./...`; `go test ./... -count=1`; `go test -race ./...`; and the Compose smoke test. Inspect `git diff --check`, `git status`, and the complete commit log.

Expected: report every command’s actual exit status. Do not claim completion if Docker-dependent verification is unavailable or any test fails.

- [ ] **Step 4: Run code review against the final diff**

Review authentication, authorization, approval atomicity, sandbox ownership, secret handling, database transactions, and deployment configuration. Fix only verified findings and rerun the affected tests.

- [ ] **Step 5: Create a reviewable PR**

Push the implementation branch and open a PR against the development branch that supplied the M0 rewrite, not against an unavailable local `origin/main`. Include the design-document mapping, test evidence, known limitations, and the M1–M3 follow-up list.

```bash
git push -u origin warden/plan-implementation
gh pr create --base devin/1796093807-warden-v1-m0 --head warden/plan-implementation --title "Harden Warden M0 contract" --body-file /path/to/pr-body.md
```

---

## Coverage Check

- Sections 4, 6, 7, 8, 12, 13, 14: Tasks 1–5 cover the currently implemented M0 contract.
- Section 5 Harness: existing implementation is retained; Task 1 adds contract coverage and Task 6 records advanced harness features as deferred.
- Section 10 Watcher, Section 11 Gym/Critic/skills/multi-Bot: explicitly deferred to separate milestones because the branch README says they are outside M0.
- Section 17 migration guidance: preserved Go architecture and removed Node prototype are not reversed; Task 6 documents the boundary.

## Self-Review

- No placeholder steps such as “TBD” or “implement later” remain.
- Every task names files, interfaces, tests, commands, and a commit boundary.
- The plan does not claim that M1–M3 features are implemented.
- The plan’s PR target is the actual development branch available in the cloned repository.
