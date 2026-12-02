# Warden M1–M3 Roadmap and Agent-Pattern Assessment

This branch implements the M0 foundation described in the design. The items below remain separate milestones so the gateway and sandbox trust boundaries can be validated before autonomy expands.

## M1: Event-driven operations

- Add a durable event bus abstraction, initially backed by PostgreSQL polling and later NATS.
- Add Watcher subscriptions for alerts, metric anomalies, log bursts, drift, certificate expiry, CVEs, release events, and cost anomalies.
- Deduplicate and classify signals before creating tasks.
- Add morning reports and handoff summaries with evidence links.
- Add notification connectors with the same approval and audit rules as the web UI.
- Acceptance: replaying the same source event creates one task; L1 reports only; L2/L3 actions still pass the gateway.

## M2: Evidence-based trust growth

- Add evaluation suites and runs for every role and Charter version.
- Add shadow mode that compares Bot proposals with human outcomes without executing Bot changes.
- Add an independent Critic that checks scope, rollback, and blast radius before a plan reaches approval.
- Add trust-change records and automatic downgrade on repeated verification failures.
- Acceptance: a Bot cannot receive L3/L4 authority without passing the configured suite; a failed shadow or production result produces an auditable downgrade.

## M3: Deterministic reuse and collaboration

- Compile repeated successful trajectories into parameterized, reviewable skills.
- Add multi-Bot orchestration with explicit task ownership, per-Bot Charters, and a shared evidence timeline.
- Add model routing and cost controls for classification, planning, diagnosis, and escalation.
- Add retrieval-backed memories only after data retention, tenant isolation, and deletion semantics are defined.
- Acceptance: a compiled skill is versioned, evaluated, approved, reversible, and never bypasses the gateway.

## DeepSeek Super Agent patterns worth borrowing

The useful ideas are generic agent-engineering patterns, not a reason to couple Warden to a vendor implementation:

1. **Explicit task decomposition.** Keep the current 3–8 step plan, but make each step’s objective, allowed tools, and verifier visible in the task timeline.
2. **Working memory rather than full transcript replay.** The existing `facts`, `excluded`, and `todo` task notes are the right boundary. Add compaction and provenance, not an unbounded context window.
3. **Tool loops with structured errors.** Keep JSON Schema validation and return machine-readable validation errors so the model can repair an intent without gaining new authority.
4. **Verification before completion.** Let verifiers, not the model, mark a step complete. This is central to Warden’s trust model and should remain outside the model process.
5. **Model routing and escalation.** Use small models for triage and extraction, medium models for normal planning, and a larger model only after low confidence, repeated failure, or high-risk ambiguity.
6. **Human escalation.** A super-agent workflow must be able to stop and request a decision. In Warden, this must map to `needs_human`, approval records, and audit evidence.

Patterns that must **not** be copied without adaptation:

- Arbitrary shell or browser access from the model process.
- Credentials in prompts, environment variables, or sandbox files.
- A model-controlled permission decision.
- Automatic execution based only on model confidence.
- Unbounded recursive planning or autonomous retries.

Warden’s differentiator is the external policy and execution boundary: the model proposes intent, while the gateway, broker, sandbox, verifier, approval center, and audit chain decide whether and how an effect occurs.
