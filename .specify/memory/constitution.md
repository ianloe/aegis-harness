# Aegis Harness Project Constitution

**Version**: 1.0.0  
**Ratified**: 2026-12-06  
**Last Amended**: 2026-12-06  

## Core Governance Principles

### I. Fail Closed
If a scanner, parser, verifier, remote governance gate, or policy evaluator cannot run, cannot read its input, or receives an invalid response, the result MUST be `error` or `deny`, never `pass` or `allow`. Required checks for any risk tier accept only `pass`.

### II. No Self-Approval by Agents
AI coding agents MUST NOT approve their own changes, override policy decisions, or mark their own tasks as verified. Human approvals require a distinct, authenticated human identity different from the task requester.

### III. Independent Verification
The agent or model that generates or modifies code MUST NOT be the sole verifier of that code. Security gates, static analysis, tests, and independent review (using a distinct model where configured) verify every change before merge.

### IV. Every Action Audited
Every model call, policy decision, gate result, human approval, loop iteration, graph node transition, file change, commit, and kill-switch event MUST be recorded in the tamper-evident SHA-256 hash-chained audit log and emitted to Aegis telemetry.

### V. Test First
Every new capability and every security fix MUST have a failing regression test written first (offline, deterministic, with fake model/scanner/agent adapters) before implementation is considered complete. Existing tests MUST NOT be deleted, skipped, or weakened.

### VI. Least Privilege
Agent sandboxes, task tokens, container images, and model providers MUST operate with minimal privileges: `--network none` by default, scrubbed environment variables, non-root container users, short-lived scoped tokens, and strict path and command allow-lists.

### VII. Humans Own Merges
Automated loops and graphs may prepare branches, patches, and pull request summaries, but humans retain final authority over merges, policy overrides, risk acceptances, and specification approvals.

## Governance

Amendments to this constitution require explicit human approval, a version increment, and recording of the updated constitution hash in the audit chain.
