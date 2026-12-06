# Feature Specification: Spec-Driven Development & Governed Agent Loops

**Feature Branch**: `agent/v02-phase-2-sdd-and-loops`
**Created**: 2026-12-06
**Status**: Active

## Requirements

1. **Spec Kit Compatibility (`harness.sdd`)**:
   - Read `.specify/memory/constitution.md` and `specs/<feature>/{spec.md,plan.md,tasks.md}`.
   - Parse `tasks.md` task checklists (`- [ ] Txxx` / `- [x] Txxx`) and report completion status.
   - Scaffold new feature specs under `specs/<NNN>-<slug>/` using `.specify/templates/` when present.
   - Execute SDD stages (`specify`, `plan`, `tasks`, `implement`) through `ModelGateway` with redaction, budget enforcement, kill-switch checks, and `AuditChain` provenance.
   - Provide `harness sdd status`, `harness sdd init-feature`, and `harness sdd run` CLI commands.

2. **Governed Agent Loops (`harness.loops`)**:
   - Execute an iterative coding, security-audit, remediation, and independent verification loop (`GovernedAgentLoop`).
   - Enforce hard invariants before every iteration: `max_iterations`, persisted task budget ceiling, persisted kill-switch state, and stagnation detection (repeating identical findings without workspace progress).
   - Apply agent-generated patches safely inside the workspace root (`SecurityAuditLoop.apply_model_patch`) and independently verify with `GateRunner` (four-state gates).
   - Persist loop run state and iteration records in `StateStore` and log every iteration to `AuditChain`.
   - Provide `harness loop run` CLI command.
