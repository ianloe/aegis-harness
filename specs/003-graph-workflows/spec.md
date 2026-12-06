# Feature Specification: Governed Multi-Agent Graph Workflows

**Feature Branch**: `agent/v02-phase-3-graph-workflows`
**Created**: 2026-12-06
**Status**: Active

## Requirements

1. **Explicit Workflow Graph Model (`harness.graphs.schema`)**:
   - Define typed nodes (`agent`, `gate`, `approval`, `audit_fix`, `end`), conditional edges (`always`, `on_pass`, `on_fail`, `on_approval`, `on_reject`), per-node `max_visits`, and graph-level `max_steps`.
   - Validate graphs before execution (entry node existence, valid edge endpoints, reachability).
   - Provide a built-in `build_code_audit_fix_graph()` preset modelling `coder -> gate -> audit_fix -> gate -> end`.

2. **Governed Graph Executor (`harness.graphs.executor`)**:
   - Enforce kill-switch, persisted task budget ceiling, `max_steps`, and per-node `max_visits` before every node step.
   - Persist graph run state in `StateStore` (`graph_runs`) and log every node transition to `AuditChain`.
   - Fail closed on `approval` nodes when required human approvals are missing (`status="awaiting_approval"`).
   - Provide `harness graph validate` and `harness graph run-audit-fix` CLI commands.
