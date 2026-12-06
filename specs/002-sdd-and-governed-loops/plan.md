# Implementation Plan: Spec-Driven Development & Governed Agent Loops

1. **Extend `StateStore` (`src/harness/audit/store.py`)**:
   - Add `loop_runs` table (`loop_id`, `task_id`, `goal`, `status`, `iteration`, `max_iterations`, `last_diff_hash`, `reason`, `updated_at`) and helper methods (`create_loop_run`, `update_loop_run`, `get_loop_run`).
2. **Add `src/harness/sdd/` (`workspace.py`, `runner.py`, `__init__.py`)**:
   - `SpecKitWorkspace`: constitution loader, feature discovery, `tasks.md` parser, feature scaffolding.
   - `SpecKitRunner`: stage execution via `ModelGateway` with optional `spec_context` injection and `AuditChain` logging.
3. **Add `src/harness/loops/` (`engine.py`, `__init__.py`)**:
   - `CodingAgentAdapter` protocol + `GatewayCodingAdapter` default implementation.
   - `GovernedAgentLoop`: bounded iteration, kill-switch/budget checks, diff/finding stagnation detection, patch application, independent `GateRunner` verification, and `StateStore` persistence.
4. **Extend `src/harness/cli.py`**:
   - Add `sdd` sub-app (`status`, `init-feature`, `run`) and `loop` sub-app (`run`).
5. **Tests**:
   - Add offline unit and integration tests in `tests/test_sdd_and_loops.py` using fake `httpx.MockTransport` and fake `CodingAgentAdapter`.
