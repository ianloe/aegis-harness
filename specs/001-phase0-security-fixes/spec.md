# Feature Specification: Phase 0 Security Fixes & Hardened Gates

**Feature Branch**: `agent/v02-phase-1-sdd-and-fixes`  
**Created**: 2026-12-06  
**Status**: Approved for Implementation  

## Functional Requirements

- **FR-001**: `GateCheckResult` MUST support four explicit states (`pass`, `fail`, `error`, `skipped`), and required checks for a risk tier MUST accept only `pass`.
- **FR-002**: `GateRunner.check_sast()` MUST return `error` on Python `SyntaxError` and scan non-Python files (JS/TS, shell, YAML, Dockerfile).
- **FR-003**: `GateRunner.check_secrets()` and `check_sast()` MUST run `gitleaks` / `semgrep` on changed files when installed, failing closed (`error`) if an invoked external scanner crashes or returns malformed output.
- **FR-004**: `GateRunner.check_tests(run_pytest=False)` MUST return `skipped` (not `pass`), and `harness check` MUST measure line coverage when `pytest-cov` / `coverage` is available.
- **FR-005**: `GitWorkflow.diff_line_count()` MUST include line counts of untracked files alongside `git diff --numstat HEAD`.
- **FR-006**: `PolicyEngine` MUST bind approvals to `diff_hash`, replace `"gov"` substring matching with an explicit `governance_office_approvers` list, and support diff-bound `check_diff()` passage when approved.
- **FR-007**: `GateRunner.check_deps_and_licences()` MUST inspect the target project's declared dependencies (`pyproject.toml`, `requirements*.txt`, `package.json`) rather than arbitrary host packages.
- **FR-008**: `ModelGateway._check_remote_gate()` MUST support configurable `gate_fail_mode` (`auto`, `closed`, `open`) and fail closed for `high`-risk tasks and `restricted` repositories.
- **FR-009**: `SecurityAuditLoop.build_remediation_prompt()` MUST include bounded redacted source context and unified diff, and `review-fix` / Studio must support applying patches safely.
- **FR-010**: Harden `dashboard/app.py` (per-session CSRF token, SQLite-backed login throttling, authenticated approver binding), `policy/engine.py` (command flag restrictions), `sandbox/manager.py` (env scrubbing, cross-process PID/token persistence in SQLite), `gateway/redactor.py` (Bearer & URL credential redaction), `sandbox/injection.py` (Unicode NFKC & zero-width stripping), and `Dockerfile` / `docker-compose.yml` (digest pinning, non-root user, `127.0.0.1` binding).

## Success Criteria

- **SC-001**: All 54 existing tests pass without modification or weakening.
- **SC-002**: Every finding S1 to S11 and F12 to F19 has a dedicated offline regression test that fails prior to the fix and passes after.
