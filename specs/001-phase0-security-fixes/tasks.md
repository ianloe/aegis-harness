# Tasks: Phase 0 Security Fixes

- [x] T001 Write `.specify/memory/constitution.md` with 7 core principles
- [x] T002 Extend `config/schema.py` and `audit/store.py` for `gate_fail_mode`, `governance_office_approvers`, `diff_hash`, `login_attempts`, `active_processes`, `revoked_tokens`
- [x] T003 Harden `gateway/redactor.py`, `sandbox/injection.py`, `gateway/router.py`
- [x] T004 Harden `policy/engine.py`, `sandbox/tokens.py`, `sandbox/manager.py`
- [x] T005 Implement 4-state `GateCheckResult` and fix S1-S10 in `gitops/gates.py`, `gitops/workflow.py`, `gitops/audit_loop.py`, `cli.py`
- [x] T006 Harden `dashboard/app.py`, `Dockerfile`, `docker-compose.yml`
- [x] T007 Add regression tests for S1-S11 and F12-F19 and run full pytest suite
