# Implementation Plan: Phase 0 Security Fixes

1. **Schema & State Store**: Extend `AegisConfig` (`gate_fail_mode`), `PolicyConfig` (`governance_office_approvers`, `approver_allowlist`), and `StateStore` (`approvals.diff_hash`, `login_attempts`, `active_processes`, `revoked_tokens`).
2. **Audit & Redaction**: Harden `gateway/redactor.py` (`bearer_token`, `url_credentials`) and `sandbox/injection.py` (NFKC + zero-width stripping).
3. **Policy & Sandbox**: Harden `policy/engine.py` (explicit `governance_office_approvers`, `diff_hash` verification, command flag allow-list) and `sandbox/manager.py` / `tokens.py` (cross-process SQLite PID/token tracking, env scrubbing).
4. **Gates, Workflow & Remediation Loop**: Add 4-state `GateCheckResult` (`pass`, `fail`, `error`, `skipped`), fix `S1`-`S10` in `gates.py`, `workflow.py`, `audit_loop.py`, and `cli.py`.
5. **Gateway & Dashboard**: Fail-closed `gate_fail_mode` in `router.py`, per-session CSRF token & SQLite login throttling & authenticated approver binding in `dashboard/app.py`, pinned non-root `Dockerfile` and `127.0.0.1` binding in `docker-compose.yml`.
