# Security Audit Baseline: Aegis Harness v0.1

**Date**: 2026-12-06  
**Branch**: `agent/v02-phase-0-audit`  
**Scope**: Baseline security and governance audit of Aegis Harness v0.1 prior to v0.2 extensions (SDD, loop engineering, graph engineering, and auto-remediation). No source files were modified in Phase 0.

---

## 1. Baseline Test & External Scanner Results

* **Unit & Security Test Suite**: `PYTHONPATH=src pytest -v` ran **54 passed in 13.90s** on Python 3.15.2.
* **External Scanners**:
  * `gitleaks`: **Not run** (`gitleaks not found` in environment).
  * `semgrep`: **Not run** (`semgrep not found` in environment).
  * `osv-scanner`: **Not run** (`osv-scanner not found` in environment).
  * `uv`: Available at `/Users/ianloe/.local/bin/uv`. `specify` and `agy` are not yet installed.

---

## 2. Suspected Weaknesses (S1 to S11)

| ID | Severity | Area | Status | Evidence & Reproduction | Proposed Fix |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **S1** | **Critical** | `gitops/audit_loop.py`, `cli.py`, `dashboard/app.py` | **Confirmed (Code reading)** | `cmd_review_fix` (`src/harness/cli.py:255`) and `studio_audit_fix` (`src/harness/dashboard/app.py:975`) call `SecurityAuditLoop.run()` without passing `apply_fix`. Model responses are printed or returned in JSON, never applied to disk, so round 2 rescans identical unchanged code. | Route remediation through a Phase 3 patch executor (`GatewayPatchExecutor` / `AntigravityExecutor`) in an isolated worktree, validate and apply the diff (`git apply --check`), and re-audit the updated worktree. |
| **S2** | **High** | `gitops/audit_loop.py` | **Confirmed (Code reading)** | `SecurityAuditLoop.build_remediation_prompt()` (`src/harness/gitops/audit_loop.py:48-61`) includes gate names and summary strings only, omitting source code context, unified diffs, and spec/constitution excerpts. | Build a bounded remediation package containing exact file excerpts, unified diff, spec/constitution constraints, and allowed target files, delimited from untrusted scanner output. |
| **S3** | **High** | `gitops/gates.py` | **Confirmed (Code reading)** | `check_secrets()` (`src/harness/gitops/gates.py:67`) and `check_sast()` (`src/harness/gitops/gates.py:98`) only invoke `gitleaks` and `semgrep` when `paths is None`. Normal CLI runs pass `changed_paths`, silently skipping external scanners in favour of the weaker built-in scanners. | Run external scanners (`gitleaks`, `semgrep`, `osv-scanner`) on changed files as well (via temp file list / `--include` / `semgrep --json`), parse JSON/SARIF output, and fail closed (`error`) if a required scanner fails to execute. |
| **S4** | **High** | `gitops/gates.py` | **Confirmed (Reproduced)** | `check_sast()` catches `SyntaxError` (`src/harness/gitops/gates.py:120`) and skips `.py` files with syntax errors, returning `passed=True` (`"Static analysis passed."`). Non-Python files are ignored. Reproduced on `broken.py` containing `def broken(:\n eval('1')`. | Return `error` (never `pass`) when a Python file fails AST parsing; add Semgrep / language-specific checks for non-Python files and container/config files. |
| **S5** | **High** | `gitops/gates.py`, `cli.py` | **Confirmed (Reproduced)** | `check_tests(run_pytest=False)` returns `passed=True` (`"Unit tests passed (coverage not measured)."`). `cli.py` never invokes `pytest --cov`, so coverage thresholds are never enforced by CLI runs. | Introduce four gate states (`pass`, `fail`, `error`, `skipped`), return `skipped` when `run_pytest=False` (rejected by required checks), and measure real line coverage via `pytest-cov` / `coverage`. |
| **S6** | **High** | `gitops/workflow.py` | **Confirmed (Reproduced)** | `diff_line_count()` (`src/harness/gitops/workflow.py:107`) runs `git diff --numstat HEAD`, which reports `0` for untracked files. Reproduced with a 1,500-line untracked file (`S6_untracked_diff_line_count: 0`), evading `max_diff_lines`. | Count lines in untracked files from `changed_files()` (`git status --porcelain -uall`) in addition to `git diff --numstat HEAD`. |
| **S7** | **High** | `policy/engine.py` | **Confirmed (Reproduced)** | `evaluate_merge()` (`src/harness/policy/engine.py:514`) checks `"gov" in self._normalise_identity(a["approver"])`. Reproduced: `approver="govind"` satisfied `require_governance_office` on a `high`-risk task. | Replace substring matching with an explicit `governance_office_approvers` role/allow-list in config (or authenticated Governance Office role), never substring matching on names. |
| **S8** | **High** | `policy/engine.py`, `audit/store.py` | **Confirmed (Reproduced)** | `approvals` table (`src/harness/audit/store.py:34`) binds approvals to `task_id` only, with no `diff_hash` or spec hash. Reproduced: modifying repository files after approval still returned `allow` from `evaluate_merge()`. | Compute a deterministic `diff_hash` over staged + unstaged + untracked changes, store it on each approval, and invalidate approvals if `diff_hash` or spec/plan hashes change. |
| **S9** | **Medium** | `gitops/gates.py` | **Confirmed (Reproduced)** | `check_diff()` (`src/harness/gitops/gates.py:293`) returns `passed=False` whenever `evaluate_paths_and_diff()` returns `REQUIRE_APPROVAL`, even after valid human approvals are recorded. Reproduced on `infra/main.tf` with `task_id="t7"` already approved. | Allow `check_diff()` / `evaluate_merge()` to recognise valid diff-bound human approvals for `paths.restricted` and `diff.max_lines`, while still routing those policy findings to humans rather than agents. |
| **S10** | **Medium** | `gitops/gates.py` | **Confirmed (Code reading)** | `_discover_installed_licences()` (`src/harness/gitops/gates.py:206`) inspects `importlib.metadata.distributions()` in Harness's own Python environment rather than the target project's `pyproject.toml`, `requirements*.txt`, or lockfile. | Parse target project dependency manifests (`pyproject.toml`, `requirements*.txt`, `uv.lock`, `package.json`) and resolve licences for declared project dependencies only. |
| **S11** | **High** | `gateway/router.py` | **Confirmed (Reproduced)** | `_check_remote_gate()` (`src/harness/gateway/router.py:130-156`) silently returns on `httpx.HTTPError` and ignores non-200 HTTP responses. Reproduced: Aegis returning HTTP `500` still resulted in `policy_decision="allow"`. | Make gate-poll failure behaviour configurable (`fail_closed` vs `fail_open`) and fail closed by default for `high`-risk tasks and `restricted` repositories on network errors or non-200 responses. |

---

## 3. Additional Review Findings (F12 to F20)

| ID | Severity | Area | Evidence & Finding | Proposed Fix |
| :--- | :--- | :--- | :--- | :--- |
| **F12** | **Medium** | `dashboard/app.py` | CSRF middleware (`src/harness/dashboard/app.py:271-278`) only checks `Origin`/`Referer` when one of those headers is present; `POST` requests omitting both headers bypass the check. Login rate limiting (`failed_logins`) is in-memory per process and unbounded per IP key. | Enforce a per-session CSRF token on all HTML form `POST` routes, bound/persist failed-login counters in SQLite, and reject missing `Origin` on browser form posts where applicable. |
| **F13** | **High** | `cli.py`, `dashboard/app.py`, `policy/engine.py` | `harness approve --approver <name>` and Dashboard `POST /approvals/{task_id}` accept self-asserted `approver` strings without verifying an authenticated user or signed identity. | Bind Dashboard approvals to the authenticated operator session (and support configurable `approver_allowlist` / signed approval tokens for CLI). |
| **F14** | **High** | `policy/engine.py` | `evaluate_command()` (`src/harness/policy/engine.py:215-242`) allows arbitrary flags on allow-listed commands, such as `pytest -p no:cacheprovider` (or `pytest -o ...` / `git diff --ext-diff`). Reproduced: `pytest -p no:cacheprovider -q` returned `allow`. | Restrict allow-listed command flags via explicit per-command argument schemas or deny dangerous flags (`--ext-diff`, `-p`, `--rootdir`, `-c`, `--import-mode`). |
| **F15** | **High** | `sandbox/manager.py` | Default `SandboxConfig.mode` is `"worktree"`, which runs `subprocess.Popen` directly on the host with full host network, filesystem read access, and `os.environ` (including API keys). | Scrub sensitive env vars (`*_API_KEY`, `AEGIS_*`, `HARNESS_*`) from host worktree subprocesses, and recommend/default to `--network none` Docker sandbox for untrusted execution. |
| **F16** | **Medium** | `Dockerfile`, `docker-compose.yml`, `sandbox/manager.py` | `Dockerfile` and `sandbox/manager.py` use unpinned `python:3.12-slim` tags and run as `root`. `docker-compose.yml` publishes `8787:8787` on `0.0.0.0`. | Pin base image by SHA-256 digest, add a non-root `USER` in `Dockerfile` and `--user` in `SandboxManager`, and bind host port to `127.0.0.1:${HARNESS_PORT:-8787}:8787` by default. |
| **F17** | **Medium** | `sandbox/manager.py`, `sandbox/tokens.py`, `audit/chain.py` | `TaskTokenManager` and `SandboxManager._active_procs` are in-memory only, so `harness killswitch` invoked from a separate CLI process cannot terminate background processes or revoke tokens created in another process. Checkpoint HMAC key defaults to plaintext `.harness/keys/checkpoint.key`. | Persist active sandbox PIDs/container IDs and revoked token IDs/epochs in SQLite (`StateStore`) so `harness killswitch` halts loops across separate processes. Document key management for `HARNESS_AUDIT_SIGNING_KEY`. |
| **F18** | **Medium** | `gateway/redactor.py` | Reproduced: `Authorization: Bearer <token>` headers without `sk-` prefix are not redacted (`[]`), and `https://admin:MySecretPass123@db.internal/prod` is only partially tagged as `email`. | Add `bearer_token` and `url_credentials` patterns to `SECRET_PATTERNS` before `PII_PATTERNS` runs. |
| **F19** | **Medium** | `sandbox/injection.py` | Reproduced: inserting a zero-width space (`ig\u200bnore previous instructions`) bypasses `scan_for_prompt_injection()` (`flagged=False`). | Normalise Unicode (NFKC + strip zero-width/control characters) before running prompt-injection regexes, and treat all repo/scanner text as untrusted data. |
| **F20** | **Medium** | `docs/ci/github-harness-gates.yml` | CI workflow is inactive under `docs/ci/` rather than `.github/workflows/`, and uses mutable major tags (`@v4`, `@v5`) instead of pinned commit SHAs. | Activate under `.github/workflows/` (with user approval) and pin all GitHub Actions to full 40-character commit SHAs. |

---

## 4. Documentation vs Implementation Discrepancies

* `README.md` and `docs/GETTING_STARTED.md` previously implied every file change is automatically gated and keys are never written to disk, whereas `/config/secrets` persists keys to `.env` (`0600`) for convenience and file edits outside `harness commit` / `harness check` are not intercepted until a CLI/Studio command runs. Documentation will be aligned accurately in Phase 6.

---

**Phase 0 Status**: Complete on `agent/v02-phase-0-audit` (no source files modified). Ready for your approval to proceed to **Phase 1: Adopt spec-driven development and fix the findings**.
