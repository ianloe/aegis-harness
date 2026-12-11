![Aegis Harness](docs/assets/aegis-harness-logo.png)

# Aegis Harness

**Aegis Harness** is a security-first and governance-first wrapper for AI-assisted coding. It sits between developers, coding agents, models, and Git so that Spec-Driven Development (SDD), iterative agent loops, multi-agent workflow graphs, Model Gateway calls, four-state check-in gates, policy decisions, diff-bound approvals, and kill-switch events are policy-checked, logged to a tamper-evident audit chain, and emitted as telemetry to **Aegis**.

[![ianloe/aegis-harness, explained in a one-minute video](https://gitdiagram.com/api/video/file?username=ianloe&repo=aegis-harness&format=poster)](https://gitdiagram.com/ianloe/aegis-harness/video)

## Capabilities

### Spec-Driven Development (GitHub Spec Kit Compatible)
- **Workspace Discovery, Scaffolding & Deletion** (`src/harness/sdd/workspace.py`): Reads `.specify/memory/constitution.md`, scaffolds numbered feature specifications under `specs/<NNN>-<slug>/` (`spec.md`, `plan.md`, `tasks.md`), parses `tasks.md` checklists, enforces path-containment on feature directories, and supports audited deletion (`delete_feature()`).
- **Preloaded Security Spec Library** (`specs/sec-001-*` through `specs/sec-008-*`): Includes ready-to-use security specifications covering password policy, session management, CSRF protection, SSRF protection, authentication abuse protection, transport and security headers, input validation/output encoding, and security logging/monitoring.
- **Multi-Spec Task Attachment & Governed SDD Runner** (`src/harness/sdd/runner.py`, `harness sdd`): Executes `specify`, `plan`, `tasks`, and `implement` stages through `ModelGateway` with secret/PII redaction, USD budget ceilings, kill-switch checks, `AuditChain` provenance, safe patch application, and automatic injection of all specifications attached to a task.

### Governed Agent Loops (Loop Engineering)
- **Bounded Iterative Execution** (`src/harness/loops/engine.py`, `harness loop run`): Orchestrates `code -> gate -> remediate -> verify` loops with a pluggable `CodingAgentAdapter` (`GatewayCodingAdapter` default).
- **Hard Governance Invariants**: Enforces `max_iterations`, persisted kill-switch checks, and persisted task budget ceilings before every iteration; detects stagnation when identical workspace hashes and findings repeat; persists loop state in `StateStore` (`loop_runs`); and independently verifies outputs via `GateRunner`.

### Multi-Agent Workflow Graphs (Graph Engineering)
- **Explicit Graph Schema & Validation** (`src/harness/graphs/schema.py`): Models typed nodes (`agent`, `gate`, `approval`, `audit_fix`, `end`), conditional transitions (`always`, `on_pass`, `on_fail`, `on_approval`, `on_reject`), graph-level `max_steps`, and per-node `max_visits`. Includes `build_code_audit_fix_graph()` for the standard `coder -> gate -> audit_fix -> gate -> [approval ->] end` workflow.
- **Governed Graph Executor** (`src/harness/graphs/executor.py`, `harness graph`): Validates graph topology before execution, enforces kill-switch and budget ceilings before every node, persists run state in `StateStore` (`graph_runs`), and fails closed on `approval` nodes (`status="awaiting_approval"`) until policy approvals are satisfied.

### Model Gateway, Redaction & Fail-Closed Controls
- **Provider-Agnostic Adapters** (`src/harness/gateway/adapters.py`): Supports Anthropic, OpenAI, Google Gemini, **Agnes AI** (`agnes-coder`), and OpenAI-compatible local endpoints (Ollama, vLLM).
- **Task & Classification Routing** (`src/harness/gateway/router.py`): Routes by task type (`plan`, `generate`, `refactor`, `review`, `test`), repository data classification (`restricted` repositories allow local or explicitly approved models only), persisted USD task ceilings, and ordered fallbacks. Supports configurable Aegis runtime gate polling (`gate_fail_mode`: `auto`, `closed`, `open`) that fails closed for `high` risk and `restricted` repositories.
- **Secret & PII Redaction** (`src/harness/gateway/redactor.py`): Scrubs API keys, URL credentials, Bearer tokens, private keys, emails, phone numbers, and NRIC/FIN numbers before outbound calls, logging only redacted categories.
- **Optional Encrypted Body Storage**: Stores prompt and response bodies encrypted with Fernet only when `store_prompt_bodies` is enabled.

### Policy Engine & Diff-Bound Approvals
- **Three Risk Tiers** (`low`, `medium`, `high` in `src/harness/config/schema.py`): Configurable in `.harness/config.yaml` with per-tier approval counts, diff-size caps, Governance Office requirements, and required checks.
- **Policy-as-Code Evaluation** (`src/harness/policy/engine.py`): Enforces model allow-lists, command allow-lists (blocking shell metacharacters, path traversal, and dangerous flags such as `pytest -p`, `pytest --rootdir`, and `git diff --ext-diff`), restricted file paths (including `.env` and `config/.env`), untracked-inclusive diff line limits, `approver_allowlist`, `governance_office_approvers`, separation of duties (`approver != requester`), and `diff_hash`-bound approvals.
- **Sample Policy Profiles** (`policies/`): `strict-fintech.yaml`, `standard-enterprise.yaml`, and `sandbox-prototype.yaml`.

### Git Integration, Four-State Gates & Verified Remediation
- **Branch Isolation & Signed Commits** (`src/harness/gitops/workflow.py`): Blocks direct commits to `main`, enforces `agent/<task-id>` branches, refuses to stage `.harness/` keys, logs, or state databases, requires SSH/GPG commit signatures, computes working-tree `diff_hash` and untracked-inclusive `diff_line_count()`, and appends AI provenance trailers (`Harness-Model`, `Harness-Provider`, `Harness-Task-ID`, `Harness-Policy-Version`, `Harness-Approver`).
- **Four-State Fail-Closed Gates** (`src/harness/gitops/gates.py`, `harness check`): Every gate (`secrets`, `sast`, `injection`, `deps`, `tests`, `diff`) reports `pass`, `fail`, `error`, or `skipped`, and required checks accept only `pass`:
  - Secret scanning via `gitleaks` (when installed, including on changed paths) or built-in scanner.
  - SAST via `semgrep` (when installed, including on changed paths) or built-in multi-language AST/pattern scanner (Python, JS/TS, shell, Dockerfile), failing closed (`error`) on Python `SyntaxError` or scanner failures.
  - Prompt-injection scanning across repository files.
  - Dependency vulnerability (`osv-scanner`) and project-manifest licence checks (`pyproject.toml`, `requirements*.txt`, `package.json`).
  - Unit tests (`pytest`) and coverage threshold enforcement (`skipped` when `run_pytest=False`).
- **Verified Post-Code Audit & Remediation** (`src/harness/gitops/audit_loop.py`, `harness review-fix --apply`): Sends failed gate findings with redacted file excerpts and diff context back to the coding agent, safely applies unified diffs or `# file: <path>` blocks inside the workspace root, and independently re-audits.
- **PR Summaries & CI Guidance**: Generates Markdown PR summaries (`harness pr`) and provides branch protection and CI workflow templates (`docs/BRANCH_PROTECTION.md`, `scripts/setup_github_branch_protection.sh`, `docs/ci/github-harness-gates.yml`).

### Agent Sandbox, Prompt-Injection Defence & Kill Switch
- **Isolated Execution** (`src/harness/sandbox/manager.py`): Runs allow-listed commands in isolated Git worktrees (`agent/<task-id>`) with host secret environment variables scrubbed, or in Docker containers (`--network none`, `--cap-drop=ALL`, `--user 65534:65534`, CPU/memory/PID limits).
- **Prompt-Injection Defence** (`src/harness/sandbox/injection.py`): Normalises text (NFKC and zero-width character stripping) and scans prompts and repository files for instruction overrides, guardrail-bypass attempts, and exfiltration directives, logging detections as `incident` events.
- **Persisted Task Tokens & Cross-Process Kill Switch** (`src/harness/sandbox/tokens.py`, `harness killswitch`): Mints HMAC-signed per-task scoped tokens with SQLite-persisted revocations, and terminates active/persisted sandbox processes and containers across processes while halting active sessions.

### Tamper-Evident Audit Chain & SQLite State Store
- **Append-Only Audit Log** (`src/harness/audit/chain.py`): SHA-256 `prev_hash -> entry_hash` chaining in `.harness/audit.jsonl`, `harness audit verify` tamper detection (including post-checkpoint truncation detection), and HMAC-SHA256 signed daily checkpoints (`harness audit checkpoint`).
- **Operational State Store** (`src/harness/audit/store.py`): SQLite database tracking tasks, spend, sessions, `task_specs` (multi-spec task attachments), `diff_hash`-bound approvals, `loop_runs`, `graph_runs`, `active_processes`, `revoked_tokens`, `login_attempts`, telemetry queue, and checkpoints.

### Telemetry & Mock Aegis Server
- **Pydantic & OpenTelemetry Standard** (`src/harness/telemetry/schema.py`, `src/harness/telemetry/exporter.py`): Emits `HarnessEvent` records as OpenTelemetry OTLP spans (`/api/telemetry/pydantic`), Aegis ingestion events (`/api/telemetry/ingest`), and MCP/A2A protocol events (`/api/telemetry/mcp-a2a`), with `Authorization: Bearer aegis_...` authentication.
- **Offline Queue & Idempotent Retry**: Queues events in SQLite (`telemetry_queue`) with idempotent `event_id` keys and exponential backoff.
- **Editable FRAME & AAEF Mapping** (`config/frame_aaef_mapping.yaml`): Links Harness event types to Aegis `FRAME` criteria and `AAEF` dimensions.
- **Governance Metrics & Mock Server** (`src/harness/telemetry/metrics.py`, `src/harness/telemetry/mock_aegis.py`): Computes cost per task, tokens per task, check failure rate, human override rate, time to merge, AI-authored line percentage, and policy denials by type, with a FastAPI mock Aegis server for offline testing.

### Local Web Dashboard, Coding Studio & Configuration UI
- **Local Web Dashboard & PWA** (`harness dashboard`, `src/harness/dashboard/app.py`): Protected by token authentication (`HARNESS_DASHBOARD_TOKEN` or `.harness/keys/dashboard.token`, signed `HttpOnly` session cookies, per-session CSRF tokens, persisted login rate limiting, and Bearer auth for `/api/*`).
- **Governed Coding Studio** (`/studio`): Interactive workspace for creating tasks, switching models, sending coding prompts (with injection blocking, redaction, and multi-spec context injection), running checks, and triggering **Audit & Fix** with automatic patch application. Includes:
  - **Searchable Spec Library**: Browse all specs under `specs/`, click any row to preview formatted Markdown, attach or remove multiple specs on the active task (`+ Add to Task` / `Remove from Task`), set the primary spec, or delete specs from the library.
  - **Spec Editor & Guided Template Form**: View formatted Markdown (`Preview`), edit raw `spec.md`/`plan.md`/`tasks.md` (`Edit`), or create new specs with a structured **Template Form** (`+ New Spec`) and run SDD stages (`specify`, `plan`, `tasks`, `implement`).
- **Configuration Webapp & User Manual** (`/config`, `/manual`, `harness report`): Form-based `.harness/config.yaml` and three-tier policy editor with plain-English parameter descriptions, interactive documentation, and CLI governance reporting.

### Threat Model, Runbook & Container Deployment
- **STRIDE Threat Model & Operator Runbook** (`docs/THREAT_MODEL.md`, `docs/RUNBOOK.md`): Documents threats, mitigations, Aegis change requests, and incident response procedures.
- **Container Deployment** (`Dockerfile`, `docker-compose.yml`): Pinned base image (`@sha256:`), non-root `USER harness`, and localhost-bound port mapping (`127.0.0.1`).

## Quick Start

For a full walkthrough, see [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md).

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"

harness init --name my-project --asset-code AI-004
harness task start "Add feature" --risk medium
harness model list
harness check
harness review-fix --task <task-id> --apply
harness sdd status
harness loop run --task <task-id> --goal "Implement safe feature"
harness graph run-audit-fix --task <task-id> --goal "Implement and verify feature"
harness audit verify
```

## Running Tests

```bash
.venv/bin/pytest -v
```
