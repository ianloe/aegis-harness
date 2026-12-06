"""Command-line interface for Aegis Harness."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from harness.audit.chain import AuditChain, utc_now_iso
from harness.audit.store import StateStore
from harness.config.loader import find_config_path, init_workspace, load_config
from harness.config.schema import RiskTier
from harness.dashboard import create_dashboard_app
from harness.gateway import GatewayError, ModelGateway
from harness.gitops import GateRunner, GitGovernanceError, GitWorkflow, SecurityAuditLoop
from harness.graphs import GraphExecutor, WorkflowGraph, build_code_audit_fix_graph
from harness.loops import GovernedAgentLoop
from harness.policy import PolicyEngine, PolicyOutcome
from harness.sandbox import SandboxManager
from harness.sdd import SpecKitRunner, SpecKitWorkspace
from harness.telemetry import compute_metrics

app = typer.Typer(
    name="harness",
    help="Security-first and governance-first wrapper for AI-assisted coding.",
    no_args_is_help=True,
)
task_app = typer.Typer(help="Manage governed coding tasks.")
model_app = typer.Typer(help="Inspect and switch coding models.")
audit_app = typer.Typer(help="Verify and checkpoint the tamper-evident audit log.")
sdd_app = typer.Typer(help="Spec Kit compatible spec-driven development workflows.")
loop_app = typer.Typer(help="Run governed agent coding and verification loops.")
graph_app = typer.Typer(help="Validate and run governed multi-agent workflow graphs.")

app.add_typer(task_app, name="task")
app.add_typer(model_app, name="model")
app.add_typer(audit_app, name="audit")
app.add_typer(sdd_app, name="sdd")
app.add_typer(loop_app, name="loop")
app.add_typer(graph_app, name="graph")

console = Console()


def _resolve_root(config_path: Path) -> Path:
    # config_path is <root>/.harness/config.yaml
    if config_path.parent.name == ".harness":
        return config_path.parent.parent
    return config_path.parent


def _open_audit_and_store(config_path: Optional[Path] = None):
    cfg_path = config_path or find_config_path()
    cfg = load_config(cfg_path)
    root = _resolve_root(cfg_path)
    audit = AuditChain(root / cfg.audit.log_path, root / cfg.audit.checkpoint_dir)
    store = StateStore(root / cfg.audit.state_db_path)
    return cfg, root, audit, store


@app.command("init")
def cmd_init(
    project_name: Optional[str] = typer.Option(None, "--name", "-n", help="Project name."),
    asset_code: str = typer.Option("HARNESS-001", "--asset-code", help="Aegis AI Asset code."),
    repository_url: Optional[str] = typer.Option(None, "--remote", help="Optional GitHub remote URL."),
    force: bool = typer.Option(False, "--force", help="Overwrite existing .harness/config.yaml."),
) -> None:
    """Initialise Harness configuration, local SQLite state, audit chain, and local Git."""
    cfg_path, cfg, git_created = init_workspace(
        root=Path.cwd(),
        project_name=project_name,
        asset_code=asset_code,
        repository_url=repository_url,
        overwrite=force,
    )
    root = _resolve_root(cfg_path)
    audit = AuditChain(root / cfg.audit.log_path, root / cfg.audit.checkpoint_dir)
    StateStore(root / cfg.audit.state_db_path)
    entry = audit.append(
        event_type="harness_init",
        actor="human:cli",
        repository=cfg.project.name,
        branch=cfg.git.base_branch,
        policy_version=cfg.policy.version,
        data_classification=cfg.project.data_classification.value,
        details={"asset_code": cfg.project.asset_code, "git_initialised": git_created},
    )
    console.print(f"[green]Initialised Harness[/green] at {cfg_path}")
    console.print(f"Local Git initialised: {git_created} | Audit head: {entry.entry_hash[:12]}")


@task_app.command("start")
def cmd_task_start(
    title: str = typer.Argument(..., help="Short description of the coding task."),
    risk_tier: Optional[RiskTier] = typer.Option(None, "--risk", "-r", help="Risk tier (low, medium, high)."),
    requester: str = typer.Option("developer@local", "--requester", help="Human requester identifier."),
) -> None:
    """Start a new governed coding task and session."""
    cfg, _root, audit, store = _open_audit_and_store()
    tier = risk_tier or cfg.policy.default_risk_tier
    task_id = f"task-{uuid.uuid4().hex[:8]}"
    session_id = f"sess-{uuid.uuid4().hex[:8]}"
    branch = f"{cfg.git.branch_prefix}{task_id}"
    now = utc_now_iso()

    store.create_task(
        task_id=task_id,
        title=title,
        risk_tier=tier.value,
        branch=branch,
        requester=requester,
        active_model=cfg.gateway.default_model,
        now_iso=now,
    )
    store.create_session(
        session_id=session_id,
        task_id=task_id,
        actor=f"human:{requester}",
        model=cfg.gateway.default_model,
        now_iso=now,
    )
    audit.append(
        event_type="session_start",
        actor=f"human:{requester}",
        session_id=session_id,
        task_id=task_id,
        repository=cfg.project.name,
        branch=branch,
        model=cfg.gateway.default_model,
        risk_tier=tier.value,
        policy_version=cfg.policy.version,
        data_classification=cfg.project.data_classification.value,
        details={"title": title},
    )
    console.print(f"[green]Started[/green] {task_id} (branch: {branch}, risk: {tier.value}, session: {session_id})")


@model_app.command("list")
def cmd_model_list() -> None:
    """List configured models, providers, and whether they are permitted."""
    cfg, _root, _audit, _store = _open_audit_and_store()
    table = Table(title=f"Configured Models ({cfg.project.data_classification.value} repo)")
    table.add_column("Model")
    table.add_column("Provider")
    table.add_column("Local")
    table.add_column("Allowed")

    allowed_set = (
        set(cfg.gateway.restricted_allowed_models)
        if cfg.project.data_classification.value == "restricted"
        else set(cfg.gateway.allowed_models)
    )
    for provider in cfg.gateway.providers:
        for model in provider.models:
            table.add_row(
                model,
                provider.name,
                "yes" if provider.is_local else "no",
                "yes" if model in allowed_set else "no",
            )
    console.print(table)


@model_app.command("use")
def cmd_model_use(
    name: str = typer.Argument(..., help="Model identifier to activate."),
    task_id: Optional[str] = typer.Option(None, "--task", "-t", help="Task ID to update."),
) -> None:
    """Switch the active model for a task (full gateway routing added in Phase 2)."""
    cfg, _root, audit, store = _open_audit_and_store()
    if name not in cfg.gateway.allowed_models:
        console.print(f"[red]Denied:[/red] model '{name}' is not in gateway.allowed_models.")
        raise typer.Exit(code=1)
    if task_id:
        store.set_active_model(task_id, name, utc_now_iso())
    audit.append(
        event_type="model_switched",
        actor="human:cli",
        task_id=task_id or "no-task",
        repository=cfg.project.name,
        model=name,
        policy_version=cfg.policy.version,
        data_classification=cfg.project.data_classification.value,
    )
    console.print(f"[green]Active model set to[/green] {name}")


@audit_app.command("verify")
def cmd_audit_verify() -> None:
    """Verify the tamper-evident SHA-256 hash chain of the local audit log."""
    _cfg, _root, audit, _store = _open_audit_and_store()
    result = audit.verify()
    if result.valid:
        console.print(
            f"[green]Audit log verified.[/green] Entries checked: {result.entries_checked} | "
            f"Head hash: {result.head_hash[:16]}..."
        )
    else:
        console.print(f"[red]AUDIT VERIFICATION FAILED:[/red] {result.error}")
        raise typer.Exit(code=1)


@audit_app.command("checkpoint")
def cmd_audit_checkpoint() -> None:
    """Generate a daily signed checkpoint hash from the verified audit chain."""
    cfg, _root, audit, store = _open_audit_and_store()
    cp = audit.create_checkpoint(cfg.audit.signing_key_env_var)
    store.record_checkpoint(
        date_utc=cp.date_utc,
        entries_count=cp.entries_count,
        head_hash=cp.head_hash,
        signature=cp.signature,
        created_at=cp.created_at,
    )
    console.print(
        f"[green]Checkpoint created[/green] for {cp.date_utc} "
        f"(entries: {cp.entries_count}, head: {cp.head_hash[:12]}...)"
    )


@app.command("check")
def cmd_check(
    task_id: str = typer.Option("no-task", "--task", "-t", help="Task ID for audit attribution."),
    run_pytest: bool = typer.Option(True, "--run-tests/--skip-tests", help="Run pytest unit tests."),
) -> None:
    """Run pre-commit security, SAST, dependency, coverage, and diff-size checks."""
    cfg, root, audit, store = _open_audit_and_store()
    wf = GitWorkflow(cfg, audit, root)
    runner = GateRunner(cfg, audit, root)
    task = store.get_task(task_id)
    tier = RiskTier(task["risk_tier"]) if task else cfg.policy.default_risk_tier
    changed = wf.changed_files()
    if not changed:
        changed = wf.diff_files_against_base()
    report = runner.run_all(
        changed_paths=changed or None,
        diff_lines=wf.diff_line_count(),
        risk_tier=tier,
        task_id=task_id,
        run_pytest=run_pytest,
    )
    for res in report.results:
        badge = {
            "pass": "[green]PASS[/green]",
            "fail": "[red]FAIL[/red]",
            "error": "[red]ERROR[/red]",
            "skipped": "[yellow]SKIPPED[/yellow]",
        }.get(res.status, "[red]FAIL[/red]")
        console.print(f"{badge} {res.name} ({res.scanner}): {res.summary}")
    if not report.passed:
        raise typer.Exit(code=1)


@app.command("review-fix")
def cmd_review_fix(
    task_id: str = typer.Option("no-task", "--task", "-t", help="Task ID for audit and cost tracking."),
    model: Optional[str] = typer.Option(None, "--model", "-m", help="Optional model override for remediation."),
    max_rounds: int = typer.Option(2, "--max-rounds", min=1, max=5, help="Maximum audit/remediation rounds."),
    run_pytest: bool = typer.Option(False, "--run-tests/--skip-tests", help="Run pytest unit tests."),
    apply: bool = typer.Option(True, "--apply/--no-apply", help="Apply remediation patches returned by the agent."),
) -> None:
    """Run post-coding security audit and send findings back to the coding agent to fix."""
    cfg, root, audit, store = _open_audit_and_store()
    wf = GitWorkflow(cfg, audit, root)
    task = store.get_task(task_id)
    tier = RiskTier(task["risk_tier"]) if task else cfg.policy.default_risk_tier
    changed = wf.changed_files() or wf.diff_files_against_base()
    gw = ModelGateway(cfg, audit, store=store, workspace_root=root)
    loop = SecurityAuditLoop(cfg, audit, store, root, gw)
    result = loop.run(
        task_id=task_id,
        changed_paths=changed or None,
        diff_lines=wf.diff_line_count(),
        risk_tier=tier,
        model_override=model,
        max_rounds=max_rounds,
        run_pytest=run_pytest,
        auto_apply=apply,
    )
    for rnd in result.rounds:
        console.print(f"Round {rnd.round_number}: {'PASS' if rnd.passed else 'FAIL'}")
        if rnd.remediation_response:
            console.print(f"[cyan]Agent Remediation ({rnd.remediation_model}):[/cyan]\n{rnd.remediation_response}")
    if not result.passed:
        raise typer.Exit(code=1)


@app.command("commit")
def cmd_commit(
    message: str = typer.Option(..., "--message", "-m", help="Commit message."),
    task_id: str = typer.Option(..., "--task", "-t", help="Task ID for provenance trailers."),
    run_pytest: bool = typer.Option(True, "--run-tests/--skip-tests", help="Run pytest during gates."),
) -> None:
    """Create a signed commit with AI provenance trailers after gates and approvals pass."""
    cfg, root, audit, store = _open_audit_and_store()
    task = store.get_task(task_id)
    if not task:
        console.print(f"[red]Task '{task_id}' not found.[/red] Run 'harness task start' first.")
        raise typer.Exit(code=1)

    model = task.get("active_model") or cfg.gateway.default_model
    provider = next((p.name for p in cfg.gateway.providers if model in p.models), "unknown")
    tier = RiskTier(task["risk_tier"])

    wf = GitWorkflow(cfg, audit, root)
    runner = GateRunner(cfg, audit, root)
    changed = wf.changed_files()
    report = runner.run_all(
        changed_paths=changed or None,
        diff_lines=wf.diff_line_count(),
        risk_tier=tier,
        task_id=task_id,
        run_pytest=run_pytest,
    )
    try:
        sha = wf.commit(
            message=message,
            task_id=task_id,
            model=model,
            provider=provider,
            gate_report=report,
            store=store,
        )
    except GitGovernanceError as exc:
        console.print(f"[red]Commit blocked:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    console.print(f"[green]Committed[/green] {sha[:12]} on {wf.current_branch()}")


@app.command("pr")
def cmd_pr(
    task_id: str = typer.Option(..., "--task", "-t", help="Task ID for the pull request."),
    why: str = typer.Option("Governed AI-assisted change.", "--why", help="Reason for change."),
) -> None:
    """Generate a governance summary and open or stage a pull request."""
    cfg, root, audit, store = _open_audit_and_store()
    task = store.get_task(task_id)
    if not task:
        console.print(f"[red]Task '{task_id}' not found.[/red]")
        raise typer.Exit(code=1)

    wf = GitWorkflow(cfg, audit, root)
    runner = GateRunner(cfg, audit, root)
    report = runner.run_all(
        changed_paths=wf.changed_files(),
        diff_lines=wf.diff_line_count(),
        risk_tier=RiskTier(task["risk_tier"]),
        task_id=task_id,
        run_pytest=False,
    )
    summary = wf.generate_pr_summary(
        task_id=task_id,
        title=task["title"],
        why=why,
        model=task["active_model"] or cfg.gateway.default_model,
        risk_tier=task["risk_tier"],
        changed_files=wf.changed_files(),
        gate_report=report,
    )
    out_file = root / ".harness" / f"pr-{task_id}.md"
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(summary, encoding="utf-8")
    audit.append(
        event_type="pr_opened",
        actor="human:cli",
        task_id=task_id,
        repository=cfg.project.name,
        branch=task["branch"],
        risk_tier=task["risk_tier"],
        policy_version=cfg.policy.version,
        details={"summary_path": str(out_file), "local_git_only": cfg.project.local_git_only},
    )
    console.print(f"[green]PR summary generated[/green] at {out_file}")


@app.command("approve")
def cmd_approve(
    task_id: str = typer.Argument(..., help="Task ID awaiting approval."),
    approver: str = typer.Option(..., "--approver", help="Approver email or identifier."),
    notes: Optional[str] = typer.Option(None, "--notes", help="Optional approval notes."),
    gov_office: bool = typer.Option(False, "--gov-office", help="Mark as Governance Office sign-off."),
) -> None:
    """Record a second-person human approval for medium or high risk tasks."""
    cfg, root, audit, store = _open_audit_and_store()
    wf = GitWorkflow(cfg, audit, root)
    diff_hash = wf.diff_hash() if (root / ".git").exists() else None
    engine = PolicyEngine(cfg, audit, store)
    decision = engine.record_approval(
        task_id=task_id,
        approver=approver,
        notes=notes,
        governance_office=gov_office,
        diff_hash=diff_hash,
    )
    if decision.outcome == PolicyOutcome.DENY:
        console.print(f"[red]Approval denied:[/red] {decision.reason}")
        raise typer.Exit(code=1)
    console.print(f"[green]Approval recorded[/green] for {task_id} by {approver} (policy v{decision.policy_version}).")


@app.command("killswitch")
def cmd_killswitch(reason: str = typer.Option("Manual operator halt", "--reason", help="Reason for halt.")) -> None:
    """Immediately halt all active agent sessions and revoke task credentials."""
    cfg, root, audit, store = _open_audit_and_store()
    mgr = SandboxManager(cfg, audit, store, root)
    summary = mgr.activate_killswitch(reason=reason)
    console.print(
        f"[red]Kill switch activated.[/red] Halted {summary['halted_sessions']} session(s), "
        f"terminated {summary['terminated_processes']} process(es), "
        f"revoked {summary['revoked_tokens']} token(s)."
    )


@app.command("report")
def cmd_report() -> None:
    """Display governance, cost, and check-gate metrics."""
    cfg, _root, audit, _store = _open_audit_and_store()
    entries = audit.read_all()
    metrics = compute_metrics(entries)
    verify = audit.verify()

    table = Table(title=f"Governance Report - {cfg.project.name} ({cfg.project.asset_code})")
    table.add_column("Metric")
    table.add_column("Value")
    table.add_row("Total Tasks", str(metrics.total_tasks))
    table.add_row("Total Cost (USD)", f"${metrics.total_cost_usd:.4f}")
    table.add_row("Cost per Task (USD)", f"${metrics.cost_per_task_usd:.4f}")
    table.add_row("Total Tokens", str(metrics.total_tokens))
    table.add_row("Tokens per Task", f"{metrics.tokens_per_task:.1f}")
    table.add_row("Check Failure Rate", f"{metrics.check_failure_rate * 100:.1f}%")
    table.add_row("Human Override Rate", f"{metrics.human_override_rate * 100:.1f}%")
    table.add_row("AI-Authored Lines", f"{metrics.ai_authored_lines_pct:.1f}%")
    table.add_row("Audit Chain Status", "VERIFIED" if verify.valid else "TAMPERED")
    console.print(table)


@app.command("dashboard")
def cmd_dashboard(
    host: Optional[str] = typer.Option(None, "--host", help="Bind host (default from config)."),
    port: Optional[int] = typer.Option(None, "--port", help="Bind port (default from config)."),
) -> None:
    """Launch the local web dashboard and form-based configuration UI."""
    import uvicorn

    cfg_path = find_config_path()
    cfg = load_config(cfg_path)
    bind_host = host or cfg.dashboard.host
    bind_port = port or cfg.dashboard.port
    if cfg.dashboard.auth_enabled:
        import os

        if not os.environ.get(cfg.dashboard.auth_token_env_var):
            from harness.dashboard.app import _resolve_dashboard_token

            root = _resolve_root(cfg_path)
            _resolve_dashboard_token(cfg, root)
            console.print(
                f"Dashboard authentication enabled. Token stored in {root / '.harness' / 'keys' / 'dashboard.token'}"
            )
        else:
            console.print(f"Dashboard authentication enabled via ${cfg.dashboard.auth_token_env_var}.")
    console.print(f"Starting Aegis Harness Dashboard at http://{bind_host}:{bind_port}")
    uvicorn.run(create_dashboard_app(cfg_path), host=bind_host, port=bind_port)


@sdd_app.command("status")
def cmd_sdd_status(
    feature: Optional[str] = typer.Option(None, "--feature", "-f", help="Optional feature directory under specs/."),
) -> None:
    """Inspect Spec Kit constitution and feature task completion status."""
    _cfg, root, _audit, _store = _open_audit_and_store()
    ws = SpecKitWorkspace(root)
    console.print(f"Constitution: {'present' if ws.has_constitution() else 'missing'}")
    features = [feature] if feature else ws.list_features()
    if not features:
        console.print("No specs found under specs/.")
        return
    for name in features:
        ctx = ws.load_feature_context(name)
        console.print(f"- {name}: {ctx.completed_count}/{ctx.total_count} tasks completed")


@sdd_app.command("init-feature")
def cmd_sdd_init_feature(
    slug: str = typer.Argument(..., help="Short kebab-case feature slug."),
    description: str = typer.Option(..., "--description", "-d", help="Feature description."),
) -> None:
    """Scaffold a new Spec Kit feature directory under specs/."""
    cfg, root, audit, _store = _open_audit_and_store()
    ws = SpecKitWorkspace(root)
    fdir = ws.init_feature(slug, description)
    audit.append(
        event_type="sdd_feature_created",
        actor="human:cli",
        outcome="success",
        repository=cfg.project.name,
        policy_version=cfg.policy.version,
        details={"feature": fdir.name},
    )
    console.print(f"[green]Created Spec Kit feature[/green] at {fdir}")


@sdd_app.command("run")
def cmd_sdd_run(
    feature: str = typer.Option(..., "--feature", "-f", help="Feature directory under specs/."),
    stage: str = typer.Option("plan", "--stage", "-s", help="Stage: specify, plan, tasks, or implement."),
    task_id: str = typer.Option("no-task", "--task", "-t", help="Task ID for audit and budget tracking."),
    instructions: Optional[str] = typer.Option(None, "--instructions", "-i", help="Optional stage instructions."),
    model: Optional[str] = typer.Option(None, "--model", "-m", help="Optional model override."),
) -> None:
    """Run a Spec Kit SDD stage under gateway, budget, and audit governance."""
    if stage not in ("specify", "plan", "tasks", "implement"):
        console.print(f"[red]Invalid SDD stage '{stage}'.[/red]")
        raise typer.Exit(code=1)
    cfg, root, audit, store = _open_audit_and_store()
    gw = ModelGateway(cfg, audit, store=store, workspace_root=root)
    runner = SpecKitRunner(cfg, audit, store, root, gw)
    try:
        res = runner.run_stage(
            feature=feature,
            stage=stage,  # type: ignore[arg-type]
            task_id=task_id,
            instructions=instructions,
            model_override=model,
        )
    except (GatewayError, FileNotFoundError, ValueError) as exc:
        console.print(f"[red]SDD stage failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    console.print(f"[green]SDD {res.stage} completed[/green] ({res.model}); updated: {', '.join(res.updated_files) or 'none'}")


@loop_app.command("run")
def cmd_loop_run(
    task_id: str = typer.Option(..., "--task", "-t", help="Task ID for audit and budget tracking."),
    goal: str = typer.Option(..., "--goal", "-g", help="Coding goal for the governed loop."),
    feature: Optional[str] = typer.Option(None, "--feature", "-f", help="Optional Spec Kit feature context."),
    max_iterations: int = typer.Option(5, "--max-iterations", min=1, max=20, help="Maximum loop iterations."),
    run_pytest: bool = typer.Option(False, "--run-tests/--skip-tests", help="Run pytest unit tests."),
    model: Optional[str] = typer.Option(None, "--model", "-m", help="Optional model override."),
) -> None:
    """Run a governed iterative coding, security-audit, and verification loop."""
    cfg, root, audit, store = _open_audit_and_store()
    task = store.get_task(task_id)
    tier = RiskTier(task["risk_tier"]) if task else cfg.policy.default_risk_tier
    gw = ModelGateway(cfg, audit, store=store, workspace_root=root)
    loop = GovernedAgentLoop(cfg, audit, store, root, gw)
    res = loop.run(
        task_id=task_id,
        goal=goal,
        feature=feature,
        max_iterations=max_iterations,
        run_pytest=run_pytest,
        risk_tier=tier,
        model_override=model,
    )
    console.print(f"Loop {res.loop_id}: status={res.status}, iterations={res.iterations_used}, passed={res.passed}")
    if not res.passed:
        raise typer.Exit(code=1)


@graph_app.command("validate")
def cmd_graph_validate(
    graph_file: Path = typer.Argument(..., help="Path to a WorkflowGraph JSON file."),
) -> None:
    """Validate an explicit WorkflowGraph JSON definition."""
    import json

    raw = json.loads(graph_file.read_text(encoding="utf-8"))
    graph = WorkflowGraph.model_validate(raw)
    errors = graph.validate_graph()
    if errors:
        for err in errors:
            console.print(f"[red]Invalid graph:[/red] {err}")
        raise typer.Exit(code=1)
    console.print(f"[green]Graph '{graph.graph_id}' is valid[/green] ({len(graph.nodes)} nodes, {len(graph.edges)} edges).")


@graph_app.command("run-audit-fix")
def cmd_graph_run_audit_fix(
    task_id: str = typer.Option(..., "--task", "-t", help="Task ID for audit and budget tracking."),
    goal: str = typer.Option(..., "--goal", "-g", help="Coding goal for the multi-agent graph."),
    require_approval: bool = typer.Option(False, "--require-approval", help="Require human approval node before completion."),
    run_pytest: bool = typer.Option(False, "--run-tests/--skip-tests", help="Run pytest unit tests at gate nodes."),
    model: Optional[str] = typer.Option(None, "--model", "-m", help="Optional model override."),
) -> None:
    """Execute the built-in coder -> gate -> audit_fix -> gate -> end workflow graph."""
    cfg, root, audit, store = _open_audit_and_store()
    task = store.get_task(task_id)
    tier = RiskTier(task["risk_tier"]) if task else cfg.policy.default_risk_tier
    gw = ModelGateway(cfg, audit, store=store, workspace_root=root)
    graph = build_code_audit_fix_graph(require_approval=require_approval, run_pytest=run_pytest)
    executor = GraphExecutor(cfg, audit, store, root, gw)
    res = executor.run(graph, task_id=task_id, goal=goal, risk_tier=tier, model_override=model)
    console.print(f"Graph {res.run_id}: status={res.status}, steps={res.steps_executed}, passed={res.passed}")
    if not res.passed:
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
