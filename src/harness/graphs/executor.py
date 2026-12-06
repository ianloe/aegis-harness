"""Governed multi-agent workflow graph executor."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol

from pydantic import BaseModel, Field

from harness.audit.chain import AuditChain, utc_now_iso
from harness.audit.store import StateStore
from harness.config.schema import HarnessConfig, RiskTier, TaskType
from harness.gateway import GatewayError, ModelGateway
from harness.gitops.audit_loop import SecurityAuditLoop
from harness.gitops.gates import GateRunner, GateSuiteReport
from harness.gitops.workflow import GitWorkflow
from harness.graphs.schema import GraphNode, WorkflowGraph
from harness.policy.engine import PolicyEngine, PolicyOutcome


class GraphAgentAdapter(Protocol):
    """Pluggable agent execution interface for graph nodes."""

    def execute_node(self, node: GraphNode, state: Dict[str, Any]) -> str:
        """Execute an agent or audit_fix node and return its text/patch output."""
        ...


class GatewayGraphAdapter:
    """Default GraphAgentAdapter backed by the governed ModelGateway."""

    def __init__(self, gateway: ModelGateway) -> None:
        self.gateway = gateway

    def execute_node(self, node: GraphNode, state: Dict[str, Any]) -> str:
        prompt = str(state.get("prompt") or state.get("goal") or "")
        task_type = TaskType.REFACTOR if node.kind == "audit_fix" else TaskType.GENERATE
        res = self.gateway.complete(
            prompt=prompt,
            task_type=task_type,
            task_id=str(state["task_id"]),
            actor=f"agent:{node.role}",
            model_override=node.model_override or state.get("model_override"),
        )
        return res.response.content


class GraphStepRecord(BaseModel):
    """Audit snapshot for a single executed graph node."""

    step: int
    node_id: str
    kind: str
    outcome: str
    applied_files: List[str] = Field(default_factory=list)


class GraphRunResult(BaseModel):
    """Final outcome of executing a WorkflowGraph."""

    run_id: str
    graph_id: str
    task_id: str
    status: str
    passed: bool
    steps_executed: int
    halt_reason: Optional[str] = None
    steps: List[GraphStepRecord] = Field(default_factory=list)
    final_report: Optional[GateSuiteReport] = None


class GraphExecutor:
    """Executes explicit WorkflowGraphs under kill-switch, budget, and policy governance."""

    def __init__(
        self,
        config: HarnessConfig,
        audit: AuditChain,
        store: StateStore,
        root: Path,
        gateway: ModelGateway,
        adapter: Optional[GraphAgentAdapter] = None,
    ) -> None:
        self.config = config
        self.audit = audit
        self.store = store
        self.root = root.resolve()
        self.gateway = gateway
        self.adapter = adapter or GatewayGraphAdapter(gateway)
        self.runner = GateRunner(config, audit, self.root)
        self.policy = PolicyEngine(config, audit, store)

    def _next_node(self, graph: WorkflowGraph, current_id: str, outcome: str) -> Optional[str]:
        candidates = [e for e in graph.edges if e.source == current_id]
        # Prefer specific condition match before 'always'
        for edge in candidates:
            if edge.condition == f"on_{outcome}":
                return edge.target
        for edge in candidates:
            if edge.condition == "always":
                return edge.target
        return None

    def run(
        self,
        graph: WorkflowGraph,
        *,
        task_id: str,
        goal: str,
        changed_paths: Optional[List[str]] = None,
        risk_tier: Optional[RiskTier] = None,
        model_override: Optional[str] = None,
        run_id: Optional[str] = None,
    ) -> GraphRunResult:
        """Validate and execute a WorkflowGraph with fail-closed governance controls."""
        errors = graph.validate_graph()
        if errors:
            raise ValueError(f"Invalid workflow graph '{graph.graph_id}': {'; '.join(errors)}")

        tier = risk_tier or self.config.policy.default_risk_tier
        rid = run_id or f"grun-{uuid.uuid4().hex[:10]}"
        self.store.create_graph_run(
            run_id=rid,
            graph_id=graph.graph_id,
            task_id=task_id,
            current_node=graph.entry_node,
            now_iso=utc_now_iso(),
        )

        current_id: Optional[str] = graph.entry_node
        visits: Dict[str, int] = {}
        tracked_paths: List[str] = list(changed_paths or [])
        steps: List[GraphStepRecord] = []
        last_report: Optional[GateSuiteReport] = None

        while current_id is not None:
            node = graph.nodes[current_id]

            if node.kind == "end":
                steps.append(GraphStepRecord(step=len(steps) + 1, node_id=node.id, kind="end", outcome="completed"))
                self.store.update_graph_run(
                    run_id=rid,
                    status="completed",
                    current_node=node.id,
                    steps_executed=len(steps),
                    reason=None,
                    now_iso=utc_now_iso(),
                )
                self.audit.append(
                    event_type="graph_completed",
                    actor="agent:harness",
                    outcome="completed",
                    task_id=task_id,
                    repository=self.config.project.name,
                    risk_tier=tier.value,
                    policy_version=self.config.policy.version,
                    details={"run_id": rid, "graph_id": graph.graph_id, "steps": len(steps)},
                )
                return GraphRunResult(
                    run_id=rid,
                    graph_id=graph.graph_id,
                    task_id=task_id,
                    status="completed",
                    passed=last_report.passed if last_report is not None else True,
                    steps_executed=len(steps),
                    steps=steps,
                    final_report=last_report,
                )

            if self.store.is_halted(task_id):
                return self._halt(rid, graph, task_id, current_id, tier, "halted", "Kill switch active or task is halted.", steps, last_report)

            spend = self.store.get_task_spend(task_id)
            if spend >= self.config.gateway.cost_ceiling_usd_per_task:
                return self._halt(
                    rid,
                    graph,
                    task_id,
                    current_id,
                    tier,
                    "halted",
                    f"Task budget ceiling (${self.config.gateway.cost_ceiling_usd_per_task:.2f}) reached.",
                    steps,
                    last_report,
                )

            if len(steps) >= graph.max_steps:
                return self._halt(rid, graph, task_id, current_id, tier, "max_steps", f"Exceeded graph max_steps ({graph.max_steps}).", steps, last_report)

            visits[node.id] = visits.get(node.id, 0) + 1
            if visits[node.id] > node.max_visits:
                return self._halt(
                    rid,
                    graph,
                    task_id,
                    current_id,
                    tier,
                    "max_visits",
                    f"Node '{node.id}' exceeded max_visits ({node.max_visits}).",
                    steps,
                    last_report,
                )

            applied: List[str] = []
            outcome = "pass"

            if node.kind == "agent":
                prompt = (node.prompt_template or "Goal: {goal}").format(goal=goal)
                try:
                    raw = self.adapter.execute_node(
                        node,
                        {
                            "task_id": task_id,
                            "goal": goal,
                            "prompt": prompt,
                            "model_override": model_override,
                            "changed_paths": tracked_paths,
                        },
                    )
                except GatewayError as exc:
                    return self._halt(rid, graph, task_id, current_id, tier, "error", str(exc), steps, last_report)
                applied = SecurityAuditLoop.apply_model_patch(self.root, raw)
                for p in applied:
                    if p not in tracked_paths:
                        tracked_paths.append(p)
                outcome = "pass"

            elif node.kind == "gate":
                diff_lines = (
                    GitWorkflow(self.config, self.audit, self.root).diff_line_count()
                    if (self.root / ".git").exists()
                    else 0
                )
                last_report = self.runner.run_all(
                    changed_paths=tracked_paths or None,
                    diff_lines=diff_lines,
                    risk_tier=tier,
                    task_id=task_id,
                    run_pytest=node.run_pytest,
                )
                outcome = "pass" if last_report.passed else "fail"

            elif node.kind == "audit_fix":
                if last_report is None:
                    outcome = "fail"
                else:
                    rem_prompt = SecurityAuditLoop.build_remediation_prompt(
                        last_report,
                        root=self.root,
                        changed_paths=tracked_paths,
                    )
                    try:
                        raw = self.adapter.execute_node(
                            node,
                            {
                                "task_id": task_id,
                                "goal": goal,
                                "prompt": rem_prompt,
                                "model_override": model_override,
                                "changed_paths": tracked_paths,
                                "report": last_report,
                            },
                        )
                    except GatewayError as exc:
                        return self._halt(rid, graph, task_id, current_id, tier, "error", str(exc), steps, last_report)
                    applied = SecurityAuditLoop.apply_model_patch(self.root, raw)
                    for p in applied:
                        if p not in tracked_paths:
                            tracked_paths.append(p)
                    outcome = "pass" if applied else "fail"

            elif node.kind == "approval":
                diff_hash = (
                    GitWorkflow(self.config, self.audit, self.root).diff_hash()
                    if (self.root / ".git").exists()
                    else None
                )
                passed_checks = last_report.passed_names if last_report else []
                dec = self.policy.evaluate_merge(
                    task_id=task_id,
                    passed_checks=passed_checks,
                    diff_hash=diff_hash,
                )
                if dec.outcome != PolicyOutcome.ALLOW:
                    steps.append(GraphStepRecord(step=len(steps) + 1, node_id=node.id, kind="approval", outcome="reject"))
                    return self._halt(rid, graph, task_id, current_id, tier, "awaiting_approval", dec.reason, steps, last_report)
                outcome = "approval"

            steps.append(
                GraphStepRecord(
                    step=len(steps) + 1,
                    node_id=node.id,
                    kind=node.kind,
                    outcome=outcome,
                    applied_files=applied,
                )
            )
            self.audit.append(
                event_type="graph_node_executed",
                actor=f"agent:{node.role}",
                outcome=outcome,
                task_id=task_id,
                repository=self.config.project.name,
                risk_tier=tier.value,
                policy_version=self.config.policy.version,
                details={"run_id": rid, "graph_id": graph.graph_id, "node_id": node.id, "applied_files": applied},
            )
            self.store.update_graph_run(
                run_id=rid,
                status="running",
                current_node=node.id,
                steps_executed=len(steps),
                reason=None,
                now_iso=utc_now_iso(),
            )

            next_id = self._next_node(graph, node.id, outcome)
            if next_id is None:
                return self._halt(
                    rid,
                    graph,
                    task_id,
                    current_id,
                    tier,
                    "no_transition",
                    f"No outgoing edge from '{node.id}' for outcome '{outcome}'.",
                    steps,
                    last_report,
                )
            current_id = next_id

        return self._halt(rid, graph, task_id, graph.entry_node, tier, "halted", "Unexpected graph termination.", steps, last_report)

    def _halt(
        self,
        run_id: str,
        graph: WorkflowGraph,
        task_id: str,
        node_id: str,
        tier: RiskTier,
        status: str,
        reason: str,
        steps: List[GraphStepRecord],
        last_report: Optional[GateSuiteReport],
    ) -> GraphRunResult:
        self.store.update_graph_run(
            run_id=run_id,
            status=status,
            current_node=node_id,
            steps_executed=len(steps),
            reason=reason,
            now_iso=utc_now_iso(),
        )
        self.audit.append(
            event_type="graph_halted",
            actor="agent:harness",
            outcome=status,
            task_id=task_id,
            repository=self.config.project.name,
            risk_tier=tier.value,
            policy_version=self.config.policy.version,
            details={"run_id": run_id, "graph_id": graph.graph_id, "node_id": node_id, "reason": reason},
        )
        return GraphRunResult(
            run_id=run_id,
            graph_id=graph.graph_id,
            task_id=task_id,
            status=status,
            passed=False,
            steps_executed=len(steps),
            halt_reason=reason,
            steps=steps,
            final_report=last_report,
        )
