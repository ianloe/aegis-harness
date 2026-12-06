"""Offline tests for explicit multi-agent workflow graphs."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from harness.audit.chain import AuditChain, utc_now_iso
from harness.audit.store import StateStore
from harness.cli import app as cli_app
from harness.config.loader import default_config
from harness.config.schema import RiskTier
from harness.gateway import ModelGateway
from harness.graphs import (
    GraphEdge,
    GraphExecutor,
    GraphNode,
    WorkflowGraph,
    build_code_audit_fix_graph,
)
from harness.policy import PolicyEngine


def test_workflow_graph_validation_catches_unreachable_and_missing_end() -> None:
    valid = build_code_audit_fix_graph()
    assert valid.validate_graph() == []

    bad = WorkflowGraph(
        graph_id="bad",
        name="Bad",
        entry_node="a",
        nodes={
            "a": GraphNode(id="a", kind="agent"),
            "orphan": GraphNode(id="orphan", kind="end"),
        },
        edges=[GraphEdge(source="a", target="missing", condition="always")],
    )
    errs = bad.validate_graph()
    assert any("missing" in e for e in errs)
    assert any("orphan" in e for e in errs)


def test_graph_executor_code_audit_fix_verify_and_approval_gate(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AGNES_API_KEY", "test-key")
    cfg = default_config("graph-demo", "AI-001")
    audit = AuditChain(tmp_path / "audit.jsonl")
    store = StateStore(tmp_path / "state.db")
    store.create_task(
        task_id="t-graph",
        title="Graph feature",
        risk_tier="low",
        branch="agent/t-graph",
        requester="alice@example.com",
        active_model="agnes-coder",
        now_iso=utc_now_iso(),
    )

    class FakeGraphAdapter:
        def execute_node(self, node: GraphNode, state: dict) -> str:
            if node.id == "coder":
                return "```python\n# file: svc.py\nX = eval('1+1')\n```\n"
            return "```python\n# file: svc.py\nX = 2\n```\n"

    gw = ModelGateway(cfg, audit, store=store, workspace_root=tmp_path)
    executor = GraphExecutor(cfg, audit, store, tmp_path, gw, adapter=FakeGraphAdapter())

    graph = build_code_audit_fix_graph()
    res = executor.run(graph, task_id="t-graph", goal="Write svc.py", risk_tier=RiskTier.LOW)
    assert res.passed is True
    assert res.status == "completed"
    assert [s.node_id for s in res.steps] == ["coder", "gate", "audit_fix", "gate", "end"]
    assert "eval(" not in (tmp_path / "svc.py").read_text(encoding="utf-8")

    persisted = store.get_graph_run(res.run_id)
    assert persisted is not None and persisted["status"] == "completed"

    # Approval node fails closed for medium risk until distinct approval is recorded
    store.create_task(
        task_id="t-med",
        title="Medium graph",
        risk_tier="medium",
        branch="agent/t-med",
        requester="alice@example.com",
        active_model="agnes-coder",
        now_iso=utc_now_iso(),
    )
    (tmp_path / "test_ok.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    approval_graph = build_code_audit_fix_graph(require_approval=True, run_pytest=True)
    res_wait = executor.run(
        approval_graph,
        task_id="t-med",
        goal="Write svc.py",
        changed_paths=["svc.py", "test_ok.py"],
        risk_tier=RiskTier.MEDIUM,
    )
    assert res_wait.passed is False
    assert res_wait.status == "awaiting_approval"

    PolicyEngine(cfg, audit, store).record_approval(task_id="t-med", approver="bob@example.com")
    res_ok = executor.run(
        approval_graph,
        task_id="t-med",
        goal="Write svc.py",
        changed_paths=["svc.py", "test_ok.py"],
        risk_tier=RiskTier.MEDIUM,
    )
    assert res_ok.passed is True
    assert res_ok.status == "completed"


def test_graph_executor_enforces_max_visits_and_killswitch(tmp_path: Path) -> None:
    cfg = default_config("graph-limits", "AI-001")
    audit = AuditChain(tmp_path / "audit.jsonl")
    store = StateStore(tmp_path / "state.db")
    store.create_task(
        task_id="t-lim",
        title="Limits",
        risk_tier="low",
        branch="agent/t-lim",
        requester="alice@example.com",
        active_model="agnes-coder",
        now_iso=utc_now_iso(),
    )

    class AlwaysBadAdapter:
        def execute_node(self, node: GraphNode, state: dict) -> str:
            return "```python\n# file: bad.py\neval('1+1')\n```\n"

    gw = ModelGateway(cfg, audit, store=store, workspace_root=tmp_path)
    executor = GraphExecutor(cfg, audit, store, tmp_path, gw, adapter=AlwaysBadAdapter())
    graph = build_code_audit_fix_graph()
    res = executor.run(graph, task_id="t-lim", goal="Loop forever", risk_tier=RiskTier.LOW)
    assert res.passed is False
    assert res.status == "max_visits"

    store.halt_all_sessions(utc_now_iso())
    halted = executor.run(graph, task_id="t-lim", goal="Halted", risk_tier=RiskTier.LOW)
    assert halted.status == "halted"


def test_cli_graph_validate(tmp_path: Path) -> None:
    gfile = tmp_path / "graph.json"
    gfile.write_text(json.dumps(build_code_audit_fix_graph().model_dump()), encoding="utf-8")
    res = CliRunner().invoke(cli_app, ["graph", "validate", str(gfile)])
    assert res.exit_code == 0, res.output
    assert "is valid" in res.output
