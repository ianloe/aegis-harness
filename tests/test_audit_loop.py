"""Tests for the post-coding security audit and coding-agent remediation loop."""

import json
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from harness.audit.chain import AuditChain
from harness.audit.store import StateStore
from harness.config import default_config, init_workspace
from harness.dashboard import create_dashboard_app
from harness.gateway import ModelGateway
from harness.gitops import SecurityAuditLoop


def test_security_audit_loop_passes_clean_code_in_one_round(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AGNES_API_KEY", "test-key")
    cfg = default_config("loop-clean", "AI-001")
    audit = AuditChain(tmp_path / "audit.jsonl")
    store = StateStore(tmp_path / "state.db")

    (tmp_path / "clean.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")

    def fail_if_called(_req: httpx.Request) -> httpx.Response:
        raise AssertionError("ModelGateway should not be called when security audit passes.")

    gw = ModelGateway(
        cfg, audit, store=store, workspace_root=tmp_path, http_client=httpx.Client(transport=httpx.MockTransport(fail_if_called))
    )
    loop = SecurityAuditLoop(cfg, audit, store, tmp_path, gw)
    res = loop.run(task_id="t-clean", changed_paths=["clean.py"], model_override="agnes-coder", max_rounds=2)

    assert res.passed is True
    assert res.rounds_used == 1


def test_security_audit_sends_findings_back_to_coding_agent_and_reaudits(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AGNES_API_KEY", "test-key")
    cfg = default_config("loop-fix", "AI-001")
    audit = AuditChain(tmp_path / "audit.jsonl")
    store = StateStore(tmp_path / "state.db")

    bad_file = tmp_path / "calc.py"
    bad_file.write_text("def compute(expr: str):\n    return eval(expr)\n", encoding="utf-8")

    captured_prompts: list[str] = []

    def gw_handler(req: httpx.Request) -> httpx.Response:
        payload = json.loads(req.content.decode("utf-8"))
        captured_prompts.append(payload["messages"][-1]["content"])
        return httpx.Response(
            200,
            json={
                "model": "agnes-coder",
                "choices": [{"message": {"content": "Replaced eval() with ast.literal_eval()."}}],
                "usage": {"prompt_tokens": 50, "completion_tokens": 20},
            },
        )

    gw = ModelGateway(
        cfg, audit, store=store, workspace_root=tmp_path, http_client=httpx.Client(transport=httpx.MockTransport(gw_handler))
    )
    loop = SecurityAuditLoop(cfg, audit, store, tmp_path, gw)

    def apply_agent_fix(_content: str, _report) -> None:
        bad_file.write_text("import ast\ndef compute(expr: str):\n    return ast.literal_eval(expr)\n", encoding="utf-8")

    res = loop.run(
        task_id="t-fix",
        changed_paths=["calc.py"],
        model_override="agnes-coder",
        max_rounds=2,
        apply_fix=apply_agent_fix,
    )

    assert res.passed is True
    assert res.rounds_used == 2
    assert len(captured_prompts) == 1
    assert "eval()" in captured_prompts[0]
    assert res.rounds[0].remediation_model == "agnes-coder"


def test_studio_audit_fix_endpoint_sends_findings_to_agent(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AGNES_API_KEY", "test-key")
    cfg_path, _cfg, _ = init_workspace(root=tmp_path, project_name="studio-loop", asset_code="HARNESS-001")
    (tmp_path / "unsafe.py").write_text("eval('1+1')\n", encoding="utf-8")

    def gw_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "model": "agnes-coder",
                "choices": [{"message": {"content": "Use ast.literal_eval instead of eval."}}],
                "usage": {"prompt_tokens": 30, "completion_tokens": 15},
            },
        )

    client = TestClient(
        create_dashboard_app(
            cfg_path,
            gateway_http_client=httpx.Client(transport=httpx.MockTransport(gw_handler)),
            auth_enabled=False,
        )
    )
    resp = client.post("/api/studio/audit-fix", json={"task_id": "t-1", "model": "agnes-coder"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["passed"] is False
    assert data["rounds"][0]["remediation_model"] == "agnes-coder"
    assert "ast.literal_eval" in data["rounds"][0]["remediation_response"]
