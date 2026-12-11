"""Offline tests for Spec Kit SDD workflows and governed agent loops."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from harness.audit.chain import AuditChain, utc_now_iso
from harness.audit.store import StateStore
from harness.cli import app as cli_app
from harness.config.loader import default_config, init_workspace
from harness.config.schema import RiskTier
from harness.gateway import GatewayError, ModelGateway
from harness.loops import GovernedAgentLoop
from harness.sdd import SpecKitRunner, SpecKitWorkspace


def test_speckit_workspace_scaffolding_parsing_and_traversal(tmp_path: Path) -> None:
    ws = SpecKitWorkspace(tmp_path)
    assert ws.has_constitution() is False
    (tmp_path / ".specify" / "memory").mkdir(parents=True)
    (tmp_path / ".specify" / "memory" / "constitution.md").write_text("# Constitution\n", encoding="utf-8")
    assert ws.has_constitution() is True

    fdir = ws.init_feature("Auth Service", "Add OAuth2 login")
    assert fdir.name == "001-auth-service"
    (fdir / "tasks.md").write_text(
        "- [x] T001 Create schema\n- [ ] T002 Add tests\n",
        encoding="utf-8",
    )
    ctx = ws.load_feature_context("001-auth-service")
    assert ctx.completed_count == 1
    assert ctx.total_count == 2

    with pytest.raises(ValueError, match="Invalid feature name"):
        ws.resolve_feature("../etc")


def test_speckit_runner_plan_implement_and_killswitch(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AGNES_API_KEY", "test-key")
    cfg = default_config("sdd-demo", "AI-001")
    audit = AuditChain(tmp_path / "audit.jsonl")
    store = StateStore(tmp_path / "state.db")
    store.create_task(
        task_id="t-sdd",
        title="SDD feature",
        risk_tier="low",
        branch="agent/t-sdd",
        requester="alice@example.com",
        active_model="agnes-coder",
        now_iso=utc_now_iso(),
    )

    ws = SpecKitWorkspace(tmp_path)
    (tmp_path / ".specify" / "memory").mkdir(parents=True)
    (tmp_path / ".specify" / "memory" / "constitution.md").write_text("Fail closed.\n", encoding="utf-8")
    ws.init_feature("calc", "Safe calculator")

    calls: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        prompt = body["messages"][-1]["content"]
        calls.append(prompt)
        if "stage `plan`" in prompt:
            reply = "# Plan\nUse pure arithmetic.\n"
        else:
            reply = "```python\n# file: calc.py\ndef add(a: int, b: int) -> int:\n    return a + b\n```\n"
        return httpx.Response(
            200,
            json={
                "model": "agnes-coder",
                "choices": [{"message": {"content": reply}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 15},
            },
        )

    gw = ModelGateway(
        cfg,
        audit,
        store=store,
        workspace_root=tmp_path,
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    runner = SpecKitRunner(cfg, audit, store, tmp_path, gw)

    plan_res = runner.run_stage(feature="001-calc", stage="plan", task_id="t-sdd", model_override="agnes-coder")
    assert "specs/001-calc/plan.md" in plan_res.updated_files
    assert "Use pure arithmetic." in (tmp_path / "specs/001-calc/plan.md").read_text(encoding="utf-8")

    impl_res = runner.run_stage(feature="001-calc", stage="implement", task_id="t-sdd", model_override="agnes-coder")
    assert impl_res.updated_files == ["calc.py"]
    assert (tmp_path / "calc.py").exists()

    store.halt_all_sessions(utc_now_iso())
    with pytest.raises(GatewayError, match="halted"):
        runner.run_stage(feature="001-calc", stage="tasks", task_id="t-sdd", model_override="agnes-coder")


def test_governed_loop_remediates_persists_and_enforces_halting_invariants(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AGNES_API_KEY", "test-key")
    cfg = default_config("loop-demo", "AI-001")
    audit = AuditChain(tmp_path / "audit.jsonl")
    store = StateStore(tmp_path / "state.db")
    store.create_task(
        task_id="t-loop",
        title="Build helper",
        risk_tier="low",
        branch="agent/t-loop",
        requester="alice@example.com",
        active_model="agnes-coder",
        now_iso=utc_now_iso(),
    )

    class FakeAdapter:
        def __init__(self, responses: list[str]) -> None:
            self._responses = responses
            self.calls = 0

        def generate_step(self, *, task_id: str, prompt: str, iteration: int, model_override=None) -> str:
            idx = min(self.calls, len(self._responses) - 1)
            self.calls += 1
            return self._responses[idx]

    gw = ModelGateway(cfg, audit, store=store, workspace_root=tmp_path)
    # Round 1 writes eval(), Round 2 fixes it -> loop completes and persists state
    adapter = FakeAdapter(
        [
            "```python\n# file: mod.py\nVAL = eval('1+1')\n```\n",
            "```python\n# file: mod.py\nVAL = 2\n```\n",
        ]
    )
    loop = GovernedAgentLoop(cfg, audit, store, tmp_path, gw, adapter=adapter)
    res = loop.run(
        task_id="t-loop",
        goal="Create mod.py safely",
        max_iterations=4,
        risk_tier=RiskTier.LOW,
    )
    assert res.passed is True
    assert res.status == "completed"
    assert res.iterations_used == 2
    persisted = store.get_loop_run(res.loop_id)
    assert persisted is not None and persisted["status"] == "completed"

    # Stagnation detection halts repeating unchanged failures
    stag_adapter = FakeAdapter(["```python\n# file: bad.py\neval('1+1')\n```\n"])
    stag_loop = GovernedAgentLoop(cfg, audit, store, tmp_path, gw, adapter=stag_adapter)
    stag_res = stag_loop.run(
        task_id="t-loop",
        goal="Fix bad.py",
        max_iterations=5,
        stagnation_limit=2,
        risk_tier=RiskTier.LOW,
    )
    assert stag_res.passed is False
    assert stag_res.status == "stagnated"
    assert stag_res.iterations_used == 2

    # Budget ceiling halts before next iteration
    store.add_task_spend("t-loop", cfg.gateway.cost_ceiling_usd_per_task + 1.0, utc_now_iso())
    budget_res = stag_loop.run(task_id="t-loop", goal="Over budget", risk_tier=RiskTier.LOW)
    assert budget_res.status == "halted"
    assert "budget" in (budget_res.halt_reason or "").lower()

    # Kill switch halts immediately
    store.halt_all_sessions(utc_now_iso())
    ks_res = stag_loop.run(task_id="t-loop", goal="Halted", risk_tier=RiskTier.LOW)
    assert ks_res.status == "halted"


def test_cli_sdd_init_and_status(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    init_workspace(root=tmp_path, project_name="cli-sdd", asset_code="AI-001")
    runner = CliRunner()

    r1 = runner.invoke(cli_app, ["sdd", "init-feature", "billing", "--description", "Billing API"])
    assert r1.exit_code == 0, r1.output
    assert (tmp_path / "specs" / "001-billing" / "spec.md").is_file()

    r2 = runner.invoke(cli_app, ["sdd", "status"])
    assert r2.exit_code == 0, r2.output
    assert "001-billing" in r2.output



def test_coding_studio_sdd_endpoints_and_ui(tmp_path: Path, monkeypatch) -> None:
    from fastapi.testclient import TestClient
    from harness.dashboard import create_dashboard_app

    monkeypatch.setenv("AGNES_API_KEY", "test-key")
    cfg_path, _cfg, _ = init_workspace(root=tmp_path, project_name="studio-sdd", asset_code="AI-001")

    def gw_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "model": "agnes-coder",
                "choices": [{"message": {"content": "# Plan\nStudio SDD plan.\n"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 12},
            },
        )

    app = create_dashboard_app(
        cfg_path,
        gateway_http_client=httpx.Client(transport=httpx.MockTransport(gw_handler)),
        auth_enabled=False,
    )
    client = TestClient(app)

    studio_html = client.get("/studio").text
    assert "Spec Kit SDD" in studio_html
    assert "Develop Spec (SDD)" in studio_html
    assert "sdd-editor-textarea" in studio_html
    assert "Save File" in studio_html
    assert "Spec Library" in studio_html
    assert "sdd-library-panel" in studio_html
    assert "task-specs-chips" in studio_html

    manual_html = client.get("/manual").text
    assert "Spec-Driven Development (SDD)" in manual_html
    assert "harness sdd" in manual_html

    init_resp = client.post(
        "/api/studio/sdd/init",
        json={"slug": "rate-limiter", "description": "Token bucket rate limiter"},
    )
    assert init_resp.status_code == 201
    feature = init_resp.json()["feature"]
    assert feature == "001-rate-limiter"

    get_resp = client.get(f"/api/studio/sdd/feature/{feature}")
    assert get_resp.status_code == 200
    assert "spec_md" in get_resp.json()

    save_resp = client.post(
        f"/api/studio/sdd/feature/{feature}",
        json={"file": "spec.md", "content": "# Edited Spec\nUpdated body.\n"},
    )
    assert save_resp.status_code == 200
    assert "Updated body." in (tmp_path / f"specs/{feature}/spec.md").read_text(encoding="utf-8")
    assert (
        client.post(f"/api/studio/sdd/feature/{feature}", json={"file": "../evil.py", "content": "x"}).status_code
        == 400
    )

    list_resp = client.get("/api/studio/sdd/features")
    assert list_resp.status_code == 200
    feat_item = next(item for item in list_resp.json()["features"] if item["feature"] == "001-rate-limiter")
    assert feat_item["title"] == "Edited Spec"
    assert feat_item["has_spec"] is True

    run_resp = client.post(
        "/api/studio/sdd/run",
        json={"feature": feature, "stage": "plan", "model": "agnes-coder"},
    )
    assert run_resp.status_code == 200
    assert "specs/001-rate-limiter/plan.md" in run_resp.json()["updated_files"]
    assert "Studio SDD plan." in (tmp_path / "specs/001-rate-limiter/plan.md").read_text(encoding="utf-8")

    del_resp = client.delete(f"/api/studio/sdd/feature/{feature}")
    assert del_resp.status_code == 200
    assert del_resp.json()["deleted"] is True
    assert not (tmp_path / f"specs/{feature}").exists()
    assert client.delete(f"/api/studio/sdd/feature/{feature}").status_code == 404


def test_multi_spec_task_attachment_and_prompt_injection(tmp_path: Path, monkeypatch) -> None:
    from fastapi.testclient import TestClient
    from harness.dashboard import create_dashboard_app

    monkeypatch.setenv("AGNES_API_KEY", "test-key")
    cfg_path, _cfg, _ = init_workspace(root=tmp_path, project_name="multi-spec", asset_code="AI-001")
    captured_prompts: list[str] = []

    def gw_handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        captured_prompts.append(body["messages"][-1]["content"])
        return httpx.Response(
            200,
            json={
                "model": "agnes-coder",
                "choices": [{"message": {"content": "Implemented both specs."}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 12},
            },
        )

    app = create_dashboard_app(
        cfg_path,
        gateway_http_client=httpx.Client(transport=httpx.MockTransport(gw_handler)),
        auth_enabled=False,
    )
    client = TestClient(app)

    f1 = client.post("/api/studio/sdd/init", json={"slug": "auth-policy", "description": "Auth"}).json()["feature"]
    f2 = client.post("/api/studio/sdd/init", json={"slug": "csrf-guard", "description": "CSRF"}).json()["feature"]
    client.post(f"/api/studio/sdd/feature/{f1}", json={"file": "spec.md", "content": "# Auth\nUse Argon2id.\n"})
    client.post(f"/api/studio/sdd/feature/{f2}", json={"file": "spec.md", "content": "# CSRF\nUse SameSite=Lax.\n"})

    task_id = client.post("/api/studio/tasks", json={"title": "Multi-spec task", "risk_tier": "low"}).json()["task_id"]
    assert client.post(f"/api/studio/tasks/{task_id}/specs", json={"feature": f1}).json()["specs"] == [f1]
    assert client.post(f"/api/studio/tasks/{task_id}/specs", json={"feature": f2}).json()["specs"] == [f1, f2]

    prompt_resp = client.post(
        "/api/studio/prompt",
        json={"task_id": task_id, "model": "agnes-coder", "prompt": "Write login handler"},
    )
    assert prompt_resp.status_code == 200
    assert "Use Argon2id." in captured_prompts[-1]
    assert "Use SameSite=Lax." in captured_prompts[-1]

    assert client.delete(f"/api/studio/tasks/{task_id}/specs/{f1}").json()["specs"] == [f2]
