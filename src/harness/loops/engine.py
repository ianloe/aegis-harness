"""Governed iterative coding, audit, remediation, and verification loop."""

from __future__ import annotations

import hashlib
import uuid
from pathlib import Path
from typing import List, Optional, Protocol

from pydantic import BaseModel, Field

from harness.audit.chain import AuditChain, utc_now_iso
from harness.audit.store import StateStore
from harness.config.schema import HarnessConfig, RiskTier, TaskType
from harness.gateway import GatewayError, ModelGateway
from harness.gitops.audit_loop import SecurityAuditLoop
from harness.gitops.gates import GateRunner, GateSuiteReport
from harness.gitops.workflow import GitWorkflow
from harness.sdd.workspace import SpecKitWorkspace


class CodingAgentAdapter(Protocol):
    """Pluggable interface for coding/remediation agents inside a governed loop."""

    def generate_step(
        self,
        *,
        task_id: str,
        prompt: str,
        iteration: int,
        model_override: Optional[str] = None,
    ) -> str:
        """Produce a unified diff or `# file: <path>` fenced patch for the current step."""
        ...


class GatewayCodingAdapter:
    """Default CodingAgentAdapter backed by the governed ModelGateway."""

    def __init__(self, gateway: ModelGateway, risk_tier: RiskTier) -> None:
        self.gateway = gateway
        self.risk_tier = risk_tier

    def generate_step(
        self,
        *,
        task_id: str,
        prompt: str,
        iteration: int,
        model_override: Optional[str] = None,
    ) -> str:
        res = self.gateway.complete(
            prompt=prompt,
            task_type=TaskType.GENERATE if iteration == 1 else TaskType.REFACTOR,
            task_id=task_id,
            actor="agent:loop",
            model_override=model_override,
        )
        return res.response.content


class LoopIterationRecord(BaseModel):
    """Telemetry and verification snapshot for one loop iteration."""

    iteration: int
    applied_files: List[str] = Field(default_factory=list)
    passed: bool
    failed_gates: List[str] = Field(default_factory=list)
    findings: List[str] = Field(default_factory=list)
    workspace_hash: str


class LoopRunResult(BaseModel):
    """Final outcome of a GovernedAgentLoop execution."""

    loop_id: str
    task_id: str
    status: str
    passed: bool
    iterations_used: int
    halt_reason: Optional[str] = None
    iterations: List[LoopIterationRecord] = Field(default_factory=list)
    final_report: Optional[GateSuiteReport] = None


class GovernedAgentLoop:
    """Executes bounded, budget-checked, kill-switch-enforced coding and verification loops."""

    def __init__(
        self,
        config: HarnessConfig,
        audit: AuditChain,
        store: StateStore,
        root: Path,
        gateway: ModelGateway,
        adapter: Optional[CodingAgentAdapter] = None,
    ) -> None:
        self.config = config
        self.audit = audit
        self.store = store
        self.root = root.resolve()
        self.gateway = gateway
        self.runner = GateRunner(config, audit, self.root)
        self.adapter = adapter

    def _workspace_fingerprint(self, paths: List[str]) -> str:
        if (self.root / ".git").exists():
            return GitWorkflow(self.config, self.audit, self.root).diff_hash()
        hasher = hashlib.sha256()
        for rel in sorted(set(paths)):
            fp = (self.root / rel).resolve()
            if fp.is_relative_to(self.root) and fp.is_file():
                hasher.update(rel.encode("utf-8") + b"\x00")
                hasher.update(fp.read_bytes() + b"\x00")
        return hasher.hexdigest()

    def run(
        self,
        *,
        task_id: str,
        goal: str,
        feature: Optional[str] = None,
        features: Optional[List[str]] = None,
        changed_paths: Optional[List[str]] = None,
        max_iterations: int = 5,
        stagnation_limit: int = 2,
        run_pytest: bool = False,
        risk_tier: Optional[RiskTier] = None,
        model_override: Optional[str] = None,
        loop_id: Optional[str] = None,
    ) -> LoopRunResult:
        """Run a governed agent loop until gates pass, budget/kill-switch halts, or stagnation occurs."""
        tier = risk_tier or self.config.policy.default_risk_tier
        lid = loop_id or f"loop-{uuid.uuid4().hex[:10]}"
        adapter = self.adapter or GatewayCodingAdapter(self.gateway, tier)
        self.store.create_loop_run(
            loop_id=lid,
            task_id=task_id,
            goal=goal,
            max_iterations=max(1, max_iterations),
            now_iso=utc_now_iso(),
        )

        spec_header = ""
        all_features: List[str] = []
        for f in [*(features or []), *([feature] if feature else []), *self.store.list_task_specs(task_id)]:
            if f and f not in all_features:
                all_features.append(f)
        if all_features:
            ws = SpecKitWorkspace(self.root)
            parts: List[str] = []
            constitution = ws.load_constitution()
            if constitution:
                parts.append(f"Constitution:\n{constitution[:1000]}")
            for feat in all_features:
                ctx = ws.load_feature_context(feat)
                parts.append(f"Spec Feature `{feat}`:\n{ctx.spec_md[:1500]}")
            spec_header = "\n" + "\n\n".join(parts) + "\n"

        tracked_paths: List[str] = list(changed_paths or [])
        iterations: List[LoopIterationRecord] = []
        last_report: Optional[GateSuiteReport] = None
        last_sig: Optional[tuple[str, tuple[str, ...]]] = None
        stagnant_count = 0

        for idx in range(1, max(1, max_iterations) + 1):
            if self.store.is_halted(task_id):
                reason = "Kill switch active or task is halted."
                self.store.update_loop_run(
                    loop_id=lid,
                    status="halted",
                    iteration=idx - 1,
                    last_diff_hash=last_sig[0] if last_sig else None,
                    reason=reason,
                    now_iso=utc_now_iso(),
                )
                self.audit.append(
                    event_type="loop_halted",
                    actor="agent:harness",
                    outcome="halted",
                    task_id=task_id,
                    repository=self.config.project.name,
                    risk_tier=tier.value,
                    policy_version=self.config.policy.version,
                    details={"loop_id": lid, "iteration": idx, "reason": reason},
                )
                return LoopRunResult(
                    loop_id=lid,
                    task_id=task_id,
                    status="halted",
                    passed=False,
                    iterations_used=len(iterations),
                    halt_reason=reason,
                    iterations=iterations,
                    final_report=last_report,
                )

            spend = self.store.get_task_spend(task_id)
            if spend >= self.config.gateway.cost_ceiling_usd_per_task:
                reason = f"Task budget ceiling (${self.config.gateway.cost_ceiling_usd_per_task:.2f}) reached."
                self.store.update_loop_run(
                    loop_id=lid,
                    status="halted",
                    iteration=idx - 1,
                    last_diff_hash=last_sig[0] if last_sig else None,
                    reason=reason,
                    now_iso=utc_now_iso(),
                )
                self.audit.append(
                    event_type="loop_halted",
                    actor="agent:harness",
                    outcome="budget_exceeded",
                    task_id=task_id,
                    repository=self.config.project.name,
                    risk_tier=tier.value,
                    policy_version=self.config.policy.version,
                    details={"loop_id": lid, "iteration": idx, "spend_usd": spend},
                )
                return LoopRunResult(
                    loop_id=lid,
                    task_id=task_id,
                    status="halted",
                    passed=False,
                    iterations_used=len(iterations),
                    halt_reason=reason,
                    iterations=iterations,
                    final_report=last_report,
                )

            if last_report is None:
                prompt = (
                    f"Goal: {goal}\n{spec_header}\n"
                    "Respond with a unified diff (`--- a/path` / `+++ b/path`) or fenced code blocks annotated with `# file: path`."
                )
            else:
                remediation = SecurityAuditLoop.build_remediation_prompt(
                    last_report,
                    root=self.root,
                    changed_paths=tracked_paths,
                )
                prompt = f"Goal: {goal}\n{spec_header}\n{remediation}"

            try:
                response_text = adapter.generate_step(
                    task_id=task_id,
                    prompt=prompt,
                    iteration=idx,
                    model_override=model_override,
                )
            except GatewayError as exc:
                reason = str(exc)
                self.store.update_loop_run(
                    loop_id=lid,
                    status="error",
                    iteration=idx,
                    last_diff_hash=last_sig[0] if last_sig else None,
                    reason=reason,
                    now_iso=utc_now_iso(),
                )
                return LoopRunResult(
                    loop_id=lid,
                    task_id=task_id,
                    status="error",
                    passed=False,
                    iterations_used=len(iterations),
                    halt_reason=reason,
                    iterations=iterations,
                    final_report=last_report,
                )

            applied = SecurityAuditLoop.apply_model_patch(self.root, response_text)
            for p in applied:
                if p not in tracked_paths:
                    tracked_paths.append(p)

            diff_lines = (
                GitWorkflow(self.config, self.audit, self.root).diff_line_count()
                if (self.root / ".git").exists()
                else 0
            )
            report = self.runner.run_all(
                changed_paths=tracked_paths or None,
                diff_lines=diff_lines,
                risk_tier=tier,
                task_id=task_id,
                run_pytest=run_pytest,
            )
            last_report = report
            failed_gates = [r.name for r in report.results if not r.passed]
            all_findings = [f for r in report.results if not r.passed for f in r.findings]
            ws_hash = self._workspace_fingerprint(tracked_paths)

            iterations.append(
                LoopIterationRecord(
                    iteration=idx,
                    applied_files=applied,
                    passed=report.passed,
                    failed_gates=failed_gates,
                    findings=all_findings,
                    workspace_hash=ws_hash,
                )
            )
            self.audit.append(
                event_type="loop_iteration",
                actor="agent:loop",
                outcome="pass" if report.passed else "fail",
                task_id=task_id,
                repository=self.config.project.name,
                risk_tier=tier.value,
                policy_version=self.config.policy.version,
                details={
                    "loop_id": lid,
                    "iteration": idx,
                    "applied_files": applied,
                    "failed_gates": failed_gates,
                    "workspace_hash": ws_hash,
                },
            )

            if report.passed:
                self.store.update_loop_run(
                    loop_id=lid,
                    status="completed",
                    iteration=idx,
                    last_diff_hash=ws_hash,
                    reason=None,
                    now_iso=utc_now_iso(),
                )
                return LoopRunResult(
                    loop_id=lid,
                    task_id=task_id,
                    status="completed",
                    passed=True,
                    iterations_used=idx,
                    iterations=iterations,
                    final_report=report,
                )

            sig = (ws_hash, tuple(all_findings))
            if sig == last_sig:
                stagnant_count += 1
            else:
                stagnant_count = 0
                last_sig = sig

            if stagnant_count >= max(1, stagnation_limit - 1) and idx >= 2 and sig == last_sig:
                reason = "Loop stagnated: identical workspace hash and findings repeated."
                self.store.update_loop_run(
                    loop_id=lid,
                    status="stagnated",
                    iteration=idx,
                    last_diff_hash=ws_hash,
                    reason=reason,
                    now_iso=utc_now_iso(),
                )
                self.audit.append(
                    event_type="loop_halted",
                    actor="agent:harness",
                    outcome="stagnated",
                    task_id=task_id,
                    repository=self.config.project.name,
                    risk_tier=tier.value,
                    policy_version=self.config.policy.version,
                    details={"loop_id": lid, "iteration": idx, "reason": reason},
                )
                return LoopRunResult(
                    loop_id=lid,
                    task_id=task_id,
                    status="stagnated",
                    passed=False,
                    iterations_used=idx,
                    halt_reason=reason,
                    iterations=iterations,
                    final_report=report,
                )

            self.store.update_loop_run(
                loop_id=lid,
                status="running",
                iteration=idx,
                last_diff_hash=ws_hash,
                reason=None,
                now_iso=utc_now_iso(),
            )

        reason = f"Reached max_iterations ({max_iterations}) without passing all gates."
        self.store.update_loop_run(
            loop_id=lid,
            status="max_iterations",
            iteration=len(iterations),
            last_diff_hash=last_sig[0] if last_sig else None,
            reason=reason,
            now_iso=utc_now_iso(),
        )
        return LoopRunResult(
            loop_id=lid,
            task_id=task_id,
            status="max_iterations",
            passed=False,
            iterations_used=len(iterations),
            halt_reason=reason,
            iterations=iterations,
            final_report=last_report,
        )
