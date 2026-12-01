"""Automated post-code security audit and coding-agent remediation loop."""

from __future__ import annotations

from pathlib import Path
from typing import Callable, List, Optional

from pydantic import BaseModel, Field

from harness.audit.chain import AuditChain
from harness.audit.store import StateStore
from harness.config.schema import HarnessConfig, RiskTier, TaskType
from harness.gateway import GatewayError, ModelGateway
from harness.gitops.gates import GateRunner, GateSuiteReport


class AuditRoundRecord(BaseModel):
    """Summary of a single security audit and optional remediation round."""

    round_number: int
    passed: bool
    failed_gates: List[str] = Field(default_factory=list)
    findings: List[str] = Field(default_factory=list)
    remediation_model: Optional[str] = None
    remediation_response: Optional[str] = None


class AuditLoopResult(BaseModel):
    """Final outcome of the security audit and agent remediation loop."""

    passed: bool
    rounds_used: int
    rounds: List[AuditRoundRecord] = Field(default_factory=list)
    final_report: GateSuiteReport


class SecurityAuditLoop:
    """Runs security gates after coding and sends findings back to the coding agent to fix."""

    def __init__(
        self,
        config: HarnessConfig,
        audit: AuditChain,
        store: StateStore,
        root: Path,
        gateway: ModelGateway,
    ) -> None:
        self.config = config
        self.audit = audit
        self.store = store
        self.root = root.resolve()
        self.gateway = gateway
        self.runner = GateRunner(config, audit, self.root)

    @staticmethod
    def build_remediation_prompt(report: GateSuiteReport) -> str:
        """Build a structured remediation prompt from failed security gate findings."""
        lines = [
            "The post-coding security audit failed. Fix every security finding below without introducing new issues:",
            "",
        ]
        for res in report.results:
            if not res.passed:
                lines.append(f"- Gate `{res.name}` ({res.scanner}): {res.summary}")
                for finding in res.findings:
                    lines.append(f"  - {finding}")
        lines.append("")
        lines.append("Provide the corrected code or patch for the affected file(s) and explain each fix.")
        return "\n".join(lines)

    def run(
        self,
        *,
        task_id: str,
        changed_paths: Optional[List[str]] = None,
        diff_lines: int = 0,
        risk_tier: Optional[RiskTier] = None,
        model_override: Optional[str] = None,
        max_rounds: int = 2,
        run_pytest: bool = False,
        apply_fix: Optional[Callable[[str, GateSuiteReport], None]] = None,
    ) -> AuditLoopResult:
        """Run security audit; if findings exist, send back to coding agent and re-audit."""
        tier = risk_tier or self.config.policy.default_risk_tier
        rounds: List[AuditRoundRecord] = []
        last_report: Optional[GateSuiteReport] = None

        for round_idx in range(1, max(1, max_rounds) + 1):
            report = self.runner.run_all(
                changed_paths=changed_paths,
                diff_lines=diff_lines,
                risk_tier=tier,
                task_id=task_id,
                run_pytest=run_pytest,
            )
            last_report = report
            failed_gates = [r.name for r in report.results if not r.passed]
            all_findings = [f for r in report.results if not r.passed for f in r.findings]

            self.audit.append(
                event_type="security_audit_round",
                actor="agent:harness",
                outcome="pass" if report.passed else "fail",
                task_id=task_id,
                repository=self.config.project.name,
                risk_tier=tier.value,
                policy_version=self.config.policy.version,
                data_classification=self.config.project.data_classification.value,
                details={
                    "round": round_idx,
                    "failed_gates": failed_gates,
                    "findings_count": len(all_findings),
                },
            )

            if report.passed:
                rounds.append(AuditRoundRecord(round_number=round_idx, passed=True))
                return AuditLoopResult(
                    passed=True,
                    rounds_used=round_idx,
                    rounds=rounds,
                    final_report=report,
                )

            if round_idx >= max_rounds:
                rounds.append(
                    AuditRoundRecord(
                        round_number=round_idx,
                        passed=False,
                        failed_gates=failed_gates,
                        findings=all_findings,
                    )
                )
                break

            prompt = self.build_remediation_prompt(report)
            try:
                gw_res = self.gateway.complete(
                    prompt=prompt,
                    task_type=TaskType.REFACTOR,
                    task_id=task_id,
                    actor="agent:remediator",
                    model_override=model_override,
                )
            except GatewayError as exc:
                rounds.append(
                    AuditRoundRecord(
                        round_number=round_idx,
                        passed=False,
                        failed_gates=failed_gates,
                        findings=[*all_findings, str(exc)],
                    )
                )
                break

            self.audit.append(
                event_type="agent_remediation_requested",
                actor="agent:harness",
                outcome="sent",
                task_id=task_id,
                repository=self.config.project.name,
                model=gw_res.record.model,
                risk_tier=tier.value,
                policy_version=self.config.policy.version,
                data_classification=self.config.project.data_classification.value,
                details={"round": round_idx, "failed_gates": failed_gates},
            )

            if apply_fix is not None:
                apply_fix(gw_res.response.content, report)

            rounds.append(
                AuditRoundRecord(
                    round_number=round_idx,
                    passed=False,
                    failed_gates=failed_gates,
                    findings=all_findings,
                    remediation_model=gw_res.record.model,
                    remediation_response=gw_res.response.content,
                )
            )

        assert last_report is not None
        return AuditLoopResult(
            passed=last_report.passed,
            rounds_used=len(rounds),
            rounds=rounds,
            final_report=last_report,
        )
