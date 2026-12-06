"""Automated post-code security audit and coding-agent remediation loop."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Callable, List, Optional

from pydantic import BaseModel, Field

from harness.audit.chain import AuditChain
from harness.audit.store import StateStore
from harness.config.schema import HarnessConfig, RiskTier, TaskType
from harness.gateway import GatewayError, ModelGateway
from harness.gateway.redactor import redact_prompt
from harness.gitops.gates import GateRunner, GateSuiteReport


class AuditRoundRecord(BaseModel):
    """Summary of a single security audit and optional remediation round."""

    round_number: int
    passed: bool
    failed_gates: List[str] = Field(default_factory=list)
    findings: List[str] = Field(default_factory=list)
    remediation_model: Optional[str] = None
    remediation_response: Optional[str] = None
    applied_files: List[str] = Field(default_factory=list)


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
    def build_remediation_prompt(
        report: GateSuiteReport,
        *,
        root: Optional[Path] = None,
        changed_paths: Optional[List[str]] = None,
        diff_text: Optional[str] = None,
    ) -> str:
        """Build a structured remediation prompt from failed gate findings and redacted code context."""
        lines = [
            "The post-coding security audit failed. Fix every security finding below without introducing new issues:",
            "",
        ]
        candidate_files: List[str] = list(changed_paths or [])
        for res in report.results:
            if not res.passed:
                lines.append(f"- Gate `{res.name}` ({res.scanner}): {res.summary}")
                for finding in res.findings:
                    lines.append(f"  - {finding}")
                    path_match = re.match(r"^([A-Za-z0-9_./-]+?)(?::\d+|:|\s)", finding)
                    if path_match:
                        cand = path_match.group(1)
                        if cand not in candidate_files:
                            candidate_files.append(cand)

        if root is not None and candidate_files:
            resolved_root = root.resolve()
            lines.extend(["", "Affected file excerpts (redacted):"])
            for rel in candidate_files[:5]:
                fp = (resolved_root / rel).resolve()
                if not fp.is_relative_to(resolved_root) or not fp.is_file():
                    continue
                try:
                    raw = fp.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                excerpt = "\n".join(raw.splitlines()[:80])
                redacted = redact_prompt(excerpt, redact_secrets=True, redact_pii=False).redacted_text
                lines.extend([f"--- {rel} ---", redacted, ""])

        if diff_text:
            redacted_diff = redact_prompt(
                "\n".join(diff_text.splitlines()[:120]),
                redact_secrets=True,
                redact_pii=False,
            ).redacted_text
            lines.extend(["Working tree diff (redacted):", redacted_diff, ""])

        lines.append("")
        lines.append(
            "Respond with a unified diff (`--- a/path` / `+++ b/path`) or fenced code blocks annotated with `# file: path`."
        )
        return "\n".join(lines)

    @staticmethod
    def apply_model_patch(root: Path, response_text: str) -> List[str]:
        """Safely apply unified diffs or `# file: <path>` fenced blocks within `root`."""
        resolved_root = root.resolve()
        applied: List[str] = []

        def _safe_target(rel_path: str) -> Optional[Path]:
            cleaned = rel_path.strip()
            if cleaned.startswith("./"):
                cleaned = cleaned[2:]
            if cleaned.startswith("a/") or cleaned.startswith("b/"):
                cleaned = cleaned[2:]
            if not cleaned or cleaned.startswith("/") or ".." in Path(cleaned).parts:
                return None
            if any(part in {".git", ".harness"} for part in Path(cleaned).parts):
                return None
            target = (resolved_root / cleaned).resolve()
            if not target.is_relative_to(resolved_root):
                return None
            return target

        # 1. Try unified diff extraction
        diff_match = re.search(r"(^---\s+\S+.*?\n\+\+\+\s+\S+.*)", response_text, re.MULTILINE | re.DOTALL)
        if diff_match and (resolved_root / ".git").exists():
            patch_body = diff_match.group(1).strip() + "\n"
            # Validate all target paths before invoking git apply
            targets = re.findall(r"^\+\+\+\s+(\S+)", patch_body, re.MULTILINE)
            if targets and all(_safe_target(t) is not None for t in targets):
                proc = subprocess.run(
                    ["git", "apply", "--whitespace=nowarn", "-"],
                    input=patch_body,
                    cwd=resolved_root,
                    capture_output=True,
                    text=True,
                )
                if proc.returncode == 0:
                    for t in targets:
                        st = _safe_target(t)
                        if st is not None:
                            applied.append(str(st.relative_to(resolved_root)))
                    return applied

        # 2. Fallback: fenced code blocks with `# file: <path>` or `// file: <path>` on line 1
        block_re = re.compile(r"```[A-Za-z0-9_-]*\n(.*?)```", re.DOTALL)
        for block in block_re.findall(response_text):
            block_lines = block.splitlines()
            if not block_lines:
                continue
            header_match = re.match(r"^(?:#|//)\s*file:\s*(\S+)\s*$", block_lines[0].strip())
            if not header_match:
                continue
            target = _safe_target(header_match.group(1))
            if target is None:
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            body = "\n".join(block_lines[1:])
            if body and not body.endswith("\n"):
                body += "\n"
            target.write_text(body, encoding="utf-8")
            applied.append(str(target.relative_to(resolved_root)))
        return applied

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
        auto_apply: bool = False,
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
            relevant_results = [
                r
                for r in report.results
                if run_pytest or not (r.name == "tests" and r.status == "skipped")
            ]
            audit_passed = all(r.status == "pass" for r in relevant_results)
            if audit_passed and not report.passed:
                report = GateSuiteReport(passed=True, results=report.results)
                last_report = report
            failed_gates = [r.name for r in relevant_results if not r.passed]
            all_findings = [f for r in relevant_results if not r.passed for f in r.findings]

            self.audit.append(
                event_type="security_audit_round",
                actor="agent:harness",
                outcome="pass" if audit_passed else "fail",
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

            diff_text: Optional[str] = None
            if (self.root / ".git").exists():
                diff_proc = subprocess.run(
                    ["git", "diff", "HEAD"],
                    cwd=self.root,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if diff_proc.returncode == 0 and diff_proc.stdout.strip():
                    diff_text = diff_proc.stdout
            prompt = self.build_remediation_prompt(
                report,
                root=self.root,
                changed_paths=changed_paths,
                diff_text=diff_text,
            )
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

            applied_files: List[str] = []
            if apply_fix is not None:
                apply_fix(gw_res.response.content, report)
            elif auto_apply:
                applied_files = self.apply_model_patch(self.root, gw_res.response.content)

            rounds.append(
                AuditRoundRecord(
                    round_number=round_idx,
                    passed=False,
                    failed_gates=failed_gates,
                    findings=all_findings,
                    remediation_model=gw_res.record.model,
                    remediation_response=gw_res.response.content,
                    applied_files=applied_files,
                )
            )

        assert last_report is not None
        return AuditLoopResult(
            passed=last_report.passed,
            rounds_used=len(rounds),
            rounds=rounds,
            final_report=last_report,
        )
