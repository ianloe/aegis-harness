"""Governed Spec-Driven Development (SDD) stage runner."""

from __future__ import annotations

from pathlib import Path
from typing import List, Literal, Optional

from pydantic import BaseModel, Field

from harness.audit.chain import AuditChain
from harness.audit.store import StateStore
from harness.config.schema import HarnessConfig, RiskTier, TaskType
from harness.gateway import GatewayError, ModelGateway
from harness.gitops.audit_loop import SecurityAuditLoop
from harness.sdd.workspace import SpecKitWorkspace

SDDStage = Literal["specify", "plan", "tasks", "implement"]


class SpecStageResult(BaseModel):
    """Outcome of executing a single Spec Kit SDD stage."""

    feature: str
    stage: SDDStage
    model: str
    output: str
    updated_files: List[str] = Field(default_factory=list)


class SpecKitRunner:
    """Executes governed Spec Kit SDD stages through ModelGateway and AuditChain."""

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
        self.workspace = SpecKitWorkspace(self.root)

    def run_stage(
        self,
        *,
        feature: str,
        stage: SDDStage,
        task_id: str,
        instructions: Optional[str] = None,
        model_override: Optional[str] = None,
        risk_tier: Optional[RiskTier] = None,
        extra_features: Optional[List[str]] = None,
    ) -> SpecStageResult:
        """Execute a Spec Kit SDD stage under gateway, budget, and kill-switch governance."""
        if self.store.is_halted(task_id):
            raise GatewayError("Kill switch is active or task is halted.")

        ctx = self.workspace.load_feature_context(feature)
        tier = risk_tier or self.config.policy.default_risk_tier
        prompt_parts = [
            f"You are executing Spec Kit SDD stage `{stage}` for feature `{feature}`.",
        ]
        if ctx.constitution:
            prompt_parts.extend(["", "Project Constitution:", ctx.constitution[:2500]])
        if ctx.spec_md and stage in ("plan", "tasks", "implement"):
            prompt_parts.extend(["", "Feature Spec (`spec.md`):", ctx.spec_md[:3000]])
        if ctx.plan_md and stage in ("tasks", "implement"):
            prompt_parts.extend(["", "Implementation Plan (`plan.md`):", ctx.plan_md[:3000]])
        if ctx.tasks_md and stage == "implement":
            prompt_parts.extend(["", "Tasks (`tasks.md`):", ctx.tasks_md[:2500]])

        attached = extra_features if extra_features is not None else self.store.list_task_specs(task_id)
        for other in attached:
            if other == feature:
                continue
            try:
                octx = self.workspace.load_feature_context(other)
            except (FileNotFoundError, ValueError):
                continue
            if octx.spec_md:
                prompt_parts.extend(["", f"Additional Attached Spec (`{other}/spec.md`):", octx.spec_md[:2000]])
            if octx.plan_md and stage in ("tasks", "implement"):
                prompt_parts.extend(["", f"Additional Attached Plan (`{other}/plan.md`):", octx.plan_md[:1500]])
        if instructions:
            prompt_parts.extend(["", f"Additional Instructions: {instructions}"])

        if stage == "implement":
            prompt_parts.append(
                "\nRespond with a unified diff (`--- a/path` / `+++ b/path`) or fenced code blocks annotated with `# file: path`."
            )
            task_type = TaskType.GENERATE
        else:
            prompt_parts.append(f"\nProduce clean Markdown content for `{stage}.md` (or `spec.md` for specify).")
            task_type = TaskType.PLAN

        gw_res = self.gateway.complete(
            prompt="\n".join(prompt_parts),
            task_type=task_type,
            task_id=task_id,
            actor="agent:sdd",
            model_override=model_override,
        )

        updated_files: List[str] = []
        if stage in ("specify", "plan", "tasks"):
            filename = "spec.md" if stage == "specify" else f"{stage}.md"
            target = ctx.feature_dir / filename
            target.write_text(gw_res.response.content.strip() + "\n", encoding="utf-8")
            updated_files.append(str(target.relative_to(self.root)))
        else:
            updated_files = SecurityAuditLoop.apply_model_patch(self.root, gw_res.response.content)

        self.audit.append(
            event_type="sdd_stage_executed",
            actor="agent:sdd",
            outcome="success",
            task_id=task_id,
            repository=self.config.project.name,
            model=gw_res.record.model,
            risk_tier=tier.value,
            policy_version=self.config.policy.version,
            data_classification=self.config.project.data_classification.value,
            details={
                "feature": feature,
                "stage": stage,
                "updated_files": updated_files,
            },
        )
        return SpecStageResult(
            feature=feature,
            stage=stage,
            model=gw_res.record.model,
            output=gw_res.response.content,
            updated_files=updated_files,
        )
