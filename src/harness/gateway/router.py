"""Model Gateway router with allow-list enforcement, redaction, fallback, and cost capture."""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from pathlib import Path
from typing import Dict, List, Optional

import httpx
from cryptography.fernet import Fernet
from pydantic import BaseModel, Field

from harness.audit.chain import AuditChain, utc_now_iso
from harness.audit.store import StateStore
from harness.config.schema import DataClassification, HarnessConfig, ProviderConfig, RoutingRule, TaskType
from harness.gateway.adapters import ModelAdapter, ModelRequest, ModelResponse, ProviderError, build_adapter
from harness.gateway.pricing import estimate_cost_usd
from harness.gateway.redactor import redact_prompt

CLASSIFICATION_ORDER = {
    DataClassification.PUBLIC: 0,
    DataClassification.INTERNAL: 1,
    DataClassification.CONFIDENTIAL: 2,
    DataClassification.RESTRICTED: 3,
}


class GatewayError(RuntimeError):
    """Raised when the Model Gateway denies a request or all fallbacks fail."""


class GatewayCallRecord(BaseModel):
    """Governance metadata captured for every Model Gateway call."""

    call_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    model: str
    provider: str
    version: str
    prompt_hash: str
    input_tokens: int
    output_tokens: int
    total_tokens: int
    latency_ms: int
    cost_usd: float
    policy_decision: str
    redacted_categories: List[str] = Field(default_factory=list)
    fallback_used: bool = False
    encrypted_body_path: Optional[str] = None


class GatewayResult(BaseModel):
    """Combined model response and governance call record."""

    response: ModelResponse
    record: GatewayCallRecord


class ModelGateway:
    """Routes prompts to approved providers with redaction, cost ceilings, and audit logging."""

    def __init__(
        self,
        config: HarnessConfig,
        audit: AuditChain,
        *,
        store: Optional[StateStore] = None,
        workspace_root: Optional[Path] = None,
        http_client: Optional[httpx.Client] = None,
        aegis_http_client: Optional[httpx.Client] = None,
        adapters: Optional[Dict[str, ModelAdapter]] = None,
    ) -> None:
        self.config = config
        self.audit = audit
        self.store = store
        self.workspace_root = (workspace_root or Path.cwd()).resolve()
        self._http_client = http_client
        self._aegis_http_client = aegis_http_client
        self._adapters = adapters or {}
        self._task_spend_usd: Dict[str, float] = {}

    def _find_provider_for_model(self, model: str) -> ProviderConfig:
        for provider in self.config.gateway.providers:
            if model in provider.models:
                return provider
        raise GatewayError(f"No configured provider serves model '{model}'.")

    def _get_adapter(self, provider: ProviderConfig) -> ModelAdapter:
        if provider.name in self._adapters:
            return self._adapters[provider.name]
        adapter = build_adapter(provider, client=self._http_client)
        self._adapters[provider.name] = adapter
        return adapter

    def _is_model_allowed(self, model: str, provider: ProviderConfig) -> tuple[bool, str]:
        classification = self.config.project.data_classification
        if classification == DataClassification.RESTRICTED:
            if model not in self.config.gateway.restricted_allowed_models and not provider.is_local:
                return (
                    False,
                    f"Model '{model}' is not permitted for 'restricted' repositories "
                    f"(must be local or in restricted_allowed_models).",
                )
        elif model not in self.config.gateway.allowed_models:
            return False, f"Model '{model}' is not in gateway.allowed_models."
        return True, "Model permitted by project allow-list."

    def _matching_rule(self, task_type: TaskType) -> Optional[RoutingRule]:
        repo_rank = CLASSIFICATION_ORDER[self.config.project.data_classification]
        for rule in self.config.gateway.routing_rules:
            if rule.task_type == task_type and repo_rank >= CLASSIFICATION_ORDER[rule.min_classification]:
                return rule
        return None

    def resolve_candidates(
        self,
        task_type: TaskType,
        model_override: Optional[str] = None,
    ) -> List[str]:
        """Determine ordered candidate models from explicit override or YAML routing rules."""
        if model_override:
            return [model_override]

        rule = self._matching_rule(task_type)
        if rule:
            return [rule.primary_model, *rule.fallback_models]

        return [self.config.gateway.default_model]

    def _should_fail_closed(self, task_id: str) -> bool:
        mode = self.config.aegis.gate_fail_mode
        if mode == "closed":
            return True
        if mode == "open":
            return False
        if self.config.project.data_classification == DataClassification.RESTRICTED:
            return True
        task = self.store.get_task(task_id) if self.store else None
        tier = task["risk_tier"] if task else self.config.policy.default_risk_tier.value
        return tier == "high"

    def _check_remote_gate(self, task_id: str, session_id: str, actor: str) -> None:
        if not self.config.aegis.poll_gate_before_call:
            return
        token = os.environ.get(self.config.aegis.token_env_var, "").strip()
        if not token and self._aegis_http_client is None:
            return
        client = self._aegis_http_client or httpx.Client(timeout=min(self.config.aegis.timeout_seconds, 3.0))
        url = f"{self.config.aegis.endpoint.rstrip('/')}/api/assets/{self.config.project.asset_code}/gate"
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        fail_closed = self._should_fail_closed(task_id)
        try:
            resp = client.get(url, headers=headers)
        except httpx.HTTPError as exc:
            if fail_closed:
                self.audit.append(
                    event_type="model_call_denied",
                    actor=actor,
                    outcome="deny",
                    session_id=session_id,
                    task_id=task_id,
                    repository=self.config.project.name,
                    policy_version=self.config.policy.version,
                    data_classification=self.config.project.data_classification.value,
                    details={"reason": f"Aegis gate poll network error (fail-closed): {exc}"},
                )
                raise GatewayError(f"Aegis runtime gate unreachable (fail-closed): {exc}") from exc
            return

        if resp.status_code != 200:
            if fail_closed:
                self.audit.append(
                    event_type="model_call_denied",
                    actor=actor,
                    outcome="deny",
                    session_id=session_id,
                    task_id=task_id,
                    repository=self.config.project.name,
                    policy_version=self.config.policy.version,
                    data_classification=self.config.project.data_classification.value,
                    details={"reason": f"Aegis gate poll returned HTTP {resp.status_code} (fail-closed)"},
                )
                raise GatewayError(f"Aegis runtime gate returned HTTP {resp.status_code} (fail-closed).")
            return

        gate_status = str(resp.json().get("gateStatus", "ALLOW")).upper()
        if gate_status == "SUSPENDED":
            self.audit.append(
                event_type="model_call_denied",
                actor=actor,
                outcome="deny",
                session_id=session_id,
                task_id=task_id,
                repository=self.config.project.name,
                policy_version=self.config.policy.version,
                data_classification=self.config.project.data_classification.value,
                details={"reason": "Aegis runtime gate is SUSPENDED"},
            )
            raise GatewayError(f"Aegis runtime gate for '{self.config.project.asset_code}' is SUSPENDED.")

    def _encrypt_body(self, call_id: str, prompt: str, response_text: str) -> str:
        key_env = os.environ.get("HARNESS_BODY_ENCRYPTION_KEY")
        if key_env:
            fernet_key = key_env.encode("utf-8")
        else:
            key_path = self.workspace_root / ".harness" / "keys" / "body.key"
            if key_path.exists():
                fernet_key = key_path.read_bytes().strip()
            else:
                key_path.parent.mkdir(parents=True, exist_ok=True)
                fernet_key = Fernet.generate_key()
                key_path.write_bytes(fernet_key)
                os.chmod(key_path, 0o600)

        fernet = Fernet(fernet_key)
        payload = json.dumps({"prompt": prompt, "response": response_text}).encode("utf-8")
        token = fernet.encrypt(payload)
        out_path = self.workspace_root / ".harness" / "bodies" / f"{call_id}.enc"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(token)
        return str(out_path)

    def complete(
        self,
        *,
        prompt: str,
        task_type: TaskType = TaskType.GENERATE,
        task_id: str = "no-task",
        session_id: str = "no-session",
        actor: str = "agent:harness",
        model_override: Optional[str] = None,
        system_prompt: Optional[str] = None,
        max_tokens: int = 1024,
    ) -> GatewayResult:
        """Route, redact, invoke, cost-track, and audit a coding model call."""
        if self.store and self.store.is_halted(task_id):
            self.audit.append(
                event_type="model_call_denied",
                actor=actor,
                outcome="deny",
                session_id=session_id,
                task_id=task_id,
                repository=self.config.project.name,
                policy_version=self.config.policy.version,
                data_classification=self.config.project.data_classification.value,
                details={"reason": "Kill switch is active or task is halted"},
            )
            raise GatewayError("Kill switch is active or task is halted.")

        self._check_remote_gate(task_id, session_id, actor)

        spent = self.store.get_task_spend(task_id) if self.store else self._task_spend_usd.get(task_id, 0.0)
        if spent >= self.config.gateway.cost_ceiling_usd_per_task:
            self.audit.append(
                event_type="model_call_denied",
                actor=actor,
                outcome="deny",
                session_id=session_id,
                task_id=task_id,
                repository=self.config.project.name,
                policy_version=self.config.policy.version,
                data_classification=self.config.project.data_classification.value,
                details={"reason": "Task cost ceiling reached", "spent_usd": spent},
            )
            raise GatewayError(
                f"Task '{task_id}' has reached its USD cost ceiling "
                f"({spent:.4f} >= {self.config.gateway.cost_ceiling_usd_per_task:.4f})."
            )

        rule = self._matching_rule(task_type)

        redaction = redact_prompt(
            prompt,
            redact_secrets=self.config.gateway.redact_secrets,
            redact_pii=self.config.gateway.redact_pii,
        )
        prompt_hash = hashlib.sha256(redaction.redacted_text.encode("utf-8")).hexdigest()

        candidates = self.resolve_candidates(task_type, model_override=model_override)
        last_error: Optional[str] = None

        for idx, candidate in enumerate(candidates):
            provider = self._find_provider_for_model(candidate)
            allowed, reason = self._is_model_allowed(candidate, provider)
            if not allowed:
                last_error = reason
                self.audit.append(
                    event_type="model_call_denied",
                    actor=actor,
                    outcome="deny",
                    session_id=session_id,
                    task_id=task_id,
                    repository=self.config.project.name,
                    model=candidate,
                    policy_version=self.config.policy.version,
                    data_classification=self.config.project.data_classification.value,
                    details={"reason": reason, "provider": provider.name},
                )
                continue

            adapter = self._get_adapter(provider)
            try:
                response = adapter.generate(
                    ModelRequest(
                        model=candidate,
                        prompt=redaction.redacted_text,
                        system_prompt=system_prompt,
                        max_tokens=max_tokens,
                    )
                )
            except ProviderError as exc:
                last_error = str(exc)
                continue

            cost_usd = estimate_cost_usd(
                response.model,
                response.input_tokens,
                response.output_tokens,
                is_local=provider.is_local,
            )
            if rule and rule.max_cost_usd is not None and cost_usd > rule.max_cost_usd:
                last_error = f"Call cost ${cost_usd:.4f} exceeded rule ceiling ${rule.max_cost_usd:.4f}."
                self.audit.append(
                    event_type="model_call_denied",
                    actor=actor,
                    outcome="deny",
                    session_id=session_id,
                    task_id=task_id,
                    repository=self.config.project.name,
                    model=response.model,
                    policy_version=self.config.policy.version,
                    data_classification=self.config.project.data_classification.value,
                    details={"reason": last_error, "cost_usd": cost_usd, "rule_max_cost_usd": rule.max_cost_usd},
                )
                continue

            if self.store:
                self.store.add_task_spend(task_id, cost_usd, utc_now_iso())
            self._task_spend_usd[task_id] = spent + cost_usd

            call_id = str(uuid.uuid4())
            encrypted_path = (
                self._encrypt_body(call_id, redaction.redacted_text, response.content)
                if self.config.gateway.store_prompt_bodies
                else None
            )

            record = GatewayCallRecord(
                call_id=call_id,
                model=response.model,
                provider=response.provider,
                version=response.version,
                prompt_hash=prompt_hash,
                input_tokens=response.input_tokens,
                output_tokens=response.output_tokens,
                total_tokens=response.input_tokens + response.output_tokens,
                latency_ms=response.latency_ms,
                cost_usd=cost_usd,
                policy_decision="allow",
                redacted_categories=redaction.categories,
                fallback_used=idx > 0,
                encrypted_body_path=encrypted_path,
            )
            self.audit.append(
                event_type="model_call",
                actor=actor,
                outcome="allow",
                session_id=session_id,
                task_id=task_id,
                repository=self.config.project.name,
                model=record.model,
                policy_version=self.config.policy.version,
                data_classification=self.config.project.data_classification.value,
                details={
                    "provider": record.provider,
                    "version": record.version,
                    "prompt_hash": record.prompt_hash,
                    "input_tokens": record.input_tokens,
                    "output_tokens": record.output_tokens,
                    "latency_ms": record.latency_ms,
                    "cost_usd": record.cost_usd,
                    "redacted_categories": record.redacted_categories,
                    "fallback_used": record.fallback_used,
                },
            )
            return GatewayResult(response=response, record=record)

        raise GatewayError(f"All candidate models failed or were denied. Last error: {last_error}")
