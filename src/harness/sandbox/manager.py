"""Isolated agent sandbox (Git worktree or Docker) and rapid kill switch."""

from __future__ import annotations

import os
import re
import signal
import subprocess
import time
from pathlib import Path
from typing import Dict, List, Optional

from pydantic import BaseModel

from harness.audit.chain import AuditChain, utc_now_iso
from harness.audit.store import StateStore
from harness.config.schema import HarnessConfig, RiskTier
from harness.policy.engine import PolicyEngine, PolicyOutcome
from harness.sandbox.tokens import TaskTokenManager


class SandboxRunResult(BaseModel):
    """Result of executing an allow-listed command inside the sandbox."""

    exit_code: int
    stdout: str
    stderr: str
    halted: bool = False


class SandboxError(RuntimeError):
    """Raised when sandbox isolation or command policy fails."""


class SandboxManager:
    """Manages isolated task workspaces, command execution, and the kill switch."""

    def __init__(
        self,
        config: HarnessConfig,
        audit: AuditChain,
        store: StateStore,
        root: Path,
        token_manager: Optional[TaskTokenManager] = None,
    ) -> None:
        self.config = config
        self.audit = audit
        self.store = store
        self.root = root.resolve()
        self.policy = PolicyEngine(config, audit, store)
        self.tokens = token_manager or TaskTokenManager(store=store)
        self._active_procs: Dict[str, subprocess.Popen[str]] = {}
        self._active_containers: List[str] = []

    @staticmethod
    def _scrubbed_env() -> Dict[str, str]:
        """Return a copy of os.environ with host secrets stripped for sandboxed subprocesses."""
        blocked_prefixes = ("AEGIS_", "HARNESS_", "AWS_", "OPENAI_", "ANTHROPIC_", "GEMINI_")
        blocked_exact = {"GITHUB_TOKEN", "GH_TOKEN"}
        cleaned: Dict[str, str] = {}
        for key, value in os.environ.items():
            upper = key.upper()
            if upper.endswith("_API_KEY") or upper.startswith(blocked_prefixes) or upper in blocked_exact:
                continue
            cleaned[key] = value
        return cleaned

    def prepare_worktree(self, task_id: str) -> Path:
        """Create or reuse an isolated Git worktree for `agent/<task-id>`."""
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", task_id):
            raise SandboxError(f"Invalid task_id '{task_id}': must match [A-Za-z0-9_-]{{1,64}}.")
        branch = f"{self.config.git.branch_prefix}{task_id}"
        wt_path = self.root / ".harness" / "worktrees" / task_id
        if wt_path.exists():
            return wt_path
        wt_path.parent.mkdir(parents=True, exist_ok=True)
        existing_branch = subprocess.run(
            ["git", "branch", "--list", branch],
            cwd=self.root,
            capture_output=True,
            text=True,
        ).stdout.strip()
        cmd = (
            ["git", "worktree", "add", str(wt_path), branch]
            if existing_branch
            else ["git", "worktree", "add", "-b", branch, str(wt_path)]
        )
        subprocess.run(cmd, cwd=self.root, check=True, capture_output=True, text=True)
        return wt_path

    def start_background_command(
        self,
        *,
        session_id: str,
        task_id: str,
        command: List[str],
        cwd: Optional[Path] = None,
        risk_tier: Optional[RiskTier] = None,
    ) -> subprocess.Popen[str]:
        """Launch an allow-listed command in an isolated process group."""
        cmd_str = " ".join(command)
        decision = self.policy.evaluate_command(
            cmd_str,
            risk_tier=risk_tier or self.config.policy.default_risk_tier,
            task_id=task_id,
            session_id=session_id,
        )
        if decision.outcome != PolicyOutcome.ALLOW:
            raise SandboxError(decision.reason)

        work_dir = cwd or self.root
        container_name: Optional[str] = None
        if self.config.sandbox.mode == "docker":
            container_name = f"harness-{task_id}-{session_id}"[:48]
            docker_cmd = [
                "docker",
                "run",
                "--rm",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true",
                "--pids-limit=64",
                "--user",
                "65534:65534",
                "--name",
                container_name,
                "--cpus",
                str(self.config.sandbox.cpu_limit),
                "--memory",
                f"{self.config.sandbox.memory_limit_mb}m",
                *([] if self.config.sandbox.network_enabled else ["--network", "none"]),
                "-v",
                f"{work_dir}:/workspace",
                "-w",
                "/workspace",
                "python:3.12-slim",
                *command,
            ]
            self._active_containers.append(container_name)
            proc = subprocess.Popen(
                docker_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
        else:
            proc = subprocess.Popen(
                command,
                cwd=work_dir,
                env=self._scrubbed_env(),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )

        self._active_procs[session_id] = proc
        self.store.register_process(
            session_id=session_id,
            task_id=task_id,
            pid=proc.pid,
            container_name=container_name,
            started_at=utc_now_iso(),
        )
        return proc

    def run_command(
        self,
        *,
        session_id: str,
        task_id: str,
        command: List[str],
        cwd: Optional[Path] = None,
        timeout_seconds: Optional[int] = None,
    ) -> SandboxRunResult:
        """Run an allow-listed command inside the sandbox and wait for completion."""
        proc = self.start_background_command(
            session_id=session_id,
            task_id=task_id,
            command=command,
            cwd=cwd,
        )
        timeout = timeout_seconds or self.config.sandbox.timeout_seconds
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
            return SandboxRunResult(
                exit_code=proc.returncode or 0,
                stdout=stdout,
                stderr=stderr,
                halted=False,
            )
        except subprocess.TimeoutExpired:
            self._terminate_proc(proc)
            stdout, stderr = proc.communicate()
            return SandboxRunResult(exit_code=124, stdout=stdout, stderr=stderr, halted=True)
        finally:
            self._active_procs.pop(session_id, None)
            self.store.unregister_process(session_id)

    @staticmethod
    def _terminate_proc(proc: subprocess.Popen[str]) -> None:
        if proc.poll() is not None:
            return
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except OSError:
            proc.terminate()
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                return
            time.sleep(0.05)
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            proc.kill()
        proc.wait(timeout=1.0)

    @staticmethod
    def _terminate_pid(pid: int) -> bool:
        """Terminate a process group or PID persisted across processes; return True if signalled."""
        try:
            os.kill(pid, 0)
        except OSError:
            return False
        try:
            os.killpg(os.getpgid(pid), signal.SIGTERM)
        except OSError:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                return False
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except OSError:
                return True
            time.sleep(0.05)
        try:
            os.killpg(os.getpgid(pid), signal.SIGKILL)
        except OSError:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        return True

    def activate_killswitch(self, reason: str = "Operator kill switch") -> Dict[str, int]:
        """Halt all active sandbox processes/containers, revoke tokens, and log to audit."""
        terminated_procs = 0
        seen_pids: set[int] = set()
        for proc in list(self._active_procs.values()):
            seen_pids.add(proc.pid)
            if proc.poll() is None:
                self._terminate_proc(proc)
                terminated_procs += 1
        self._active_procs.clear()

        seen_containers = set(self._active_containers)
        for cname in list(self._active_containers):
            subprocess.run(["docker", "rm", "-f", cname], capture_output=True, text=True, check=False)
        self._active_containers.clear()

        for entry in self.store.list_active_processes():
            pid = entry.get("pid")
            if pid and pid not in seen_pids:
                if self._terminate_pid(int(pid)):
                    terminated_procs += 1
            cname = entry.get("container_name")
            if cname and cname not in seen_containers:
                subprocess.run(["docker", "rm", "-f", str(cname)], capture_output=True, text=True, check=False)
            self.store.unregister_process(str(entry["session_id"]))

        revoked_tokens = self.tokens.revoke_all()
        halted_sessions = self.store.halt_all_sessions(utc_now_iso())

        self.audit.append(
            event_type="kill_switch",
            actor="human:operator",
            outcome="halted",
            repository=self.config.project.name,
            policy_version=self.config.policy.version,
            data_classification=self.config.project.data_classification.value,
            details={
                "reason": reason,
                "terminated_processes": terminated_procs,
                "revoked_tokens": revoked_tokens,
                "halted_sessions": halted_sessions,
            },
        )
        return {
            "terminated_processes": terminated_procs,
            "revoked_tokens": revoked_tokens,
            "halted_sessions": halted_sessions,
        }
