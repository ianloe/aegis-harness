"""Security, quality, and compliance check-in gates.

Uses external scanners (gitleaks, semgrep, osv-scanner/trivy) when installed
and falls back to built-in Python scanners so gates remain deterministic both
locally and in CI.
"""

from __future__ import annotations

import ast
import importlib.metadata
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, Field, model_validator

from harness.audit.chain import AuditChain
from harness.config.schema import HarnessConfig, RiskTier
from harness.gateway.redactor import redact_prompt
from harness.policy.engine import PolicyEngine, PolicyOutcome
from harness.sandbox.injection import scan_for_prompt_injection


GateStatus = Literal["pass", "fail", "error", "skipped"]


class GateCheckResult(BaseModel):
    """Outcome of a single security or quality gate check."""

    name: str
    status: GateStatus = "pass"
    passed: bool = True
    scanner: str
    summary: str
    findings: List[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _sync_status_and_passed(self) -> "GateCheckResult":
        fields_set = self.model_fields_set
        if "status" in fields_set:
            self.passed = self.status == "pass"
        elif "passed" in fields_set:
            self.status = "pass" if self.passed else "fail"
        else:
            self.status = "pass"
            self.passed = True
        return self


class GateSuiteReport(BaseModel):
    """Aggregated report across all check-in gates."""

    passed: bool
    results: List[GateCheckResult] = Field(default_factory=list)

    @property
    def passed_names(self) -> List[str]:
        return [r.name for r in self.results if r.passed]


class GateRunner:
    """Executes pre-commit, pre-push, and CI security gates."""

    def __init__(self, config: HarnessConfig, audit: AuditChain, root: Path) -> None:
        self.config = config
        self.audit = audit
        self.root = root.resolve()
        self.policy = PolicyEngine(config, audit)

    def _iter_source_files(self, paths: Optional[List[str]] = None) -> List[Path]:
        if paths is not None and len(paths) > 0:
            safe_paths: List[Path] = []
            for p in paths:
                resolved = (self.root / p).resolve()
                if resolved.is_relative_to(self.root) and resolved.is_file():
                    safe_paths.append(resolved)
                elif resolved.is_relative_to(self.root) and resolved.is_dir():
                    for item in resolved.rglob("*"):
                        if item.is_file():
                            safe_paths.append(item)
            return safe_paths
        ignored = {".git", ".venv", "__pycache__", ".pytest_cache", ".harness", "node_modules"}
        out: List[Path] = []
        for item in self.root.rglob("*"):
            if item.is_file() and not any(part in ignored for part in item.parts):
                out.append(item)
        return out

    def check_secrets(self, paths: Optional[List[str]] = None) -> GateCheckResult:
        """Scan files for leaked secrets using gitleaks if available, else built-in scanner."""
        if shutil.which("gitleaks"):
            targets = (
                [str((self.root / p).resolve()) for p in paths if (self.root / p).resolve().is_relative_to(self.root) and (self.root / p).exists()]
                if paths
                else [str(self.root)]
            )
            if paths and not targets:
                return GateCheckResult(
                    name="secrets",
                    status="pass",
                    scanner="gitleaks",
                    summary="No existing target paths to scan.",
                )
            gitleaks_findings: List[str] = []
            for target in targets:
                try:
                    proc = subprocess.run(
                        ["gitleaks", "detect", "--no-git", "--source", target, "--redact"],
                        capture_output=True,
                        text=True,
                    )
                except OSError as exc:
                    return GateCheckResult(
                        name="secrets",
                        status="error",
                        scanner="gitleaks",
                        summary=f"gitleaks failed to execute: {exc}",
                        findings=[str(exc)],
                    )
                if proc.returncode not in (0, 1):
                    return GateCheckResult(
                        name="secrets",
                        status="error",
                        scanner="gitleaks",
                        summary=f"gitleaks exited with error code {proc.returncode}.",
                        findings=[proc.stderr[:400] or proc.stdout[:400] or f"exit={proc.returncode}"],
                    )
                if proc.returncode == 1:
                    gitleaks_findings.append(proc.stdout[:400] or proc.stderr[:400] or f"Leak in {target}")
            if gitleaks_findings:
                return GateCheckResult(
                    name="secrets",
                    status="fail",
                    scanner="gitleaks",
                    summary="gitleaks detected potential secrets.",
                    findings=gitleaks_findings,
                )
            return GateCheckResult(
                name="secrets",
                status="pass",
                scanner="gitleaks",
                summary="No secrets detected by gitleaks.",
            )

        findings: List[str] = []
        had_error = False
        for file_path in self._iter_source_files(paths):
            try:
                content = file_path.read_text(encoding="utf-8", errors="ignore")
            except OSError as exc:
                had_error = True
                findings.append(f"{file_path}: unreadable ({exc})")
                continue
            scan = redact_prompt(content, redact_secrets=True, redact_pii=False)
            if scan.redaction_count > 0:
                rel = file_path.relative_to(self.root)
                findings.append(f"{rel}: {', '.join(scan.categories)}")

        if had_error and not findings:
            return GateCheckResult(
                name="secrets",
                status="error",
                scanner="builtin-secret-scanner",
                summary="Secret scan encountered unreadable files.",
                findings=findings,
            )
        status: GateStatus = "error" if had_error else ("pass" if not findings else "fail")
        return GateCheckResult(
            name="secrets",
            status=status,
            scanner="builtin-secret-scanner",
            summary="No secrets detected." if status == "pass" else f"Secret scan failed on {len(findings)} file(s).",
            findings=findings,
        )

    def check_sast(self, paths: Optional[List[str]] = None) -> GateCheckResult:
        """Run static analysis via semgrep if installed, else built-in multi-language AST/pattern check."""
        if shutil.which("semgrep"):
            targets = (
                [str((self.root / p).resolve()) for p in paths if (self.root / p).resolve().is_relative_to(self.root) and (self.root / p).exists()]
                if paths
                else [str(self.root)]
            )
            if paths and not targets:
                return GateCheckResult(
                    name="sast",
                    status="pass",
                    scanner="semgrep",
                    summary="No existing target paths to scan.",
                )
            try:
                proc = subprocess.run(
                    ["semgrep", "--config", "auto", "--json", "--quiet", *targets],
                    capture_output=True,
                    text=True,
                )
            except OSError as exc:
                return GateCheckResult(
                    name="sast",
                    status="error",
                    scanner="semgrep",
                    summary=f"Semgrep failed to execute: {exc}",
                    findings=[str(exc)],
                )
            if proc.returncode not in (0, 1):
                return GateCheckResult(
                    name="sast",
                    status="error",
                    scanner="semgrep",
                    summary=f"Semgrep exited with error code {proc.returncode}.",
                    findings=[proc.stderr[:400] or proc.stdout[:400] or f"exit={proc.returncode}"],
                )
            try:
                payload = json.loads(proc.stdout) if proc.stdout.strip() else {"results": []}
                semgrep_results = payload.get("results", [])
                semgrep_errors = payload.get("errors", [])
            except json.JSONDecodeError as exc:
                return GateCheckResult(
                    name="sast",
                    status="error",
                    scanner="semgrep",
                    summary=f"Semgrep produced invalid JSON output: {exc}",
                    findings=[proc.stdout[:400] or proc.stderr[:400]],
                )
            if semgrep_errors and not semgrep_results:
                return GateCheckResult(
                    name="sast",
                    status="error",
                    scanner="semgrep",
                    summary="Semgrep reported scanner errors.",
                    findings=[str(e)[:200] for e in semgrep_errors[:5]],
                )
            if semgrep_results:
                formatted = [
                    f"{r.get('path', '?')}:{r.get('start', {}).get('line', '?')}: {r.get('check_id', 'finding')}"
                    for r in semgrep_results[:20]
                ]
                return GateCheckResult(
                    name="sast",
                    status="fail",
                    scanner="semgrep",
                    summary=f"Semgrep reported {len(semgrep_results)} finding(s).",
                    findings=formatted,
                )
            return GateCheckResult(
                name="sast",
                status="pass",
                scanner="semgrep",
                summary="Semgrep passed.",
            )

        findings: List[str] = []
        had_error = False
        dangerous_calls = {"eval", "exec"}
        js_patterns = [
            (re.compile(r"\beval\s*\("), "unsafe call 'eval()'"),
            (re.compile(r"\bnew\s+Function\s*\("), "unsafe 'new Function()'"),
            (re.compile(r"child_process\.exec\s*\("), "unsafe 'child_process.exec()'"),
            (re.compile(r"\.innerHTML\s*="), "unsafe DOM '.innerHTML =' assignment"),
        ]
        sh_patterns = [
            (re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash)\b"), "piping remote script to shell"),
            (re.compile(r"(?:^|\s)eval\s+"), "unsafe shell 'eval'"),
        ]

        for file_path in self._iter_source_files(paths):
            rel = file_path.relative_to(self.root)
            suffix = file_path.suffix.lower()
            if suffix == ".py":
                try:
                    src = file_path.read_text(encoding="utf-8")
                    tree = ast.parse(src, filename=str(file_path))
                except (OSError, SyntaxError, UnicodeDecodeError) as exc:
                    had_error = True
                    findings.append(f"{rel}: parse error ({exc})")
                    continue
                for node in ast.walk(tree):
                    if isinstance(node, ast.Call):
                        if isinstance(node.func, ast.Name) and node.func.id in dangerous_calls:
                            findings.append(f"{rel}:{node.lineno}: unsafe call '{node.func.id}()'")
                        elif isinstance(node.func, ast.Attribute) and node.func.attr == "loads":
                            if isinstance(node.func.value, ast.Name) and node.func.value.id == "pickle":
                                findings.append(f"{rel}:{node.lineno}: unsafe 'pickle.loads()'")
                        for kw in node.keywords:
                            if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                                findings.append(f"{rel}:{node.lineno}: subprocess call with shell=True")
            elif suffix in {".js", ".ts", ".jsx", ".tsx"}:
                try:
                    text = file_path.read_text(encoding="utf-8", errors="ignore")
                except OSError as exc:
                    had_error = True
                    findings.append(f"{rel}: unreadable ({exc})")
                    continue
                for pat, msg in js_patterns:
                    if pat.search(text):
                        findings.append(f"{rel}: {msg}")
            elif suffix in {".sh", ".bash"}:
                try:
                    text = file_path.read_text(encoding="utf-8", errors="ignore")
                except OSError as exc:
                    had_error = True
                    findings.append(f"{rel}: unreadable ({exc})")
                    continue
                for pat, msg in sh_patterns:
                    if pat.search(text):
                        findings.append(f"{rel}: {msg}")
            elif file_path.name == "Dockerfile" or suffix == ".dockerfile":
                try:
                    text = file_path.read_text(encoding="utf-8", errors="ignore")
                except OSError as exc:
                    had_error = True
                    findings.append(f"{rel}: unreadable ({exc})")
                    continue
                if re.search(r"^\s*USER\s+root\b", text, re.MULTILINE):
                    findings.append(f"{rel}: Dockerfile runs as USER root")
                if re.search(r"^\s*FROM\s+\S+:latest\b", text, re.MULTILINE):
                    findings.append(f"{rel}: Dockerfile uses unpinned :latest base image")

        status: GateStatus = "error" if had_error else ("pass" if not findings else "fail")
        summary = (
            "Static analysis passed."
            if status == "pass"
            else ("Static analysis errored on unreadable/invalid source files." if status == "error" else f"Static analysis flagged {len(findings)} issue(s).")
        )
        return GateCheckResult(
            name="sast",
            status=status,
            scanner="builtin-python-ast",
            summary=summary,
            findings=findings,
        )

    def check_deps_and_licences(self, declared_licences: Optional[Dict[str, str]] = None) -> GateCheckResult:
        """Run vulnerability scan (osv-scanner/trivy if available) and licence allow-list check."""
        findings: List[str] = []
        scanner = "builtin-licence-check"

        if shutil.which("osv-scanner"):
            scanner = "osv-scanner"
            proc = subprocess.run(
                ["osv-scanner", "scan", "-r", str(self.root)],
                capture_output=True,
                text=True,
            )
            if proc.returncode not in (0, 128):
                findings.append(proc.stdout[:300] or proc.stderr[:300])

        if declared_licences is None:
            declared_licences = self._discover_project_licences()

        allowed = set(self.config.git.allowed_licences)
        for pkg, licence in declared_licences.items():
            if not self._is_licence_allowed(licence, allowed):
                findings.append(f"Disallowed dependency licence: {pkg} ({licence})")

        passed = len(findings) == 0
        return GateCheckResult(
            name="deps",
            passed=passed,
            scanner=scanner,
            summary="Dependency and licence checks passed." if passed else "Dependency or licence check failed.",
            findings=findings,
        )

    @staticmethod
    def _is_licence_allowed(licence: str, allowed: set[str]) -> bool:
        """Check whether a licence string or `OR` SPDX expression is permitted."""
        aliases = {
            "ISC License": "ISC",
            "MIT License": "MIT",
            "BSD License": "BSD-3-Clause",
            "Apache Software License": "Apache-2.0",
        }
        alternatives = [part.strip() for part in licence.split(" OR ")]
        return any((aliases.get(alt, alt) in allowed) for alt in alternatives)

    def _discover_project_licences(self) -> Dict[str, str]:
        """Discover licences from the target project's manifests, falling back to installed metadata."""
        installed = self._discover_installed_licences()
        installed_norm = {k.lower().replace("_", "-"): v for k, v in installed.items()}
        declared_names: List[str] = []

        pyproject = self.root / "pyproject.toml"
        if pyproject.exists():
            try:
                data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
                proj = data.get("project", {})
                deps = list(proj.get("dependencies", []))
                for opt in (proj.get("optional-dependencies") or {}).values():
                    if isinstance(opt, list):
                        deps.extend(opt)
                for dep in deps:
                    if isinstance(dep, str):
                        pkg = re.split(r"[<>=!~;\[\s]", dep, maxsplit=1)[0].strip()
                        if pkg:
                            declared_names.append(pkg)
            except (OSError, tomllib.TOMLDecodeError):
                pass

        for req_file in sorted(self.root.glob("requirements*.txt")):
            try:
                for raw in req_file.read_text(encoding="utf-8").splitlines():
                    line = raw.split("#", 1)[0].strip()
                    if not line or line.startswith("-"):
                        continue
                    pkg = re.split(r"[<>=!~;\[\s]", line, maxsplit=1)[0].strip()
                    if pkg:
                        declared_names.append(pkg)
            except OSError:
                pass

        out: Dict[str, str] = {}
        for pkg in declared_names:
            norm = pkg.lower().replace("_", "-")
            if norm in installed_norm:
                out[pkg] = installed_norm[norm]

        pkg_json = self.root / "package.json"
        if pkg_json.exists():
            try:
                pdata = json.loads(pkg_json.read_text(encoding="utf-8"))
                for section in ("dependencies", "devDependencies"):
                    for name in (pdata.get(section) or {}).keys():
                        nm_pkg = self.root / "node_modules" / name / "package.json"
                        if nm_pkg.exists():
                            try:
                                mdata = json.loads(nm_pkg.read_text(encoding="utf-8"))
                                lic = str(mdata.get("license") or "").strip()
                                if lic:
                                    out[name] = lic
                            except (OSError, json.JSONDecodeError):
                                pass
            except (OSError, json.JSONDecodeError):
                pass

        return out if declared_names or pkg_json.exists() else installed

    @staticmethod
    def _discover_installed_licences() -> Dict[str, str]:
        """Inspect installed Python distribution metadata for licence identifiers."""
        out: Dict[str, str] = {}
        try:
            dists = list(importlib.metadata.distributions())
        except Exception:
            return out
        for dist in dists:
            name = dist.metadata.get("Name") or ""
            lic = (dist.metadata.get("License-Expression") or dist.metadata.get("License") or "").strip()
            if name and lic and lic != "UNKNOWN" and len(lic) <= 40:
                out[name] = lic
        return out

    def check_prompt_injection(self, paths: Optional[List[str]] = None, task_id: str = "no-task") -> GateCheckResult:
        """Scan repository source and documentation files for prompt-injection directives."""
        findings: List[str] = []
        for file_path in self._iter_source_files(paths):
            try:
                content = file_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            rel = str(file_path.relative_to(self.root))
            res = scan_for_prompt_injection(
                content,
                source=rel,
                audit=self.audit,
                config=self.config,
                task_id=task_id,
            )
            if res.flagged:
                findings.append(f"{rel}: {', '.join(f.rule for f in res.findings)}")
        passed = len(findings) == 0
        return GateCheckResult(
            name="injection",
            passed=passed,
            scanner="builtin-injection-scanner",
            summary="No prompt-injection directives detected." if passed else f"Prompt injection detected in {len(findings)} file(s).",
            findings=findings,
        )

    def check_tests(
        self,
        *,
        run_pytest: bool = True,
        observed_coverage_pct: Optional[float] = None,
    ) -> GateCheckResult:
        """Run unit tests and enforce the configured minimum coverage threshold."""
        if not run_pytest and observed_coverage_pct is None:
            return GateCheckResult(
                name="tests",
                status="skipped",
                scanner="pytest",
                summary="Unit tests skipped (run_pytest=False).",
            )

        if run_pytest:
            has_cov = importlib.util.find_spec("pytest_cov") is not None
            cov_report_path = self.root / ".harness" / "coverage.json"
            cmd = [sys.executable, "-m", "pytest", "-q"]
            if has_cov:
                cov_report_path.parent.mkdir(parents=True, exist_ok=True)
                cmd.extend(["--cov", f"--cov-report=json:{cov_report_path}"])
            try:
                proc = subprocess.run(
                    cmd,
                    cwd=self.root,
                    capture_output=True,
                    text=True,
                )
            except OSError as exc:
                return GateCheckResult(
                    name="tests",
                    status="error",
                    scanner="pytest",
                    summary=f"pytest failed to execute: {exc}",
                    findings=[str(exc)],
                )
            if proc.returncode != 0:
                return GateCheckResult(
                    name="tests",
                    status="fail",
                    scanner="pytest",
                    summary="Unit tests failed.",
                    findings=[proc.stdout[-400:] or proc.stderr[-400:]],
                )
            if observed_coverage_pct is None and has_cov and cov_report_path.exists():
                try:
                    cov_data = json.loads(cov_report_path.read_text(encoding="utf-8"))
                    observed_coverage_pct = float(cov_data.get("totals", {}).get("percent_covered"))
                except (OSError, ValueError, TypeError, json.JSONDecodeError):
                    pass

        min_cov = self.config.git.min_test_coverage_pct
        if observed_coverage_pct is not None and observed_coverage_pct < min_cov:
            return GateCheckResult(
                name="tests",
                status="fail",
                scanner="pytest",
                summary=f"Coverage {observed_coverage_pct:.1f}% is below threshold {min_cov:.1f}%.",
                findings=[f"coverage={observed_coverage_pct:.1f}% < {min_cov:.1f}%"],
            )

        summary = (
            f"Unit tests and coverage ({observed_coverage_pct:.1f}% >= {min_cov:.1f}%) passed."
            if observed_coverage_pct is not None
            else "Unit tests passed (coverage not measured)."
        )
        return GateCheckResult(
            name="tests",
            status="pass",
            scanner="pytest",
            summary=summary,
        )

    def check_diff(
        self,
        *,
        changed_paths: List[str],
        diff_lines: int,
        risk_tier: RiskTier,
        task_id: str = "no-task",
    ) -> GateCheckResult:
        """Check diff size and restricted file paths against PolicyEngine."""
        decision = self.policy.evaluate_paths_and_diff(
            changed_paths,
            diff_lines,
            risk_tier=risk_tier,
            task_id=task_id,
        )
        passed = decision.outcome == PolicyOutcome.ALLOW
        return GateCheckResult(
            name="diff",
            passed=passed,
            scanner="policy-engine",
            summary=decision.reason,
            findings=[] if passed else [decision.reason],
        )

    def run_all(
        self,
        *,
        changed_paths: Optional[List[str]] = None,
        diff_lines: int = 0,
        risk_tier: Optional[RiskTier] = None,
        task_id: str = "no-task",
        run_pytest: bool = False,
        observed_coverage_pct: Optional[float] = None,
        declared_licences: Optional[Dict[str, str]] = None,
    ) -> GateSuiteReport:
        """Execute all check-in gates and record results in the audit chain."""
        tier = risk_tier or self.config.policy.default_risk_tier
        tier_cfg = self.config.policy.risk_tiers[tier]
        scan_paths = changed_paths if changed_paths else None
        results = [
            self.check_secrets(scan_paths),
            self.check_sast(scan_paths),
            self.check_prompt_injection(scan_paths, task_id=task_id),
            self.check_deps_and_licences(declared_licences),
            self.check_tests(run_pytest=run_pytest, observed_coverage_pct=observed_coverage_pct),
            self.check_diff(
                changed_paths=changed_paths or [],
                diff_lines=diff_lines,
                risk_tier=tier,
                task_id=task_id,
            ),
        ]
        by_name = {r.name: r for r in results}
        has_failure_or_error = any(r.status in ("fail", "error") for r in results)
        missing_required = any(
            by_name.get(req) is None or by_name[req].status != "pass"
            for req in tier_cfg.required_checks
        )
        overall = (not has_failure_or_error) and (not missing_required)
        self.audit.append(
            event_type="check_suite",
            actor="agent:harness",
            outcome="pass" if overall else "fail",
            task_id=task_id,
            repository=self.config.project.name,
            risk_tier=tier.value,
            policy_version=self.config.policy.version,
            data_classification=self.config.project.data_classification.value,
            details={
                "results": {
                    r.name: {"status": r.status, "passed": r.passed, "scanner": r.scanner}
                    for r in results
                },
            },
        )
        return GateSuiteReport(passed=overall, results=results)
