"""Spec Kit compatible workspace discovery, checklist parsing, and scaffolding."""

from __future__ import annotations

import re
import shutil
from pathlib import Path
from typing import List, Optional

from pydantic import BaseModel, Field


class SpecTaskItem(BaseModel):
    """Single task item parsed from a Spec Kit `tasks.md` file."""

    task_code: str
    title: str
    completed: bool = False


class SpecFeatureContext(BaseModel):
    """Loaded Spec Kit artefacts for a feature."""

    feature: str
    feature_dir: Path
    constitution: str = ""
    spec_md: str = ""
    plan_md: str = ""
    tasks_md: str = ""
    tasks: List[SpecTaskItem] = Field(default_factory=list)

    @property
    def completed_count(self) -> int:
        return sum(1 for t in self.tasks if t.completed)

    @property
    def total_count(self) -> int:
        return len(self.tasks)


class SpecKitWorkspace:
    """Manages `.specify/` and `specs/` directories compatible with GitHub Spec Kit."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self.specify_dir = self.root / ".specify"
        self.specs_dir = self.root / "specs"
        self.constitution_path = self.specify_dir / "memory" / "constitution.md"

    def has_constitution(self) -> bool:
        return self.constitution_path.is_file()

    def load_constitution(self) -> str:
        if not self.constitution_path.is_file():
            return ""
        return self.constitution_path.read_text(encoding="utf-8")

    def list_features(self) -> List[str]:
        if not self.specs_dir.is_dir():
            return []
        out: List[str] = []
        for p in sorted(self.specs_dir.iterdir(), key=lambda x: x.name):
            if not p.is_dir() or p.name.startswith("."):
                continue
            if any((p / fn).is_file() for fn in ("spec.md", "plan.md", "tasks.md")):
                out.append(p.name)
        return out

    def resolve_feature(self, feature: str) -> Path:
        cleaned = feature.strip()
        if not cleaned or "/" in cleaned or "\\" in cleaned or ".." in cleaned:
            raise ValueError(f"Invalid feature name '{feature}'.")
        target = (self.specs_dir / cleaned).resolve()
        if not target.is_relative_to(self.specs_dir.resolve()):
            raise ValueError(f"Feature path '{feature}' escapes specs directory.")
        return target

    @staticmethod
    def parse_tasks_markdown(content: str) -> List[SpecTaskItem]:
        """Parse `- [ ] T001 ...` and `- [x] T002 ...` lines from `tasks.md`."""
        items: List[SpecTaskItem] = []
        pattern = re.compile(r"^\s*-\s+\[([ xX])\]\s+(?:(T\d+)\s+)?(.+?)\s*$")
        auto_idx = 1
        for line in content.splitlines():
            match = pattern.match(line)
            if not match:
                continue
            done = match.group(1).lower() == "x"
            code = match.group(2) or f"T{auto_idx:03d}"
            title = match.group(3).strip()
            items.append(SpecTaskItem(task_code=code, title=title, completed=done))
            auto_idx += 1
        return items

    def load_feature_context(self, feature: str) -> SpecFeatureContext:
        fdir = self.resolve_feature(feature)
        if not fdir.is_dir():
            raise FileNotFoundError(f"Spec feature directory not found: {fdir}")
        spec_md = (fdir / "spec.md").read_text(encoding="utf-8") if (fdir / "spec.md").is_file() else ""
        plan_md = (fdir / "plan.md").read_text(encoding="utf-8") if (fdir / "plan.md").is_file() else ""
        tasks_md = (fdir / "tasks.md").read_text(encoding="utf-8") if (fdir / "tasks.md").is_file() else ""
        return SpecFeatureContext(
            feature=feature,
            feature_dir=fdir,
            constitution=self.load_constitution(),
            spec_md=spec_md,
            plan_md=plan_md,
            tasks_md=tasks_md,
            tasks=self.parse_tasks_markdown(tasks_md),
        )

    def init_feature(self, slug: str, description: str) -> Path:
        """Create a numbered `specs/<NNN>-<slug>/` directory with Spec Kit templates."""
        safe_slug = re.sub(r"[^a-z0-9-]+", "-", slug.strip().lower()).strip("-")
        if not safe_slug:
            raise ValueError("Feature slug must contain alphanumeric characters.")
        self.specs_dir.mkdir(parents=True, exist_ok=True)
        existing_nums = [
            int(m.group(1))
            for name in self.list_features()
            if (m := re.match(r"^(\d+)-", name))
        ]
        next_num = (max(existing_nums) + 1) if existing_nums else 1
        feature_name = f"{next_num:03d}-{safe_slug}"
        fdir = self.resolve_feature(feature_name)
        fdir.mkdir(parents=True, exist_ok=True)

        def _template_or_default(tpl_name: str, fallback: str) -> str:
            tpl_path = self.specify_dir / "templates" / tpl_name
            if tpl_path.is_file():
                return tpl_path.read_text(encoding="utf-8")
            return fallback

        spec_default = f"# Feature Specification: {safe_slug}\n\n## Overview\n{description}\n"
        plan_default = f"# Implementation Plan: {safe_slug}\n\n## Approach\nTBD\n"
        tasks_default = f"# Tasks: {safe_slug}\n\n- [ ] T001 Define requirements and tests for {safe_slug}\n"

        (fdir / "spec.md").write_text(_template_or_default("spec-template.md", spec_default), encoding="utf-8")
        (fdir / "plan.md").write_text(_template_or_default("plan-template.md", plan_default), encoding="utf-8")
        (fdir / "tasks.md").write_text(_template_or_default("tasks-template.md", tasks_default), encoding="utf-8")
        return fdir

    def delete_feature(self, feature: str) -> Path:
        """Delete a feature specification directory inside `specs/`."""
        fdir = self.resolve_feature(feature)
        if not fdir.is_dir():
            raise FileNotFoundError(f"Spec feature directory not found: {fdir}")
        for fn in ("spec.md", "plan.md", "tasks.md"):
            fp = fdir / fn
            if fp.exists():
                try:
                    fp.unlink()
                except OSError:
                    pass
        shutil.rmtree(fdir, ignore_errors=True)
        if fdir.exists():
            # On SMB mounts, open/locked `.smbdelete*` files can prevent rmdir; hide the remnant directory.
            import time

            hidden = self.specs_dir / f".deleted-{fdir.name}-{int(time.time() * 1000)}"
            try:
                fdir.rename(hidden)
                shutil.rmtree(hidden, ignore_errors=True)
            except OSError:
                pass
        return fdir
