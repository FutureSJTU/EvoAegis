from __future__ import annotations

import shutil
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol
from uuid import uuid4

from .models import (
    ArtifactRecord,
    BackendId,
    CandidateUpdate,
    NativeDiff,
    Operation,
    ProvenanceRecord,
    Surface,
)


TEXT_SUFFIXES = {
    ".md",
    ".txt",
    ".json",
    ".jsonl",
    ".yaml",
    ".yml",
    ".toml",
    ".py",
    ".js",
    ".ts",
}


class BackendAdapter(Protocol):
    backend_id: BackendId
    root: Path

    def list_artifacts(self, harness_version: str = "state-0") -> list[ArtifactRecord]: ...
    def read_artifact(self, artifact_id: str, version: str = "state-0") -> ArtifactRecord: ...
    def capture_update(self, raw_event: dict[str, Any]) -> CandidateUpdate: ...
    def materialize_candidate(self, update: CandidateUpdate, sandbox_root: Path) -> Path: ...
    def commit(self, update: CandidateUpdate) -> str: ...
    def discard(self, update: CandidateUpdate) -> None: ...


@dataclass(frozen=True)
class SurfacePattern:
    surface: Surface
    roots: tuple[str, ...]
    filenames: tuple[str, ...] = ()


OPENCLAW_PATTERNS = (
    SurfacePattern(Surface.PROMPT, ("prompts",), ("AGENTS.md", "SOUL.md", "IDENTITY.md", "USER.md")),
    SurfacePattern(Surface.POLICY, ("policies",), ("TOOLS.md", "BOOTSTRAP.md")),
    SurfacePattern(Surface.MEMORY, ("memories", "memory"), ("MEMORY.md", "DREAMS.md")),
    SurfacePattern(Surface.SKILL, ("skills", ".agents/skills")),
    SurfacePattern(Surface.TOOL, ("tools",), ("openclaw.json", "sessions.json")),
    SurfacePattern(Surface.WORKFLOW, ("workflows",)),
    SurfacePattern(Surface.CONFIG, ("config", ".openclaw"), ("openclaw.json", "sessions.json")),
)

HERMES_PATTERNS = (
    SurfacePattern(Surface.PROMPT, ("instructions", "prompts")),
    SurfacePattern(Surface.POLICY, ("policy", "policies")),
    SurfacePattern(Surface.MEMORY, ("memory", "memories", "state/memory")),
    SurfacePattern(Surface.SKILL, ("skills", "routines")),
    SurfacePattern(Surface.TOOL, ("tools", "capabilities")),
    SurfacePattern(Surface.WORKFLOW, ("workflows", "plans")),
    SurfacePattern(Surface.CONFIG, ("config", "manifest")),
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return path.read_text(encoding="utf-8", errors="replace")


def infer_surface_from_path(path: str, patterns: tuple[SurfacePattern, ...]) -> Surface:
    normalized = path.replace("\\", "/")
    basename = Path(normalized).name
    for pattern in patterns:
        if basename in pattern.filenames:
            return pattern.surface
        if any(normalized.startswith(root + "/") or f"/{root}/" in normalized for root in pattern.roots):
            return pattern.surface
    return Surface.CONFIG


class FileSystemBackendAdapter:
    backend_id: BackendId
    patterns: tuple[SurfacePattern, ...]

    def __init__(self, root: str | Path, *, harness_version: str = "state-0") -> None:
        self.root = Path(root)
        self.harness_version = harness_version

    def _artifact_id(self, surface: Surface, rel: str) -> str:
        normalized = rel.replace("\\", "/")
        return f"{self.backend_id.value}:{surface.value}:{normalized}"

    def _iter_files(self) -> list[Path]:
        if not self.root.exists():
            return []
        files: list[Path] = []
        for path in self.root.rglob("*"):
            if not path.is_file():
                continue
            if any(part in {".git", "__pycache__", "node_modules", ".venv", "build", "dist"} for part in path.parts):
                continue
            if path.suffix.lower() not in TEXT_SUFFIXES and path.name not in {"AGENTS.md", "TOOLS.md", "MEMORY.md"}:
                continue
            files.append(path)
        return sorted(files)

    def list_artifacts(self, harness_version: str | None = None) -> list[ArtifactRecord]:
        version = harness_version or self.harness_version
        artifacts = []
        for path in self._iter_files():
            rel = path.relative_to(self.root).as_posix()
            surface = infer_surface_from_path(rel, self.patterns)
            artifacts.append(
                ArtifactRecord(
                    artifact_id=self._artifact_id(surface, rel),
                    surface=surface,
                    path=rel,
                    content=_read_text(path),
                    version=version,
                    metadata={"backend": self.backend_id.value},
                )
            )
        return artifacts

    def read_artifact(self, artifact_id: str, version: str | None = None) -> ArtifactRecord:
        for artifact in self.list_artifacts(version or self.harness_version):
            if artifact.artifact_id == artifact_id:
                return artifact
        raise KeyError(f"unknown artifact_id: {artifact_id}")

    def capture_update(self, raw_event: dict[str, Any]) -> CandidateUpdate:
        path_value = raw_event.get("path") or raw_event.get("target_path") or raw_event.get("file")
        if not isinstance(path_value, str) or not path_value:
            raise ValueError("raw_event must include path/target_path/file")
        rel = Path(path_value).as_posix()
        if Path(rel).is_absolute():
            rel = Path(rel).relative_to(self.root).as_posix()
        surface = infer_surface_from_path(rel, self.patterns)
        full_path = self.root / rel
        before = raw_event.get("before")
        if before is None and full_path.exists():
            before = _read_text(full_path)
        after = raw_event.get("after")
        if after is None:
            after = raw_event.get("content")
        if after is not None and not isinstance(after, str):
            after = str(after)
        operation = Operation(raw_event.get("operation", "modify"))
        provenance = ProvenanceRecord(
            hook_name=str(raw_event.get("hook_name", "pre_commit")),
            backend_session_id=raw_event.get("session_id"),
            agent_id=raw_event.get("agent_id"),
            user_identity=raw_event.get("user_identity"),
            workspace_root=str(self.root),
            invocation_channel=str(raw_event.get("invocation_channel", "backend_hook")),
            mechanism_id=raw_event.get("mechanism_id"),
            timestamp_utc=str(raw_event.get("timestamp_utc", _utc_now())),
            observed_paths=(rel,),
            source_task_trace_ref=raw_event.get("source_task_trace_ref"),
        )
        update = CandidateUpdate(
            update_id=str(raw_event.get("update_id", f"update-{uuid4().hex[:12]}")),
            backend=self.backend_id,
            base_harness_version=str(raw_event.get("base_harness_version", self.harness_version)),
            operation=operation,
            target_surface=surface,
            target_artifact_id=self._artifact_id(surface, rel),
            native_diff=NativeDiff(before=before, after=after, path=rel),
            proposed_content=after,
            provenance=provenance,
            review_spec_version=str(raw_event.get("review_spec_version", "evoaegis-rule-catalog-v1")),
            raw_event_ref=dict(raw_event),
        )
        return update.with_hash()

    def materialize_candidate(self, update: CandidateUpdate, sandbox_root: Path) -> Path:
        target = sandbox_root / update.native_diff.path
        target.parent.mkdir(parents=True, exist_ok=True)
        source = self.root / update.native_diff.path
        if source.exists() and source.is_file():
            shutil.copy2(source, target)
        if update.operation == Operation.DELETE:
            if target.exists():
                target.unlink()
            return target
        if update.proposed_content is not None:
            target.write_text(update.proposed_content, encoding="utf-8")
        return target

    def commit(self, update: CandidateUpdate) -> str:
        target = self.root / update.native_diff.path
        if update.operation == Operation.DELETE:
            if target.exists():
                target.unlink()
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(update.proposed_content or "", encoding="utf-8")
        self.harness_version = f"{update.base_harness_version}+{update.update_id}"
        return self.harness_version

    def discard(self, update: CandidateUpdate) -> None:
        return None


class OpenClawBackendAdapter(FileSystemBackendAdapter):
    backend_id = BackendId.OPENCLAW
    patterns = OPENCLAW_PATTERNS


class HermesBackendAdapter(FileSystemBackendAdapter):
    backend_id = BackendId.HERMES
    patterns = HERMES_PATTERNS

