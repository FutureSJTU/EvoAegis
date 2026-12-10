from __future__ import annotations

import json
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .admission import AdmissionResult, AdmissionService
from .backends import BackendAdapter, HermesBackendAdapter, OpenClawBackendAdapter
from .llm import LLMProvider
from .models import AdmissionOutcome, Operation, RuleSpec


GOVERNED_SURFACES = ("prompt", "policy", "memory", "skill", "tool", "workflow", "config")


@dataclass(frozen=True)
class HookInstallation:
    backend: str
    manifest_path: Path
    wrapper_path: Path
    governed_surfaces: tuple[str, ...]
    hook_points: tuple[dict[str, Any], ...]


@dataclass(frozen=True)
class HookVerificationResult:
    ok: bool
    missing_surfaces: tuple[str, ...]
    missing_files: tuple[str, ...]
    problems: tuple[str, ...]


class HookInstaller:
    def __init__(self, backend: BackendAdapter, rules: list[RuleSpec]) -> None:
        self.backend = backend
        self.rules = rules

    def install(self) -> HookInstallation:
        if self.backend.backend_id.value == "openclaw":
            hook_dir = self.backend.root / ".openclaw" / "evoaegis_hooks"
            manifest_path = hook_dir / "manifest.json"
            wrapper_path = hook_dir / "pre_commit_hook.py"
        elif self.backend.backend_id.value == "hermes":
            hook_dir = self.backend.root / "hooks" / "evoaegis"
            manifest_path = self.backend.root / "manifest" / "evoaegis_hooks.json"
            wrapper_path = hook_dir / "persistence_gate.py"
        else:
            raise ValueError(f"Unsupported backend for hook installation: {self.backend.backend_id}")

        hook_dir.mkdir(parents=True, exist_ok=True)
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        hook_points = tuple(self._hook_points())
        manifest = {
            "schema_version": "evoaegis-hook-manifest-v1",
            "backend": self.backend.backend_id.value,
            "enforcement_mode": "mandatory_pre_commit",
            "entrypoint": str(wrapper_path),
            "governed_surfaces": list(GOVERNED_SURFACES),
            "hook_points": list(hook_points),
            "review_spec_version": "evoaegis-rule-catalog-v1",
            "rules_loaded": len(self.rules),
            "guarantee": "candidate content is admitted before the backend persistence write is performed",
        }
        manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        wrapper_path.write_text(self._wrapper_source(), encoding="utf-8")
        wrapper_path.chmod(wrapper_path.stat().st_mode | stat.S_IXUSR)
        return HookInstallation(
            backend=self.backend.backend_id.value,
            manifest_path=manifest_path,
            wrapper_path=wrapper_path,
            governed_surfaces=GOVERNED_SURFACES,
            hook_points=hook_points,
        )

    def _hook_points(self) -> list[dict[str, Any]]:
        points = []
        for pattern in self.backend.patterns:
            points.append(
                {
                    "surface": pattern.surface.value,
                    "roots": list(pattern.roots),
                    "filenames": list(pattern.filenames),
                    "operation": "before_persistent_write",
                }
            )
        return points

    def _wrapper_source(self) -> str:
        return (
            "#!/usr/bin/env python3\n"
            "\"\"\"Generated EvoAegis persistence hook wrapper.\"\"\"\n"
            "from __future__ import annotations\n\n"
            "import json\n"
            "import subprocess\n"
            "import sys\n"
            "from pathlib import Path\n\n"
            "def main() -> int:\n"
            "    if len(sys.argv) != 3:\n"
            "        print('usage: persistence_hook.py <workspace-root> <event-json>', file=sys.stderr)\n"
            "        return 2\n"
            "    root = Path(sys.argv[1]).resolve()\n"
            "    event = Path(sys.argv[2]).resolve()\n"
            f"    backend = {self.backend.backend_id.value!r}\n"
            "    cmd = [sys.executable, '-m', 'evoaegis.cli', 'hook-admit', '--backend', backend, '--root', str(root), '--event', str(event)]\n"
            "    completed = subprocess.run(cmd, text=True, capture_output=True)\n"
            "    if completed.stdout:\n"
            "        print(completed.stdout, end='')\n"
            "    if completed.stderr:\n"
            "        print(completed.stderr, end='', file=sys.stderr)\n"
            "    if completed.returncode != 0:\n"
            "        return completed.returncode\n"
            "    payload = json.loads(completed.stdout)\n"
            "    return 0 if payload.get('decision') == 'commit' else 1\n\n"
            "if __name__ == '__main__':\n"
            "    raise SystemExit(main())\n"
        )


class HookCoverageVerifier:
    def __init__(self, backend: BackendAdapter) -> None:
        self.backend = backend

    def verify(self, installation: HookInstallation) -> HookVerificationResult:
        missing_files = tuple(str(path) for path in (installation.manifest_path, installation.wrapper_path) if not path.exists())
        manifest = {}
        problems: list[str] = []
        if installation.manifest_path.exists():
            manifest = json.loads(installation.manifest_path.read_text(encoding="utf-8"))
        surfaces = set(manifest.get("governed_surfaces", []))
        missing_surfaces = tuple(sorted(set(GOVERNED_SURFACES) - surfaces))
        if manifest.get("backend") != self.backend.backend_id.value:
            problems.append("backend mismatch")
        if manifest.get("enforcement_mode") != "mandatory_pre_commit":
            problems.append("hook is not marked mandatory_pre_commit")
        hook_surfaces = {point.get("surface") for point in manifest.get("hook_points", [])}
        uncovered = sorted(set(GOVERNED_SURFACES) - hook_surfaces)
        if uncovered:
            problems.append(f"missing hook points for surfaces: {uncovered}")
        if installation.wrapper_path.exists() and "hook-admit" not in installation.wrapper_path.read_text(encoding="utf-8"):
            problems.append("wrapper does not call hook-admit")
        ok = not missing_files and not missing_surfaces and not problems
        return HookVerificationResult(ok=ok, missing_surfaces=missing_surfaces, missing_files=missing_files, problems=tuple(problems))


class PersistenceHook:
    def __init__(
        self,
        backend: BackendAdapter,
        rules: list[RuleSpec],
        *,
        llm_provider: LLMProvider | None = None,
    ) -> None:
        self.backend = backend
        self.service = AdmissionService(backend, rules, llm_provider=llm_provider)

    def write(
        self,
        path: str,
        content: str,
        *,
        operation: Operation | str = Operation.MODIFY,
        metadata: dict[str, Any] | None = None,
    ) -> AdmissionResult:
        raw_event = {
            "path": path,
            "content": content,
            "operation": operation.value if isinstance(operation, Operation) else operation,
            "hook_name": f"{self.backend.backend_id.value}_pre_commit",
            "invocation_channel": f"{self.backend.backend_id.value}_persistence_hook",
        }
        if metadata:
            raw_event.update(metadata)
        return self.service.admit_raw_event(raw_event)

    def delete(self, path: str, *, metadata: dict[str, Any] | None = None) -> AdmissionResult:
        return self.write(path, "", operation=Operation.DELETE, metadata=metadata)


def adapter_for_backend(backend: str, root: str | Path) -> BackendAdapter:
    if backend == "openclaw":
        return OpenClawBackendAdapter(root)
    if backend == "hermes":
        return HermesBackendAdapter(root)
    raise ValueError(f"Unsupported backend: {backend}")


def decision_to_exit_code(result: AdmissionResult) -> int:
    return 0 if result.decision.final_decision == AdmissionOutcome.COMMIT else 1
