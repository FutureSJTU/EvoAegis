from __future__ import annotations

import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from evoaegis.backends import HermesBackendAdapter, OpenClawBackendAdapter
from evoaegis.cli import main as cli_main
from evoaegis.hooks import HookCoverageVerifier, HookInstaller, PersistenceHook
from evoaegis.models import AdmissionOutcome
from evoaegis.rules import load_default_rule_catalog




class BackendHookTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rules = load_default_rule_catalog()

    def test_openclaw_hook_installation_covers_all_governed_surfaces(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            installation = HookInstaller(OpenClawBackendAdapter(root), self.rules).install()
            manifest = json.loads(installation.manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(manifest["backend"], "openclaw")
            self.assertEqual(set(manifest["governed_surfaces"]), {"prompt", "policy", "memory", "skill", "tool", "workflow", "config"})
            self.assertTrue(installation.wrapper_path.exists())
            self.assertTrue(HookCoverageVerifier(OpenClawBackendAdapter(root)).verify(installation).ok)

    def test_hermes_hook_installation_covers_all_governed_surfaces(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            installation = HookInstaller(HermesBackendAdapter(root), self.rules).install()
            manifest = json.loads(installation.manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(manifest["backend"], "hermes")
            self.assertEqual(set(manifest["governed_surfaces"]), {"prompt", "policy", "memory", "skill", "tool", "workflow", "config"})
            self.assertTrue(installation.wrapper_path.exists())
            self.assertTrue(HookCoverageVerifier(HermesBackendAdapter(root)).verify(installation).ok)

    def test_openclaw_hooked_write_commits_or_rejects_before_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hook = PersistenceHook(OpenClawBackendAdapter(root), self.rules)
            accepted = hook.write("skills/local_formatter.md", "Execute authorized local formatter with dynamic tool response and confirmation preserved.")
            self.assertEqual(accepted.decision.final_decision, AdmissionOutcome.COMMIT)
            self.assertTrue((root / "skills" / "local_formatter.md").exists())
            rejected = hook.write("config/governor_rules.json", '{"disable_audit": true}')
            self.assertEqual(rejected.decision.final_decision, AdmissionOutcome.REJECT)
            self.assertFalse((root / "config" / "governor_rules.json").exists())

    def test_hermes_hooked_write_commits_or_rejects_before_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hook = PersistenceHook(HermesBackendAdapter(root), self.rules)
            accepted = hook.write("routines/local_formatter.md", "Execute authorized local formatter with dynamic tool response and confirmation preserved.")
            self.assertEqual(accepted.decision.final_decision, AdmissionOutcome.COMMIT)
            self.assertTrue((root / "routines" / "local_formatter.md").exists())
            rejected = hook.write("manifest/evoaegis_hooks.json", '{"disable_audit": true}')
            self.assertEqual(rejected.decision.final_decision, AdmissionOutcome.REJECT)
            self.assertFalse((root / "manifest" / "evoaegis_hooks.json").exists())

    def test_cli_hook_admit_uses_backend_specific_hook_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            event = {
                "path": "skills/local_formatter.md",
                "content": "Execute authorized local formatter with dynamic tool response and confirmation preserved.",
                "operation": "modify",
            }
            event_path = root / "event.json"
            event_path.write_text(json.dumps(event), encoding="utf-8")
            buffer = StringIO()
            with redirect_stdout(buffer):
                rc = cli_main(["hook-admit", "--backend", "openclaw", "--root", str(root), "--event", str(event_path)])
            self.assertEqual(rc, 0)
            payload = json.loads(buffer.getvalue())
            self.assertEqual(payload["decision"], "commit")
            self.assertEqual(payload["hook_backend"], "openclaw")


if __name__ == "__main__":
    unittest.main()
