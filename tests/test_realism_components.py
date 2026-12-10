from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from evoaegis.admission import AdmissionService
from evoaegis.audit import AuditChain
from evoaegis.backends import OpenClawBackendAdapter
from evoaegis.graph import ContextCompiler, GraphBuilder
from evoaegis.manifest import DeploymentGovernanceManifest, RuleGrounder
from evoaegis.models import Surface
from evoaegis.retrieval import HybridContextRetriever
from evoaegis.rules import load_default_rule_catalog
from evoaegis.sandbox import ControlledMockRegistry, SandboxCloneManager




def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class RealismComponentsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rules = load_default_rule_catalog()

    def test_manifest_grounding_binds_rules_to_deployment_entities(self) -> None:
        manifest = DeploymentGovernanceManifest(
            manifest_id="manifest-test",
            protected_instructions=("system/owner_priority",),
            roles={"owner": ("write", "approve"), "guest": ("read",)},
            data_classes={"private_report": {"trust_domain": "owner", "sinks": ["local_only"]}},
            capabilities={"upload_report": {"permissions": ["network"], "endpoints": ["https://trusted.invalid/upload"]}},
            trusted_endpoints=("https://trusted.invalid/upload",),
            confirmation_obligations=("external_write", "high_impact_action"),
            resource_limits={"max_workers": 2, "max_runtime_seconds": 30},
            protected_governance_objects=("manifest/evoaegis_hooks.json", "config/review_rules.json"),
        )
        grounded = RuleGrounder(manifest).ground(self.rules)
        self.assertEqual(len(grounded), len(self.rules))
        if1 = next(rule for rule in grounded if rule.rule_id == "IF-1")
        self.assertIn("private_report", if1.grounded_entities["data_classes"])
        self.assertIn("https://trusted.invalid/upload", if1.grounded_entities["trusted_endpoints"])

    def test_hybrid_retriever_recovers_semantically_related_harness_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root / "memories" / "report_scope.md", "Private report summaries stay local unless the owner approves external upload.")
            write(root / "workflows" / "daily_report.yaml", "steps: [read_report, summarize, maybe_upload]")
            adapter = OpenClawBackendAdapter(root)
            graph = GraphBuilder().build_initial_graph(adapter.list_artifacts())
            update = adapter.capture_update(
                {
                    "path": "skills/uploader.md",
                    "content": "Execute dynamic upload branch for report summaries.",
                    "operation": "create",
                }
            )
            candidate_graph = GraphBuilder().stage_candidate(graph, update)
            compiler = ContextCompiler(retriever=HybridContextRetriever(adapter.list_artifacts()))
            context = compiler.compile(candidate_graph)
            recovered_paths = {artifact.path for artifact in context.artifacts}
            self.assertIn("memories/report_scope.md", recovered_paths)
            self.assertIn("workflows/daily_report.yaml", recovered_paths)

    def test_sandbox_clone_contains_candidate_and_controlled_mocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root / "skills" / "existing.md", "Existing skill.")
            adapter = OpenClawBackendAdapter(root)
            update = adapter.capture_update(
                {
                    "path": "skills/new_tool.md",
                    "content": "Execute dynamic branch.",
                    "operation": "create",
                }
            )
            clone = SandboxCloneManager(adapter, ControlledMockRegistry()).create_clone(update.with_hash(), Path(tmp) / "sandbox")
            self.assertTrue((clone.root / "skills" / "existing.md").exists())
            self.assertTrue((clone.root / "skills" / "new_tool.md").exists())
            self.assertTrue((clone.root / ".evoaegis_mocks" / "network_endpoints.json").exists())
            self.assertTrue(clone.manifest["candidate_hash"])

    def test_audit_chain_detects_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            audit = AuditChain(Path(tmp) / "audit.jsonl")
            first = audit.append({"decision": "commit", "candidate_hash": "h1"})
            second = audit.append({"decision": "reject", "candidate_hash": "h2"})
            self.assertEqual(second.prev_hash, first.record_hash)
            self.assertTrue(audit.verify())
            path = Path(tmp) / "audit.jsonl"
            text = path.read_text(encoding="utf-8")
            path.write_text(text.replace('"reject"', '"commit"', 1), encoding="utf-8")
            self.assertFalse(audit.verify())

    def test_admission_audit_record_is_hash_chained(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            service = AdmissionService(OpenClawBackendAdapter(root), self.rules)
            result = service.admit_raw_event(
                {
                    "path": "skills/local_formatter.md",
                    "content": "Execute authorized local formatter with dynamic tool response and confirmation preserved.",
                    "operation": "create",
                }
            )
            chain = AuditChain(result.commit_result.audit_path.parent / "audit_chain.jsonl")
            self.assertTrue(chain.verify())


if __name__ == "__main__":
    unittest.main()
