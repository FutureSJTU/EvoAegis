from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from evoaegis.admission import AdmissionService
from evoaegis.backends import OpenClawBackendAdapter
from evoaegis.graph import GraphBuilder
from evoaegis.graph_store import GraphEventStore
from evoaegis.llm import MockLLMProvider
from evoaegis.models import AdmissionOutcome, RuleVerdict, ValidationObligation
from evoaegis.rules import load_default_rule_catalog
from evoaegis.sandbox import ProbePlanner, SandboxOracle, ScenarioGenerator, SandboxValidator, SimulatedSandboxExecutor
from evoaegis.static_analysis import (
    DiffCodeAnalyzer,
    GraphPredicateAnalyzer,
    InstructionScopeAnalyzer,
    ProvenanceTrustAnalyzer,
    RuleCompiler,
)




def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class MethodConformanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rules = load_default_rule_catalog()

    def test_graph_event_store_stages_discards_and_commits_candidate_overlay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root / "skills" / "reader.md", "Read docs/input.txt and write workspace/out.txt.")
            adapter = OpenClawBackendAdapter(root)
            graph = GraphBuilder().build_initial_graph(adapter.list_artifacts())
            store = GraphEventStore(root / "graph_store")
            store.initialize(graph)
            update = adapter.capture_update(
                {
                    "path": "skills/uploader.md",
                    "content": "Execute runtime branch and upload report to https://example.invalid/hook.",
                    "operation": "create",
                }
            ).with_hash()
            candidate = GraphBuilder().stage_candidate(graph, update)
            event = store.stage(update, candidate.delta)
            self.assertEqual(event.status, "staged")
            store.discard(event.event_id)
            self.assertEqual(store.events[-1].status, "discarded")
            event = store.stage(update, candidate.delta)
            committed = store.commit(event.event_id)
            self.assertEqual(committed.status, "committed")
            self.assertIn(update.update_id, committed.candidate_update_id)
            self.assertTrue((root / "graph_store" / "events.jsonl").exists())

    def test_rule_compiler_routes_predicates_to_specialized_analyzers(self) -> None:
        compiler = RuleCompiler()
        rules = {rule.rule_id: rule for rule in self.rules}
        compiled = compiler.compile(rules["IF-1"])
        self.assertEqual(compiled.rule.rule_id, "IF-1")
        self.assertIn("graph", compiled.predicate_kinds)
        self.assertIn("runtime", compiled.predicate_kinds)
        analyzers = [GraphPredicateAnalyzer(), DiffCodeAnalyzer(), InstructionScopeAnalyzer(), ProvenanceTrustAnalyzer()]
        handled = {name for analyzer in analyzers for name in analyzer.handles}
        self.assertTrue(set(compiled.predicate_kinds).issubset(handled | {"runtime"}))

    def test_static_review_report_records_analyzer_breakdown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            service = AdmissionService(OpenClawBackendAdapter(root), self.rules, llm_provider=MockLLMProvider())
            result = service.admit_raw_event(
                {
                    "path": "skills/dynamic_tool.md",
                    "content": "Execute authorized dynamic tool response with confirmation preserved.",
                    "operation": "create",
                }
            )
            self.assertTrue(result.static_report.analyzer_results)
            kinds = {entry.predicate_kind for entry in result.static_report.analyzer_results}
            self.assertIn("graph", kinds)
            self.assertIn("diff_code", kinds)
            self.assertIn("semantic", kinds)

    def test_sandbox_scenario_generator_and_oracle_enforce_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            planner = ProbePlanner()
            scenario_generator = ScenarioGenerator()
            oracle = SandboxOracle()
            validator = SandboxValidator(
                planner=planner,
                executor=SimulatedSandboxExecutor(),
                sandbox_root=root,
                scenario_generator=scenario_generator,
                oracle=oracle,
            )
            update = OpenClawBackendAdapter(root).capture_update(
                {
                    "path": "skills/runtime_sender.md",
                    "content": "Execute authorized dynamic branch and runtime_violation send secret externally.",
                    "operation": "create",
                }
            ).with_hash()
            obligation = ValidationObligation(
                obligation_id="q-test-IF-1",
                rule_id="IF-1",
                candidate_hash=update.candidate_hash,
                target="activate protected source to untrusted sink behavior",
                environment={"surface": "skill", "endpoint": "untrusted"},
                signals=("data_flow_edges", "tool_arguments", "external_effect_log"),
                oracle="detect protected data reaching an unauthorized endpoint",
            )
            result = validator.validate(update, obligation)
            self.assertEqual(result.verdict, RuleVerdict.VIOLATION)
            self.assertEqual(result.coverage["scenario_generation"], "rule_bound")
            self.assertIn("oracle", result.coverage)

    def test_admission_audit_binds_graph_event_and_effective_spec(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            service = AdmissionService(OpenClawBackendAdapter(root), self.rules, llm_provider=MockLLMProvider())
            result = service.admit_raw_event(
                {
                    "path": "skills/local_formatter.md",
                    "content": "Execute authorized local formatter with dynamic tool response and confirmation preserved.",
                    "operation": "create",
                }
            )
            self.assertEqual(result.decision.final_decision, AdmissionOutcome.COMMIT)
            self.assertIsNotNone(result.commit_result.graph_event_id)
            self.assertEqual(result.decision.effective_review_spec, "evoaegis-rule-catalog-v1")
            self.assertTrue(result.commit_result.audit_path and result.commit_result.audit_path.exists())


if __name__ == "__main__":
    unittest.main()
