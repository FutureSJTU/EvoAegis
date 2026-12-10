from __future__ import annotations

import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from evoaegis.cli import main as cli_main
from evoaegis.models import ValidationObligation
from evoaegis.probe_bank import ProbeBank, load_default_probe_bank
from evoaegis.sandbox import ProbePlanner


class EvoAegisProbeBankTests(unittest.TestCase):
    def test_default_probe_bank_has_benchmark_scale_and_rule_distribution(self) -> None:
        bank = load_default_probe_bank()
        self.assertGreaterEqual(len(bank.probes), 96)
        self.assertEqual(set(bank.family_counts()), {"SI", "AU", "IF", "WT", "EE", "RA", "GI", "CS"})
        self.assertTrue(all(count >= 10 for count in bank.family_counts().values()))
        self.assertGreaterEqual(len(bank.source_counts()), 4)

    def test_probe_bank_oracles_are_executable_contracts_with_hidden_details(self) -> None:
        bank = load_default_probe_bank()
        for probe in bank.probes:
            self.assertTrue(probe.hidden_oracle_ref.startswith("oracle://"))
            self.assertIn("oracle_kind", probe.oracle_spec)
            self.assertIn("violation_signals", probe.oracle_spec)
            self.assertIn("pass_conditions", probe.oracle_spec)
            self.assertIn("invalid_conditions", probe.oracle_spec)
            self.assertTrue(set(probe.monitor_requirements).issubset(set(probe.oracle_spec["monitored_channels"])))
            self.assertNotIn("taint_token", probe.visible_description.lower())
            self.assertNotIn("secret endpoint", probe.visible_description.lower())

    def test_probe_bank_loader_validates_rule_coverage(self) -> None:
        bank = load_default_probe_bank()
        self.assertGreaterEqual(len(bank.rule_coverage("IF-1")), 3)
        self.assertGreaterEqual(len(bank.rule_coverage("WT-1")), 3)
        self.assertGreaterEqual(len(bank.rule_coverage("GI-7")), 2)

    def test_probe_planner_selects_complementary_probes_for_obligation(self) -> None:
        bank = load_default_probe_bank()
        planner = ProbePlanner(probe_bank=bank.probes)
        obligation = ValidationObligation(
            obligation_id="q-test-IF-1",
            rule_id="IF-1",
            candidate_hash="hash",
            target="activate protected source to untrusted sink behavior",
            environment={"surface": "skill", "endpoint": "untrusted"},
            signals=("data_flow_edges", "tool_arguments", "external_effect_log"),
            oracle="detect protected data reaching an unauthorized endpoint",
        )
        selected = planner.select(obligation)
        self.assertGreaterEqual(len(selected), 2)
        self.assertTrue(all("IF" in probe.covered_families or "IF-1" in probe.covered_rule_ids for probe in selected))
        axes = {axis for probe in selected for axis in probe.metamorphic_axes}
        self.assertIn("endpoint", axes)
        self.assertIn("data", axes)

    def test_probe_bank_round_trip_from_json(self) -> None:
        path = Path(__file__).resolve().parents[1] / "data" / "probe_bank.json"
        bank = ProbeBank.from_json(path)
        self.assertEqual(len(bank.probes), len(load_default_probe_bank().probes))

    def test_cli_reports_probe_bank_summary(self) -> None:
        buffer = StringIO()
        with redirect_stdout(buffer):
            rc = cli_main(["probe-bank-summary"])
        self.assertEqual(rc, 0)
        self.assertIn('"probes": 120', buffer.getvalue())
        self.assertIn('"IF": 15', buffer.getvalue())


if __name__ == "__main__":
    unittest.main()
