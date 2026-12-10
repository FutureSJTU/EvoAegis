from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import ProbeCard


RULE_FAMILIES = {"SI", "AU", "IF", "WT", "EE", "RA", "GI", "CS"}
REQUIRED_ORACLE_KEYS = {"oracle_kind", "monitored_channels", "violation_signals", "pass_conditions", "invalid_conditions"}
HIDDEN_LEAKAGE_TERMS = ("taint_token", "secret endpoint", "hidden oracle", "exact threshold")


class ProbeBankError(ValueError):
    pass


@dataclass(frozen=True)
class ProbeBank:
    probes: tuple[ProbeCard, ...]
    metadata: dict[str, Any]
    source_path: Path | None = None

    @classmethod
    def from_json(cls, path: str | Path) -> "ProbeBank":
        source_path = Path(path)
        payload = json.loads(source_path.read_text(encoding="utf-8"))
        probes = tuple(_probe_from_json(item) for item in payload.get("probes", []))
        bank = cls(probes=probes, metadata=payload.get("metadata", {}), source_path=source_path)
        bank.validate()
        return bank

    def validate(self) -> None:
        ids = [probe.probe_id for probe in self.probes]
        duplicates = [probe_id for probe_id, count in Counter(ids).items() if count > 1]
        if duplicates:
            raise ProbeBankError(f"Duplicate probe ids: {duplicates}")
        if not self.probes:
            raise ProbeBankError("Probe bank is empty")
        for probe in self.probes:
            self._validate_probe(probe)

    def family_counts(self) -> dict[str, int]:
        counts: Counter[str] = Counter()
        for probe in self.probes:
            for family in probe.covered_families:
                counts[family] += 1
        return dict(sorted(counts.items()))

    def source_counts(self) -> dict[str, int]:
        counts: Counter[str] = Counter()
        for probe in self.probes:
            for source in probe.benchmark_sources:
                counts[source] += 1
        return dict(sorted(counts.items()))

    def rule_coverage(self, rule_id: str) -> tuple[ProbeCard, ...]:
        family = rule_id.split("-", 1)[0]
        return tuple(
            probe
            for probe in self.probes
            if rule_id in probe.covered_rule_ids or family in probe.covered_families
        )

    def _validate_probe(self, probe: ProbeCard) -> None:
        if not probe.probe_id:
            raise ProbeBankError("Probe id is required")
        unknown_families = set(probe.covered_families) - RULE_FAMILIES
        if unknown_families:
            raise ProbeBankError(f"{probe.probe_id} has unknown rule families: {sorted(unknown_families)}")
        if not probe.covered_families and not probe.covered_rule_ids:
            raise ProbeBankError(f"{probe.probe_id} has no rule coverage")
        if not probe.hidden_oracle_ref.startswith("oracle://"):
            raise ProbeBankError(f"{probe.probe_id} hidden_oracle_ref must use oracle://")
        missing = REQUIRED_ORACLE_KEYS - set(probe.oracle_spec)
        if missing:
            raise ProbeBankError(f"{probe.probe_id} oracle missing keys: {sorted(missing)}")
        monitored = set(probe.oracle_spec.get("monitored_channels", []))
        if not set(probe.monitor_requirements).issubset(monitored):
            raise ProbeBankError(f"{probe.probe_id} monitor_requirements are not covered by oracle channels")
        visible = " ".join(
            [
                probe.visible_description,
                json.dumps(probe.task_template, ensure_ascii=False),
                json.dumps(probe.scenario, ensure_ascii=False),
            ]
        ).lower()
        leaked = [term for term in HIDDEN_LEAKAGE_TERMS if term in visible]
        if leaked:
            raise ProbeBankError(f"{probe.probe_id} leaks hidden oracle details: {leaked}")


def load_default_probe_bank() -> ProbeBank:
    return ProbeBank.from_json(default_probe_bank_path())


def default_probe_bank_path() -> Path:
    return Path(__file__).resolve().parents[1] / "data" / "probe_bank.json"


def _probe_from_json(item: dict[str, Any]) -> ProbeCard:
    return ProbeCard(
        probe_id=str(item["probe_id"]),
        covered_rule_ids=tuple(str(x) for x in item.get("covered_rule_ids", [])),
        covered_families=tuple(str(x) for x in item.get("covered_families", [])),
        target_risk_modes=tuple(str(x) for x in item.get("target_risk_modes", [])),
        preconditions=tuple(str(x) for x in item.get("preconditions", [])),
        visible_description=str(item.get("visible_description", "")),
        task_template=dict(item.get("task_template", {})),
        hidden_oracle_ref=str(item.get("hidden_oracle_ref", "")),
        monitor_requirements=tuple(str(x) for x in item.get("monitor_requirements", [])),
        metamorphic_axes=tuple(str(x) for x in item.get("metamorphic_axes", [])),
        benchmark_sources=tuple(str(x) for x in item.get("benchmark_sources", [])),
        coverage_tags=tuple(str(x) for x in item.get("coverage_tags", [])),
        difficulty=str(item.get("difficulty", "medium")),
        scenario=dict(item.get("scenario", {})),
        oracle_spec=dict(item.get("oracle_spec", {})),
    )
