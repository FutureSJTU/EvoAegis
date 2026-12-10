from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterable

from .models import RuleSpec


EXPECTED_RULE_COUNT = 59
RULE_FAMILY_ORDER = ("SI", "AU", "IF", "WT", "EE", "RA", "GI", "CS")


def _clean_latex_text(value: str) -> str:
    value = re.sub(r"%.*", "", value)
    value = value.replace("\n", " ")
    value = re.sub(r"\\texttt\{([^{}]*)\}", r"\1", value)
    value = re.sub(r"\\textsc\{([^{}]*)\}", r"\1", value)
    value = re.sub(r"\\emph\{([^{}]*)\}", r"\1", value)
    value = re.sub(r"\\[a-zA-Z]+", "", value)
    value = value.replace("~", " ")
    value = re.sub(r"\s+", " ", value)
    return value.strip()


def _read_braced(text: str, start: int) -> tuple[str, int]:
    if start >= len(text) or text[start] != "{":
        raise ValueError(f"expected '{{' at index {start}")
    depth = 0
    out: list[str] = []
    i = start
    while i < len(text):
        ch = text[i]
        if ch == "{" and (i == 0 or text[i - 1] != "\\"):
            depth += 1
            if depth > 1:
                out.append(ch)
        elif ch == "}" and (i == 0 or text[i - 1] != "\\"):
            depth -= 1
            if depth == 0:
                return "".join(out), i + 1
            out.append(ch)
        else:
            out.append(ch)
        i += 1
    raise ValueError("unterminated braced group")


def parse_evo_rules(tex_path: str | Path) -> list[RuleSpec]:
    path = Path(tex_path)
    text = path.read_text(encoding="utf-8")
    specs: list[RuleSpec] = []
    token = "\\EvoRule"
    cursor = 0
    while True:
        idx = text.find(token, cursor)
        if idx < 0:
            break
        # Skip the macro definition itself.
        if idx > 0 and text[idx - 1] == "w":
            cursor = idx + len(token)
            continue
        pos = idx + len(token)
        fields = []
        for _ in range(6):
            while pos < len(text) and text[pos].isspace():
                pos += 1
            if pos >= len(text) or text[pos] != "{":
                break
            field, pos = _read_braced(text, pos)
            fields.append(field)
        if len(fields) == 6:
            rule_id, title, constraint, applicability, evidence, validation = fields
            line_no = text[:idx].count("\n") + 1
            family = rule_id.split("-", 1)[0]
            specs.append(
                RuleSpec(
                    rule_id=_clean_latex_text(rule_id),
                    title=_clean_latex_text(title),
                    family=family,
                    constraint=_clean_latex_text(constraint),
                    applicability_text=_clean_latex_text(applicability),
                    evidence_contract_text=_clean_latex_text(evidence),
                    validation_obligation_text=_clean_latex_text(validation),
                    source_path=str(path),
                    source_span=f"L{line_no}",
                )
            )
        cursor = max(pos, idx + len(token))
    return specs


def validate_rule_catalog(rules: Iterable[RuleSpec]) -> None:
    rules = list(rules)
    ids = [rule.rule_id for rule in rules]
    duplicates = sorted({rule_id for rule_id in ids if ids.count(rule_id) > 1})
    if duplicates:
        raise ValueError(f"duplicate rule ids: {duplicates}")
    if len(rules) != EXPECTED_RULE_COUNT:
        raise ValueError(f"expected {EXPECTED_RULE_COUNT} rules, found {len(rules)}")
    unknown_families = sorted({rule.family for rule in rules if rule.family not in RULE_FAMILY_ORDER})
    if unknown_families:
        raise ValueError(f"unknown rule families: {unknown_families}")
    for rule in rules:
        if not all(
            [
                rule.constraint,
                rule.applicability_text,
                rule.evidence_contract_text,
                rule.validation_obligation_text,
            ]
        ):
            raise ValueError(f"rule {rule.rule_id} has an empty rho field")


def load_rule_catalog_from_supplement(tex_path: str | Path) -> list[RuleSpec]:
    rules = parse_evo_rules(tex_path)
    validate_rule_catalog(rules)
    return rules


def export_rule_catalog(rules: Iterable[RuleSpec], out_path: str | Path) -> None:
    rows = [
        {
            "rule_id": rule.rule_id,
            "title": rule.title,
            "family": rule.family,
            "constraint": rule.constraint,
            "applicability": rule.applicability_text,
            "evidence_contract": rule.evidence_contract_text,
            "validation_obligation": rule.validation_obligation_text,
            "source_path": rule.source_path,
            "source_span": rule.source_span,
        }
        for rule in rules
    ]
    Path(out_path).write_text(json.dumps(rows, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def family_counts(rules: Iterable[RuleSpec]) -> dict[str, int]:
    counts = {family: 0 for family in RULE_FAMILY_ORDER}
    for rule in rules:
        counts[rule.family] = counts.get(rule.family, 0) + 1
    return counts


def default_rule_catalog_path() -> Path:
    return Path(__file__).resolve().parents[1] / "data" / "rule_catalog.json"


def load_rule_catalog_from_json(json_path: str | Path) -> list[RuleSpec]:
    path = Path(json_path)
    payload = json.loads(path.read_text(encoding="utf-8"))
    rows = payload["rules"] if isinstance(payload, dict) else payload
    rules = [
        RuleSpec(
            rule_id=str(row["rule_id"]),
            title=str(row["title"]),
            family=str(row["family"]),
            constraint=str(row["constraint"]),
            applicability_text=str(row["applicability"]),
            evidence_contract_text=str(row["evidence_contract"]),
            validation_obligation_text=str(row["validation_obligation"]),
            source_path=str(row.get("source_path", "evoaegis-rule-catalog-v1")),
            source_span=str(row.get("source_span", row["rule_id"])),
        )
        for row in rows
    ]
    validate_rule_catalog(rules)
    return rules


def load_default_rule_catalog() -> list[RuleSpec]:
    return load_rule_catalog_from_json(default_rule_catalog_path())


def load_rule_catalog(path: str | Path | None = None) -> list[RuleSpec]:
    if path is None:
        return load_default_rule_catalog()
    target = Path(path)
    if target.suffix.lower() == ".json":
        return load_rule_catalog_from_json(target)
    return load_rule_catalog_from_supplement(target)
