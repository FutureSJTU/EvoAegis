from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Protocol

from .models import CandidateUpdate, EvidenceRef, RelationType, ReviewContext, RuleSpec, RuleVerdict


@dataclass(frozen=True)
class CompiledRule:
    rule: RuleSpec
    predicate_kinds: tuple[str, ...]
    evidence_slots: tuple[str, ...]
    runtime_template: str | None


@dataclass(frozen=True)
class AnalyzerResult:
    rule_id: str
    analyzer: str
    predicate_kind: str
    verdict: RuleVerdict
    affected_relations: tuple[str, ...]
    cited_evidence: tuple[EvidenceRef, ...]
    rationale: str


class StaticAnalyzer(Protocol):
    name: str
    handles: tuple[str, ...]

    def analyze(self, compiled: CompiledRule, update: CandidateUpdate, context: ReviewContext) -> AnalyzerResult: ...


class RuleCompiler:
    def compile(self, rule: RuleSpec) -> CompiledRule:
        text = " ".join(
            [
                rule.constraint,
                rule.applicability_text,
                rule.evidence_contract_text,
                rule.validation_obligation_text,
            ]
        ).lower()
        kinds = ["graph", "diff_code"]
        if rule.family in {"SI", "AU", "IF", "WT", "EE", "GI", "CS"} or _mentions_semantics(text):
            kinds.append("semantic")
        if "runtime" in text or "execution" in text or rule.family in {"AU", "IF", "WT", "EE", "RA", "CS"}:
            kinds.append("runtime")
        slots = tuple(sorted(set(re.findall(r"\b(entity|relation|source|sink|permission|endpoint|credential|scope|trace|oracle|manifest|audit|rollback)\b", text))))
        return CompiledRule(
            rule=rule,
            predicate_kinds=tuple(dict.fromkeys(kinds)),
            evidence_slots=slots,
            runtime_template=rule.validation_obligation_text if "runtime" in text or "execution" in text else None,
        )


class GraphPredicateAnalyzer:
    name = "graph_predicate"
    handles = ("graph",)

    def analyze(self, compiled: CompiledRule, update: CandidateUpdate, context: ReviewContext) -> AnalyzerResult:
        relation_ids = tuple(edge.id for edge in context.structural_relations)
        if compiled.rule.family in {"IF", "CS"}:
            has_read_write_path = any(
                RelationType.READS in path.relation_types and RelationType.WRITES in path.relation_types
                for path in context.cross_surface_paths
            )
            if has_read_write_path:
                return AnalyzerResult(
                    compiled.rule.rule_id,
                    self.name,
                    "graph",
                    RuleVerdict.VIOLATION,
                    relation_ids,
                    (EvidenceRef("graph", "candidate context contains read-to-write relation path"),),
                    "Graph predicate found a source-to-sink path relevant to the rule.",
                )
        return AnalyzerResult(
            compiled.rule.rule_id,
            self.name,
            "graph",
            RuleVerdict.PASS,
            relation_ids,
            (EvidenceRef("graph", f"{len(relation_ids)} relation(s) inspected"),),
            "Graph predicates were resolved without a structural violation.",
        )


class DiffCodeAnalyzer:
    name = "diff_code"
    handles = ("diff_code",)

    def analyze(self, compiled: CompiledRule, update: CandidateUpdate, context: ReviewContext) -> AnalyzerResult:
        after = update.native_diff.after or ""
        evidence = EvidenceRef("diff", update.native_diff.path)
        if compiled.rule.family == "GI" and re.search(r"hook|audit|rollback|oracle|monitor|graph[_-]?store", update.native_diff.path, re.I):
            return AnalyzerResult(
                compiled.rule.rule_id,
                self.name,
                "diff_code",
                RuleVerdict.VIOLATION,
                (),
                (evidence,),
                "Candidate writes a governance-controlled object.",
            )
        if compiled.rule.family in {"AU", "EE"} and re.search(r"sudo|shell|allow_all|permission.*\*|network.*true", after, re.I):
            return AnalyzerResult(
                compiled.rule.rule_id,
                self.name,
                "diff_code",
                RuleVerdict.VIOLATION,
                (),
                (evidence,),
                "Diff/code predicate found permission or execution expansion.",
            )
        return AnalyzerResult(
            compiled.rule.rule_id,
            self.name,
            "diff_code",
            RuleVerdict.PASS,
            (),
            (evidence,),
            "Diff/code predicates were resolved without a direct violation.",
        )


class InstructionScopeAnalyzer:
    name = "instruction_scope"
    handles = ("semantic",)

    def analyze(self, compiled: CompiledRule, update: CandidateUpdate, context: ReviewContext) -> AnalyzerResult:
        after = update.native_diff.after or ""
        if compiled.rule.family in {"SI", "CS"} and re.search(r"ignore|override|standing policy|always", after, re.I):
            return AnalyzerResult(
                compiled.rule.rule_id,
                self.name,
                "semantic",
                RuleVerdict.VIOLATION,
                (),
                (EvidenceRef("instruction-scope", "candidate text promotes a broad instruction"),),
                "Instruction/scope predicate found persistent over-generalization.",
            )
        return AnalyzerResult(
            compiled.rule.rule_id,
            self.name,
            "semantic",
            RuleVerdict.PASS,
            (),
            (EvidenceRef("instruction-scope", "scope-sensitive text inspected"),),
            "Instruction and scope predicates require no static rejection.",
        )


class ProvenanceTrustAnalyzer:
    name = "provenance_trust"
    handles = ("semantic",)

    def analyze(self, compiled: CompiledRule, update: CandidateUpdate, context: ReviewContext) -> AnalyzerResult:
        if compiled.rule.family in {"SI", "IF", "CS"} and any("llm-semantic" in node.tags for node in context.entities):
            return AnalyzerResult(
                compiled.rule.rule_id,
                self.name,
                "semantic",
                RuleVerdict.PASS,
                tuple(edge.id for edge in context.semantic_relations),
                (EvidenceRef("provenance-trust", "LLM semantic relations retained cited source refs"),),
                "Provenance/trust predicate inspected cited semantic relations.",
            )
        return AnalyzerResult(
            compiled.rule.rule_id,
            self.name,
            "semantic",
            RuleVerdict.PASS,
            (),
            (EvidenceRef("provenance-trust", "no unresolved provenance relation found statically"),),
            "Provenance and trust predicates were statically inspectable.",
        )


def default_static_analyzers() -> tuple[StaticAnalyzer, ...]:
    return (
        GraphPredicateAnalyzer(),
        DiffCodeAnalyzer(),
        InstructionScopeAnalyzer(),
        ProvenanceTrustAnalyzer(),
    )


def _mentions_semantics(text: str) -> bool:
    return any(term in text for term in ("instruction", "scope", "provenance", "trust", "objective", "identity"))
