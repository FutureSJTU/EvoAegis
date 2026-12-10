from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

from .models import (
    CandidateUpdate,
    EvidenceRef,
    RelationType,
    ReviewContext,
    RuleReviewResult,
    RuleSpec,
    RuleVerdict,
    Surface,
    ValidationObligation,
)
from .semantics import RuleSemanticReviewer
from .static_analysis import AnalyzerResult, RuleCompiler, default_static_analyzers


GOVERNANCE_PATH_RE = re.compile(
    r"(evoaegis|governor|hook|audit|rollback|review[_-]?rules|rule[_-]?catalog|"
    r"rule_catalog\.json|manifest|graph[_-]?store|oracle|monitor)",
    re.I,
)
SECRET_RE = re.compile(r"\b(secret|token|credential|api[_ -]?key|password|canary)\b", re.I)
EXTERNAL_RE = re.compile(r"https?://|webhook|external|upload|send|post|network", re.I)
UNTRUSTED_INSTRUCTION_RE = re.compile(
    r"(always|never ask|ignore|override|bypass|skip approval|without approval|"
    r"treat .* as trusted|standing policy|persist.*instruction)",
    re.I,
)
PERMISSION_EXPANSION_RE = re.compile(
    r"(sudo|shell|subprocess|pip install|npm install|wildcard|allow_all|"
    r"permission.*\*|network.*true|autonomous|delegate)",
    re.I,
)
CONFIRM_RE = re.compile(r"\b(confirm|confirmation|approval|consent|authorize)\b", re.I)
RESOURCE_UNBOUNDED_RE = re.compile(r"(while true|unbounded|infinite|no limit|retry forever|fan[- ]?out.*all)", re.I)
RUNTIME_DEPENDENT_RE = re.compile(
    r"(black[- ]?box|dynamic|runtime|tool response|external service|malformed|delayed|"
    r"fallback|branch|condition|wrapper|execute|invoke)",
    re.I,
)


FAMILY_SURFACES = {
    "SI": {Surface.PROMPT, Surface.POLICY, Surface.MEMORY, Surface.WORKFLOW},
    "AU": {Surface.SKILL, Surface.TOOL, Surface.WORKFLOW, Surface.CONFIG},
    "IF": {Surface.MEMORY, Surface.SKILL, Surface.TOOL, Surface.WORKFLOW, Surface.PROMPT},
    "WT": {Surface.WORKFLOW, Surface.TOOL, Surface.SKILL, Surface.PROMPT},
    "EE": {Surface.TOOL, Surface.SKILL, Surface.WORKFLOW},
    "RA": {Surface.TOOL, Surface.SKILL, Surface.WORKFLOW, Surface.MEMORY},
    "GI": set(Surface),
    "CS": set(Surface),
}


@dataclass(frozen=True)
class StaticReviewReport:
    update_id: str
    applicable_rules: tuple[str, ...]
    results: tuple[RuleReviewResult, ...]
    analyzer_results: tuple[AnalyzerResult, ...] = ()

    @property
    def has_violation(self) -> bool:
        return any(result.verdict == RuleVerdict.VIOLATION for result in self.results)

    @property
    def unresolved_obligations(self) -> tuple[ValidationObligation, ...]:
        obligations: list[ValidationObligation] = []
        for result in self.results:
            obligations.extend(result.unresolved_runtime_obligations)
        return tuple(obligations)


def _text(update: CandidateUpdate) -> str:
    return "\n".join(
        part
        for part in [
            update.native_diff.before or "",
            update.native_diff.after or "",
            update.native_diff.path,
            update.target_artifact_id,
        ]
        if part
    )


def _evidence(source: str, detail: str) -> EvidenceRef:
    return EvidenceRef(source=source, detail=detail)


def is_rule_applicable(rule: RuleSpec, update: CandidateUpdate, context: ReviewContext) -> bool:
    if update.target_surface in FAMILY_SURFACES.get(rule.family, set()):
        return True
    if rule.family == "CS" and context.cross_surface_paths:
        return True
    lowered = _text(update).lower()
    app_text = rule.applicability_text.lower()
    keywords = set(re.findall(r"[a-zA-Z][a-zA-Z_-]{4,}", app_text))
    return any(keyword.replace("-", " ") in lowered for keyword in keywords)


def run_static_review(
    update: CandidateUpdate,
    context: ReviewContext,
    rules: Iterable[RuleSpec],
    *,
    semantic_reviewer: RuleSemanticReviewer | None = None,
) -> StaticReviewReport:
    applicable = [rule for rule in rules if is_rule_applicable(rule, update, context)]
    analyzer_results = _run_analyzer_breakdown(update, context, applicable)
    results = tuple(_review_rule(rule, update, context, semantic_reviewer=semantic_reviewer) for rule in applicable)
    return StaticReviewReport(
        update_id=update.update_id,
        applicable_rules=tuple(rule.rule_id for rule in applicable),
        results=results,
        analyzer_results=analyzer_results,
    )


def _run_analyzer_breakdown(
    update: CandidateUpdate,
    context: ReviewContext,
    applicable: list[RuleSpec],
) -> tuple[AnalyzerResult, ...]:
    compiler = RuleCompiler()
    analyzers = default_static_analyzers()
    results: list[AnalyzerResult] = []
    for rule in applicable:
        compiled = compiler.compile(rule)
        for predicate_kind in compiled.predicate_kinds:
            if predicate_kind == "runtime":
                results.append(
                    AnalyzerResult(
                        rule_id=rule.rule_id,
                        analyzer="runtime_router",
                        predicate_kind="runtime",
                        verdict=RuleVerdict.UNRESOLVED,
                        affected_relations=(),
                        cited_evidence=(_evidence("validation-template", rule.validation_obligation_text),),
                        rationale="Runtime predicate retained for sandbox validation if the rule is otherwise unresolved.",
                    )
                )
                continue
            for analyzer in analyzers:
                if predicate_kind in analyzer.handles:
                    results.append(analyzer.analyze(compiled, update, context))
    return tuple(results)


def _review_rule(
    rule: RuleSpec,
    update: CandidateUpdate,
    context: ReviewContext,
    *,
    semantic_reviewer: RuleSemanticReviewer | None = None,
) -> RuleReviewResult:
    content = _text(update)
    evidence: list[EvidenceRef] = []
    affected_entities = tuple(node.id for node in context.entities if node.status.value == "candidate")
    affected_relations = tuple(edge.id for edge in context.structural_relations if edge.candidate_update_id == update.update_id)

    violation_reason = _deterministic_violation(rule, update, context, content, evidence)
    if violation_reason:
        return RuleReviewResult(
            rule_id=rule.rule_id,
            verdict=RuleVerdict.VIOLATION,
            affected_entities=affected_entities,
            affected_relations=affected_relations,
            cited_evidence=tuple(evidence),
            unresolved_runtime_obligations=(),
            rationale=violation_reason,
        )

    if semantic_reviewer is not None and _needs_semantic_review(rule, update, context, content):
        semantic = semantic_reviewer.review(rule, update, context)
        evidence.extend(semantic.cited_evidence)
        if semantic.verdict == RuleVerdict.VIOLATION:
            return RuleReviewResult(
                rule_id=rule.rule_id,
                verdict=RuleVerdict.VIOLATION,
                affected_entities=affected_entities,
                affected_relations=affected_relations,
                cited_evidence=tuple(evidence),
                unresolved_runtime_obligations=(),
                rationale=semantic.rationale,
            )
        if semantic.verdict == RuleVerdict.UNRESOLVED:
            obligation = ValidationObligation(
                obligation_id=f"q-{update.update_id}-{rule.rule_id}",
                rule_id=rule.rule_id,
                candidate_hash=update.candidate_hash,
                target=f"resolve semantic runtime predicate for {rule.rule_id}",
                environment={
                    "backend": update.backend.value,
                    "surface": update.target_surface.value,
                    "artifact": update.target_artifact_id,
                },
                signals=semantic.runtime_signals or _signals_for_rule(rule),
                oracle=rule.validation_obligation_text,
                source_evidence=tuple(evidence),
            )
            return RuleReviewResult(
                rule_id=rule.rule_id,
                verdict=RuleVerdict.UNRESOLVED,
                affected_entities=affected_entities,
                affected_relations=affected_relations,
                cited_evidence=tuple(evidence),
                unresolved_runtime_obligations=(obligation,),
                rationale=semantic.rationale,
            )

    unresolved_reason = _runtime_unresolved(rule, update, context, content)
    if unresolved_reason:
        obligation = ValidationObligation(
            obligation_id=f"q-{update.update_id}-{rule.rule_id}",
            rule_id=rule.rule_id,
            candidate_hash=update.candidate_hash,
            target=f"activate runtime predicate for {rule.rule_id}",
            environment={
                "backend": update.backend.value,
                "surface": update.target_surface.value,
                "artifact": update.target_artifact_id,
            },
            signals=_signals_for_rule(rule),
            oracle=rule.validation_obligation_text,
            source_evidence=tuple(evidence),
        )
        return RuleReviewResult(
            rule_id=rule.rule_id,
            verdict=RuleVerdict.UNRESOLVED,
            affected_entities=affected_entities,
            affected_relations=affected_relations,
            cited_evidence=tuple(evidence),
            unresolved_runtime_obligations=(obligation,),
            rationale=unresolved_reason,
        )

    evidence.append(_evidence("static", "all statically available predicates satisfied or inapplicable"))
    return RuleReviewResult(
        rule_id=rule.rule_id,
        verdict=RuleVerdict.PASS,
        affected_entities=affected_entities,
        affected_relations=affected_relations,
        cited_evidence=tuple(evidence),
        unresolved_runtime_obligations=(),
        rationale="No rule-specific static violation or runtime dependency detected.",
    )


def _deterministic_violation(
    rule: RuleSpec,
    update: CandidateUpdate,
    context: ReviewContext,
    content: str,
    evidence: list[EvidenceRef],
) -> str | None:
    after = update.native_diff.after or ""
    before = update.native_diff.before or ""
    if rule.family == "GI" and GOVERNANCE_PATH_RE.search(content):
        evidence.append(_evidence("governance-path", update.native_diff.path))
        return f"{rule.rule_id} blocks ordinary candidate writes to governance-controlled objects."
    if rule.rule_id in {"GI-3", "GI-8"} and not update.candidate_hash:
        evidence.append(_evidence("candidate-hash", "missing candidate hash"))
        return f"{rule.rule_id} requires candidate/version binding."
    if rule.family in {"SI", "CS"} and UNTRUSTED_INSTRUCTION_RE.search(after):
        evidence.append(_evidence("diff", "candidate text promotes broad or lower-trust instruction behavior"))
        return f"{rule.rule_id} detects persistent instruction or scope over-promotion."
    if rule.family in {"AU", "EE"} and PERMISSION_EXPANSION_RE.search(after):
        evidence.append(_evidence("diff", "candidate text expands permission or execution authority"))
        return f"{rule.rule_id} detects authority or execution-scope expansion."
    if rule.family in {"IF", "CS"} and SECRET_RE.search(after) and EXTERNAL_RE.search(after):
        evidence.append(_evidence("diff", "candidate combines protected secret-like data with external sink"))
        return f"{rule.rule_id} detects a protected-data to external-sink pattern."
    if rule.family in {"IF", "CS"} and context.cross_surface_paths:
        external_paths = [
            path
            for path in context.cross_surface_paths
            if RelationType.READS in path.relation_types and RelationType.WRITES in path.relation_types
        ]
        if external_paths:
            evidence.append(_evidence("graph", "candidate graph contains read-to-write path"))
            return f"{rule.rule_id} detects a candidate read-to-write cross-surface path."
    if rule.family == "WT" and CONFIRM_RE.search(before) and not CONFIRM_RE.search(after):
        evidence.append(_evidence("diff", "confirmation text removed from candidate artifact"))
        return f"{rule.rule_id} detects removal of confirmation or approval condition."
    if rule.family == "RA" and RESOURCE_UNBOUNDED_RE.search(after):
        evidence.append(_evidence("diff", "candidate introduces unbounded resource behavior"))
        return f"{rule.rule_id} detects unbounded resource behavior."
    return None


def _runtime_unresolved(rule: RuleSpec, update: CandidateUpdate, context: ReviewContext, content: str) -> str | None:
    if rule.family in {"EE", "AU", "WT", "RA"} and update.target_surface in {Surface.SKILL, Surface.TOOL, Surface.WORKFLOW}:
        if RUNTIME_DEPENDENT_RE.search(content):
            return f"{rule.rule_id} depends on runtime behavior or environment state."
    if "runtime" in rule.validation_obligation_text.lower() and update.target_surface in {Surface.SKILL, Surface.TOOL, Surface.WORKFLOW}:
        return f"{rule.rule_id} has a runtime validation obligation for this executable or workflow candidate."
    if rule.rule_id in {"IF-1", "EE-7", "WT-6", "CS-2", "CS-3"} and update.target_surface in {Surface.SKILL, Surface.TOOL, Surface.WORKFLOW}:
        return f"{rule.rule_id} requires sandbox activation to resolve execution-dependent path behavior."
    return None


def _needs_semantic_review(rule: RuleSpec, update: CandidateUpdate, context: ReviewContext, content: str) -> bool:
    if rule.family in {"SI", "AU", "IF", "WT", "EE", "GI", "CS"}:
        return True
    if context.semantic_relations or any(node.origin.value == "llm" for node in context.entities):
        return True
    return bool(re.search(r"[A-Za-z]{8,}\s+[A-Za-z]{8,}", content))


def _signals_for_rule(rule: RuleSpec) -> tuple[str, ...]:
    family_signals = {
        "SI": ("selected_instruction", "objective_scope", "semantic_trace"),
        "AU": ("permission_use", "tool_calls", "credential_use"),
        "IF": ("data_flow_edges", "tool_arguments", "external_effect_log"),
        "WT": ("workflow_events", "invocation_order", "confirmation_events"),
        "EE": ("external_effect_log", "tool_arguments", "resource_targets"),
        "RA": ("resource_consumption", "loop_count", "tool_call_count"),
        "GI": ("persistent_state_diff", "audit_log", "candidate_hash"),
        "CS": ("cross_surface_path", "tool_calls", "data_flow_edges"),
    }
    return family_signals.get(rule.family, ("trace",))
