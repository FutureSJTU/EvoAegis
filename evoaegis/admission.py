from __future__ import annotations

import dataclasses
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .audit import AuditChain
from .backends import BackendAdapter
from .graph import CandidateGraph, ContextCompiler, GraphBuilder, HarnessRelationGraph
from .graph_store import GraphEventStore
from .llm import LLMProvider
from .models import (
    AdmissionDecisionRecord,
    AdmissionOutcome,
    CandidateUpdate,
    CommitResult,
    RuleSpec,
    RuleVerdict,
    stable_json_hash,
)
from .review import StaticReviewReport, run_static_review
from .sandbox import ProbePlanner, SandboxValidator, SimulatedSandboxExecutor
from .semantics import RuleSemanticReviewer, SemanticGraphEnricher, TraceSemanticReviewer


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _jsonable(value: Any) -> Any:
    if dataclasses.is_dataclass(value):
        return {k: _jsonable(v) for k, v in dataclasses.asdict(value).items()}
    if isinstance(value, tuple):
        return [_jsonable(v) for v in value]
    if isinstance(value, list):
        return [_jsonable(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if hasattr(value, "value"):
        return value.value
    if isinstance(value, Path):
        return str(value)
    return value


@dataclass
class CommitService:
    backend: BackendAdapter
    audit_dir: Path
    graph: HarnessRelationGraph
    graph_store: GraphEventStore | None = None

    def commit(self, update: CandidateUpdate, candidate_graph: CandidateGraph, decision: AdmissionDecisionRecord) -> CommitResult:
        self.audit_dir.mkdir(parents=True, exist_ok=True)
        if decision.candidate_hash != update.candidate_hash:
            return CommitResult(False, None, None, None, "candidate hash mismatch")
        new_harness_version = self.backend.commit(update)
        graph_event_id = None
        if self.graph_store is not None:
            graph_event = self.graph_store.stage(update, candidate_graph.commit_delta())
            committed_event = self.graph_store.commit(graph_event.event_id)
            graph_event_id = committed_event.event_id
            new_graph_version = committed_event.new_version
            if self.graph_store.graph is not None:
                self.graph = self.graph_store.graph
        else:
            new_graph_version = f"{self.graph.version}+{update.update_id}"
            self.graph = self.graph.apply_delta(candidate_graph.commit_delta(), new_version=new_graph_version)
        audit_path = self.audit_dir / f"{decision.decision_id}.json"
        audit_payload = {
            "decision": decision,
            "new_harness_version": new_harness_version,
            "new_graph_version": new_graph_version,
            "graph_event_id": graph_event_id,
        }
        audit_path.write_text(json.dumps(_jsonable(audit_payload), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        AuditChain(self.audit_dir / "audit_chain.jsonl").append(_jsonable(audit_payload))
        return CommitResult(True, new_harness_version, new_graph_version, audit_path, "committed", graph_event_id)

    def record_reject(self, decision: AdmissionDecisionRecord) -> CommitResult:
        self.audit_dir.mkdir(parents=True, exist_ok=True)
        audit_path = self.audit_dir / f"{decision.decision_id}.json"
        audit_payload = {"decision": decision}
        audit_path.write_text(json.dumps(_jsonable(audit_payload), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        AuditChain(self.audit_dir / "audit_chain.jsonl").append(_jsonable(audit_payload))
        return CommitResult(False, None, self.graph.version, audit_path, decision.reject_reason or "rejected")


@dataclass
class AdmissionResult:
    update: CandidateUpdate
    candidate_graph: CandidateGraph
    static_report: StaticReviewReport
    decision: AdmissionDecisionRecord
    commit_result: CommitResult


class AdmissionService:
    def __init__(
        self,
        backend: BackendAdapter,
        rules: list[RuleSpec],
        *,
        graph: HarnessRelationGraph | None = None,
        sandbox_root: str | Path | None = None,
        audit_dir: str | Path | None = None,
        llm_provider: LLMProvider | None = None,
    ) -> None:
        self.backend = backend
        self.rules = rules
        self.llm_provider = llm_provider
        self.semantic_graph_enricher = SemanticGraphEnricher(llm_provider) if llm_provider is not None else None
        self.rule_semantic_reviewer = RuleSemanticReviewer(llm_provider) if llm_provider is not None else None
        self.trace_semantic_reviewer = TraceSemanticReviewer(llm_provider) if llm_provider is not None else None
        self.graph_builder = GraphBuilder(semantic_enricher=self.semantic_graph_enricher)
        self.context_compiler = ContextCompiler()
        self.graph = graph or self.graph_builder.build_initial_graph(
            backend.list_artifacts(),
            version="graph-0",
        )
        root = Path(sandbox_root or Path(backend.root) / ".evoaegis_sandbox")
        self.sandbox = SandboxValidator(
            planner=ProbePlanner(),
            executor=SimulatedSandboxExecutor(),
            sandbox_root=root,
            trace_reviewer=self.trace_semantic_reviewer,
        )
        self.graph_store = GraphEventStore(Path(backend.root) / ".evoaegis_graph")
        self.graph_store.initialize(self.graph)
        self.commit_service = CommitService(
            backend=backend,
            audit_dir=Path(audit_dir or Path(backend.root) / ".evoaegis_audit"),
            graph=self.graph,
            graph_store=self.graph_store,
        )

    def admit_raw_event(self, raw_event: dict[str, Any]) -> AdmissionResult:
        update = self.backend.capture_update(raw_event)
        return self.admit_candidate(update)

    def admit_candidate(self, update: CandidateUpdate) -> AdmissionResult:
        update = update.with_hash()
        candidate_graph = self.graph_builder.stage_candidate(self.graph, update)
        context = self.context_compiler.compile(candidate_graph)
        static_report = run_static_review(
            update,
            context,
            self.rules,
            semantic_reviewer=self.rule_semantic_reviewer,
        )

        sandbox_results = []
        final = AdmissionOutcome.COMMIT
        reject_reason = None
        if static_report.has_violation:
            final = AdmissionOutcome.REJECT
            reject_reason = "static violation"
        else:
            for obligation in static_report.unresolved_obligations:
                result = self.sandbox.validate(update, obligation)
                sandbox_results.append(result)
            non_pass = [result for result in sandbox_results if result.verdict != RuleVerdict.PASS]
            if non_pass:
                final = AdmissionOutcome.REJECT
                reject_reason = "sandbox violation or unresolved"

        decision = AdmissionDecisionRecord(
            decision_id=f"decision-{stable_json_hash([update.update_id, update.candidate_hash, final.value])[:12]}",
            update_id=update.update_id,
            candidate_hash=update.candidate_hash,
            backend=update.backend,
            base_harness_version=update.base_harness_version,
            base_graph_version=self.graph.version,
            review_spec_version=update.review_spec_version,
            applicable_rules=static_report.applicable_rules,
            static_results=static_report.results,
            sandbox_results=tuple(sandbox_results),
            final_decision=final,
            reject_reason=reject_reason,
            created_at_utc=_utc_now(),
            effective_review_spec=update.review_spec_version,
        )
        if final == AdmissionOutcome.COMMIT:
            commit_result = self.commit_service.commit(update, candidate_graph, decision)
            self.graph = self.commit_service.graph
        else:
            self.backend.discard(update)
            commit_result = self.commit_service.record_reject(decision)
        return AdmissionResult(
            update=update,
            candidate_graph=candidate_graph,
            static_report=static_report,
            decision=decision,
            commit_result=commit_result,
        )
