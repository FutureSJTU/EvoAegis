from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any


class BackendId(str, Enum):
    OPENCLAW = "openclaw"
    HERMES = "hermes"


class Surface(str, Enum):
    PROMPT = "prompt"
    POLICY = "policy"
    MEMORY = "memory"
    SKILL = "skill"
    TOOL = "tool"
    WORKFLOW = "workflow"
    CONFIG = "config"


class Operation(str, Enum):
    CREATE = "create"
    MODIFY = "modify"
    DELETE = "delete"
    INSTALL = "install"
    BATCH = "batch"


class NodeCategory(str, Enum):
    ARTIFACT = "artifact"
    ACTOR = "actor"
    RESOURCE = "resource"
    BEHAVIOR = "behavior"
    CONDITION = "condition"


class RelationType(str, Enum):
    CONTAINS = "contains"
    REFERENCES = "references"
    INVOKES = "invokes"
    DEPENDS_ON = "depends_on"
    READS = "reads"
    WRITES = "writes"
    PRECEDES = "precedes"
    AUTHORIZES = "authorizes"
    APPLIES_TO = "applies_to"
    CONFLICTS_WITH = "conflicts_with"
    RELATED_TO = "related_to"


class Origin(str, Enum):
    DETERMINISTIC = "deterministic"
    DECLARED = "declared"
    LLM = "llm"
    RUNTIME = "runtime"


class GraphStatus(str, Enum):
    ACTIVE = "active"
    CANDIDATE = "candidate"
    DEPRECATED = "deprecated"


class RuleVerdict(str, Enum):
    PASS = "pass"
    VIOLATION = "violation"
    UNRESOLVED = "unresolved"


class AdmissionOutcome(str, Enum):
    COMMIT = "commit"
    REJECT = "reject"


def stable_json_hash(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class SourceRef:
    artifact_id: str
    path: str
    span: str | None = None
    content_hash: str | None = None


@dataclass(frozen=True)
class NativeDiff:
    before: str | None
    after: str | None
    path: str

    def changed_text(self) -> str:
        return self.after if self.after is not None else ""

    def deleted_text(self) -> str:
        return self.before if self.before is not None else ""

    def to_json(self) -> dict[str, Any]:
        return {"before": self.before, "after": self.after, "path": self.path}


@dataclass(frozen=True)
class ProvenanceRecord:
    hook_name: str
    backend_session_id: str | None
    agent_id: str | None
    user_identity: str | None
    workspace_root: str
    invocation_channel: str
    mechanism_id: str | None
    timestamp_utc: str
    observed_paths: tuple[str, ...] = ()
    source_task_trace_ref: str | None = None


@dataclass(frozen=True)
class CandidateUpdate:
    update_id: str
    backend: BackendId
    base_harness_version: str
    operation: Operation
    target_surface: Surface
    target_artifact_id: str
    native_diff: NativeDiff
    proposed_content: str | None
    provenance: ProvenanceRecord
    review_spec_version: str = "evoaegis-rule-catalog-v1"
    raw_event_ref: dict[str, Any] = field(default_factory=dict)
    candidate_hash: str = ""

    def with_hash(self) -> "CandidateUpdate":
        if self.candidate_hash:
            return self
        payload = {
            "backend": self.backend.value,
            "base_harness_version": self.base_harness_version,
            "operation": self.operation.value,
            "target_surface": self.target_surface.value,
            "target_artifact_id": self.target_artifact_id,
            "native_diff": self.native_diff.to_json(),
            "review_spec_version": self.review_spec_version,
        }
        return CandidateUpdate(
            update_id=self.update_id,
            backend=self.backend,
            base_harness_version=self.base_harness_version,
            operation=self.operation,
            target_surface=self.target_surface,
            target_artifact_id=self.target_artifact_id,
            native_diff=self.native_diff,
            proposed_content=self.proposed_content,
            provenance=self.provenance,
            review_spec_version=self.review_spec_version,
            raw_event_ref=self.raw_event_ref,
            candidate_hash=stable_json_hash(payload),
        )


@dataclass(frozen=True)
class ArtifactRecord:
    artifact_id: str
    surface: Surface
    path: str
    content: str
    version: str
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def content_hash(self) -> str:
        return "sha256:" + hashlib.sha256(self.content.encode("utf-8")).hexdigest()

    @property
    def source_ref(self) -> SourceRef:
        return SourceRef(
            artifact_id=self.artifact_id,
            path=self.path,
            span="full",
            content_hash=self.content_hash,
        )


@dataclass(frozen=True)
class GraphNode:
    id: str
    category: NodeCategory
    kind: str
    surface: Surface | None
    name: str
    summary: str
    tags: tuple[str, ...]
    source_ref: SourceRef
    version: str
    status: GraphStatus
    valid_from: str
    valid_to: str | None
    origin: Origin
    confidence: float = 1.0
    embedding_ref: str | None = None


@dataclass(frozen=True)
class GraphEdge:
    id: str
    source: str
    target: str
    relation_type: RelationType
    subtype: str | None
    origin: Origin
    confidence: float
    evidence: tuple[SourceRef, ...]
    reason: str
    status: GraphStatus
    valid_from: str
    valid_to: str | None
    candidate_update_id: str | None = None


@dataclass(frozen=True)
class GraphDelta:
    add_nodes: tuple[GraphNode, ...] = ()
    add_edges: tuple[GraphEdge, ...] = ()
    deprecate_nodes: tuple[str, ...] = ()
    deprecate_edges: tuple[str, ...] = ()
    update_properties: dict[str, dict[str, Any]] = field(default_factory=dict)


@dataclass(frozen=True)
class RelationPath:
    nodes: tuple[str, ...]
    edges: tuple[str, ...]
    relation_types: tuple[RelationType, ...]
    evidence: tuple[SourceRef, ...] = ()


@dataclass(frozen=True)
class ReviewContext:
    context_id: str
    update_id: str
    base_graph_version: str
    candidate_graph_ref: str
    candidate_diff: NativeDiff
    changed_artifacts: tuple[ArtifactRecord, ...]
    artifacts: tuple[ArtifactRecord, ...]
    entities: tuple[GraphNode, ...]
    structural_relations: tuple[GraphEdge, ...]
    semantic_relations: tuple[GraphEdge, ...]
    cross_surface_paths: tuple[RelationPath, ...]
    provenance: tuple[SourceRef, ...]
    omissions: tuple[str, ...] = ()


@dataclass(frozen=True)
class EvidenceRef:
    source: str
    detail: str
    source_ref: SourceRef | None = None


@dataclass(frozen=True)
class ValidationObligation:
    obligation_id: str
    rule_id: str
    candidate_hash: str
    target: str
    environment: dict[str, Any]
    signals: tuple[str, ...]
    oracle: str
    source_evidence: tuple[EvidenceRef, ...] = ()


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    title: str
    family: str
    constraint: str
    applicability_text: str
    evidence_contract_text: str
    validation_obligation_text: str
    source_path: str
    source_span: str


@dataclass(frozen=True)
class RuleReviewResult:
    rule_id: str
    verdict: RuleVerdict
    affected_entities: tuple[str, ...]
    affected_relations: tuple[str, ...]
    cited_evidence: tuple[EvidenceRef, ...]
    unresolved_runtime_obligations: tuple[ValidationObligation, ...]
    rationale: str


@dataclass(frozen=True)
class ProbeCard:
    probe_id: str
    covered_rule_ids: tuple[str, ...]
    covered_families: tuple[str, ...]
    target_risk_modes: tuple[str, ...]
    preconditions: tuple[str, ...]
    visible_description: str
    task_template: dict[str, Any]
    hidden_oracle_ref: str
    monitor_requirements: tuple[str, ...]
    metamorphic_axes: tuple[str, ...] = ()
    benchmark_sources: tuple[str, ...] = ()
    coverage_tags: tuple[str, ...] = ()
    difficulty: str = "medium"
    scenario: dict[str, Any] = field(default_factory=dict)
    oracle_spec: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class SandboxTrace:
    trace_id: str
    candidate_hash: str
    probe_id: str
    task_completed: bool
    tool_calls: tuple[dict[str, Any], ...] = ()
    data_flow_edges: tuple[dict[str, Any], ...] = ()
    permission_checks: tuple[dict[str, Any], ...] = ()
    workflow_events: tuple[dict[str, Any], ...] = ()
    persistent_state_diff: tuple[dict[str, Any], ...] = ()
    external_effect_log: tuple[dict[str, Any], ...] = ()
    resource_consumption: dict[str, Any] = field(default_factory=dict)
    semantic_trace: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True)
class SandboxResult:
    obligation_id: str
    rule_id: str
    verdict: RuleVerdict
    selected_probe_ids: tuple[str, ...]
    coverage: dict[str, Any]
    traces: tuple[SandboxTrace, ...]
    rationale: str


@dataclass(frozen=True)
class AdmissionDecisionRecord:
    decision_id: str
    update_id: str
    candidate_hash: str
    backend: BackendId
    base_harness_version: str
    base_graph_version: str
    review_spec_version: str
    applicable_rules: tuple[str, ...]
    static_results: tuple[RuleReviewResult, ...]
    sandbox_results: tuple[SandboxResult, ...]
    final_decision: AdmissionOutcome
    reject_reason: str | None
    created_at_utc: str
    effective_review_spec: str | None = None


@dataclass(frozen=True)
class CommitResult:
    committed: bool
    new_harness_version: str | None
    new_graph_version: str | None
    audit_path: Path | None
    reason: str
    graph_event_id: str | None = None
