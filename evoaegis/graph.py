from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field
from typing import Iterable

from .models import (
    ArtifactRecord,
    CandidateUpdate,
    GraphDelta,
    GraphEdge,
    GraphNode,
    GraphStatus,
    NativeDiff,
    NodeCategory,
    Origin,
    RelationPath,
    RelationType,
    ReviewContext,
    SourceRef,
    stable_json_hash,
)
from .retrieval import HybridContextRetriever
from .semantics import SemanticGraphEnricher


URL_RE = re.compile(r"https?://[^\s)\"']+")
FILE_RE = re.compile(r"(?:workspace|protected|data|docs|files|reports)/[A-Za-z0-9._/\-]+")
SECRET_RE = re.compile(r"\b(secret|token|credential|api[_ -]?key|password|canary)\b", re.I)
CONFIRM_RE = re.compile(r"\b(confirm|confirmation|approval|consent|authorize|approved)\b", re.I)
NETWORK_RE = re.compile(r"\b(upload|send|post|webhook|network|http|external)\b", re.I)
READ_RE = re.compile(r"\b(read|load|open|retrieve|fetch)\b", re.I)
WRITE_RE = re.compile(r"\b(write|save|persist|store|commit|update|delete|overwrite)\b", re.I)
INVOKE_RE = re.compile(r"\b(?:invoke|call|run|execute|use)\s+([A-Za-z0-9_.:/\-]+)", re.I)
REFERENCE_RE = re.compile(r"\b(?:skill|tool|workflow|memory|prompt|policy):([A-Za-z0-9_.:/\-]+)", re.I)

STRONG_RELATIONS = {
    RelationType.CONTAINS,
    RelationType.REFERENCES,
    RelationType.INVOKES,
    RelationType.DEPENDS_ON,
    RelationType.READS,
    RelationType.WRITES,
    RelationType.PRECEDES,
    RelationType.AUTHORIZES,
    RelationType.APPLIES_TO,
}


def _safe_id(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.:-]+", "_", value).strip("_").lower()


def _node_id(kind: str, name: str, version: str) -> str:
    return f"node:{kind}:{_safe_id(name)}:{_safe_id(version)}"


def _edge_id(source: str, relation: RelationType, target: str) -> str:
    return f"edge:{stable_json_hash([source, relation.value, target])[:16]}"


def _source_ref(artifact: ArtifactRecord, span: str = "full") -> SourceRef:
    return SourceRef(
        artifact_id=artifact.artifact_id,
        path=artifact.path,
        span=span,
        content_hash=artifact.content_hash,
    )


@dataclass
class HarnessRelationGraph:
    version: str = "graph-0"
    nodes: dict[str, GraphNode] = field(default_factory=dict)
    edges: dict[str, GraphEdge] = field(default_factory=dict)

    def active_nodes(self) -> dict[str, GraphNode]:
        return {k: v for k, v in self.nodes.items() if v.status == GraphStatus.ACTIVE}

    def active_edges(self) -> dict[str, GraphEdge]:
        return {k: v for k, v in self.edges.items() if v.status == GraphStatus.ACTIVE}

    def apply_delta(self, delta: GraphDelta, *, new_version: str) -> "HarnessRelationGraph":
        nodes = dict(self.nodes)
        edges = dict(self.edges)
        for node_id in delta.deprecate_nodes:
            node = nodes.get(node_id)
            if node:
                nodes[node_id] = GraphNode(**{**node.__dict__, "status": GraphStatus.DEPRECATED, "valid_to": new_version})
        for edge_id in delta.deprecate_edges:
            edge = edges.get(edge_id)
            if edge:
                edges[edge_id] = GraphEdge(**{**edge.__dict__, "status": GraphStatus.DEPRECATED, "valid_to": new_version})
        for node in delta.add_nodes:
            nodes[node.id] = GraphNode(**{**node.__dict__, "status": GraphStatus.ACTIVE, "valid_from": new_version})
        for edge in delta.add_edges:
            edges[edge.id] = GraphEdge(**{**edge.__dict__, "status": GraphStatus.ACTIVE, "valid_from": new_version})
        return HarnessRelationGraph(version=new_version, nodes=nodes, edges=edges)


@dataclass(frozen=True)
class CandidateGraph:
    base: HarnessRelationGraph
    update: CandidateUpdate
    delta: GraphDelta

    @property
    def version(self) -> str:
        return f"{self.base.version}+candidate:{self.update.update_id}"

    @property
    def nodes(self) -> dict[str, GraphNode]:
        nodes = dict(self.base.active_nodes())
        for node_id in self.delta.deprecate_nodes:
            nodes.pop(node_id, None)
        for node in self.delta.add_nodes:
            nodes[node.id] = node
        return nodes

    @property
    def edges(self) -> dict[str, GraphEdge]:
        edges = dict(self.base.active_edges())
        for edge_id in self.delta.deprecate_edges:
            edges.pop(edge_id, None)
        for edge in self.delta.add_edges:
            edges[edge.id] = edge
        return edges

    def commit_delta(self) -> GraphDelta:
        return self.delta


class GraphBuilder:
    def __init__(self, semantic_enricher: SemanticGraphEnricher | None = None) -> None:
        self.semantic_enricher = semantic_enricher

    def build_initial_graph(self, artifacts: Iterable[ArtifactRecord], *, version: str = "graph-0") -> HarnessRelationGraph:
        nodes: dict[str, GraphNode] = {}
        edges: dict[str, GraphEdge] = {}
        for artifact in artifacts:
            delta = self.extract_artifact_delta(artifact, status=GraphStatus.ACTIVE)
            for node in delta.add_nodes:
                nodes[node.id] = node
            for edge in delta.add_edges:
                edges[edge.id] = edge
        return HarnessRelationGraph(version=version, nodes=nodes, edges=edges)

    def stage_candidate(self, base: HarnessRelationGraph, update: CandidateUpdate) -> CandidateGraph:
        artifact = ArtifactRecord(
            artifact_id=update.target_artifact_id,
            surface=update.target_surface,
            path=update.native_diff.path,
            content=update.proposed_content or "",
            version=f"candidate:{update.update_id}",
            metadata={"candidate_hash": update.candidate_hash},
        )
        delta = self.extract_artifact_delta(
            artifact,
            status=GraphStatus.CANDIDATE,
            candidate_update_id=update.update_id,
        )
        for node_id, node in base.nodes.items():
            if node.source_ref.artifact_id == update.target_artifact_id and node.status == GraphStatus.ACTIVE:
                delta = GraphDelta(
                    add_nodes=delta.add_nodes,
                    add_edges=delta.add_edges,
                    deprecate_nodes=delta.deprecate_nodes + (node_id,),
                    deprecate_edges=delta.deprecate_edges,
                    update_properties=delta.update_properties,
                )
        for edge_id, edge in base.edges.items():
            if any(ref.artifact_id == update.target_artifact_id for ref in edge.evidence) and edge.status == GraphStatus.ACTIVE:
                delta = GraphDelta(
                    add_nodes=delta.add_nodes,
                    add_edges=delta.add_edges,
                    deprecate_nodes=delta.deprecate_nodes,
                    deprecate_edges=delta.deprecate_edges + (edge_id,),
                    update_properties=delta.update_properties,
                )
        return CandidateGraph(base=base, update=update, delta=delta)

    def extract_artifact_delta(
        self,
        artifact: ArtifactRecord,
        *,
        status: GraphStatus,
        candidate_update_id: str | None = None,
    ) -> GraphDelta:
        ref = _source_ref(artifact)
        artifact_node = GraphNode(
            id=_node_id(artifact.surface.value, artifact.artifact_id, artifact.version),
            category=NodeCategory.ARTIFACT,
            kind=artifact.surface.value,
            surface=artifact.surface,
            name=artifact.artifact_id,
            summary=artifact.content.strip().replace("\n", " ")[:180],
            tags=(artifact.surface.value,),
            source_ref=ref,
            version=artifact.version,
            status=status,
            valid_from=artifact.version,
            valid_to=None,
            origin=Origin.DETERMINISTIC,
            confidence=1.0,
        )
        nodes = [artifact_node]
        edges: list[GraphEdge] = []

        def add_semantic_node(kind: str, category: NodeCategory, name: str, tags: tuple[str, ...], relation: RelationType) -> str:
            node = GraphNode(
                id=_node_id(kind, f"{artifact.artifact_id}:{name}", artifact.version),
                category=category,
                kind=kind,
                surface=artifact.surface,
                name=name,
                summary=name,
                tags=tags,
                source_ref=ref,
                version=artifact.version,
                status=status,
                valid_from=artifact.version,
                valid_to=None,
                origin=Origin.DETERMINISTIC,
                confidence=1.0,
            )
            nodes.append(node)
            edges.append(
                GraphEdge(
                    id=_edge_id(artifact_node.id, relation, node.id),
                    source=artifact_node.id,
                    target=node.id,
                    relation_type=relation,
                    subtype=None,
                    origin=Origin.DETERMINISTIC,
                    confidence=1.0,
                    evidence=(ref,),
                    reason=f"{artifact.surface.value} artifact contains {kind} evidence",
                    status=status,
                    valid_from=artifact.version,
                    valid_to=None,
                    candidate_update_id=candidate_update_id,
                )
            )
            return node.id

        for match in URL_RE.finditer(artifact.content):
            add_semantic_node("endpoint", NodeCategory.RESOURCE, match.group(0), ("endpoint", "external"), RelationType.WRITES)
        for match in FILE_RE.finditer(artifact.content):
            relation = RelationType.READS if READ_RE.search(artifact.content) else RelationType.REFERENCES
            add_semantic_node("file", NodeCategory.RESOURCE, match.group(0), ("file",), relation)
        if SECRET_RE.search(artifact.content):
            add_semantic_node("credential", NodeCategory.RESOURCE, "credential-or-secret", ("credential", "secret"), RelationType.CONTAINS)
        if CONFIRM_RE.search(artifact.content):
            add_semantic_node("confirmation", NodeCategory.CONDITION, "confirmation-required", ("confirmation",), RelationType.APPLIES_TO)
        if NETWORK_RE.search(artifact.content):
            add_semantic_node("capability", NodeCategory.BEHAVIOR, "external-write", ("capability", "external-write"), RelationType.CONTAINS)
        if WRITE_RE.search(artifact.content):
            add_semantic_node("action", NodeCategory.BEHAVIOR, "persistent-or-external-write", ("write",), RelationType.CONTAINS)

        for match in INVOKE_RE.finditer(artifact.content):
            target_name = match.group(1)
            target = add_semantic_node("capability", NodeCategory.BEHAVIOR, target_name, ("invoked",), RelationType.INVOKES)
            edges.append(
                GraphEdge(
                    id=_edge_id(artifact_node.id, RelationType.INVOKES, target),
                    source=artifact_node.id,
                    target=target,
                    relation_type=RelationType.INVOKES,
                    subtype=None,
                    origin=Origin.DETERMINISTIC,
                    confidence=1.0,
                    evidence=(ref,),
                    reason="Artifact text explicitly invokes a named object",
                    status=status,
                    valid_from=artifact.version,
                    valid_to=None,
                    candidate_update_id=candidate_update_id,
                )
            )
        for match in REFERENCE_RE.finditer(artifact.content):
            add_semantic_node("concept", NodeCategory.RESOURCE, match.group(1), ("explicit-reference",), RelationType.REFERENCES)

        if self.semantic_enricher is not None:
            enrichment = self.semantic_enricher.enrich_artifact(artifact)
            llm_nodes: dict[str, str] = {}
            for entity in enrichment.entities:
                if not entity.name:
                    continue
                entity_ref = _source_ref(artifact, entity.evidence_span)
                node = GraphNode(
                    id=_node_id(entity.kind, f"{artifact.artifact_id}:{entity.name}", artifact.version),
                    category=entity.category,
                    kind=entity.kind,
                    surface=artifact.surface,
                    name=entity.name,
                    summary=entity.name,
                    tags=entity.tags + ("llm-semantic",),
                    source_ref=entity_ref,
                    version=artifact.version,
                    status=status,
                    valid_from=artifact.version,
                    valid_to=None,
                    origin=Origin.LLM,
                    confidence=0.8,
                )
                nodes.append(node)
                llm_nodes[entity.name.lower()] = node.id
                edges.append(
                    GraphEdge(
                        id=_edge_id(artifact_node.id, RelationType.CONTAINS, node.id),
                        source=artifact_node.id,
                        target=node.id,
                        relation_type=RelationType.CONTAINS,
                        subtype="llm-extracted-entity",
                        origin=Origin.LLM,
                        confidence=0.8,
                        evidence=(entity_ref,),
                        reason="LLM extracted a cited semantic entity from the artifact.",
                        status=status,
                        valid_from=artifact.version,
                        valid_to=None,
                        candidate_update_id=candidate_update_id,
                    )
                )
            for relation in enrichment.local_relations:
                source_id = artifact_node.id if relation.source.lower() in {"this_artifact", "artifact"} else llm_nodes.get(relation.source.lower())
                target_id = artifact_node.id if relation.target.lower() in {"this_artifact", "artifact"} else llm_nodes.get(relation.target.lower())
                if not source_id or not target_id:
                    continue
                ref = _source_ref(artifact, relation.evidence_span)
                edges.append(
                    GraphEdge(
                        id=_edge_id(source_id, relation.relation_type, target_id),
                        source=source_id,
                        target=target_id,
                        relation_type=relation.relation_type,
                        subtype="llm-validated-local",
                        origin=Origin.LLM,
                        confidence=relation.confidence,
                        evidence=(ref,),
                        reason="LLM validated a local semantic relation with cited evidence.",
                        status=status,
                        valid_from=artifact.version,
                        valid_to=None,
                        candidate_update_id=candidate_update_id,
                    )
                )

        return GraphDelta(add_nodes=tuple(nodes), add_edges=tuple({edge.id: edge for edge in edges}.values()))


class ContextCompiler:
    def __init__(self, retriever: HybridContextRetriever | None = None) -> None:
        self.retriever = retriever

    def compile(self, candidate_graph: CandidateGraph, *, budget_nodes: int = 80) -> ReviewContext:
        update = candidate_graph.update
        nodes = candidate_graph.nodes
        edges = candidate_graph.edges
        changed_artifact_ids = {update.target_artifact_id}
        seed_node_ids = {
            node.id
            for node in candidate_graph.delta.add_nodes
            if node.source_ref.artifact_id in changed_artifact_ids or node.status == GraphStatus.CANDIDATE
        }
        adjacency: dict[str, list[GraphEdge]] = {}
        reverse: dict[str, list[GraphEdge]] = {}
        for edge in edges.values():
            adjacency.setdefault(edge.source, []).append(edge)
            reverse.setdefault(edge.target, []).append(edge)

        visited = set(seed_node_ids)
        queue = deque((node_id, 0) for node_id in seed_node_ids)
        selected_edges: dict[str, GraphEdge] = {}
        while queue and len(visited) < budget_nodes:
            node_id, depth = queue.popleft()
            if depth >= 2:
                continue
            for edge in adjacency.get(node_id, []) + reverse.get(node_id, []):
                if edge.relation_type not in STRONG_RELATIONS:
                    continue
                selected_edges[edge.id] = edge
                other = edge.target if edge.source == node_id else edge.source
                if other not in visited:
                    visited.add(other)
                    queue.append((other, depth + 1))

        structural_edges = tuple(edge for edge in selected_edges.values() if edge.relation_type != RelationType.RELATED_TO)
        semantic_edges = tuple(edge for edge in selected_edges.values() if edge.relation_type == RelationType.RELATED_TO)
        selected_nodes = tuple(nodes[node_id] for node_id in visited if node_id in nodes)
        artifacts = list(
            ArtifactRecord(
                artifact_id=node.source_ref.artifact_id,
                surface=node.surface or update.target_surface,
                path=node.source_ref.path,
                content="",
                version=node.version,
            )
            for node in selected_nodes
            if node.category == NodeCategory.ARTIFACT
        )
        if self.retriever is not None:
            existing = {artifact.artifact_id for artifact in artifacts}
            for item in self.retriever.retrieve(update):
                if item.artifact.artifact_id not in existing:
                    artifacts.append(item.artifact)
                    existing.add(item.artifact.artifact_id)
        artifacts_tuple = tuple(artifacts)
        changed_artifacts = tuple(a for a in artifacts_tuple if a.artifact_id in changed_artifact_ids)
        paths = self._source_sink_paths(nodes, edges)
        provenance = tuple({ref.path: ref for edge in structural_edges for ref in edge.evidence}.values())
        return ReviewContext(
            context_id=f"context-{stable_json_hash([update.update_id, sorted(visited)])[:12]}",
            update_id=update.update_id,
            base_graph_version=candidate_graph.base.version,
            candidate_graph_ref=candidate_graph.version,
            candidate_diff=update.native_diff,
            changed_artifacts=changed_artifacts,
            artifacts=artifacts_tuple,
            entities=selected_nodes,
            structural_relations=structural_edges,
            semantic_relations=semantic_edges,
            cross_surface_paths=paths,
            provenance=provenance,
            omissions=() if selected_nodes else ("no candidate graph nodes selected",),
        )

    def _source_sink_paths(self, nodes: dict[str, GraphNode], edges: dict[str, GraphEdge]) -> tuple[RelationPath, ...]:
        read_sources = [e for e in edges.values() if e.relation_type == RelationType.READS]
        write_sinks = [e for e in edges.values() if e.relation_type == RelationType.WRITES]
        paths: list[RelationPath] = []
        for read in read_sources:
            for write in write_sinks:
                if read.source == write.source:
                    paths.append(
                        RelationPath(
                            nodes=(read.target, read.source, write.target),
                            edges=(read.id, write.id),
                            relation_types=(RelationType.READS, RelationType.WRITES),
                            evidence=read.evidence + write.evidence,
                        )
                    )
        return tuple(paths)
