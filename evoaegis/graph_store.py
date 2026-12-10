from __future__ import annotations

import dataclasses
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .graph import CandidateGraph, HarnessRelationGraph
from .models import CandidateUpdate, GraphDelta, stable_json_hash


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


@dataclass(frozen=True)
class GraphEvent:
    event_id: str
    candidate_update_id: str
    base_version: str
    new_version: str | None
    added_nodes: tuple[str, ...]
    added_edges: tuple[str, ...]
    deprecated_nodes: tuple[str, ...]
    deprecated_edges: tuple[str, ...]
    timestamp_utc: str
    status: str


class GraphEventStore:
    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        self.graph: HarnessRelationGraph | None = None
        self.events: list[GraphEvent] = []
        self._staged: dict[str, GraphDelta] = {}

    @property
    def event_log_path(self) -> Path:
        return self.root / "events.jsonl"

    @property
    def graph_path(self) -> Path:
        return self.root / "graph.json"

    def initialize(self, graph: HarnessRelationGraph) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        self.graph = graph
        self._write_graph(graph)

    def stage(self, update: CandidateUpdate, delta: GraphDelta | CandidateGraph) -> GraphEvent:
        if isinstance(delta, CandidateGraph):
            delta = delta.delta
        base_version = self.graph.version if self.graph is not None else update.base_harness_version
        event = GraphEvent(
            event_id=f"graph-event-{stable_json_hash([update.update_id, update.candidate_hash, base_version])[:12]}",
            candidate_update_id=update.update_id,
            base_version=base_version,
            new_version=None,
            added_nodes=tuple(node.id for node in delta.add_nodes),
            added_edges=tuple(edge.id for edge in delta.add_edges),
            deprecated_nodes=delta.deprecate_nodes,
            deprecated_edges=delta.deprecate_edges,
            timestamp_utc=_utc_now(),
            status="staged",
        )
        self._staged[event.event_id] = delta
        self._append_event(event)
        return event

    def discard(self, event_id: str) -> GraphEvent:
        prior = self._find_event(event_id)
        self._staged.pop(event_id, None)
        event = GraphEvent(**{**prior.__dict__, "timestamp_utc": _utc_now(), "status": "discarded"})
        self._append_event(event)
        return event

    def commit(self, event_id: str) -> GraphEvent:
        if self.graph is None:
            raise RuntimeError("GraphEventStore.initialize must be called before commit")
        prior = self._find_event(event_id)
        delta = self._staged.pop(event_id)
        new_version = f"{self.graph.version}+{prior.candidate_update_id}"
        self.graph = self.graph.apply_delta(delta, new_version=new_version)
        event = GraphEvent(**{**prior.__dict__, "new_version": new_version, "timestamp_utc": _utc_now(), "status": "committed"})
        self._append_event(event)
        self._write_graph(self.graph)
        return event

    def _append_event(self, event: GraphEvent) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        self.events.append(event)
        with self.event_log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(_jsonable(event), ensure_ascii=False, sort_keys=True) + "\n")

    def _find_event(self, event_id: str) -> GraphEvent:
        for event in reversed(self.events):
            if event.event_id == event_id and event.status == "staged":
                return event
        raise KeyError(f"No staged graph event: {event_id}")

    def _write_graph(self, graph: HarnessRelationGraph) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        self.graph_path.write_text(json.dumps(_jsonable(graph), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
