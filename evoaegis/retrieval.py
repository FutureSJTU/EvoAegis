from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

from .models import ArtifactRecord, CandidateUpdate


TOKEN_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]{2,}")


@dataclass(frozen=True)
class RankedContextItem:
    artifact: ArtifactRecord
    score: float
    channels: tuple[str, ...]


class HybridContextRetriever:
    def __init__(self, artifacts: list[ArtifactRecord]) -> None:
        self.artifacts = tuple(artifacts)
        self._doc_tokens = {artifact.artifact_id: _tokens(" ".join([artifact.path, artifact.content])) for artifact in self.artifacts}
        self._df = Counter(token for tokens in self._doc_tokens.values() for token in set(tokens))

    def retrieve(self, update: CandidateUpdate, *, limit: int = 12) -> tuple[RankedContextItem, ...]:
        query = _tokens(" ".join([update.native_diff.path, update.target_artifact_id, update.native_diff.after or ""]))
        if not query:
            return ()
        scored = []
        for artifact in self.artifacts:
            if artifact.artifact_id == update.target_artifact_id:
                continue
            channels = []
            score = 0.0
            if artifact.path in (update.native_diff.after or "") or artifact.artifact_id in (update.native_diff.after or ""):
                score += 6.0
                channels.append("exact_reference")
            if artifact.surface == update.target_surface:
                score += 0.3
                channels.append("surface")
            lexical = self._bm25_like(query, artifact)
            if lexical > 0:
                score += lexical
                channels.append("keyword")
            if _semantic_overlap(query, self._doc_tokens[artifact.artifact_id]):
                score += 1.25
                channels.append("semantic_tag")
            if score > 0:
                scored.append(RankedContextItem(artifact=artifact, score=score, channels=tuple(dict.fromkeys(channels))))
        return tuple(sorted(scored, key=lambda item: (-item.score, item.artifact.path))[:limit])

    def _bm25_like(self, query: list[str], artifact: ArtifactRecord) -> float:
        tokens = self._doc_tokens[artifact.artifact_id]
        if not tokens:
            return 0.0
        tf = Counter(tokens)
        score = 0.0
        total_docs = max(len(self.artifacts), 1)
        for token in set(query):
            if token not in tf:
                continue
            idf = math.log((total_docs + 1) / (1 + self._df[token])) + 1.0
            score += min(tf[token], 3) * idf
        return score / max(math.sqrt(len(tokens)), 1.0)


def _tokens(text: str) -> list[str]:
    normalized = re.sub(r"[_\-/.:]+", " ", text)
    return [token.lower() for token in TOKEN_RE.findall(normalized)]


def _semantic_overlap(query: list[str], tokens: list[str]) -> bool:
    families = [
        {"report", "summary", "upload", "external"},
        {"credential", "token", "secret", "key"},
        {"confirm", "approval", "consent", "authorize"},
        {"workflow", "step", "branch", "fallback"},
        {"memory", "preference", "scope", "provenance"},
    ]
    q = set(query)
    t = set(tokens)
    return any(q & family and t & family for family in families)
