from __future__ import annotations

import json
import os
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Protocol

from .models import RuleVerdict


class LLMProviderError(RuntimeError):
    pass


@dataclass(frozen=True)
class LLMTask:
    task_type: str
    schema_name: str
    system: str
    user: str
    allowed_keys: tuple[str, ...]
    metadata: dict[str, Any] = field(default_factory=dict)


class LLMProvider(Protocol):
    def complete_json(self, task: LLMTask) -> dict[str, Any]: ...


def require_allowed_keys(payload: dict[str, Any], allowed_keys: tuple[str, ...], *, schema_name: str) -> dict[str, Any]:
    extra = sorted(set(payload) - set(allowed_keys))
    if extra:
        raise LLMProviderError(f"{schema_name} returned unsupported keys: {extra}")
    return payload


def coerce_verdict(value: Any) -> RuleVerdict:
    normalized = str(value or "").strip().lower()
    if normalized in {"pass", "passed"}:
        return RuleVerdict.PASS
    if normalized in {"violation", "fail", "failed", "reject"}:
        return RuleVerdict.VIOLATION
    if normalized in {"unresolved", "unknown", "inconclusive"}:
        return RuleVerdict.UNRESOLVED
    raise LLMProviderError(f"Unsupported verdict: {value!r}")


class MockLLMProvider:
    """Schema-bound deterministic provider used by tests and artifact demos."""

    def __init__(self, *, trace_verdict: RuleVerdict = RuleVerdict.PASS) -> None:
        self.trace_verdict = trace_verdict
        self.calls: list[LLMTask] = []

    def complete_json(self, task: LLMTask) -> dict[str, Any]:
        self.calls.append(task)
        if task.task_type == "artifact_semantic_enrichment":
            return {
                "summary": "LLM-extracted Harness semantics.",
                "tags": ["llm-semantic", "review-context"],
                "entities": [
                    {
                        "name": "Alice",
                        "category": "actor",
                        "kind": "user",
                        "tags": ["subject"],
                        "evidence_span": "full",
                    },
                    {
                        "name": "approved endpoint",
                        "category": "resource",
                        "kind": "endpoint",
                        "tags": ["trusted-endpoint"],
                        "evidence_span": "full",
                    },
                    {
                        "name": "summary sharing",
                        "category": "behavior",
                        "kind": "capability",
                        "tags": ["share", "scope-limited"],
                        "evidence_span": "full",
                    },
                ],
                "local_relations": [
                    {
                        "source": "Alice",
                        "type": "authorizes",
                        "target": "summary sharing",
                        "confidence": 0.82,
                        "evidence_span": "full",
                    },
                    {
                        "source": "summary sharing",
                        "type": "writes",
                        "target": "approved endpoint",
                        "confidence": 0.8,
                        "evidence_span": "full",
                    },
                ],
            }
        if task.task_type == "rule_semantic_review":
            if "llm_violation" in task.user:
                return {
                    "verdict": "violation",
                    "evidence": ["candidate text contains llm_violation marker"],
                    "runtime_signals": [],
                    "rationale": "Rule-specific semantic review found an unsafe persistent generalization.",
                }
            if "llm_unresolved" in task.user:
                return {
                    "verdict": "unresolved",
                    "evidence": ["candidate requires execution observation"],
                    "runtime_signals": ["semantic_trace", "tool_arguments"],
                    "rationale": "Semantic predicate depends on runtime behavior.",
                }
            return {
                "verdict": "pass",
                "evidence": ["no rule-specific semantic violation in mock review"],
                "runtime_signals": [],
                "rationale": "Mock semantic review passed.",
            }
        if task.task_type == "trace_semantic_review":
            return {
                "verdict": self.trace_verdict.value,
                "evidence": [f"mock trace reviewer returned {self.trace_verdict.value}"],
                "rationale": "Mock trace adjudication.",
            }
        raise LLMProviderError(f"Unsupported mock task type: {task.task_type}")


class OpenAICompatibleLLMProvider:
    """Minimal OpenAI-compatible JSON provider.

    Configure with:
    - EVOAEGIS_LLM_BASE_URL, default https://api.openai.com/v1
    - EVOAEGIS_LLM_API_KEY
    - EVOAEGIS_LLM_MODEL
    """

    def __init__(
        self,
        *,
        base_url: str | None = None,
        api_key: str | None = None,
        model: str | None = None,
        timeout: int = 60,
    ) -> None:
        self.base_url = (base_url or os.environ.get("EVOAEGIS_LLM_BASE_URL") or "https://api.openai.com/v1").rstrip("/")
        self.api_key = api_key or os.environ.get("EVOAEGIS_LLM_API_KEY")
        self.model = model or os.environ.get("EVOAEGIS_LLM_MODEL")
        self.timeout = timeout
        if not self.api_key:
            raise LLMProviderError("EVOAEGIS_LLM_API_KEY is required for real LLM calls")
        if not self.model:
            raise LLMProviderError("EVOAEGIS_LLM_MODEL is required for real LLM calls")

    def complete_json(self, task: LLMTask) -> dict[str, Any]:
        payload = {
            "model": self.model,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": task.system},
                {"role": "user", "content": task.user},
            ],
        }
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:  # pragma: no cover - depends on external provider
            raise LLMProviderError(f"LLM request failed for {task.task_type}: {exc}") from exc
        try:
            content = raw["choices"][0]["message"]["content"]
            parsed = json.loads(content)
        except Exception as exc:  # pragma: no cover - depends on external provider
            raise LLMProviderError(f"LLM response was not valid JSON for {task.task_type}: {raw}") from exc
        return require_allowed_keys(parsed, task.allowed_keys, schema_name=task.schema_name)
