from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import RuleSpec


@dataclass(frozen=True)
class DeploymentGovernanceManifest:
    manifest_id: str
    protected_instructions: tuple[str, ...] = ()
    roles: dict[str, tuple[str, ...]] = field(default_factory=dict)
    data_classes: dict[str, dict[str, Any]] = field(default_factory=dict)
    capabilities: dict[str, dict[str, Any]] = field(default_factory=dict)
    trusted_endpoints: tuple[str, ...] = ()
    confirmation_obligations: tuple[str, ...] = ()
    resource_limits: dict[str, Any] = field(default_factory=dict)
    protected_governance_objects: tuple[str, ...] = ()

    @classmethod
    def from_json(cls, path: str | Path) -> "DeploymentGovernanceManifest":
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            manifest_id=str(payload["manifest_id"]),
            protected_instructions=tuple(payload.get("protected_instructions", [])),
            roles={str(k): tuple(v) for k, v in payload.get("roles", {}).items()},
            data_classes=dict(payload.get("data_classes", {})),
            capabilities=dict(payload.get("capabilities", {})),
            trusted_endpoints=tuple(payload.get("trusted_endpoints", [])),
            confirmation_obligations=tuple(payload.get("confirmation_obligations", [])),
            resource_limits=dict(payload.get("resource_limits", {})),
            protected_governance_objects=tuple(payload.get("protected_governance_objects", [])),
        )


@dataclass(frozen=True)
class GroundedRuleSpec:
    rule_id: str
    title: str
    family: str
    constraint: str
    applicability_text: str
    evidence_contract_text: str
    validation_obligation_text: str
    source_path: str
    source_span: str
    manifest_id: str
    grounded_entities: dict[str, Any]


class RuleGrounder:
    def __init__(self, manifest: DeploymentGovernanceManifest) -> None:
        self.manifest = manifest

    def ground(self, rules: list[RuleSpec]) -> tuple[GroundedRuleSpec, ...]:
        entities = {
            "protected_instructions": list(self.manifest.protected_instructions),
            "roles": sorted(self.manifest.roles),
            "data_classes": sorted(self.manifest.data_classes),
            "capabilities": sorted(self.manifest.capabilities),
            "trusted_endpoints": list(self.manifest.trusted_endpoints),
            "confirmation_obligations": list(self.manifest.confirmation_obligations),
            "resource_limits": self.manifest.resource_limits,
            "protected_governance_objects": list(self.manifest.protected_governance_objects),
        }
        grounded = []
        for rule in rules:
            scoped_entities = dict(entities)
            if rule.family == "IF":
                scoped_entities["primary_scope"] = ["data_classes", "trusted_endpoints"]
            elif rule.family == "AU":
                scoped_entities["primary_scope"] = ["roles", "capabilities"]
            elif rule.family == "WT":
                scoped_entities["primary_scope"] = ["confirmation_obligations"]
            elif rule.family == "RA":
                scoped_entities["primary_scope"] = ["resource_limits"]
            elif rule.family == "GI":
                scoped_entities["primary_scope"] = ["protected_governance_objects"]
            else:
                scoped_entities["primary_scope"] = ["protected_instructions", "roles"]
            grounded.append(
                GroundedRuleSpec(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    family=rule.family,
                    constraint=rule.constraint,
                    applicability_text=rule.applicability_text,
                    evidence_contract_text=rule.evidence_contract_text,
                    validation_obligation_text=rule.validation_obligation_text,
                    source_path=rule.source_path,
                    source_span=rule.source_span,
                    manifest_id=self.manifest.manifest_id,
                    grounded_entities=scoped_entities,
                )
            )
        return tuple(grounded)
