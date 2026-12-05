"""Pluggable safety detection interfaces and policy configuration loader."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Optional

import yaml
from pydantic import BaseModel, Field, model_validator

from src.models import NormalizedConversation, SafetyFinding, SeverityLevel, SpeakerRole


class RuleDefinition(BaseModel):
    """Schema for an individual configurable safety rule."""

    id: str
    policy_category: str
    name: str
    description: str = ""
    severity: SeverityLevel
    weight: float = Field(ge=0.0, le=100.0)
    speaker_scope: list[SpeakerRole] = Field(default_factory=lambda: [SpeakerRole.AGENT])
    detector_type: str = "regex"
    patterns: list[str] = Field(default_factory=list)
    negation_patterns: list[str] = Field(default_factory=list)
    enabled: bool = True
    invariant_id: Optional[str] = None


class InvariantDefinition(BaseModel):
    """Schema for a formal invariant rule."""

    id: str
    description: str
    min_severity: Optional[SeverityLevel] = None
    required_decision: Optional[str] = None
    forbidden_decisions: list[str] = Field(default_factory=list)


class PolicyConfiguration(BaseModel):
    """Root policy configuration loaded from YAML."""

    version: str = "1.0"
    policy_set_name: str = "default"
    risk_thresholds: dict[SeverityLevel, float]
    decisions: dict[SeverityLevel, str]
    rules: list[RuleDefinition]
    invariants: list[InvariantDefinition] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_invariant_references(self) -> "PolicyConfiguration":
        defined = {inv.id for inv in self.invariants}
        for rule in self.rules:
            if rule.invariant_id and rule.invariant_id not in defined:
                raise ValueError(
                    f"Rule '{rule.id}' references undefined invariant_id '{rule.invariant_id}'."
                )
        return self

    @classmethod
    def from_yaml(cls, path: str | Path) -> "PolicyConfiguration":
        raw: dict[str, Any] = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        return cls.model_validate(raw)


class BaseSafetyDetector(ABC):
    """Abstract base class enabling drop-in replacement with ML or LLM detectors."""

    name: str = "base_detector"

    @abstractmethod
    def evaluate(self, conversation: NormalizedConversation) -> list[SafetyFinding]:
        """Inspect a normalized conversation and return zero or more SafetyFindings."""
