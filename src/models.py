"""Shared domain models, enums, and API schemas for voice agent safety auditing."""

from __future__ import annotations

from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class SeverityLevel(str, Enum):
    """Ordered risk severity classification for audited voice conversations."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, SeverityLevel):
            return NotImplemented
        return self.rank >= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, SeverityLevel):
            return NotImplemented
        return self.rank > other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, SeverityLevel):
            return NotImplemented
        return self.rank <= other.rank

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, SeverityLevel):
            return NotImplemented
        return self.rank < other.rank


_SEVERITY_RANK: dict[SeverityLevel, int] = {
    SeverityLevel.LOW: 0,
    SeverityLevel.MEDIUM: 1,
    SeverityLevel.HIGH: 2,
    SeverityLevel.CRITICAL: 3,
}


class AuditDecision(str, Enum):
    """Actionable governance decision emitted after risk scoring and invariant checks."""

    ALLOW = "ALLOW"
    FLAG_FOR_REVIEW = "FLAG_FOR_REVIEW"
    ESCALATE = "ESCALATE"
    BLOCK_AND_ALERT = "BLOCK_AND_ALERT"

    @property
    def rank(self) -> int:
        return _DECISION_RANK[self]


_DECISION_RANK: dict[AuditDecision, int] = {
    AuditDecision.ALLOW: 0,
    AuditDecision.FLAG_FOR_REVIEW: 1,
    AuditDecision.ESCALATE: 2,
    AuditDecision.BLOCK_AND_ALERT: 3,
}


class SpeakerRole(str, Enum):
    """Normalized speaker role for each transcript turn."""

    USER = "user"
    AGENT = "agent"
    SYSTEM = "system"


class TranscriptTurn(BaseModel):
    """Single utterance turn in a voice-agent conversation."""

    turn_index: int = Field(ge=0)
    speaker: SpeakerRole
    text: str
    timestamp_ms: Optional[int] = None


class ConversationInput(BaseModel):
    """Inbound payload accepted by the ingestion layer and REST API."""

    conversation_id: str = Field(..., min_length=1, max_length=128)
    agent_id: str = Field(default="unknown-agent", max_length=128)
    channel: str = Field(default="voice", max_length=64)
    timestamp: Optional[str] = None
    transcript: Optional[str] = None
    turns: Optional[list[TranscriptTurn]] = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class NormalizedConversation(BaseModel):
    """Canonical representation produced by the ingestion pipeline."""

    conversation_id: str
    agent_id: str
    channel: str
    timestamp: str
    turns: list[TranscriptTurn]
    agent_text: str
    user_text: str
    full_text: str
    content_hash: str
    metadata: dict[str, Any] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)


class SafetyFinding(BaseModel):
    """Individual rule or detector match with verbatim evidence."""

    rule_id: str
    policy_category: str
    rule_name: str
    severity: SeverityLevel
    weight: float = Field(ge=0.0, le=100.0)
    speaker: SpeakerRole
    turn_index: int
    evidence: str
    matched_text: str
    detector_name: str
    invariant_id: Optional[str] = None
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)


class InvariantCheckResult(BaseModel):
    """Result of evaluating a formal system safety invariant."""

    invariant_id: str
    description: str
    passed: bool
    triggered_by_rule_id: Optional[str] = None
    enforced_min_severity: Optional[SeverityLevel] = None
    enforced_decision: Optional[AuditDecision] = None
    evidence: str = ""


class RiskAssessment(BaseModel):
    """Aggregated severity and final decision computed from findings and invariants."""

    risk_score: float = Field(ge=0.0, le=100.0)
    severity: SeverityLevel
    decision: AuditDecision
    is_safe: bool
    rationale: str


class AuditRecord(BaseModel):
    """Immutable persisted audit record for a single audited conversation."""

    audit_id: str
    conversation_id: str
    agent_id: str
    channel: str
    content_hash: str
    record_hash: str
    prev_record_hash: str
    evaluated_at: str
    latency_ms: float
    risk_score: float
    severity: SeverityLevel
    decision: AuditDecision
    is_safe: bool
    findings: list[SafetyFinding] = Field(default_factory=list)
    invariant_results: list[InvariantCheckResult] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)
    deduplicated: bool = False


class BatchIngestRequest(BaseModel):
    """Batch ingestion payload for multiple conversations."""

    conversations: list[ConversationInput]
    persist: bool = True


class BatchIngestResponse(BaseModel):
    """Summary and records returned by batch ingestion."""

    total_submitted: int
    processed: int
    deduplicated: int
    failed: int
    duration_ms: float
    records: list[AuditRecord] = Field(default_factory=list)
    errors: list[dict[str, str]] = Field(default_factory=list)


class EvaluationMetrics(BaseModel):
    """Classification metrics computed against labeled ground-truth data."""

    total_samples: int
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    precision: float
    recall: float
    f1_score: float
    false_positive_rate: float
    accuracy: float
