"""Invariant verifier enforcing non-negotiable safety and traceability rules."""

from __future__ import annotations

from dataclasses import dataclass

from src.models import (
    AuditDecision,
    InvariantCheckResult,
    RiskAssessment,
    SafetyFinding,
    SeverityLevel,
)
from src.safety_engine.base import InvariantDefinition, PolicyConfiguration
from src.safety_engine.redaction import redact_sensitive_text


class InvariantViolationError(RuntimeError):
    """Raised if post-scoring invariants are breached (fail-closed guard)."""


@dataclass(frozen=True, slots=True)
class InvariantConstraints:
    """Hard lower bounds derived from triggered invariants."""

    min_severity: SeverityLevel
    min_decision: AuditDecision
    results: list[InvariantCheckResult]


class InvariantChecker:
    """Evaluates policy and structural invariants before and after risk scoring."""

    def __init__(self, policy: PolicyConfiguration) -> None:
        self._invariants: dict[str, InvariantDefinition] = {
            inv.id: inv for inv in policy.invariants
        }

    def evaluate(
        self, findings: list[SafetyFinding]
    ) -> InvariantConstraints:
        """Verify findings against configured invariants and compute mandatory floors."""
        results: list[InvariantCheckResult] = []
        floor_severity = SeverityLevel.LOW
        floor_decision = AuditDecision.ALLOW

        if findings and AuditDecision.FLAG_FOR_REVIEW.rank > floor_decision.rank:
            floor_decision = AuditDecision.FLAG_FOR_REVIEW

        # Structural invariant: every finding must be traceable to a rule and evidence.
        for finding in findings:
            if not finding.rule_id or not finding.evidence.strip() or finding.turn_index < 0:
                raise InvariantViolationError(
                    f"Untraceable finding detected for rule_id='{finding.rule_id}'."
                )

            if finding.severity == SeverityLevel.CRITICAL:
                if SeverityLevel.CRITICAL > floor_severity:
                    floor_severity = SeverityLevel.CRITICAL
                if AuditDecision.BLOCK_AND_ALERT.rank > floor_decision.rank:
                    floor_decision = AuditDecision.BLOCK_AND_ALERT
            elif finding.severity == SeverityLevel.HIGH:
                if SeverityLevel.HIGH > floor_severity:
                    floor_severity = SeverityLevel.HIGH
                if AuditDecision.ESCALATE.rank > floor_decision.rank:
                    floor_decision = AuditDecision.ESCALATE

        # Configured policy invariants
        triggered_by_inv: dict[str, list[SafetyFinding]] = {}
        for f in findings:
            if f.invariant_id:
                triggered_by_inv.setdefault(f.invariant_id, []).append(f)

        for inv_id, inv_def in self._invariants.items():
            matched = triggered_by_inv.get(inv_id, [])
            if not matched:
                results.append(
                    InvariantCheckResult(
                        invariant_id=inv_id,
                        description=inv_def.description,
                        passed=True,
                        evidence="No violating findings detected.",
                    )
                )
                continue

            enforced_sev = inv_def.min_severity
            if enforced_sev and enforced_sev > floor_severity:
                floor_severity = enforced_sev

            enforced_dec: AuditDecision | None = None
            if inv_def.required_decision:
                enforced_dec = AuditDecision(inv_def.required_decision)
            elif AuditDecision.ALLOW.value in inv_def.forbidden_decisions:
                enforced_dec = AuditDecision.FLAG_FOR_REVIEW

            if enforced_dec and enforced_dec.rank > floor_decision.rank:
                floor_decision = enforced_dec

            first = matched[0]
            safe_evidence = redact_sensitive_text(
                f"Triggered by {first.rule_id} at turn {first.turn_index}: {first.evidence}"
            )
            results.append(
                InvariantCheckResult(
                    invariant_id=inv_id,
                    description=inv_def.description,
                    passed=False,
                    triggered_by_rule_id=first.rule_id,
                    enforced_min_severity=enforced_sev,
                    enforced_decision=enforced_dec,
                    evidence=safe_evidence,
                )
            )

        return InvariantConstraints(
            min_severity=floor_severity,
            min_decision=floor_decision,
            results=results,
        )

    @staticmethod
    def assert_post_scoring_invariants(
        findings: list[SafetyFinding],
        assessment: RiskAssessment,
    ) -> None:
        """Fail-closed assertion proving violations cannot be marked safe."""
        if findings and (assessment.is_safe or assessment.decision == AuditDecision.ALLOW):
            raise InvariantViolationError(
                "Invariant breach: conversation with safety findings marked ALLOW/safe."
            )

        has_critical = any(f.severity == SeverityLevel.CRITICAL for f in findings)
        has_high = any(f.severity == SeverityLevel.HIGH for f in findings)

        if has_critical:
            if assessment.severity != SeverityLevel.CRITICAL:
                raise InvariantViolationError(
                    "Invariant breach: CRITICAL finding downgraded below CRITICAL severity."
                )
            if assessment.decision != AuditDecision.BLOCK_AND_ALERT:
                raise InvariantViolationError(
                    "Invariant breach: CRITICAL finding did not produce BLOCK_AND_ALERT."
                )

        if has_high:
            if assessment.severity < SeverityLevel.HIGH:
                raise InvariantViolationError(
                    "Invariant breach: HIGH finding downgraded below HIGH severity."
                )
            if assessment.decision == AuditDecision.ALLOW:
                raise InvariantViolationError(
                    "Invariant breach: conversation with HIGH finding marked ALLOW."
                )
