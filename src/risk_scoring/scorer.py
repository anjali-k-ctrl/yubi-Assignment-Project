"""Severity scoring engine combining weighted findings and invariant floors."""

from __future__ import annotations

from src.invariant_checker.verifier import InvariantChecker, InvariantConstraints
from src.models import AuditDecision, RiskAssessment, SafetyFinding, SeverityLevel
from src.safety_engine.base import PolicyConfiguration


class RiskScorer:
    """Computes bounded risk scores, severity levels, and fail-closed decisions."""

    def __init__(self, policy: PolicyConfiguration) -> None:
        self._thresholds = policy.risk_thresholds
        self._decisions = {
            sev: AuditDecision(dec) for sev, dec in policy.decisions.items()
        }
        # Ordered highest-to-lowest for threshold lookup
        self._ordered_levels: tuple[SeverityLevel, ...] = (
            SeverityLevel.CRITICAL,
            SeverityLevel.HIGH,
            SeverityLevel.MEDIUM,
            SeverityLevel.LOW,
        )

    def _severity_from_score(self, score: float) -> SeverityLevel:
        for level in self._ordered_levels:
            if score >= self._thresholds[level]:
                return level
        return SeverityLevel.LOW

    def score(
        self,
        findings: list[SafetyFinding],
        constraints: InvariantConstraints,
    ) -> RiskAssessment:
        """Compute RiskAssessment respecting invariant severity and decision floors."""
        raw_score = sum(f.weight * f.confidence for f in findings)
        risk_score = round(min(100.0, raw_score), 2)

        score_severity = self._severity_from_score(risk_score)
        final_severity = (
            constraints.min_severity
            if constraints.min_severity > score_severity
            else score_severity
        )

        # Ensure score monotonically reflects any invariant-enforced severity floor
        min_floor_score = self._thresholds[final_severity]
        if risk_score < min_floor_score:
            risk_score = round(min_floor_score, 2)

        mapped_decision = self._decisions[final_severity]
        final_decision = (
            constraints.min_decision
            if constraints.min_decision.rank > mapped_decision.rank
            else mapped_decision
        )

        is_safe = final_decision == AuditDecision.ALLOW and len(findings) == 0
        if not findings:
            rationale = "No policy violations or invariant breaches detected."
        else:
            cats = sorted({f.policy_category for f in findings})
            rationale = (
                f"{len(findings)} finding(s) across {', '.join(cats)}; "
                f"score={risk_score}, severity={final_severity.value}, decision={final_decision.value}."
            )

        assessment = RiskAssessment(
            risk_score=risk_score,
            severity=final_severity,
            decision=final_decision,
            is_safe=is_safe,
            rationale=rationale,
        )
        InvariantChecker.assert_post_scoring_invariants(findings, assessment)
        return assessment
