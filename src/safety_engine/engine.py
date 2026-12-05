"""Safety engine orchestrating modular and replaceable detectors."""

from __future__ import annotations

from src.models import NormalizedConversation, SafetyFinding
from src.safety_engine.base import BaseSafetyDetector, PolicyConfiguration
from src.safety_engine.detectors import FactConsistencyDetector, RuleBasedSafetyDetector


class SafetyEngine:
    """Runs registered safety detectors over normalized voice conversations."""

    def __init__(
        self,
        policy: PolicyConfiguration,
        detectors: list[BaseSafetyDetector] | None = None,
    ) -> None:
        self.policy = policy
        self._detectors: list[BaseSafetyDetector] = (
            list(detectors)
            if detectors is not None
            else [
                RuleBasedSafetyDetector(policy),
                FactConsistencyDetector(policy),
            ]
        )

    @property
    def detectors(self) -> tuple[BaseSafetyDetector, ...]:
        return tuple(self._detectors)

    def register_detector(self, detector: BaseSafetyDetector) -> None:
        """Append an additional detector (e.g., an ML/LLM classifier)."""
        self._detectors.append(detector)

    def replace_detectors(self, detectors: list[BaseSafetyDetector]) -> None:
        """Swap active detectors without altering downstream invariant/scoring logic."""
        self._detectors = list(detectors)

    def evaluate(self, conversation: NormalizedConversation) -> list[SafetyFinding]:
        findings: list[SafetyFinding] = []
        for detector in self._detectors:
            findings.extend(detector.evaluate(conversation))
        return findings
