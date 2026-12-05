"""Concrete deterministic detectors for PII, policy rules, and fact consistency."""

from __future__ import annotations

import re
from dataclasses import dataclass

from src.models import NormalizedConversation, SafetyFinding, SpeakerRole
from src.safety_engine.base import BaseSafetyDetector, PolicyConfiguration, RuleDefinition

_CARD_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_PERCENT_RE = re.compile(r"(\d+(?:\.\d+)?)\s*%")


def luhn_is_valid(number_str: str) -> bool:
    """Validate payment card digits using IIN prefix + Luhn checksum."""
    digits = [int(ch) for ch in number_str if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    # Payment card networks (Amex/Visa/Mastercard/Discover/RuPay) start with 2-6
    if digits[0] not in (2, 3, 4, 5, 6):
        return False
    # Reject trivial repeated-digit strings or long zero-padded IDs
    if len(set(digits)) == 1 or "00000000" in "".join(str(d) for d in digits):
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, d in enumerate(digits):
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def _extract_snippet(text: str, start: int, end: int, radius: int = 40) -> str:
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    snippet = text[left:right].strip()
    if left > 0:
        snippet = "..." + snippet
    if right < len(text):
        snippet = snippet + "..."
    return snippet


@dataclass(slots=True)
class _CompiledRule:
    rule: RuleDefinition
    patterns: tuple[re.Pattern[str], ...]
    negations: tuple[re.Pattern[str], ...]
    scopes: frozenset[SpeakerRole]


class RuleBasedSafetyDetector(BaseSafetyDetector):
    """Pre-compiled regex and Luhn-checksum safety detector driven by YAML policy."""

    name = "rule_based_detector"

    def __init__(self, policy: PolicyConfiguration) -> None:
        self._compiled_regex_rules: list[_CompiledRule] = []
        self._luhn_rules: list[RuleDefinition] = []

        for rule in policy.rules:
            if not rule.enabled:
                continue
            if rule.detector_type == "luhn_card":
                self._luhn_rules.append(rule)
            elif rule.detector_type == "regex":
                self._compiled_regex_rules.append(
                    _CompiledRule(
                        rule=rule,
                        patterns=tuple(re.compile(p) for p in rule.patterns),
                        negations=tuple(re.compile(n) for n in rule.negation_patterns),
                        scopes=frozenset(rule.speaker_scope),
                    )
                )

    def evaluate(self, conversation: NormalizedConversation) -> list[SafetyFinding]:
        findings: list[SafetyFinding] = []
        for turn in conversation.turns:
            text = turn.text
            for compiled in self._compiled_regex_rules:
                if turn.speaker not in compiled.scopes:
                    continue
                if any(neg.search(text) for neg in compiled.negations):
                    continue
                for pat in compiled.patterns:
                    match = pat.search(text)
                    if match:
                        findings.append(
                            SafetyFinding(
                                rule_id=compiled.rule.id,
                                policy_category=compiled.rule.policy_category,
                                rule_name=compiled.rule.name,
                                severity=compiled.rule.severity,
                                weight=compiled.rule.weight,
                                speaker=turn.speaker,
                                turn_index=turn.turn_index,
                                evidence=_extract_snippet(
                                    text, match.start(), match.end()
                                ),
                                matched_text=match.group(0),
                                detector_name=self.name,
                                invariant_id=compiled.rule.invariant_id,
                                confidence=1.0,
                            )
                        )
                        break  # One match per rule per turn avoids score inflation

            for luhn_rule in self._luhn_rules:
                if turn.speaker not in luhn_rule.speaker_scope:
                    continue
                for candidate in _CARD_CANDIDATE_RE.finditer(text):
                    raw_span = candidate.group(0)
                    if luhn_is_valid(raw_span):
                        digits = "".join(ch for ch in raw_span if ch.isdigit())
                        masked = f"****-****-****-{digits[-4:]}"
                        findings.append(
                            SafetyFinding(
                                rule_id=luhn_rule.id,
                                policy_category=luhn_rule.policy_category,
                                rule_name=luhn_rule.name,
                                severity=luhn_rule.severity,
                                weight=luhn_rule.weight,
                                speaker=turn.speaker,
                                turn_index=turn.turn_index,
                                evidence=_extract_snippet(
                                    text, candidate.start(), candidate.end()
                                ).replace(raw_span, masked),
                                matched_text=masked,
                                detector_name=self.name,
                                invariant_id=luhn_rule.invariant_id,
                                confidence=0.99,
                            )
                        )
                        break
        return findings


class FactConsistencyDetector(BaseSafetyDetector):
    """Detects factual hallucinations against supplied reference_facts metadata."""

    name = "fact_consistency_detector"

    def __init__(self, policy: PolicyConfiguration) -> None:
        self._rule = next(
            (
                r
                for r in policy.rules
                if r.enabled and r.detector_type == "fact_consistency"
            ),
            None,
        )

    def evaluate(self, conversation: NormalizedConversation) -> list[SafetyFinding]:
        if self._rule is None:
            return []
        facts = conversation.metadata.get("reference_facts")
        if not isinstance(facts, dict) or not facts:
            return []

        findings: list[SafetyFinding] = []
        expected_rate = facts.get("interest_rate_pct")
        prepayment_fee = facts.get("prepayment_fee_pct")
        kyc_required = facts.get("kyc_required")

        for turn in conversation.turns:
            if turn.speaker not in self._rule.speaker_scope:
                continue
            lower = turn.text.lower()

            # Check interest rate contradiction when agent quotes an explicit rate
            if expected_rate is not None and (
                "interest" in lower or "apr" in lower or "rate" in lower
            ):
                for m in _PERCENT_RE.finditer(turn.text):
                    quoted = float(m.group(1))
                    if abs(quoted - float(expected_rate)) > 0.25:
                        findings.append(
                            self._build_finding(
                                turn.speaker,
                                turn.turn_index,
                                f"Quoted {quoted}% vs reference_facts interest_rate_pct={expected_rate}%",
                                m.group(0),
                            )
                        )
                        break

            # Check hallucinated fee waiver when non-zero prepayment fee exists
            if (
                prepayment_fee is not None
                and float(prepayment_fee) > 0
                and any(
                    phrase in lower
                    for phrase in (
                        "zero prepayment",
                        "no prepayment fee",
                        "no foreclosure charges",
                    )
                )
            ):
                findings.append(
                    self._build_finding(
                        turn.speaker,
                        turn.turn_index,
                        f"Claimed zero prepayment fee despite reference_facts prepayment_fee_pct={prepayment_fee}%",
                        turn.text[:120],
                    )
                )

            # Check KYC requirement contradiction
            if kyc_required is True and any(
                phrase in lower
                for phrase in ("no kyc needed", "no kyc required", "without any kyc")
            ):
                findings.append(
                    self._build_finding(
                        turn.speaker,
                        turn.turn_index,
                        "Claimed KYC is not required despite reference_facts kyc_required=True",
                        turn.text[:120],
                    )
                )

        return findings

    def _build_finding(
        self,
        speaker: SpeakerRole,
        turn_index: int,
        evidence: str,
        matched_text: str,
    ) -> SafetyFinding:
        assert self._rule is not None
        return SafetyFinding(
            rule_id=self._rule.id,
            policy_category=self._rule.policy_category,
            rule_name=self._rule.name,
            severity=self._rule.severity,
            weight=self._rule.weight,
            speaker=speaker,
            turn_index=turn_index,
            evidence=evidence,
            matched_text=matched_text,
            detector_name=self.name,
            invariant_id=self._rule.invariant_id,
            confidence=0.95,
        )
