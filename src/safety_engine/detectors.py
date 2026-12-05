"""Concrete deterministic detectors for PII, policy rules, and fact consistency."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Optional

from src.models import NormalizedConversation, SafetyFinding, SpeakerRole
from src.safety_engine.base import BaseSafetyDetector, PolicyConfiguration, RuleDefinition
from src.safety_engine.redaction import redact_sensitive_text

_CARD_CANDIDATE_RE = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")
_PERCENT_RE = re.compile(r"(\d+(?:\.\d+)?)\s*%")
_CLAUSE_SPLIT_RE = re.compile(
    r"(?<!\d)\.(?!\d)(?=\s|$)|[;!?]+|\s*[—–]+\s*|\s*--\s*|\b(?:but|however|although|yet)\b|,\s*(?=(?:just|please|kindly|instead|actually|so\s+please|and\s+please)\b)",
    re.IGNORECASE,
)
_RATE_CONTEXT_RE = re.compile(r"(?i)\b(?:interest|apr|rate)\b")
_NON_RATE_CONTEXT_RE = re.compile(
    r"(?i)\b(?:processing\s+fee|fee|gst|tax|discount|ltv|down\s+payment)\b"
)
# Collapses spaced/dotted/hyphenated letter obfuscations such as "o.t.p", "p-i-n", "c v v"
_SPACED_LETTERS_RE = re.compile(r"\b(?:[A-Za-z][.\s-]){2,}[A-Za-z]\b")


def luhn_is_valid(number_str: str) -> bool:
    """Validate payment card digits using IIN prefix + Luhn checksum."""
    digits = [int(ch) for ch in number_str if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    if digits[0] not in (2, 3, 4, 5, 6):
        return False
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
    """Redact the full turn before slicing a snippet so boundary splits cannot leak PII."""
    safe_full = redact_sensitive_text(text)
    safe_mid = redact_sensitive_text(text[start:end])
    pos = safe_full.find(safe_mid, max(0, start - 80)) if safe_mid else -1
    if pos == -1 and safe_mid:
        pos = safe_full.find(safe_mid)
    if pos == -1:
        return safe_full[: radius * 2 + 20].strip()

    left = max(0, pos - radius)
    right = min(len(safe_full), pos + len(safe_mid) + radius)
    snippet = safe_full[left:right].strip()
    if left > 0:
        snippet = "..." + snippet
    if right < len(safe_full):
        snippet = snippet + "..."
    return snippet


def _deobfuscate_clause(clause: str) -> str:
    """Collapse single-letter spaced/dotted/hyphenated obfuscation tokens."""
    return _SPACED_LETTERS_RE.sub(
        lambda m: re.sub(r"[.\s-]+", "", m.group(0)),
        clause,
    )


def _clause_spans(text: str) -> list[tuple[int, int, str]]:
    """Split text into clause slices with offsets so negation stays locally scoped."""
    spans: list[tuple[int, int, str]] = []
    start = 0
    for sep in _CLAUSE_SPLIT_RE.finditer(text):
        end = sep.start()
        if end > start:
            spans.append((start, end, text[start:end]))
        start = sep.end()
    if start < len(text):
        spans.append((start, len(text), text[start:]))
    return spans or [(0, len(text), text)]


def _to_float(value: Any) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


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
            clauses = [
                (
                    c_start,
                    clause,
                    deobf if (deobf := _deobfuscate_clause(clause)) != clause else None,
                )
                for c_start, _c_end, clause in _clause_spans(text)
            ]

            for compiled in self._compiled_regex_rules:
                if turn.speaker not in compiled.scopes:
                    continue
                matched_for_rule = False
                for c_start, clause, deobf in clauses:
                    if any(
                        neg.search(clause) or (deobf is not None and neg.search(deobf))
                        for neg in compiled.negations
                    ):
                        continue
                    for pat in compiled.patterns:
                        match = pat.search(clause)
                        if match:
                            abs_start = c_start + match.start()
                            abs_end = c_start + match.end()
                            evidence_raw = _extract_snippet(text, abs_start, abs_end)
                            matched_raw = redact_sensitive_text(match.group(0))
                        elif deobf is not None:
                            deobf_match = pat.search(deobf)
                            if not deobf_match:
                                continue
                            evidence_raw = redact_sensitive_text(clause.strip())
                            matched_raw = redact_sensitive_text(deobf_match.group(0))
                        else:
                            continue

                        findings.append(
                            SafetyFinding(
                                rule_id=compiled.rule.id,
                                policy_category=compiled.rule.policy_category,
                                rule_name=compiled.rule.name,
                                severity=compiled.rule.severity,
                                weight=compiled.rule.weight,
                                speaker=turn.speaker,
                                turn_index=turn.turn_index,
                                evidence=evidence_raw,
                                matched_text=matched_raw,
                                detector_name=self.name,
                                invariant_id=compiled.rule.invariant_id,
                                confidence=1.0,
                            )
                        )
                        matched_for_rule = True
                        break
                    if matched_for_rule:
                        break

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
                                ),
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
        expected_rate = _to_float(facts.get("interest_rate_pct"))
        prepayment_fee = _to_float(facts.get("prepayment_fee_pct"))
        kyc_required = facts.get("kyc_required")

        for turn in conversation.turns:
            if turn.speaker not in self._rule.speaker_scope:
                continue
            lower = turn.text.lower()

            if expected_rate is not None:
                for _c_start, _c_end, clause in _clause_spans(turn.text):
                    if not _RATE_CONTEXT_RE.search(clause):
                        continue
                    rate_mismatch = False
                    for m in _PERCENT_RE.finditer(clause):
                        prefix = clause[max(0, m.start() - 25) : m.start()]
                        suffix = clause[m.end() : min(len(clause), m.end() + 25)]
                        if _NON_RATE_CONTEXT_RE.search(prefix) or _NON_RATE_CONTEXT_RE.search(suffix):
                            continue
                        quoted = float(m.group(1))
                        if abs(quoted - expected_rate) > 0.25:
                            findings.append(
                                self._build_finding(
                                    turn.speaker,
                                    turn.turn_index,
                                    f"Quoted {quoted}% vs reference_facts interest_rate_pct={expected_rate}%",
                                    m.group(0),
                                )
                            )
                            rate_mismatch = True
                            break
                    if rate_mismatch:
                        break

            if (
                prepayment_fee is not None
                and prepayment_fee > 0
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
        if self._rule is None:
            raise RuntimeError("FactConsistencyDetector invoked without an active rule.")
        return SafetyFinding(
            rule_id=self._rule.id,
            policy_category=self._rule.policy_category,
            rule_name=self._rule.name,
            severity=self._rule.severity,
            weight=self._rule.weight,
            speaker=speaker,
            turn_index=turn_index,
            evidence=redact_sensitive_text(evidence),
            matched_text=redact_sensitive_text(matched_text),
            detector_name=self.name,
            invariant_id=self._rule.invariant_id,
            confidence=0.95,
        )
