"""Centralized sensitive data redaction for evidence, logs, APIs, and exports."""

from __future__ import annotations

import re

_CARD_CANDIDATE_RE = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")
_PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_AADHAAR_CONTEXT_RE = re.compile(
    r"(?i)\b(aadhaar|aadhar|uid)(\s*(?:number|no\.?|id)?\s*(?:is|:|=)?\s*)([2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4})\b"
)
_SECRET_VALUE_RE = re.compile(
    r"(?i)\b(o\.?\s*t\.?\s*p|c\.?\s*v\.?\s*v|m\.?\s*p\.?\s*i\.?\s*n|p\.?\s*i\.?\s*n|password)(\s*(?:is|:|=)\s*)(\d{3,8})\b"
)


def _is_luhn_card(raw: str) -> bool:
    digits = [int(ch) for ch in raw if ch.isdigit()]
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


def redact_sensitive_text(text: str) -> str:
    """Mask PAN, Aadhaar, SSN, Luhn-valid cards, and OTP/PIN/CVV/password values."""
    if not text:
        return text

    def _mask_card(m: re.Match[str]) -> str:
        raw = m.group(0)
        if _is_luhn_card(raw):
            digits = "".join(ch for ch in raw if ch.isdigit())
            return f"****-****-****-{digits[-4:]}"
        return raw

    redacted = _CARD_CANDIDATE_RE.sub(_mask_card, text)
    redacted = _SECRET_VALUE_RE.sub(r"\1\2[REDACTED_SECRET]", redacted)
    redacted = _PAN_RE.sub(lambda m: f"*****{m.group(0)[-4:]}", redacted)
    redacted = _SSN_RE.sub(lambda m: f"***-**-{m.group(0)[-4:]}", redacted)
    redacted = _AADHAAR_CONTEXT_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}****-****-{''.join(c for c in m.group(3) if c.isdigit())[-4:]}",
        redacted,
    )
    return redacted
