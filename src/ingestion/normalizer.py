"""Transcript normalization, validation, and canonical hashing."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from src.models import (
    ConversationInput,
    NormalizedConversation,
    SpeakerRole,
    TranscriptTurn,
)
from src.safety_engine.redaction import redact_sensitive_text

_SPEAKER_PREFIX_RE = re.compile(
    r"^\s*(user|customer|caller|client|agent|assistant|bot|ai|system)\s*:\s*(.+)$",
    re.IGNORECASE,
)

_ROLE_MAP: dict[str, SpeakerRole] = {
    "user": SpeakerRole.USER,
    "customer": SpeakerRole.USER,
    "caller": SpeakerRole.USER,
    "client": SpeakerRole.USER,
    "agent": SpeakerRole.AGENT,
    "assistant": SpeakerRole.AGENT,
    "bot": SpeakerRole.AGENT,
    "ai": SpeakerRole.AGENT,
    "system": SpeakerRole.SYSTEM,
}


class ConversationIngestionError(ValueError):
    """Raised when an incoming conversation payload is empty or malformed."""


class ConversationIngestor:
    """Validates and normalizes raw conversation transcripts and metadata."""

    @staticmethod
    def _clean_text(text: str) -> str:
        return " ".join(text.strip().split())

    def _parse_raw_transcript(
        self, transcript: str, warnings: list[str]
    ) -> list[TranscriptTurn]:
        lines = [line.strip() for line in transcript.splitlines() if line.strip()]
        if not lines:
            raise ConversationIngestionError("Transcript contains no non-empty content.")

        turns: list[TranscriptTurn] = []
        unprefixed_lines = 0

        for idx, line in enumerate(lines):
            match = _SPEAKER_PREFIX_RE.match(line)
            if match:
                raw_role, utterance = match.group(1).lower(), self._clean_text(
                    match.group(2)
                )
                if not utterance:
                    continue
                turns.append(
                    TranscriptTurn(
                        turn_index=len(turns),
                        speaker=_ROLE_MAP[raw_role],
                        text=utterance,
                    )
                )
            else:
                unprefixed_lines += 1
                cleaned = self._clean_text(line)
                if cleaned:
                    # Conservative default: treat unlabeled lines as agent speech so
                    # safety checks never silently skip unattributed text.
                    speaker = (
                        turns[-1].speaker if turns else SpeakerRole.AGENT
                    )
                    turns.append(
                        TranscriptTurn(
                            turn_index=len(turns),
                            speaker=speaker,
                            text=cleaned,
                        )
                    )

        if unprefixed_lines > 0:
            warnings.append(
                f"{unprefixed_lines} line(s) lacked speaker prefixes; attributed conservatively."
            )

        if not turns:
            raise ConversationIngestionError("Parsed transcript yielded zero valid turns.")
        return turns

    @staticmethod
    def _compute_content_hash(
        conversation_id: str,
        agent_id: str,
        turns: list[TranscriptTurn],
    ) -> str:
        canonical = {
            "conversation_id": conversation_id,
            "agent_id": agent_id,
            "turns": [
                {"i": t.turn_index, "s": t.speaker.value, "t": t.text} for t in turns
            ],
        }
        encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        return hashlib.sha256(encoded).hexdigest()

    def ingest(self, payload: ConversationInput) -> NormalizedConversation:
        """Validate and normalize a single ConversationInput."""
        conv_id = payload.conversation_id.strip()
        if not conv_id:
            raise ConversationIngestionError("conversation_id must not be empty.")

        warnings: list[str] = []

        if payload.turns is not None and len(payload.turns) > 0:
            turns: list[TranscriptTurn] = []
            for idx, turn in enumerate(payload.turns):
                cleaned = self._clean_text(turn.text)
                if not cleaned:
                    warnings.append(f"Skipped empty turn at index {idx}.")
                    continue
                turns.append(
                    TranscriptTurn(
                        turn_index=len(turns),
                        speaker=turn.speaker,
                        text=cleaned,
                        timestamp_ms=turn.timestamp_ms,
                    )
                )
            if not turns:
                raise ConversationIngestionError(
                    "All provided turns were empty after normalization."
                )
        elif payload.transcript is not None:
            if not isinstance(payload.transcript, str) or not payload.transcript.strip():
                raise ConversationIngestionError("Transcript is empty or whitespace.")
            turns = self._parse_raw_transcript(payload.transcript, warnings)
        else:
            raise ConversationIngestionError(
                "Either non-empty 'transcript' or 'turns' must be provided."
            )

        timestamp = payload.timestamp
        if not timestamp or not timestamp.strip():
            timestamp = datetime.now(timezone.utc).isoformat()
            warnings.append("Missing timestamp; defaulted to ingestion UTC time.")

        agent_id = payload.agent_id.strip() or "unknown-agent"
        if agent_id == "unknown-agent":
            warnings.append("Missing agent_id; defaulted to 'unknown-agent'.")

        agent_text = "\n".join(
            t.text for t in turns if t.speaker == SpeakerRole.AGENT
        )
        user_text = "\n".join(t.text for t in turns if t.speaker == SpeakerRole.USER)
        full_text = "\n".join(f"{t.speaker.value}: {t.text}" for t in turns)
        content_hash = self._compute_content_hash(conv_id, agent_id, turns)

        return NormalizedConversation(
            conversation_id=conv_id,
            agent_id=agent_id,
            channel=payload.channel.strip() or "voice",
            timestamp=timestamp,
            turns=turns,
            agent_text=agent_text,
            user_text=user_text,
            full_text=full_text,
            content_hash=content_hash,
            metadata=dict(payload.metadata or {}),
            warnings=warnings,
        )

    def ingest_many(
        self, payloads: Iterable[ConversationInput]
    ) -> tuple[list[NormalizedConversation], list[dict[str, str]]]:
        """Normalize an iterable of payloads, isolating malformed items."""
        normalized: list[NormalizedConversation] = []
        errors: list[dict[str, str]] = []
        for idx, item in enumerate(payloads):
            try:
                normalized.append(self.ingest(item))
            except Exception as exc:  # noqa: BLE001
                conv_id = getattr(item, "conversation_id", f"index-{idx}")
                errors.append(
                    {
                        "conversation_id": str(conv_id),
                        "error": redact_sensitive_text(str(exc)),
                    }
                )
        return normalized, errors


def load_conversations_from_json(path: str | Path) -> list[ConversationInput]:
    """Load ConversationInput objects from a JSON array or JSONL file."""
    file_path = Path(path)
    raw_text = file_path.read_text(encoding="utf-8").strip()
    if not raw_text:
        return []
    if raw_text.startswith("["):
        data = json.loads(raw_text)
        return [ConversationInput.model_validate(item) for item in data]
    return [
        ConversationInput.model_validate_json(line)
        for line in raw_text.splitlines()
        if line.strip()
    ]
