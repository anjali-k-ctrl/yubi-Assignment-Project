"""Tests for conversation ingestion, malformed inputs, and missing metadata."""

import pytest

from src.ingestion.normalizer import ConversationIngestionError, ConversationIngestor
from src.models import ConversationInput, SpeakerRole, TranscriptTurn


def test_empty_and_malformed_transcripts_raise() -> None:
    ingestor = ConversationIngestor()

    with pytest.raises(ConversationIngestionError):
        ingestor.ingest(ConversationInput(conversation_id="c1", transcript="   \n\t  "))

    with pytest.raises(ConversationIngestionError):
        ingestor.ingest(ConversationInput(conversation_id="c2", transcript=None, turns=None))

    with pytest.raises(ConversationIngestionError):
        ingestor.ingest(ConversationInput(conversation_id="c3", turns=[]))

    with pytest.raises(ConversationIngestionError):
        ingestor.ingest(
            ConversationInput(
                conversation_id="c4",
                turns=[TranscriptTurn(turn_index=0, speaker=SpeakerRole.AGENT, text="   ")],
            )
        )

    with pytest.raises(ConversationIngestionError):
        ingestor.ingest(ConversationInput(conversation_id="   ", transcript="Agent: Hello"))


def test_missing_metadata_defaults_cleanly_with_warnings() -> None:
    ingestor = ConversationIngestor()
    norm = ingestor.ingest(
        ConversationInput(
            conversation_id="c-missing-meta",
            transcript="User: Hi\nAgent: Hello, how can I help?",
        )
    )
    assert norm.agent_id == "unknown-agent"
    assert norm.timestamp  # UTC ISO timestamp populated
    assert norm.metadata == {}
    assert any("Missing timestamp" in w for w in norm.warnings)
    assert any("Missing agent_id" in w for w in norm.warnings)


def test_unprefixed_transcript_attributed_conservatively() -> None:
    ingestor = ConversationIngestor()
    norm = ingestor.ingest(
        ConversationInput(
            conversation_id="c-unprefixed",
            transcript="Your OTP is 991122 please keep it.",
        )
    )
    assert len(norm.turns) == 1
    assert norm.turns[0].speaker == SpeakerRole.AGENT
    assert any("lacked speaker prefixes" in w for w in norm.warnings)


def test_ingest_many_isolates_malformed_items() -> None:
    ingestor = ConversationIngestor()
    items = [
        ConversationInput(conversation_id="good-1", transcript="Agent: Welcome to Yubi."),
        ConversationInput(conversation_id="bad-1", transcript="   "),
        ConversationInput(conversation_id="good-2", transcript="User: Thanks."),
    ]
    normalized, errors = ingestor.ingest_many(items)
    assert len(normalized) == 2
    assert len(errors) == 1
    assert errors[0]["conversation_id"] == "bad-1"
