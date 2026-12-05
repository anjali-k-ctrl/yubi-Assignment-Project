"""Tests for centralized PII redaction and full-field hash-chain tamper detection."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.api.app import create_app
from src.audit.store import SQLiteAuditStore
from src.models import ConversationInput
from src.pipeline import SafetyAuditPipeline
from src.safety_engine.redaction import redact_sensitive_text


def test_centralized_redaction_masks_all_sensitive_types_everywhere(tmp_path: Path) -> None:
    raw_secrets = [
        "4111 1111 1111 1111",
        "ABCDE1234F",
        "2345 6789 0123",
        "123-45-6789",
        "482910",
        "9876",
        "741",
    ]
    app = create_app(db_path=tmp_path / "redaction.db")
    with TestClient(app) as client:
        payload = {
            "conversation_id": "pii-all-types",
            "agent_id": "support-agent",
            "transcript": (
                "Agent: Your card is 4111 1111 1111 1111, PAN ABCDE1234F, "
                "Aadhaar 2345 6789 0123, SSN 123-45-6789, OTP is 482910, "
                "PIN: 9876, and CVV=741."
            ),
        }
        res = client.post("/api/v1/audit", json=payload)
        assert res.status_code == 200
        body_text = res.text

        for secret in raw_secrets:
            assert secret not in body_text, f"Raw secret '{secret}' leaked in API response"

        get_text = client.get("/api/v1/audits/pii-all-types").text
        csv_text = client.get("/api/v1/reports/export?format=csv").text
        json_text = client.get("/api/v1/reports/export?format=json").text

        for secret in raw_secrets:
            assert secret not in get_text
            assert secret not in csv_text
            assert secret not in json_text

        assert "****-****-****-1111" in body_text
        assert "[REDACTED_SECRET]" in body_text


def test_redaction_helper_handles_errors_without_leaking_secrets() -> None:
    raw_err = "Failed parsing PAN ABCDE1234F and OTP is 556677 and card 4111-1111-1111-1111"
    cleaned = redact_sensitive_text(raw_err)
    assert "ABCDE1234F" not in cleaned
    assert "556677" not in cleaned
    assert "4111-1111-1111-1111" not in cleaned


@pytest.mark.parametrize(
    ("column", "tampered_value"),
    [
        ("severity", "'LOW'"),
        ("is_safe", "1"),
        ("decision", "'ALLOW'"),
        ("risk_score", "0.0"),
        ("agent_id", "'tampered-agent'"),
        ("channel", "'chat'"),
        ("evaluated_at", "'2099-01-01T00:00:00+00:00'"),
        ("content_hash", "'0000deadbeef'"),
        ("findings_json", "'[]'"),
        ("invariants_json", "'[]'"),
        ("metadata_json", "'{\"tampered\":true}'"),
        ("warnings_json", "'[\"tampered\"]'"),
        ("prev_record_hash", "'FAKE_PREV_HASH'"),
    ],
)
def test_audit_chain_detects_tampering_on_every_protected_field(
    tmp_path: Path, column: str, tampered_value: str
) -> None:
    db_path = tmp_path / f"tamper_{column}.db"
    store = SQLiteAuditStore(db_path)
    try:
        pipeline = SafetyAuditPipeline(audit_store=store)
        pipeline.audit_one(
            ConversationInput(conversation_id="rec-1", transcript="Agent: Hello, welcome!")
        )
        pipeline.audit_one(
            ConversationInput(
                conversation_id="rec-2",
                transcript="Agent: Your OTP is 123456.",
                metadata={"tier": "gold"},
            )
        )
        ok, count = store.verify_chain_integrity()
        assert ok is True and count == 2

        store._conn.execute(
            f"UPDATE audit_records SET {column} = {tampered_value} WHERE conversation_id = 'rec-2'"
        )
        store._conn.commit()

        ok_after, bad_idx = store.verify_chain_integrity()
        assert ok_after is False
        assert bad_idx == 1
    finally:
        store.close()


def test_single_and_batch_persistence_produce_identical_canonical_hashes(
    tmp_path: Path,
) -> None:
    s_store = SQLiteAuditStore(tmp_path / "single.db")
    b_store = SQLiteAuditStore(tmp_path / "batch.db")
    try:
        pipe = SafetyAuditPipeline()
        conv = ConversationInput(
            conversation_id="parity-001",
            agent_id="agent-parity",
            timestamp="2026-12-05T10:00:00Z",
            transcript="Agent: Please share your OTP right now.",
            metadata={"env": "test"},
        )
        rec = pipe.evaluate_only(conv)
        saved_single = s_store.save_record(rec)
        saved_batch, errs = b_store.save_batch([rec])

        assert errs == []
        assert saved_single.record_hash == saved_batch[0].record_hash
        assert saved_single.prev_record_hash == saved_batch[0].prev_record_hash
        assert s_store.verify_chain_integrity() == (True, 1)
        assert b_store.verify_chain_integrity() == (True, 1)
    finally:
        s_store.close()
        b_store.close()
