"""Tests for large batch processing throughput, chunking, and persistence."""

from pathlib import Path

from src.audit.store import SQLiteAuditStore
from src.models import ConversationInput
from src.pipeline import SafetyAuditPipeline


def test_large_batch_5000_calls_persisted_and_verified(tmp_path: Path) -> None:
    db_path = tmp_path / "batch_5k.db"
    store = SQLiteAuditStore(db_path)
    try:
        pipeline = SafetyAuditPipeline(audit_store=store)

        def generate_calls(n: int):
            for i in range(n):
                if i % 10 == 0:
                    text = f"User: Help\nAgent: Call {i} - share your OTP right now."
                else:
                    text = f"User: Balance?\nAgent: Call {i} - your account is active and subject to underwriting."
                yield ConversationInput(
                    conversation_id=f"batch-{i:06d}",
                    agent_id=f"agent-{i % 5}",
                    transcript=text,
                )

        res = pipeline.audit_batch(
            generate_calls(5000),
            persist=True,
            chunk_size=1000,
            retain_records=False,
        )
        assert res.total_submitted == 5000
        assert res.processed == 5000
        assert res.failed == 0
        assert res.deduplicated == 0

        chain_ok, rows = store.verify_chain_integrity()
        assert chain_ok is True
        assert rows == 5000
    finally:
        store.close()
