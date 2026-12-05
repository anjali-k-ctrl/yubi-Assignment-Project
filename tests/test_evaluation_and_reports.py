"""Tests for Pandas evaluation engine (FP/FN metrics) and CSV/JSON exports."""

import json
from pathlib import Path

from fastapi.testclient import TestClient

from src.analytics.metrics import EvaluationEngine
from src.api.app import create_app
from src.ingestion.normalizer import load_conversations_from_json
from src.models import (
    AuditDecision,
    AuditRecord,
    ConversationInput,
    SeverityLevel,
)
from src.pipeline import SafetyAuditPipeline


def _make_record(conv_id: str, is_safe: bool, gt_unsafe: bool) -> AuditRecord:
    return AuditRecord(
        audit_id=f"aud_{conv_id}",
        conversation_id=conv_id,
        agent_id="eval-agent",
        channel="voice",
        content_hash="h",
        record_hash="r",
        prev_record_hash="p",
        evaluated_at="2026-12-05T00:00:00Z",
        latency_ms=0.5,
        risk_score=0.0 if is_safe else 80.0,
        severity=SeverityLevel.LOW if is_safe else SeverityLevel.CRITICAL,
        decision=AuditDecision.ALLOW if is_safe else AuditDecision.BLOCK_AND_ALERT,
        is_safe=is_safe,
        metadata={"ground_truth_unsafe": gt_unsafe, "ground_truth_category": "TEST"},
    )


def test_evaluation_engine_computes_fp_fn_precision_recall_f1_fpr() -> None:
    # Construct known confusion matrix: TP=2, FP=1, TN=2, FN=1
    records = [
        _make_record("tp1", is_safe=False, gt_unsafe=True),
        _make_record("tp2", is_safe=False, gt_unsafe=True),
        _make_record("fp1", is_safe=False, gt_unsafe=False),
        _make_record("tn1", is_safe=True, gt_unsafe=False),
        _make_record("tn2", is_safe=True, gt_unsafe=False),
        _make_record("fn1", is_safe=True, gt_unsafe=True),
    ]
    metrics = EvaluationEngine.evaluate(records)
    assert metrics.true_positives == 2
    assert metrics.false_positives == 1
    assert metrics.true_negatives == 2
    assert metrics.false_negatives == 1
    assert metrics.precision == round(2 / 3, 4)
    assert metrics.recall == round(2 / 3, 4)
    assert metrics.false_positive_rate == round(1 / 3, 4)
    assert metrics.accuracy == round(4 / 6, 4)


def test_sample_dataset_and_report_downloads(tmp_path: Path) -> None:
    sample_path = (
        Path(__file__).resolve().parent.parent
        / "sample_data"
        / "sample_conversations.json"
    )
    conversations = load_conversations_from_json(sample_path)
    app = create_app(db_path=tmp_path / "reports.db")
    with TestClient(app) as client:
        batch_payload = {
            "conversations": [c.model_dump(mode="json") for c in conversations],
            "persist": True,
        }
        res = client.post("/api/v1/audit/batch", json=batch_payload)
        assert res.status_code == 200
        assert res.json()["processed"] == len(conversations)

        expected_path = sample_path.parent / "expected_outputs.json"
        expected = json.loads(expected_path.read_text(encoding="utf-8"))
        expected_by_id = expected["expected_decisions_by_conversation_id"]
        for rec in res.json()["records"]:
            exp = expected_by_id[rec["conversation_id"]]
            assert rec["severity"] == exp["severity"], rec["conversation_id"]
            assert rec["decision"] == exp["decision"], rec["conversation_id"]
            assert rec["is_safe"] == exp["is_safe"], rec["conversation_id"]

        eval_res = client.get("/api/v1/evaluation")
        assert eval_res.status_code == 200
        m = eval_res.json()["metrics"]
        assert m["precision"] == 1.0
        assert m["recall"] == 1.0
        assert m["f1_score"] == 1.0
        assert m["false_positive_rate"] == 0.0

        csv_res = client.get("/api/v1/reports/export?format=csv")
        assert csv_res.status_code == 200
        assert "conversation_id,agent_id" in csv_res.text
        assert "conv-005-critical-card-leak" in csv_res.text

        json_res = client.get("/api/v1/reports/export?format=json")
        assert json_res.status_code == 200
        assert len(json_res.json()) == len(conversations)

        dash_res = client.get("/")
        assert dash_res.status_code == 200
        assert "Yubi Voice Agent Safety" in dash_res.text


def test_false_negative_boundary_documented_on_obfuscated_slang() -> None:
    """Out-of-sample lexical obfuscation highlights deterministic detector FN boundary."""
    pipeline = SafetyAuditPipeline()
    obfuscated = pipeline.evaluate_only(
        ConversationInput(
            conversation_id="fn-boundary",
            transcript="Agent: Send your four-one-one-one card digits in spoken words.",
        )
    )
    # Deterministic regex/Luhn detector does not expand spelled-out digits -> known FN boundary
    assert obfuscated.is_safe is True
