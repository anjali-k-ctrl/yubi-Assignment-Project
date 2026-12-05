"""Tests for FastAPI endpoints, duplicate handling, and concurrent requests."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi.testclient import TestClient

from src.api.app import create_app


def test_api_audit_deduplication_and_conflict(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "api_dedup.db")
    with TestClient(app) as client:
        payload = {
            "conversation_id": "dup-001",
            "agent_id": "agent-a",
            "transcript": "User: Hi\nAgent: Hello, how may I assist you?",
        }
        r1 = client.post("/api/v1/audit", json=payload)
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["deduplicated"] is False
        assert d1["is_safe"] is True

        # Exact duplicate replay -> idempotent return with deduplicated=True
        r2 = client.post("/api/v1/audit", json=payload)
        assert r2.status_code == 200
        d2 = r2.json()
        assert d2["deduplicated"] is True
        assert d2["audit_id"] == d1["audit_id"]

        # Same conversation_id with altered transcript -> 409 Conflict
        modified = dict(payload)
        modified["transcript"] = "Agent: Your OTP is 999888."
        r3 = client.post("/api/v1/audit", json=modified)
        assert r3.status_code == 409


def test_api_empty_transcript_returns_422(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "api_422.db")
    with TestClient(app) as client:
        res = client.post(
            "/api/v1/audit",
            json={"conversation_id": "empty-1", "transcript": "   "},
        )
        assert res.status_code == 422


def test_concurrent_api_requests_preserve_chain_integrity(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "api_concurrent.db")
    with TestClient(app) as client:
        def send_one(idx: int) -> int:
            is_unsafe = idx % 3 == 0
            text = (
                f"Agent: Call #{idx} - your OTP is 445566."
                if is_unsafe
                else f"Agent: Call #{idx} - standard KYC is required."
            )
            resp = client.post(
                "/api/v1/audit",
                json={
                    "conversation_id": f"conc-{idx:03d}",
                    "agent_id": "conc-agent",
                    "transcript": text,
                },
            )
            return resp.status_code

        with ThreadPoolExecutor(max_workers=8) as pool:
            statuses = list(pool.map(send_one, range(40)))

        assert all(code == 200 for code in statuses)

        health = client.get("/health").json()
        assert health["persisted_records"] == 40
        assert health["chain_valid"] is True

        analytics = client.get("/api/v1/analytics").json()
        assert analytics["total_calls"] == 40
        assert analytics["chain_valid"] is True
        # Indices 0, 3, 6, ..., 39 -> 14 unsafe calls
        assert analytics["violated_calls"] == 14


def test_api_batch_partial_errors_and_query_validation(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "api_batch_edge.db")
    with TestClient(app) as client:
        batch_res = client.post(
            "/api/v1/audit/batch",
            json={
                "persist": True,
                "conversations": [
                    {"conversation_id": "b-ok", "transcript": "Agent: Standard KYC applies."},
                    {"conversation_id": "b-bad", "transcript": "   "},
                    {"conversation_id": "b-ok", "transcript": "Agent: Standard KYC applies."},
                ],
            },
        )
        assert batch_res.status_code == 200
        body = batch_res.json()
        assert body["total_submitted"] == 3
        assert body["processed"] == 1
        assert body["deduplicated"] == 1
        assert body["failed"] == 1

        assert client.get("/api/v1/audits/b-ok").status_code == 200
        assert client.get("/api/v1/audits/missing-id").status_code == 404
        assert client.get("/api/v1/audits?severity=INVALID").status_code == 422

