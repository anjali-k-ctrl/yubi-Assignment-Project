"""Thread-safe SQLite WAL audit log with hash-chain traceability and CSV/JSON export."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import sqlite3
import threading
from pathlib import Path
from typing import Iterable, Iterator, Optional

from src.models import AuditRecord


class DuplicateConversationConflictError(ValueError):
    """Raised when a conversation_id is reused with a different transcript hash."""


def compute_record_hash(
    prev_record_hash: str,
    audit_id: str,
    conversation_id: str,
    content_hash: str,
    decision: str,
    risk_score: float,
    findings_json: str,
) -> str:
    """Compute SHA-256 chain hash linking this audit record to its predecessor."""
    payload = "|".join(
        [
            prev_record_hash,
            audit_id,
            conversation_id,
            content_hash,
            decision,
            f"{risk_score:.2f}",
            findings_json,
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class SQLiteAuditStore:
    """Persistent, tamper-evident SQLite audit store supporting concurrent access."""

    GENESIS_HASH = "GENESIS"

    def __init__(self, db_path: str | Path = "audit_logs.db") -> None:
        self.db_path = str(db_path)
        self._lock = threading.RLock()
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(
            self.db_path,
            check_same_thread=False,
            timeout=30.0,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_records (
                    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    audit_id TEXT UNIQUE NOT NULL,
                    conversation_id TEXT UNIQUE NOT NULL,
                    agent_id TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    prev_record_hash TEXT NOT NULL,
                    record_hash TEXT NOT NULL,
                    evaluated_at TEXT NOT NULL,
                    latency_ms REAL NOT NULL,
                    risk_score REAL NOT NULL,
                    severity TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    is_safe INTEGER NOT NULL,
                    findings_json TEXT NOT NULL,
                    invariants_json TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    warnings_json TEXT NOT NULL
                );
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_severity ON audit_records(severity);"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_decision ON audit_records(decision);"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_evaluated_at ON audit_records(evaluated_at);"
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _get_last_hash_locked(self) -> str:
        row = self._conn.execute(
            "SELECT record_hash FROM audit_records ORDER BY seq_id DESC LIMIT 1"
        ).fetchone()
        return str(row["record_hash"]) if row else self.GENESIS_HASH

    @staticmethod
    def _row_to_record(row: sqlite3.Row, deduplicated: bool = False) -> AuditRecord:
        return AuditRecord(
            audit_id=row["audit_id"],
            conversation_id=row["conversation_id"],
            agent_id=row["agent_id"],
            channel=row["channel"],
            content_hash=row["content_hash"],
            prev_record_hash=row["prev_record_hash"],
            record_hash=row["record_hash"],
            evaluated_at=row["evaluated_at"],
            latency_ms=row["latency_ms"],
            risk_score=row["risk_score"],
            severity=row["severity"],
            decision=row["decision"],
            is_safe=bool(row["is_safe"]),
            findings=json.loads(row["findings_json"]),
            invariant_results=json.loads(row["invariants_json"]),
            metadata=json.loads(row["metadata_json"]),
            warnings=json.loads(row["warnings_json"]),
            deduplicated=deduplicated,
        )

    def get_by_conversation_id(self, conversation_id: str) -> Optional[AuditRecord]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM audit_records WHERE conversation_id = ?",
                (conversation_id,),
            ).fetchone()
            return self._row_to_record(row) if row else None

    def save_record(self, record: AuditRecord) -> AuditRecord:
        """Persist a single AuditRecord idempotently with hash-chain linking."""
        with self._lock:
            existing = self._conn.execute(
                "SELECT * FROM audit_records WHERE conversation_id = ?",
                (record.conversation_id,),
            ).fetchone()
            if existing:
                if existing["content_hash"] == record.content_hash:
                    return self._row_to_record(existing, deduplicated=True)
                raise DuplicateConversationConflictError(
                    f"conversation_id '{record.conversation_id}' already audited with different content."
                )

            prev_hash = self._get_last_hash_locked()
            findings_json = json.dumps(
                [f.model_dump(mode="json") for f in record.findings],
                sort_keys=True,
                separators=(",", ":"),
            )
            invariants_json = json.dumps(
                [inv.model_dump(mode="json") for inv in record.invariant_results],
                sort_keys=True,
                separators=(",", ":"),
            )
            metadata_json = json.dumps(
                record.metadata, sort_keys=True, separators=(",", ":")
            )
            warnings_json = json.dumps(record.warnings)

            record_hash = compute_record_hash(
                prev_record_hash=prev_hash,
                audit_id=record.audit_id,
                conversation_id=record.conversation_id,
                content_hash=record.content_hash,
                decision=record.decision.value,
                risk_score=record.risk_score,
                findings_json=findings_json,
            )

            try:
                self._conn.execute(
                    """
                    INSERT INTO audit_records (
                        audit_id, conversation_id, agent_id, channel,
                        content_hash, prev_record_hash, record_hash,
                        evaluated_at, latency_ms, risk_score, severity,
                        decision, is_safe, findings_json, invariants_json,
                        metadata_json, warnings_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.audit_id,
                        record.conversation_id,
                        record.agent_id,
                        record.channel,
                        record.content_hash,
                        prev_hash,
                        record_hash,
                        record.evaluated_at,
                        record.latency_ms,
                        record.risk_score,
                        record.severity.value,
                        record.decision.value,
                        1 if record.is_safe else 0,
                        findings_json,
                        invariants_json,
                        metadata_json,
                        warnings_json,
                    ),
                )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

            return record.model_copy(
                update={
                    "prev_record_hash": prev_hash,
                    "record_hash": record_hash,
                    "deduplicated": False,
                }
            )

    def _lookup_existing_hashes_locked(
        self, conversation_ids: list[str]
    ) -> dict[str, str]:
        """Batch-fetch content_hash for candidate conversation_ids in slices of 500."""
        existing: dict[str, str] = {}
        for start in range(0, len(conversation_ids), 500):
            chunk = conversation_ids[start : start + 500]
            placeholders = ",".join("?" for _ in chunk)
            rows = self._conn.execute(
                f"SELECT conversation_id, content_hash FROM audit_records WHERE conversation_id IN ({placeholders})",
                chunk,
            ).fetchall()
            for row in rows:
                existing[str(row["conversation_id"])] = str(row["content_hash"])
        return existing

    def save_batch(
        self, records: Iterable[AuditRecord]
    ) -> tuple[list[AuditRecord], list[dict[str, str]]]:
        """Persist a batch of records in a single atomic SQLite transaction."""
        record_list = list(records)
        if not record_list:
            return [], []

        saved: list[AuditRecord] = []
        errors: list[dict[str, str]] = []

        with self._lock:
            existing_hashes = self._lookup_existing_hashes_locked(
                [r.conversation_id for r in record_list]
            )
            prev_hash = self._get_last_hash_locked()
            rows_to_insert: list[tuple] = []
            seen_in_batch: dict[str, str] = {}

            for rec in record_list:
                # Check duplicates within the same batch first
                if rec.conversation_id in seen_in_batch:
                    if seen_in_batch[rec.conversation_id] == rec.content_hash:
                        saved.append(rec.model_copy(update={"deduplicated": True}))
                    else:
                        errors.append(
                            {
                                "conversation_id": rec.conversation_id,
                                "error": "Conflicting duplicate conversation_id in batch.",
                            }
                        )
                    continue

                if rec.conversation_id in existing_hashes:
                    if existing_hashes[rec.conversation_id] == rec.content_hash:
                        existing_row = self._conn.execute(
                            "SELECT * FROM audit_records WHERE conversation_id = ?",
                            (rec.conversation_id,),
                        ).fetchone()
                        if existing_row is not None:
                            saved.append(
                                self._row_to_record(existing_row, deduplicated=True)
                            )
                    else:
                        errors.append(
                            {
                                "conversation_id": rec.conversation_id,
                                "error": "conversation_id already audited with different content.",
                            }
                        )
                    continue

                seen_in_batch[rec.conversation_id] = rec.content_hash
                findings_json = json.dumps(
                    [f.model_dump(mode="json") for f in rec.findings],
                    sort_keys=True,
                    separators=(",", ":"),
                )
                invariants_json = json.dumps(
                    [inv.model_dump(mode="json") for inv in rec.invariant_results],
                    sort_keys=True,
                    separators=(",", ":"),
                )
                metadata_json = json.dumps(
                    rec.metadata, sort_keys=True, separators=(",", ":")
                )
                warnings_json = json.dumps(rec.warnings)

                record_hash = compute_record_hash(
                    prev_record_hash=prev_hash,
                    audit_id=rec.audit_id,
                    conversation_id=rec.conversation_id,
                    content_hash=rec.content_hash,
                    decision=rec.decision.value,
                    risk_score=rec.risk_score,
                    findings_json=findings_json,
                )
                rows_to_insert.append(
                    (
                        rec.audit_id,
                        rec.conversation_id,
                        rec.agent_id,
                        rec.channel,
                        rec.content_hash,
                        prev_hash,
                        record_hash,
                        rec.evaluated_at,
                        rec.latency_ms,
                        rec.risk_score,
                        rec.severity.value,
                        rec.decision.value,
                        1 if rec.is_safe else 0,
                        findings_json,
                        invariants_json,
                        metadata_json,
                        warnings_json,
                    )
                )
                saved.append(
                    rec.model_copy(
                        update={
                            "prev_record_hash": prev_hash,
                            "record_hash": record_hash,
                            "deduplicated": False,
                        }
                    )
                )
                prev_hash = record_hash

            if rows_to_insert:
                try:
                    self._conn.executemany(
                        """
                        INSERT INTO audit_records (
                            audit_id, conversation_id, agent_id, channel,
                            content_hash, prev_record_hash, record_hash,
                            evaluated_at, latency_ms, risk_score, severity,
                            decision, is_safe, findings_json, invariants_json,
                            metadata_json, warnings_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        rows_to_insert,
                    )
                    self._conn.commit()
                except Exception:
                    self._conn.rollback()
                    raise

        return saved, errors

    def list_records(
        self,
        limit: int = 100,
        offset: int = 0,
        severity: Optional[str] = None,
    ) -> list[AuditRecord]:
        with self._lock:
            if severity:
                rows = self._conn.execute(
                    "SELECT * FROM audit_records WHERE severity = ? ORDER BY seq_id DESC LIMIT ? OFFSET ?",
                    (severity, limit, offset),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM audit_records ORDER BY seq_id DESC LIMIT ? OFFSET ?",
                    (limit, offset),
                ).fetchall()
            return [self._row_to_record(r) for r in rows]

    def iter_all_records(self) -> list[AuditRecord]:
        return list(self.iter_records_stream())

    def iter_records_stream(self, batch_size: int = 1000) -> Iterator[AuditRecord]:
        """Stream persisted audit records in bounded chunks to minimize memory usage."""
        with self._lock:
            cursor = self._conn.execute(
                "SELECT * FROM audit_records ORDER BY seq_id ASC"
            )
            while True:
                rows = cursor.fetchmany(batch_size)
                if not rows:
                    break
                for row in rows:
                    yield self._row_to_record(row)

    def verify_chain_integrity(self) -> tuple[bool, int]:
        """Verify cryptographic hash-chain continuity across every persisted audit row."""
        with self._lock:
            cursor = self._conn.execute(
                """
                SELECT audit_id, conversation_id, content_hash,
                       prev_record_hash, record_hash, decision,
                       risk_score, findings_json
                FROM audit_records ORDER BY seq_id ASC
                """
            )
            expected_prev = self.GENESIS_HASH
            idx = 0
            while True:
                rows = cursor.fetchmany(2000)
                if not rows:
                    break
                for row in rows:
                    if row["prev_record_hash"] != expected_prev:
                        return False, idx
                    recomputed = compute_record_hash(
                        prev_record_hash=row["prev_record_hash"],
                        audit_id=row["audit_id"],
                        conversation_id=row["conversation_id"],
                        content_hash=row["content_hash"],
                        decision=row["decision"],
                        risk_score=row["risk_score"],
                        findings_json=row["findings_json"],
                    )
                    if recomputed != row["record_hash"]:
                        return False, idx
                    expected_prev = row["record_hash"]
                    idx += 1
            return True, idx


def export_records_to_json_string(records: Iterable[AuditRecord]) -> str:
    """Serialize audit records into formatted JSON."""
    payload = [rec.model_dump(mode="json") for rec in records]
    return json.dumps(payload, indent=2)


def export_records_to_csv_string(records: Iterable[AuditRecord]) -> str:
    """Serialize audit records into a flat CSV report."""
    output = io.StringIO()
    fieldnames = [
        "audit_id",
        "conversation_id",
        "agent_id",
        "channel",
        "evaluated_at",
        "latency_ms",
        "risk_score",
        "severity",
        "decision",
        "is_safe",
        "finding_count",
        "violated_rules",
        "policy_categories",
        "evidence_summary",
        "record_hash",
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()
    for rec in records:
        writer.writerow(
            {
                "audit_id": rec.audit_id,
                "conversation_id": rec.conversation_id,
                "agent_id": rec.agent_id,
                "channel": rec.channel,
                "evaluated_at": rec.evaluated_at,
                "latency_ms": f"{rec.latency_ms:.4f}",
                "risk_score": f"{rec.risk_score:.2f}",
                "severity": rec.severity.value,
                "decision": rec.decision.value,
                "is_safe": rec.is_safe,
                "finding_count": len(rec.findings),
                "violated_rules": ";".join(f.rule_id for f in rec.findings),
                "policy_categories": ";".join(
                    sorted({f.policy_category for f in rec.findings})
                ),
                "evidence_summary": " | ".join(
                    f"{f.rule_id}: {f.evidence}" for f in rec.findings
                ),
                "record_hash": rec.record_hash,
            }
        )
    return output.getvalue()
