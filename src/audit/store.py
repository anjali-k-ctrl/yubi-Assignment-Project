"""Thread-safe SQLite WAL audit log with full-record hash chain and CSV/JSON export."""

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
from src.safety_engine.redaction import redact_sensitive_text


class DuplicateConversationConflictError(ValueError):
    """Raised when a conversation_id is reused with a different transcript hash."""


def _canonical_json(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _sanitize_record_for_storage(record: AuditRecord) -> AuditRecord:
    """Apply centralized sensitive-data redaction prior to persistence/export."""
    redacted_findings = [
        f.model_copy(
            update={
                "evidence": redact_sensitive_text(f.evidence),
                "matched_text": redact_sensitive_text(f.matched_text),
            }
        )
        for f in record.findings
    ]
    redacted_invariants = [
        inv.model_copy(update={"evidence": redact_sensitive_text(inv.evidence)})
        for inv in record.invariant_results
    ]
    redacted_warnings = [redact_sensitive_text(w) for w in record.warnings]
    return record.model_copy(
        update={
            "findings": redacted_findings,
            "invariant_results": redacted_invariants,
            "warnings": redacted_warnings,
        }
    )


def _serialize_record_fields(record: AuditRecord) -> dict[str, object]:
    """Produce identical canonical serializations for both single and batch inserts."""
    clean = _sanitize_record_for_storage(record)
    return {
        "audit_id": clean.audit_id,
        "conversation_id": clean.conversation_id,
        "agent_id": clean.agent_id,
        "channel": clean.channel,
        "content_hash": clean.content_hash,
        "evaluated_at": clean.evaluated_at,
        "latency_ms": clean.latency_ms,
        "risk_score": round(float(clean.risk_score), 2),
        "severity": clean.severity.value,
        "decision": clean.decision.value,
        "is_safe": 1 if clean.is_safe else 0,
        "findings_json": _canonical_json(
            [f.model_dump(mode="json") for f in clean.findings]
        ),
        "invariants_json": _canonical_json(
            [inv.model_dump(mode="json") for inv in clean.invariant_results]
        ),
        "metadata_json": _canonical_json(clean.metadata),
        "warnings_json": _canonical_json(clean.warnings),
        "clean_record": clean,
    }


def compute_record_hash(
    *,
    prev_record_hash: str,
    audit_id: str,
    conversation_id: str,
    agent_id: str,
    channel: str,
    content_hash: str,
    evaluated_at: str,
    risk_score: float,
    severity: str,
    decision: str,
    is_safe: int | bool,
    findings_json: str,
    invariants_json: str,
    metadata_json: str,
    warnings_json: str,
) -> str:
    """Compute canonical SHA-256 chain hash covering all security-relevant fields."""
    canonical_payload = _canonical_json(
        {
            "prev_record_hash": prev_record_hash,
            "audit_id": audit_id,
            "conversation_id": conversation_id,
            "agent_id": agent_id,
            "channel": channel,
            "content_hash": content_hash,
            "evaluated_at": evaluated_at,
            "risk_score": f"{float(risk_score):.2f}",
            "severity": severity,
            "decision": decision,
            "is_safe": 1 if is_safe else 0,
            "findings_json": findings_json,
            "invariants_json": invariants_json,
            "metadata_json": metadata_json,
            "warnings_json": warnings_json,
        }
    )
    return hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()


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

    def _prepare_row_and_record(
        self, record: AuditRecord, prev_hash: str
    ) -> tuple[tuple, AuditRecord, str]:
        fields = _serialize_record_fields(record)
        record_hash = compute_record_hash(
            prev_record_hash=prev_hash,
            audit_id=str(fields["audit_id"]),
            conversation_id=str(fields["conversation_id"]),
            agent_id=str(fields["agent_id"]),
            channel=str(fields["channel"]),
            content_hash=str(fields["content_hash"]),
            evaluated_at=str(fields["evaluated_at"]),
            risk_score=float(fields["risk_score"]),
            severity=str(fields["severity"]),
            decision=str(fields["decision"]),
            is_safe=int(fields["is_safe"]),
            findings_json=str(fields["findings_json"]),
            invariants_json=str(fields["invariants_json"]),
            metadata_json=str(fields["metadata_json"]),
            warnings_json=str(fields["warnings_json"]),
        )
        row_tuple = (
            fields["audit_id"],
            fields["conversation_id"],
            fields["agent_id"],
            fields["channel"],
            fields["content_hash"],
            prev_hash,
            record_hash,
            fields["evaluated_at"],
            fields["latency_ms"],
            fields["risk_score"],
            fields["severity"],
            fields["decision"],
            fields["is_safe"],
            fields["findings_json"],
            fields["invariants_json"],
            fields["metadata_json"],
            fields["warnings_json"],
        )
        clean_rec = fields["clean_record"]
        assert isinstance(clean_rec, AuditRecord)
        persisted = clean_rec.model_copy(
            update={
                "prev_record_hash": prev_hash,
                "record_hash": record_hash,
                "deduplicated": False,
            }
        )
        return row_tuple, persisted, record_hash

    def save_record(self, record: AuditRecord) -> AuditRecord:
        """Persist a single AuditRecord idempotently with canonical hash chaining."""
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
            row_tuple, persisted, _ = self._prepare_row_and_record(record, prev_hash)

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
                    row_tuple,
                )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

            return persisted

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
            seen_in_batch: dict[str, AuditRecord] = {}

            for rec in record_list:
                if rec.conversation_id in seen_in_batch:
                    prior = seen_in_batch[rec.conversation_id]
                    if prior.content_hash == rec.content_hash:
                        saved.append(prior.model_copy(update={"deduplicated": True}))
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

                row_tuple, persisted, prev_hash = self._prepare_row_and_record(
                    rec, prev_hash
                )
                seen_in_batch[rec.conversation_id] = persisted
                rows_to_insert.append(row_tuple)
                saved.append(persisted)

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
        """Verify cryptographic hash-chain continuity across all protected fields."""
        with self._lock:
            cursor = self._conn.execute(
                """
                SELECT audit_id, conversation_id, agent_id, channel,
                       content_hash, prev_record_hash, record_hash,
                       evaluated_at, risk_score, severity, decision, is_safe,
                       findings_json, invariants_json, metadata_json, warnings_json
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
                        agent_id=row["agent_id"],
                        channel=row["channel"],
                        content_hash=row["content_hash"],
                        evaluated_at=row["evaluated_at"],
                        risk_score=row["risk_score"],
                        severity=row["severity"],
                        decision=row["decision"],
                        is_safe=row["is_safe"],
                        findings_json=row["findings_json"],
                        invariants_json=row["invariants_json"],
                        metadata_json=row["metadata_json"],
                        warnings_json=row["warnings_json"],
                    )
                    if recomputed != row["record_hash"]:
                        return False, idx
                    expected_prev = row["record_hash"]
                    idx += 1
            return True, idx


def export_records_to_json_string(records: Iterable[AuditRecord]) -> str:
    """Serialize sanitized audit records into formatted JSON."""
    payload = [
        _sanitize_record_for_storage(rec).model_dump(mode="json") for rec in records
    ]
    return json.dumps(payload, indent=2)


def export_records_to_csv_string(records: Iterable[AuditRecord]) -> str:
    """Serialize sanitized audit records into a flat CSV report."""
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
    for raw_rec in records:
        rec = _sanitize_record_for_storage(raw_rec)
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
                "evidence_summary": redact_sensitive_text(
                    " | ".join(f"{f.rule_id}: {f.evidence}" for f in rec.findings)
                ),
                "record_hash": rec.record_hash,
            }
        )
    return output.getvalue()
