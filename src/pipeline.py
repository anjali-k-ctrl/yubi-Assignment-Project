"""End-to-end voice safety auditing pipeline for single and batch workloads."""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Optional

from src.audit.store import SQLiteAuditStore
from src.ingestion.normalizer import ConversationIngestor
from src.invariant_checker.verifier import InvariantChecker
from src.models import (
    AuditRecord,
    BatchIngestResponse,
    ConversationInput,
)
from src.risk_scoring.scorer import RiskScorer
from src.safety_engine.base import BaseSafetyDetector, PolicyConfiguration
from src.safety_engine.engine import SafetyEngine
from src.safety_engine.redaction import redact_sensitive_text

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "configs" / "safety_rules.yaml"


class SafetyAuditPipeline:
    """Coordinates ingestion, safety checks, invariants, risk scoring, and audit logging."""

    def __init__(
        self,
        rules_path: str | Path = DEFAULT_RULES_PATH,
        audit_store: Optional[SQLiteAuditStore] = None,
        detectors: Optional[list[BaseSafetyDetector]] = None,
    ) -> None:
        self.policy = PolicyConfiguration.from_yaml(rules_path)
        self.ingestor = ConversationIngestor()
        self.safety_engine = SafetyEngine(self.policy, detectors=detectors)
        self.invariant_checker = InvariantChecker(self.policy)
        self.risk_scorer = RiskScorer(self.policy)
        self.audit_store = audit_store

    def evaluate_only(self, payload: ConversationInput) -> AuditRecord:
        """Run the full audit pipeline in-memory without writing to SQLite."""
        t0 = time.perf_counter()
        normalized = self.ingestor.ingest(payload)
        findings = self.safety_engine.evaluate(normalized)
        constraints = self.invariant_checker.evaluate(findings)
        assessment = self.risk_scorer.score(findings, constraints)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 4)

        return AuditRecord(
            audit_id=f"aud_{uuid.uuid4().hex[:16]}",
            conversation_id=normalized.conversation_id,
            agent_id=normalized.agent_id,
            channel=normalized.channel,
            content_hash=normalized.content_hash,
            record_hash="IN_MEMORY",
            prev_record_hash="IN_MEMORY",
            evaluated_at=datetime.now(timezone.utc).isoformat(),
            latency_ms=latency_ms,
            risk_score=assessment.risk_score,
            severity=assessment.severity,
            decision=assessment.decision,
            is_safe=assessment.is_safe,
            findings=findings,
            invariant_results=constraints.results,
            metadata=normalized.metadata,
            warnings=normalized.warnings,
            deduplicated=False,
        )

    def audit_one(
        self, payload: ConversationInput, persist: bool = True
    ) -> AuditRecord:
        """Audit a single conversation and optionally persist to SQLite."""
        record = self.evaluate_only(payload)
        if persist and self.audit_store is not None:
            return self.audit_store.save_record(record)
        return record

    def audit_batch(
        self,
        payloads: Iterable[ConversationInput],
        persist: bool = True,
        chunk_size: int = 1000,
        retain_records: bool = True,
    ) -> BatchIngestResponse:
        """Process large conversation batches in bounded-memory chunks."""
        t0 = time.perf_counter()
        total_submitted = 0
        processed = 0
        deduplicated = 0
        all_records: list[AuditRecord] = []
        all_errors: list[dict[str, str]] = []

        chunk: list[AuditRecord] = []

        def _flush_chunk() -> None:
            nonlocal processed, deduplicated
            if not chunk:
                return
            if persist and self.audit_store is not None:
                saved, store_errors = self.audit_store.save_batch(chunk)
                all_errors.extend(store_errors)
                for rec in saved:
                    if rec.deduplicated:
                        deduplicated += 1
                    else:
                        processed += 1
                if retain_records:
                    all_records.extend(saved)
            else:
                processed += len(chunk)
                if retain_records:
                    all_records.extend(chunk)
            chunk.clear()

        for idx, item in enumerate(payloads):
            total_submitted += 1
            try:
                rec = self.evaluate_only(item)
                chunk.append(rec)
            except Exception as exc:  # noqa: BLE001
                conv_id = getattr(item, "conversation_id", f"index-{idx}")
                all_errors.append(
                    {
                        "conversation_id": str(conv_id),
                        "error": redact_sensitive_text(str(exc)),
                    }
                )
            if len(chunk) >= chunk_size:
                _flush_chunk()

        _flush_chunk()
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        return BatchIngestResponse(
            total_submitted=total_submitted,
            processed=processed,
            deduplicated=deduplicated,
            failed=len(all_errors),
            duration_ms=duration_ms,
            records=all_records,
            errors=all_errors,
        )
