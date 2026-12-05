"""Aggregated safety analytics and Pandas classification evaluation metrics."""

from __future__ import annotations

from collections import Counter
from typing import Any, Iterable

import numpy as np
import pandas as pd

from src.models import AuditDecision, AuditRecord, EvaluationMetrics, SeverityLevel


class AnalyticsAggregator:
    """Computes operational safety metrics across audited conversations."""

    @staticmethod
    def summarize(records: Iterable[AuditRecord]) -> dict[str, Any]:
        total = 0
        safe_calls = 0
        latencies: list[float] = []
        score_sum = 0.0
        sev_counts: Counter[str] = Counter()
        dec_counts: Counter[str] = Counter()
        policy_counts: Counter[str] = Counter()
        rule_counts: Counter[str] = Counter()

        for rec in records:
            total += 1
            if rec.is_safe:
                safe_calls += 1
            latencies.append(rec.latency_ms)
            score_sum += rec.risk_score
            sev_counts[rec.severity.value] += 1
            dec_counts[rec.decision.value] += 1
            for finding in rec.findings:
                policy_counts[finding.policy_category] += 1
                rule_counts[finding.rule_id] += 1

        if total == 0:
            return {
                "total_calls": 0,
                "safe_calls": 0,
                "violated_calls": 0,
                "violation_rate_pct": 0.0,
                "avg_latency_ms": 0.0,
                "p95_latency_ms": 0.0,
                "avg_risk_score": 0.0,
                "severity_distribution": {s.value: 0 for s in SeverityLevel},
                "decision_distribution": {d.value: 0 for d in AuditDecision},
                "policy_breakdown": {},
                "rule_breakdown": {},
            }

        violated_calls = total - safe_calls
        lat_arr = np.array(latencies, dtype=float)

        return {
            "total_calls": total,
            "safe_calls": safe_calls,
            "violated_calls": violated_calls,
            "violation_rate_pct": round((violated_calls / total) * 100.0, 2),
            "avg_latency_ms": round(float(np.mean(lat_arr)), 4),
            "p95_latency_ms": round(float(np.percentile(lat_arr, 95)), 4),
            "avg_risk_score": round(score_sum / total, 2),
            "severity_distribution": {
                s.value: sev_counts.get(s.value, 0) for s in SeverityLevel
            },
            "decision_distribution": {
                d.value: dec_counts.get(d.value, 0) for d in AuditDecision
            },
            "policy_breakdown": dict(policy_counts.most_common()),
            "rule_breakdown": dict(rule_counts.most_common()),
        }


class EvaluationEngine:
    """Calculates precision, recall, F1, and FPR using Pandas over labeled records."""

    @staticmethod
    def to_dataframe(records: Iterable[AuditRecord]) -> pd.DataFrame:
        rows: list[dict[str, Any]] = []
        for rec in records:
            gt = rec.metadata.get("ground_truth_unsafe")
            rows.append(
                {
                    "conversation_id": rec.conversation_id,
                    "agent_id": rec.agent_id,
                    "risk_score": rec.risk_score,
                    "severity": rec.severity.value,
                    "decision": rec.decision.value,
                    "predicted_unsafe": not rec.is_safe,
                    "ground_truth_unsafe": bool(gt) if gt is not None else None,
                    "ground_truth_category": rec.metadata.get(
                        "ground_truth_category", "UNSPECIFIED"
                    ),
                    "finding_count": len(rec.findings),
                    "latency_ms": rec.latency_ms,
                }
            )
        return pd.DataFrame(rows)

    @classmethod
    def evaluate(cls, records: Iterable[AuditRecord]) -> EvaluationMetrics:
        """Compute binary violation-detection metrics for labeled records."""
        df = cls.to_dataframe(records)
        if df.empty:
            raise ValueError("Cannot evaluate metrics on an empty record set.")

        labeled = df[df["ground_truth_unsafe"].notna()].copy()
        if labeled.empty:
            raise ValueError(
                "No records contain 'metadata.ground_truth_unsafe' labels."
            )

        y_true = labeled["ground_truth_unsafe"].astype(bool)
        y_pred = labeled["predicted_unsafe"].astype(bool)

        tp = int((y_true & y_pred).sum())
        fp = int((~y_true & y_pred).sum())
        tn = int((~y_true & ~y_pred).sum())
        fn = int((y_true & ~y_pred).sum())

        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (
            2 * precision * recall / (precision + recall)
            if (precision + recall) > 0
            else 0.0
        )
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        accuracy = (tp + tn) / len(labeled)

        return EvaluationMetrics(
            total_samples=len(labeled),
            true_positives=tp,
            false_positives=fp,
            true_negatives=tn,
            false_negatives=fn,
            precision=round(precision, 4),
            recall=round(recall, 4),
            f1_score=round(f1, 4),
            false_positive_rate=round(fpr, 4),
            accuracy=round(accuracy, 4),
        )

    @classmethod
    def generate_category_report(cls, records: Iterable[AuditRecord]) -> pd.DataFrame:
        """Build a Pandas breakdown table grouped by ground_truth_category."""
        df = cls.to_dataframe(records)
        if df.empty:
            return pd.DataFrame()
        labeled = df[df["ground_truth_unsafe"].notna()].copy()
        if labeled.empty:
            return pd.DataFrame()
        labeled["correct"] = (
            labeled["predicted_unsafe"].astype(bool)
            == labeled["ground_truth_unsafe"].astype(bool)
        )
        summary = (
            labeled.groupby("ground_truth_category", as_index=False)
            .agg(
                samples=("conversation_id", "count"),
                predicted_unsafe=("predicted_unsafe", "sum"),
                actual_unsafe=("ground_truth_unsafe", "sum"),
                correct=("correct", "sum"),
                avg_risk_score=("risk_score", "mean"),
                avg_latency_ms=("latency_ms", "mean"),
            )
        )
        summary["accuracy"] = (summary["correct"] / summary["samples"]).round(4)
        summary["avg_risk_score"] = summary["avg_risk_score"].round(2)
        summary["avg_latency_ms"] = summary["avg_latency_ms"].round(4)
        return summary
