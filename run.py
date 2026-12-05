"""One-command execution entrypoint for demo, API server, and tests."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from src.analytics.metrics import AnalyticsAggregator, EvaluationEngine
from src.audit.store import (
    SQLiteAuditStore,
    export_records_to_csv_string,
    export_records_to_json_string,
)
from src.ingestion.normalizer import load_conversations_from_json
from src.pipeline import SafetyAuditPipeline


def run_demo() -> int:
    root = Path(__file__).resolve().parent
    sample_path = root / "sample_data" / "sample_conversations.json"
    reports_dir = root / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    db_path = reports_dir / "demo_audit.db"
    if db_path.exists():
        db_path.unlink()

    store = SQLiteAuditStore(db_path)
    try:
        pipeline = SafetyAuditPipeline(audit_store=store)
        conversations = load_conversations_from_json(sample_path)
        batch_res = pipeline.audit_batch(conversations, persist=True)

        records = store.iter_all_records()
        analytics = AnalyticsAggregator.summarize(records)
        eval_metrics = EvaluationEngine.evaluate(records)
        cat_report = EvaluationEngine.generate_category_report(records)
        chain_ok, total_rows = store.verify_chain_integrity()

        (reports_dir / "demo_audit_report.json").write_text(
            export_records_to_json_string(records), encoding="utf-8"
        )
        (reports_dir / "demo_audit_report.csv").write_text(
            export_records_to_csv_string(records), encoding="utf-8"
        )

        summary = {
            "batch": {
                "total_submitted": batch_res.total_submitted,
                "processed": batch_res.processed,
                "deduplicated": batch_res.deduplicated,
                "failed": batch_res.failed,
                "duration_ms": batch_res.duration_ms,
            },
            "analytics": analytics,
            "evaluation_metrics": eval_metrics.model_dump(mode="json"),
            "category_breakdown": cat_report.to_dict(orient="records"),
            "chain_integrity": {"valid": chain_ok, "verified_rows": total_rows},
        }
        (reports_dir / "demo_summary.json").write_text(
            json.dumps(summary, indent=2), encoding="utf-8"
        )

        print("=== Yubi Voice Agent Safety & Invariant Verification Demo ===")
        print(json.dumps(summary, indent=2))
        print(f"\nExported reports to: {reports_dir}")
        return 0
    finally:
        store.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Yubi Voice Safety Runner")
    parser.add_argument(
        "command",
        choices=["demo", "serve", "test"],
        nargs="?",
        default="demo",
        help="Execution mode",
    )
    args = parser.parse_args()

    if args.command == "demo":
        return run_demo()
    if args.command == "serve":
        import uvicorn

        uvicorn.run("src.api.app:app", host="0.0.0.0", port=8000, reload=False)
        return 0
    return subprocess.call([sys.executable, "-m", "pytest", "-v"])


if __name__ == "__main__":
    raise SystemExit(main())
