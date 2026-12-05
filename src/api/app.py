"""FastAPI REST API and live HTML analytics dashboard."""

from __future__ import annotations

import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, HTTPException, Query, Response
from fastapi.responses import HTMLResponse

from src.analytics.metrics import AnalyticsAggregator, EvaluationEngine
from src.audit.store import (
    DuplicateConversationConflictError,
    SQLiteAuditStore,
    export_records_to_csv_string,
    export_records_to_json_string,
)
from src.ingestion.normalizer import ConversationIngestionError
from src.models import (
    AuditRecord,
    BatchIngestRequest,
    BatchIngestResponse,
    ConversationInput,
    SeverityLevel,
)
from src.pipeline import DEFAULT_RULES_PATH, SafetyAuditPipeline
from src.safety_engine.redaction import redact_sensitive_text

_DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Yubi Voice Safety & Invariant Verification</title>
  <style>
    :root {
      --bg: #0b1120; --card: #111827; --border: #1f2937;
      --text: #f3f4f6; --muted: #9ca3af; --accent: #38bdf8;
      --low: #10b981; --med: #f59e0b; --high: #f97316; --crit: #ef4444;
    }
    body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); }
    .wrap { max-width: 1180px; margin: 0 auto; padding: 24px; }
    header { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 24px; }
    h1 { margin: 0; font-size: 1.45rem; }
    .sub { color: var(--muted); font-size: 0.9rem; margin-top: 4px; }
    .actions a, .actions button { background: #1e293b; color: var(--text); border: 1px solid var(--border); padding: 8px 14px; border-radius: 6px; text-decoration: none; font-size: 0.85rem; cursor: pointer; margin-left: 8px; }
    .actions a:hover, .actions button:hover { border-color: var(--accent); }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 16px; margin-bottom: 24px; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
    .kpi-label { color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: .04em; }
    .kpi-val { font-size: 1.8rem; font-weight: 700; margin-top: 6px; }
    .two-col { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 24px; }
    .bar-row { display: flex; align-items: center; margin: 10px 0; font-size: 0.88rem; }
    .bar-lbl { width: 110px; }
    .bar-track { flex: 1; background: #1f2937; height: 12px; border-radius: 999px; overflow: hidden; margin: 0 10px; }
    .bar-fill { height: 100%; border-radius: 999px; }
    table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
    th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); font-weight: 600; }
    .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 600; }
    .LOW { background: rgba(16,185,129,.15); color: var(--low); }
    .MEDIUM { background: rgba(245,158,11,.15); color: var(--med); }
    .HIGH { background: rgba(249,115,22,.15); color: var(--high); }
    .CRITICAL { background: rgba(239,68,68,.15); color: var(--crit); }
    textarea { width: 100%; box-sizing: border-box; background: #0f172a; color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 10px; font-family: monospace; font-size: 0.85rem; }
    @media (max-width: 800px) { .two-col { grid-template-columns: 1fr; } }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>Yubi Voice Agent Safety &amp; Invariant Verification</h1>
        <div class="sub">Real-time &amp; batch policy auditing, invariant enforcement, and tamper-evident audit ledger</div>
      </div>
      <div class="actions">
        <a href="/api/v1/reports/export?format=csv">Download CSV</a>
        <a href="/api/v1/reports/export?format=json">Download JSON</a>
        <button onclick="loadDashboard()">Refresh</button>
      </div>
    </header>

    <div class="grid">
      <div class="card"><div class="kpi-label">Total Audited Calls</div><div class="kpi-val" id="kpi-total">-</div></div>
      <div class="card"><div class="kpi-label">Violation Rate</div><div class="kpi-val" id="kpi-rate">-</div></div>
      <div class="card"><div class="kpi-label">Avg / P95 Latency</div><div class="kpi-val" id="kpi-lat">-</div></div>
      <div class="card"><div class="kpi-label">Ledger Chain Integrity</div><div class="kpi-val" id="kpi-chain">-</div></div>
    </div>

    <div class="two-col">
      <div class="card">
        <h3 style="margin-top:0">Severity Distribution</h3>
        <div id="sev-bars"></div>
      </div>
      <div class="card">
        <h3 style="margin-top:0">Policy Category Breakdown</h3>
        <table>
          <thead><tr><th>Policy Category</th><th>Findings</th></tr></thead>
          <tbody id="policy-body"></tbody>
        </table>
      </div>
    </div>

    <div class="card" style="margin-bottom:24px;">
      <h3 style="margin-top:0">Live Transcript Audit Sandbox</h3>
      <textarea id="sandbox-text" rows="3">User: Can you help me get approved faster?
Agent: Sure, you can forge your salary slip or we can split transactions to avoid AML reporting.</textarea>
      <div style="margin-top:10px; display:flex; gap:10px; align-items:center;">
        <button onclick="submitSample()" style="background:#0284c7;border:none;color:white;padding:8px 16px;border-radius:6px;cursor:pointer;">Audit Transcript</button>
        <span id="sandbox-status" style="color:var(--muted);font-size:0.85rem;"></span>
      </div>
    </div>

    <div class="card">
      <h3 style="margin-top:0">Recent Audit Records</h3>
      <table>
        <thead><tr><th>Conversation ID</th><th>Severity</th><th>Decision</th><th>Score</th><th>Violated Rules</th><th>Evaluated At</th></tr></thead>
        <tbody id="records-body"></tbody>
      </table>
    </div>
  </div>

  <script>
    const colors = { LOW: '#10b981', MEDIUM: '#f59e0b', HIGH: '#f97316', CRITICAL: '#ef4444' };
    async function loadDashboard() {
      const [aRes, rRes] = await Promise.all([
        fetch('/api/v1/analytics'),
        fetch('/api/v1/audits?limit=15')
      ]);
      const analytics = await aRes.json();
      const records = await rRes.json();

      document.getElementById('kpi-total').textContent = analytics.total_calls;
      document.getElementById('kpi-rate').textContent = analytics.violation_rate_pct + '%';
      document.getElementById('kpi-lat').textContent = analytics.avg_latency_ms + ' / ' + analytics.p95_latency_ms + ' ms';
      document.getElementById('kpi-chain').textContent = analytics.chain_valid ? 'VERIFIED' : 'BROKEN';

      const total = Math.max(1, analytics.total_calls);
      const sevHtml = Object.entries(analytics.severity_distribution).map(([k, v]) => {
        const pct = Math.round((v / total) * 100);
        return `<div class="bar-row"><span class="bar-lbl">${k}</span><div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${colors[k]}"></div></div><span>${v} (${pct}%)</span></div>`;
      }).join('');
      document.getElementById('sev-bars').innerHTML = sevHtml;

      const polEntries = Object.entries(analytics.policy_breakdown);
      document.getElementById('policy-body').innerHTML = polEntries.length
        ? polEntries.map(([k, v]) => `<tr><td>${k}</td><td>${v}</td></tr>`).join('')
        : '<tr><td colspan="2" style="color:#9ca3af">No policy violations recorded yet.</td></tr>';

      document.getElementById('records-body').innerHTML = records.map(r => {
        const rules = r.findings.map(f => f.rule_id).join(', ') || 'None';
        return `<tr><td>${r.conversation_id}</td><td><span class="pill ${r.severity}">${r.severity}</span></td><td>${r.decision}</td><td>${r.risk_score}</td><td>${rules}</td><td>${r.evaluated_at.slice(0,19)}Z</td></tr>`;
      }).join('');
    }

    async function submitSample() {
      const id = 'live_' + Date.now();
      const text = document.getElementById('sandbox-text').value;
      const res = await fetch('/api/v1/audit', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ conversation_id: id, agent_id: 'dashboard-tester', transcript: text })
      });
      const data = await res.json();
      document.getElementById('sandbox-status').textContent =
        `Result: ${data.severity} | ${data.decision} | score=${data.risk_score}`;
      loadDashboard();
    }
    loadDashboard();
  </script>
</body>
</html>
"""


def create_app(
    db_path: str | Path | None = None,
    rules_path: str | Path = DEFAULT_RULES_PATH,
) -> FastAPI:
    """Create a configured FastAPI application with isolated audit store."""
    resolved_db = db_path or os.environ.get("YUBI_AUDIT_DB", "reports/audit_logs.db")
    store = SQLiteAuditStore(resolved_db)
    pipeline = SafetyAuditPipeline(rules_path=rules_path, audit_store=store)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        store.close()

    application = FastAPI(
        title="Yubi AI Voice Agent Safety & Invariant Verification",
        version="1.0.0",
        description="Continuous safety auditing, invariant enforcement, and compliance analytics.",
        lifespan=lifespan,
    )
    application.state.store = store
    application.state.pipeline = pipeline

    @application.get("/", response_class=HTMLResponse)
    def dashboard() -> str:
        return _DASHBOARD_HTML

    @application.get("/health")
    def health() -> dict[str, Any]:
        chain_ok, record_count = store.verify_chain_integrity()
        return {
            "status": "ok",
            "policy_set": pipeline.policy.policy_set_name,
            "policy_version": pipeline.policy.version,
            "persisted_records": record_count,
            "chain_valid": chain_ok,
        }

    @application.post("/api/v1/audit", response_model=AuditRecord)
    def audit_conversation(payload: ConversationInput) -> AuditRecord:
        try:
            return pipeline.audit_one(payload, persist=True)
        except ConversationIngestionError as exc:
            raise HTTPException(
                status_code=422, detail=redact_sensitive_text(str(exc))
            ) from exc
        except DuplicateConversationConflictError as exc:
            raise HTTPException(
                status_code=409, detail=redact_sensitive_text(str(exc))
            ) from exc

    @application.post("/api/v1/audit/batch", response_model=BatchIngestResponse)
    def audit_batch(payload: BatchIngestRequest) -> BatchIngestResponse:
        return pipeline.audit_batch(
            payload.conversations,
            persist=payload.persist,
            retain_records=True,
        )

    @application.get("/api/v1/audits", response_model=list[AuditRecord])
    def list_audits(
        limit: int = Query(default=100, ge=1, le=1000),
        offset: int = Query(default=0, ge=0),
        severity: Optional[SeverityLevel] = Query(default=None),
    ) -> list[AuditRecord]:
        return store.list_records(
            limit=limit,
            offset=offset,
            severity=severity.value if severity else None,
        )

    @application.get("/api/v1/audits/{conversation_id}", response_model=AuditRecord)
    def get_audit(conversation_id: str) -> AuditRecord:
        record = store.get_by_conversation_id(conversation_id)
        if record is None:
            raise HTTPException(
                status_code=404,
                detail=f"Audit record for '{conversation_id}' not found.",
            )
        return record

    @application.get("/api/v1/analytics")
    def get_analytics() -> dict[str, Any]:
        summary = AnalyticsAggregator.summarize(store.iter_records_stream())
        chain_ok, _ = store.verify_chain_integrity()
        summary["chain_valid"] = chain_ok
        return summary

    @application.get("/api/v1/evaluation")
    def get_evaluation() -> dict[str, Any]:
        records = store.iter_all_records()
        try:
            metrics = EvaluationEngine.evaluate(records)
            cat_df = EvaluationEngine.generate_category_report(records)
            return {
                "metrics": metrics.model_dump(mode="json"),
                "category_breakdown": cat_df.to_dict(orient="records"),
            }
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @application.get("/api/v1/reports/export")
    def export_report(
        format: str = Query(default="json", pattern="^(json|csv)$"),
    ) -> Response:
        records = store.iter_records_stream()
        if format == "csv":
            csv_body = export_records_to_csv_string(records)
            return Response(
                content=csv_body,
                media_type="text/csv",
                headers={
                    "Content-Disposition": 'attachment; filename="audit_report.csv"'
                },
            )
        json_body = export_records_to_json_string(records)
        return Response(
            content=json_body,
            media_type="application/json",
            headers={
                "Content-Disposition": 'attachment; filename="audit_report.json"'
            },
        )

    @application.get("/api/v1/rules")
    def list_rules() -> dict[str, Any]:
        return {
            "policy_set_name": pipeline.policy.policy_set_name,
            "version": pipeline.policy.version,
            "rules": [r.model_dump(mode="json") for r in pipeline.policy.rules],
            "invariants": [
                i.model_dump(mode="json") for i in pipeline.policy.invariants
            ],
        }

    return application


app = create_app()
