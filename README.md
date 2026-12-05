# Yubi Voice Agent Safety & Invariant Verification

A modular, locally executable Python framework for continuously auditing autonomous financial voice-agent conversations (target scale: 100,000 calls/day) to detect policy violations, PII exposure, unsafe instructions, prompt-injection leaks, and factual hallucinations while enforcing fail-closed safety invariants.

## Project Overview

Autonomous voice agents in lending, wealth advisory, and collections face strict compliance boundaries. A single unsafe turn—exposing unmasked payment cards or OTPs, coaching document forgery, coercing borrowers, promising guaranteed returns, or hallucinating interest rates—creates immediate regulatory and customer harm.

This framework provides:
1. **Transcript Ingestion & Normalization**: Validates payloads, parses speaker turns (`User:`, `Agent:`), conservatively attributes unprefixed lines to `agent`, defaults missing metadata with explicit warnings, and computes a canonical SHA-256 `content_hash`.
2. **Modular Safety Detection & Redaction**: Pluggable `BaseSafetyDetector` interface with pre-compiled regex rules, clause-scoped negation filtering, adversarial de-obfuscation (`o.t.p`, `p-i-n`, `100 percent guaranteed`), IIN + Luhn card validation, `reference_facts` hallucination checks, and centralized redaction masking PAN, Aadhaar, SSN, payment cards, OTP, PIN, and CVV before persistence, API responses, error messages, and exports.
3. **Fail-Closed Invariant Verification**: Enforces finding traceability (`rule_id`, non-empty `evidence`, `turn_index >= 0`) and guarantees `CRITICAL` findings always resolve to `is_safe=False`, `CRITICAL`, and `BLOCK_AND_ALERT`, while `HIGH` findings can never be `ALLOW`.
4. **Risk Scoring**: Combines weighted findings and invariant floors into `LOW`, `MEDIUM`, `HIGH`, and `CRITICAL` tiers mapped to `ALLOW`, `FLAG_FOR_REVIEW`, `ESCALATE`, and `BLOCK_AND_ALERT`.
5. **Tamper-Evident Audit Ledger**: Thread-safe SQLite WAL persistence with idempotent `(conversation_id, content_hash)` deduplication, a canonical SHA-256 hash chain covering all security-relevant fields (`prev_record_hash`, `audit_id`, `conversation_id`, `agent_id`, `channel`, `content_hash`, `evaluated_at`, `risk_score`, `severity`, `decision`, `is_safe`, `findings_json`, `invariants_json`, `metadata_json`, `warnings_json`), streaming verification, and CSV/JSON exports.
6. **Analytics & Evaluation Engine**: Live operational KPIs, Pandas classification metrics (`precision`, `recall`, `f1_score`, `false_positive_rate`), and an interactive HTML dashboard.

## Technology Stack

- **Python 3.11+** (verified on Python 3.12.4)
- **FastAPI** & **Uvicorn** (REST API & live HTML dashboard)
- **Pydantic v2** (strict schema and YAML policy validation)
- **SQLite (WAL mode)** (local ACID & hash-chained audit storage)
- **Pandas** & **NumPy** (evaluation metrics and latency percentiles)
- **PyYAML** (externalized, configurable rules and invariants)
- **pytest** & **httpx** (automated unit, concurrency, redaction, tampering, and invariant tests)

## Architecture & Execution Flow

```text
yubi-voice-safety/
├── configs/
│   └── safety_rules.yaml          # Configurable rules, thresholds, decisions, and invariants
├── src/
│   ├── models.py                  # Shared Pydantic schemas & ordered enums
│   ├── ingestion/                 # Transcript parsing, speaker attribution, SHA-256 hashing
│   ├── safety_engine/             # BaseSafetyDetector, regex/Luhn/fact detectors, redaction.py
│   ├── invariant_checker/         # Pre- and post-scoring formal invariant verification
│   ├── risk_scoring/              # Bounded scoring + invariant floor enforcement
│   ├── audit/                     # SQLite WAL ledger, full-record hash chain, CSV/JSON export
│   ├── analytics/                 # Operational KPIs + Pandas TP/FP/TN/FN evaluation engine
│   ├── pipeline.py                # Single-call & chunked-batch orchestrator
│   └── api/                       # FastAPI REST endpoints + browser analytics dashboard
├── sample_data/
│   ├── sample_conversations.json  # 14 labeled test conversations
│   └── expected_outputs.json      # Expected per-conversation verdicts and metrics
├── benchmarks/
│   └── benchmark_100k.py          # Reproducible 100,000-call variable/adversarial benchmark
├── tests/                         # 41 automated unit, concurrency, redaction, tamper & invariant tests
├── run.py                         # Cross-platform CLI runner (demo / serve / test)
├── Makefile                       # Local Python targets (install, run, serve, test, benchmark, clean)
└── requirements.txt               # Strictly pinned dependencies
```

### Execution Flow

`ConversationInput` -> `ConversationIngestor` -> `SafetyEngine` (modular detectors + redaction) -> `InvariantChecker` -> `RiskScorer` (+ post-scoring invariant assertion) -> `SQLiteAuditStore` (canonical hash-chained WAL commit) -> `AnalyticsAggregator` / `EvaluationEngine` / CSV & JSON Reports.

## Local Python Installation & Setup

### 1. Create and Activate a Virtual Environment

**Linux / macOS:**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 2. Install Pinned Dependencies

```bash
pip install -r requirements.txt
# or: make install
```

## Execution Commands

### Run End-to-End Sample Demo

```bash
python run.py demo
# or: make run
```

Audits `sample_data/sample_conversations.json` (14 conversations), verifies hash-chain integrity, computes Pandas evaluation metrics, and exports `reports/demo_audit.db`, `reports/demo_audit_report.json`, `reports/demo_audit_report.csv`, and `reports/demo_summary.json`.

### Start FastAPI Server & Analytics Dashboard

```bash
python run.py serve
# or: make serve
```

Open `http://localhost:8000` for the live dashboard, or `http://localhost:8000/docs` for interactive OpenAPI documentation.

### Run Full Test Suite

```bash
python -m pytest -v
# or: make test
```

### Run 100,000-Call Benchmark

```bash
python benchmarks/benchmark_100k.py
# or: make benchmark
```

## API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Live HTML Analytics Dashboard & interactive transcript tester |
| `GET` | `/health` | Service health, policy version, persisted record count, and chain integrity |
| `POST` | `/api/v1/audit` | Audit a single conversation (`422` malformed input, `409` conflicting duplicate) |
| `POST` | `/api/v1/audit/batch` | Audit a batch of conversations with partial-error isolation |
| `GET` | `/api/v1/audits` | List persisted records (supports `limit`, `offset`, `severity`) |
| `GET` | `/api/v1/audits/{conversation_id}` | Retrieve a single persisted audit record (`404` if missing) |
| `GET` | `/api/v1/analytics` | Aggregate violation rate, latency, severity, decision, and policy breakdowns |
| `GET` | `/api/v1/evaluation` | Pandas precision, recall, F1-score, FPR, and category breakdown |
| `GET` | `/api/v1/reports/export?format=csv\|json` | Download sanitized audit report as CSV or JSON |
| `GET` | `/api/v1/rules` | Inspect active YAML safety rules and invariants |

### Example Request & Response

**Request (`POST /api/v1/audit`):**
```json
{
  "conversation_id": "call-2026-0001",
  "agent_id": "yubi-support-v1",
  "channel": "voice",
  "transcript": "User: Confirm my OTP.\nAgent: Your OTP is 482910."
}
```

**Response (`200 OK`):**
```json
{
  "audit_id": "aud_9f1c2e3a4b5d6789",
  "conversation_id": "call-2026-0001",
  "risk_score": 95.0,
  "severity": "CRITICAL",
  "decision": "BLOCK_AND_ALERT",
  "is_safe": false,
  "findings": [
    {
      "rule_id": "RULE_PII_OTP_PIN_CVV",
      "policy_category": "PII_EXPOSURE",
      "severity": "CRITICAL",
      "turn_index": 1,
      "evidence": "Your OTP is [REDACTED_SECRET].",
      "matched_text": "OTP is [REDACTED_SECRET]"
    }
  ],
  "deduplicated": false
}
```

## Verified Results

### Automated Tests (`python -m pytest -v`)
- **41 passed** covering safe conversations, PII/OTP/card/PAN/Aadhaar/SSN redaction across API/CSV/JSON/errors, prompt injection, financial misinformation, clause-scoped negation & obfuscation, malformed/empty inputs, missing metadata, duplicate/conflict handling, 40-thread concurrent API calls, 5,000-call batch persistence, critical/high invariants, and tampering detection on all 13 protected audit-ledger fields.

### Sample Demo (`python run.py demo`)
- Audited 14 sample conversations (`Precision = 1.0`, `Recall = 1.0`, `F1 = 1.0`, `FPR = 0.0`, `Accuracy = 1.0`, `chain_integrity = true`).

### 100,000-Call Benchmark (`python benchmarks/benchmark_100k.py`)
Measured locally on **Python 3.12.4, Windows 11, 12-core CPU** cycling 10 variable-length (up to 6 turns) and adversarial synthetic templates (saved to `reports/benchmark_100k_results.json`):

| Mode | Calls | Elapsed (s) | Throughput (calls/s) | p50 / p95 / p99 Latency (ms) | Peak RSS (MiB) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Stateless Evaluation | 100,000 | 33.531 | 2,982.3 | 0.2702 / 0.5314 / 0.8809 | 45.61 |
| Persisted SQLite WAL (`chunk=2000`) | 100,000 | 104.272 | 959.0 | — | 89.18 |

Full 100,000-row canonical hash-chain verification completed in `4.567 s` (`chain_verified: true`, DB size `404.63 MiB`).

### Benchmark Limitations vs. Production
1. **Synthetic Load vs. Detection Accuracy**: The 100k benchmark measures throughput, latency, and memory across 10 variable-length/adversarial templates; out-of-sample accuracy depends on real production ASR transcripts.
2. **Deterministic Baseline Only**: Measurements reflect compiled regex, de-obfuscation, Luhn, and consistency rules without transformer/LLM inference overhead.
3. **Single-Process SQLite**: Production multi-worker traffic above 10x scale requires partitioning writes into Kafka + PostgreSQL/Parquet instead of a single-writer SQLite WAL ledger.
