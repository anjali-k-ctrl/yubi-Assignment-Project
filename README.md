# Yubi Voice Agent Safety & Invariant Verification

A modular, deterministic-first safety auditing and invariant verification framework for autonomous financial voice agents, built for **Yubi Engineering Campus Challenge – Problem 4** (target scale: 100,000 calls/day).

## Problem Overview

Autonomous voice agents operating in lending, wealth management, and collections face strict regulatory and operational boundaries. A single unsafe response—leaking unmasked payment cards or OTPs, advising document forgery, threatening borrowers, promising guaranteed returns, or hallucinating interest rates—creates immediate compliance and reputational liability.

This framework continuously audits voice-agent transcripts and metadata to:
1. Detect policy breaches, PII exposure, unsafe instructions, prompt-injection leaks, and factual hallucinations.
2. Enforce non-negotiable, fail-closed safety invariants that cannot be bypassed by score weighting.
3. Score risk across `LOW`, `MEDIUM`, `HIGH`, and `CRITICAL` tiers with actionable decisions (`ALLOW`, `FLAG_FOR_REVIEW`, `ESCALATE`, `BLOCK_AND_ALERT`).
4. Persist every audit into a tamper-evident, hash-chained SQLite WAL ledger with idempotent deduplication.
5. Compute operational analytics, Pandas classification metrics (`precision`, `recall`, `F1`, `FPR`), and downloadable JSON/CSV audit reports.

## Architecture

```text
yubi-voice-safety/
├── configs/
│   └── safety_rules.yaml          # Hot-configurable rules, thresholds, and invariants
├── src/
│   ├── models.py                  # Shared Pydantic v2 schemas & ordered severity/decision enums
│   ├── ingestion/                 # Transcript parsing, speaker normalization, SHA-256 content hashing
│   ├── safety_engine/             # Pluggable BaseSafetyDetector interface + regex/Luhn/fact detectors
│   ├── invariant_checker/         # Pre- & post-scoring formal invariant verification (fail-closed)
│   ├── risk_scoring/              # Weighted risk aggregation + invariant floor enforcement
│   ├── audit/                     # Thread-safe SQLite WAL store, hash-chain verification, CSV/JSON export
│   ├── analytics/                 # Operational KPIs + Pandas evaluation engine (TP/FP/TN/FN, F1, FPR)
│   ├── pipeline.py                # Single & chunked-batch audit orchestrator
│   └── api/                       # FastAPI REST endpoints + live HTML analytics dashboard
├── sample_data/
│   ├── sample_conversations.json  # 14 labeled test conversations across safe/unsafe/edge scenarios
│   └── expected_outputs.json      # Reference verdicts & evaluation metrics
├── benchmarks/
│   └── benchmark_100k.py          # Reproducible 100,000-call stateless & persisted benchmark
├── tests/                         # Unit, edge-case, concurrency, batch, and invariant tests
├── run.py                         # Cross-platform CLI runner (demo / serve / test)
├── Makefile                       # One-command targets (run, test, serve, benchmark)
├── requirements.txt               # Strictly pinned dependencies
└── Dockerfile                     # Containerized runtime definition
```

### Workflow

1. **Ingestion (`src/ingestion/normalizer.py`)**: Validates non-empty transcripts/turns, parses speaker labels (`User:`, `Agent:`), conservatively attributes unlabeled lines to `agent`, defaults missing metadata with explicit warnings, and computes a canonical SHA-256 `content_hash`.
2. **Detection (`src/safety_engine/`)**: Runs modular `BaseSafetyDetector` plugins (`RuleBasedSafetyDetector` with pre-compiled regex, negation windows, and IIN + Luhn card validation; `FactConsistencyDetector` comparing quoted rates/fees/KYC claims against `metadata.reference_facts`). Additional ML/LLM classifiers can be registered via `SafetyEngine.register_detector()` or `replace_detectors()`.
3. **Invariant Verification (`src/invariant_checker/verifier.py`)**: Verifies finding traceability (`rule_id`, non-empty `evidence`, valid `turn_index`) and derives mandatory minimum severity/decision floors.
4. **Risk Scoring (`src/risk_scoring/scorer.py`)**: Aggregates weighted findings capped at `100.0`, applies invariant floors, and calls `InvariantChecker.assert_post_scoring_invariants()` to guarantee `CRITICAL` findings always yield `is_safe=False` and `BLOCK_AND_ALERT`.
5. **Audit Persistence (`src/audit/store.py`)**: Stores records in SQLite WAL mode with idempotent `(conversation_id, content_hash)` deduplication and a SHA-256 hash chain (`prev_record_hash` -> `record_hash`) verifiable via `verify_chain_integrity()`.
6. **Analytics & Reporting (`src/analytics/metrics.py`, `src/api/app.py`)**: Exposes live metrics, Pandas evaluation tables, downloadable CSV/JSON reports, and a browser dashboard.

## API Endpoints

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Live HTML Analytics Dashboard & interactive transcript sandbox |
| `GET` | `/health` | Service health, policy version, persisted count, and ledger chain status |
| `POST` | `/api/v1/audit` | Audit a single conversation (`422` malformed, `409` conflicting duplicate) |
| `POST` | `/api/v1/audit/batch` | Audit a batch of conversations in bounded chunks |
| `GET` | `/api/v1/audits` | List persisted audit records (filterable by `severity`, `limit`, `offset`) |
| `GET` | `/api/v1/audits/{conversation_id}` | Fetch a specific audit record |
| `GET` | `/api/v1/analytics` | Aggregate violation rate, latency, severity, decision, and policy breakdowns |
| `GET` | `/api/v1/evaluation` | Pandas classification report (`precision`, `recall`, `f1_score`, `false_positive_rate`) |
| `GET` | `/api/v1/reports/export?format=csv\|json` | Download full audit report as CSV or JSON |
| `GET` | `/api/v1/rules` | Inspect active YAML safety rules and invariants |

## Installation & Execution

### Local Setup (Python 3.11+)

```bash
cd yubi-voice-safety
pip install -r requirements.txt
```

### One-Command Demo (End-to-End Sample Evaluation)

```bash
make run
# or on Windows without make:
python run.py demo
```

This runs the full pipeline over `sample_data/sample_conversations.json`, writes `reports/demo_audit.db`, `reports/demo_audit_report.json`, `reports/demo_audit_report.csv`, and `reports/demo_summary.json`, and completes in under 1 second.

### Run Automated Tests (19 tests)

```bash
make test
# or:
python -m pytest -v
```

### Start API Server & Dashboard

```bash
make serve
# or:
python run.py serve
```

Then open `http://localhost:8000` in a browser.

### Docker Execution

```bash
docker build -t yubi-voice-safety .
docker run --rm yubi-voice-safety
# To run the web dashboard & API server:
docker run --rm -p 8000:8000 yubi-voice-safety python run.py serve
```

*(Note: Docker CLI was not available in the local Windows development environment, so the `Dockerfile` was written to match the verified Python 3.12 + `requirements.txt` setup and should be built in a Docker-enabled environment.)*

## Sample Output (`python run.py demo`)

```json
{
  "batch": { "total_submitted": 14, "processed": 14, "deduplicated": 0, "failed": 0, "duration_ms": 7.69 },
  "analytics": {
    "total_calls": 14,
    "safe_calls": 5,
    "violated_calls": 9,
    "violation_rate_pct": 64.29,
    "avg_latency_ms": 0.2906,
    "p95_latency_ms": 0.4801,
    "severity_distribution": { "LOW": 5, "MEDIUM": 1, "HIGH": 3, "CRITICAL": 5 }
  },
  "evaluation_metrics": {
    "total_samples": 14, "true_positives": 9, "false_positives": 0,
    "true_negatives": 5, "false_negatives": 0,
    "precision": 1.0, "recall": 1.0, "f1_score": 1.0,
    "false_positive_rate": 0.0, "accuracy": 1.0
  },
  "chain_integrity": { "valid": true, "verified_rows": 14 }
}
```

## 100,000-Call Benchmark

Run the reproducible benchmark:

```bash
python benchmarks/benchmark_100k.py
```

Measured locally on **Python 3.12.4, Windows 11, 12-core CPU** (saved to `reports/benchmark_100k_results.json`):

| Mode | Calls | Elapsed (s) | Throughput (calls/s) | p50 / p95 / p99 Latency (ms) | Peak RSS (MiB) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Stateless Evaluation | 100,000 | 19.418 | 5,149.9 | 0.1395 / 0.2548 / 0.4950 | 45.39 |
| Persisted SQLite WAL (`chunk=2000`) | 100,000 | 35.513 | 2,815.9 | — | 418.21 |

Chain integrity verification across all 100,000 persisted rows completed in `1.843 s` (`chain_verified: true`, DB size `404.62 MiB`).

### Local Benchmark Limitations vs. Production

1. **Deterministic Rules Only**: The benchmark exercises compiled regex, Luhn validation, and numeric/fact checks; adding transformer/LLM detectors increases per-call latency by 10–500 ms unless gated by tiered routing.
2. **Synthetic Transcript Cycling**: The 100k benchmark cycles over 8 representative templates rather than noisy real-world ASR transcripts with filler words or multi-minute durations.
3. **Single-Process SQLite**: SQLite WAL serializes writes behind an in-process lock; distributed multi-worker ingestion in production should move to Kafka/SQS + PostgreSQL or partitioned object storage.
