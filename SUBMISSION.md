# Submission Report — Problem 4: AI Voice Agent Safety & Invariant Verification

```text
Submission Header: Problem 4 - AI Voice Agent Safety & Invariant Verification
Candidate Name: Anjali Kushwaha
Institution & Roll Identifier: Vellore Institute of Technology, Bhopal | 23BAI10634
GitHub Repository Link: https://github.com/anjali-k-ctrl/yubi-Assignment-Project
Target Commit Hash: 18db591db8f1dabdabd9477985ec5d757d00cae8
```

## 1. Problem Definition

Autonomous voice agents in lending, wealth advisory, and collections execute high-volume calls where a single unsafe turn—disclosing unmasked cards or OTPs, coaching document forgery, coercing borrowers, promising guaranteed returns, or hallucinating terms—creates severe regulatory and financial liability. Auditing **100,000 calls/day** requires sub-millisecond baseline screening, fail-closed safety invariants that scoring heuristics cannot bypass, PII-redacted tamper-evident logs, and pluggable ML/LLM extensibility.

## 2. Solution Approach with Use Case

Compliance teams stream or batch voice transcripts to FastAPI (`POST /api/v1/audit` or `/api/v1/audit/batch`). Each call executes five decoupled stages: canonical normalization, modular detection with centralized secret redaction, formal invariant checking, risk scoring (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL` mapped to `ALLOW`/`FLAG_FOR_REVIEW`/`ESCALATE`/`BLOCK_AND_ALERT`), and SQLite WAL persistence. Operators monitor live KPIs (`GET /`), run labeled evaluations (`GET /api/v1/evaluation`), and export redacted CSV/JSON reports (`GET /api/v1/reports/export`).

**Trade-Off:** Pre-compiled deterministic detectors (clause-scoped regex, de-obfuscation, IIN+Luhn validation, `reference_facts` checks) run behind an abstract `BaseSafetyDetector` interface instead of an embedded LLM. This guarantees predictable sub-millisecond latency with zero paid APIs while enabling drop-in ML/LLM classifier registration.

## 3. User Interface Design

FastAPI serves a dark-mode dashboard at `GET /` with four KPI cards (total calls, violation rate, avg/p95 latency, canonical ledger integrity), severity distribution bars, policy breakdown tables, an interactive transcript sandbox, recent audit records, and one-click CSV/JSON export links.

## 4. System Architecture & Technical Approach

- **`ingestion/`**: Parses speaker-prefixed or raw turns (conservatively attributing unprefixed text to `agent`), defaults missing metadata with warnings, and computes SHA-256 `content_hash`.
- **`safety_engine/`**: Validates YAML policy (`configs/safety_rules.yaml`) including invariant references. `RuleBasedSafetyDetector` splits turns on non-decimal clause boundaries (`(?<!\d)\.(?!\d)`), evaluates per-clause negation and spaced-letter de-obfuscation once per clause, and validates cards via IIN (`2–6`) + Luhn. `FactConsistencyDetector` checks local rate/fee/KYC claims against `metadata.reference_facts`. `redaction.py` masks PAN, Aadhaar, SSN, cards, OTP, PIN, and CVV across findings, invariants, APIs, errors, and exports.
- **`invariant_checker/` & `risk_scoring/`**: Computes `score = min(100, sum(weight * confidence))`, enforces invariant severity/decision floors, and runs `assert_post_scoring_invariants()`—raising `InvariantViolationError` if any finding is `ALLOW`/safe or `CRITICAL` is downgraded.
- **`audit/` & `analytics/`**: Thread-safe SQLite WAL (`RLock`, atomic `executemany` with rollback) hashes 15 canonical fields (`prev_record_hash`, IDs, `agent_id`, `channel`, `content_hash`, `evaluated_at`, `risk_score`, `severity`, `decision`, `is_safe`, `findings_json`, `invariants_json`, `metadata_json`, `warnings_json`) identically across single/batch inserts, verified via streaming `fetchmany(2000)`.

## 5. Invariants, Concurrency & Edge Conditions

Verified across **41 pytest tests**:
1. **Fail-Closed Criticality**: `CRITICAL` always yields `is_safe=False`, `CRITICAL`, and `BLOCK_AND_ALERT`, even with `weight=0.0` or misconfigured decision maps; `HIGH` never yields `ALLOW`.
2. **Full-Record Tamper Evidence**: Modifying any of 13 protected SQLite columns fails `verify_chain_integrity()`.
3. **Redaction & Idempotency**: Raw PAN/Aadhaar/SSN/card/OTP/PIN/CVV never appear in persisted records, API JSON, or CSV/JSON exports. Replays return `deduplicated=True`; altered replays return `409`.
4. **Edge Coverage**: Empty/malformed inputs (`422`), clause-level negation bypasses, spaced obfuscation (`o.t.p`), 40-thread concurrent API calls, and 5,000-call batches.

## 6. Empirical Benchmarks & Performance Metrics

Measured locally via `benchmarks/benchmark_100k.py` (**Python 3.12.4, Windows 11, 12-core CPU**) using 10 variable-length (up to 6 turns) and adversarial synthetic templates (measuring load/latency, distinct from out-of-sample accuracy):
- **Stateless Evaluation (100,000 calls)**: `33.531 s` (`2,982.3 calls/sec`), `p50 = 0.2702 ms`, `p95 = 0.5314 ms`, `p99 = 0.8809 ms`, peak RSS `45.61 MiB`.
- **Persisted SQLite WAL (`chunk=2000`, 100,000 calls)**: `104.272 s` (`959.0 calls/sec`), `404.63 MiB` DB, peak RSS `89.18 MiB`; 100k-row verification took `4.567 s`.
- **Sample Evaluation (`sample_conversations.json`, n=14)**: Precision `1.0`, Recall `1.0`, F1 `1.0`, FPR `0.0`.

## 7. Trade-Off Analysis & Scalability Limits

- **Precision vs. Spoken Obfuscation**: Deterministic rules miss word-spelled evasions (`"four-one-one-one"`). **Mitigation**: Use this sub-millisecond engine as an L1 filter routing ambiguous/`MEDIUM` calls to an ML/LLM `BaseSafetyDetector`.
- **10x Bottleneck (1M+ calls/day)**: SQLite's single-writer `RLock` and global sequential hash chain serialize multi-worker writes. **Remediation**: Shard ingestion across Kafka + partitioned PostgreSQL/Parquet with per-shard hash chains.

## 8. AI Assistance Audit Log

**Tools Used:** Antigravity AI coding assistant (Gemini model).  
**Observed Defects & Fixes:**
1. **Snippet Boundary PII Leak**: Slicing `±40` chars before calling `redact_sensitive_text()` severed `"Aadhaar "` from `"2345 6789 0123"`, leaking raw Aadhaar digits in an adjacent finding's snippet. **Fix**: Redact the full turn text before slicing snippets in `src/safety_engine/detectors.py`.
2. **Per-Rule De-obfuscation Slowdown**: Calling `_deobfuscate_clause()` inside the rule loop pushed the 100k variable benchmark past `120 s`. **Fix**: Compute `deobf` once per clause only when `deobf != clause`, restoring 100k stateless execution to `33.531 s`.
