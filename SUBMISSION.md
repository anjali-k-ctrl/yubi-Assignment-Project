# Submission Report — Problem 4: AI Voice Agent Safety & Invariant Verification

**Submission Header:** Problem 4 — AI Voice Agent Safety & Invariant Verification  
**Candidate Name:** Anjali Kushwaha  
**Institution & Roll Identifier:** Vellore Institute of Technology, Bhopal | 23BAI10634
**GitHub Repository Link:** https://github.com/anjali-k-ctrl/yubi-Assignment-Project  
**Target Commit Hash:** `eb440ced71da2948f250f8b9c93f2564b80d83e5`

## 1. Problem Definition

Autonomous voice agents in lending, wealth advisory, and collections process high-volume customer calls where a single unsafe utterance—exposing unmasked cards or OTPs, coaching document forgery, coercing borrowers, promising guaranteed returns, or hallucinating rates—creates severe regulatory and financial risk. Auditing **100,000 calls/day** demands sub-millisecond baseline screening, fail-closed safety invariants that scoring heuristics cannot override, tamper-evident audit logs, and pluggable ML/LLM extensibility.

## 2. Solution Approach with Use Case

Compliance teams stream or batch voice-agent transcripts to FastAPI (`POST /api/v1/audit` or `/api/v1/audit/batch`). Each call executes five decoupled stages: canonical normalization, modular safety detection, formal invariant checks, risk scoring (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL` mapped to `ALLOW`/`FLAG_FOR_REVIEW`/`ESCALATE`/`BLOCK_AND_ALERT`), and immutable SQLite WAL logging. Operators monitor live violation KPIs (`GET /`), run labeled evaluations (`GET /api/v1/evaluation`), and export CSV/JSON audit reports (`GET /api/v1/reports/export`).

**Trade-Off:** Pre-compiled deterministic detectors (regex with negation windows, IIN+Luhn validation, `reference_facts` consistency) run behind an abstract `BaseSafetyDetector` interface instead of an embedded LLM. This ensures predictable sub-millisecond latency and zero external API keys while allowing ML/LLM detectors to register seamlessly later.

## 3. User Interface Design

The service hosts a self-contained dark-mode HTML dashboard (`GET /`) displaying four KPI cards (total calls, violation rate, avg/p95 latency, chain integrity), severity distribution bars, policy-category breakdown tables, an interactive transcript testing sandbox, recent audit records with violated rules, and one-click CSV/JSON export links.

## 4. System Architecture & Technical Approach

- **`ingestion/`**: Parses speaker-prefixed or raw transcripts, defaults missing metadata with explicit warnings, and computes SHA-256 `content_hash`.
- **`safety_engine/`**: Loads YAML rules (`configs/safety_rules.yaml`). `RuleBasedSafetyDetector` pre-compiles patterns at startup, suppresses refusal false positives via negation patterns, and validates 13–19 digit cards via IIN prefix (`2–6`) + Luhn checksum. `FactConsistencyDetector` flags rate, fee, and KYC contradictions against `metadata.reference_facts`.
- **`invariant_checker/` & `risk_scoring/`**: Computes `score = min(100, sum(weight * confidence))`, applies invariant severity/decision floors, and enforces `assert_post_scoring_invariants()`—raising `InvariantViolationError` if any `CRITICAL` or `HIGH` finding is marked safe.
- **`audit/` & `analytics/`**: Thread-safe SQLite WAL storage (`RLock`) maintains a SHA-256 chain (`record_hash = SHA256(prev_record_hash | metadata | findings)`). `EvaluationEngine` uses Pandas to compute TP/FP/TN/FN, precision, recall, F1, and FPR.

## 5. Invariants, Concurrency & Edge Conditions

Verified invariants and edge cases in `tests/` (19 tests):
1. **Fail-Closed Criticality**: `CRITICAL` findings force `is_safe=False`, `CRITICAL`, and `BLOCK_AND_ALERT`, even with `weight=0.0`.
2. **Traceability**: Findings require non-empty `rule_id`, `evidence`, and `turn_index >= 0`.
3. **Ledger Integrity & Idempotency**: Identical `(conversation_id, content_hash)` replays return `deduplicated=True`; conflicting content returns `409 Conflict`. Row tampering breaks `verify_chain_integrity()`.
4. **Edge Coverage**: Empty/malformed transcripts (`422`), missing metadata, unprefixed text, negation refusals, 40-thread concurrent API writes, and 5,000-call chunked batches.

## 6. Empirical Benchmarks & Performance Metrics

Measured locally via `benchmarks/benchmark_100k.py` (**Python 3.12.4, Windows 11, 12-core CPU**, 8 rotating financial scenarios):
- **Stateless Evaluation (100,000 calls)**: `19.418 s` (`5,149.9 calls/sec`), `p50 = 0.1395 ms`, `p95 = 0.2548 ms`, `p99 = 0.4950 ms`, peak RSS `45.39 MiB`.
- **Persisted SQLite WAL (`chunk=2000`, 100,000 calls)**: `35.513 s` (`2,815.9 calls/sec`), `404.62 MiB` DB, peak RSS `418.21 MiB`; 100,000-row chain verification completed in `1.843 s`.
- **Sample Evaluation (`sample_conversations.json`, n=14)**: Precision `1.0`, Recall `1.0`, F1 `1.0`, FPR `0.0`.

## 7. Trade-Off Analysis & Scalability Limits

- **Precision vs. Obfuscation**: Deterministic rules eliminate LLM cost/latency but miss spelled-out evasions (`test_false_negative_boundary_documented_on_obfuscated_slang`). **Mitigation**: Use this engine as a 0.14 ms L1 filter routing `MEDIUM`/ambiguous calls to an ML/LLM `BaseSafetyDetector`.
- **10x Bottleneck (1M+ calls/day)**: SQLite's single-writer `RLock`, sequential hash chain, and per-record duplicate lookup serialize multi-worker throughput. **Remediation**: Shard ingestion across Kafka + partitioned PostgreSQL/Parquet tables with per-shard hash chains.

## 8. AI Assistance Audit Log

**Tools Used:** Antigravity AI coding assistant (Gemini model).  
**Observed Defects & Fixes:**
1. **Luhn False Positive**: Initial demo execution flagged loan reference ID `9000000000000001` as a `CRITICAL` card leak (`FPR = 0.20`). **Fix**: Added IIN prefix checks (`2–6`) and repeated-zero rejection in `src/safety_engine/detectors.py`, reducing sample FPR to `0.0`.
2. **64-bit Windows `ctypes` Overflow**: `benchmarks/benchmark_100k.py` failed with `WinError 0xc0000008` in `GetProcessMemoryInfo` because `GetCurrentProcess()` defaulted to 32-bit `c_int`. **Fix**: Declared explicit `restype = wintypes.HANDLE` and `argtypes`.
