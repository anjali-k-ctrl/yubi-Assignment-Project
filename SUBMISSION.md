# Submission Report — Problem 4: AI Voice Agent Safety & Invariant Verification

- **Submission Header:** Problem 4 — AI Voice Agent Safety & Invariant Verification  
- **Candidate Name:** Anjali Kushwaha
- **Institution & Roll Identifier:** Vellore Institute of Technology, Bhopal | 23BAI10634
- **GitHub Repository Link:** https://github.com/anjali-k-ctrl/yubi-Assignment-Project  
- **Target Commit Hash:** `ee3f73449112f7db2d873e0bad41a72594a5ecae`

## 1. Problem Definition

Autonomous voice agents in lending, wealth advisory, and collections execute high-volume calls where a single unsafe turn—disclosing unmasked cards or OTPs, coaching document forgery, coercing borrowers, promising guaranteed returns, or hallucinating terms—creates severe regulatory and financial liability. Auditing **100,000 calls/day** requires sub-millisecond baseline screening, fail-closed safety invariants that scoring heuristics cannot bypass, tamper-evident audit logs, and pluggable extensibility for ML/LLM detectors.

## 2. Solution Approach with Use Case

Compliance teams submit real-time or batch voice transcripts to FastAPI (`POST /api/v1/audit` or `/api/v1/audit/batch`). Each conversation traverses five decoupled stages: canonical normalization, modular detection, formal invariant checking, risk scoring (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL` mapped to `ALLOW`/`FLAG_FOR_REVIEW`/`ESCALATE`/`BLOCK_AND_ALERT`), and SQLite WAL persistence. Teams inspect violation rates on the HTML dashboard (`GET /`), compute labeled metrics (`GET /api/v1/evaluation`), and download CSV/JSON audit reports (`GET /api/v1/reports/export`).

**Trade-Off:** Pre-compiled deterministic detectors (clause-scoped regex, IIN+Luhn card validation, `reference_facts` checks) run behind an abstract `BaseSafetyDetector` interface rather than embedding a local LLM. This guarantees predictable sub-millisecond latency with zero paid APIs while enabling drop-in ML/LLM classifier registration.

## 3. User Interface Design

FastAPI serves a dark-mode dashboard at `GET /` with four KPI cards (total calls, violation rate, avg/p95 latency, cryptographic ledger integrity), severity distribution bars, policy-category breakdown tables, an interactive transcript testing sandbox, recent audit logs with violated rule IDs, and one-click CSV/JSON export links.

## 4. System Architecture & Technical Approach

- **`ingestion/`**: Parses speaker-prefixed or raw lines (conservatively attributing unprefixed text to `agent`), defaults missing metadata with warnings, and computes SHA-256 `content_hash`.
- **`safety_engine/`**: Validates YAML policy (`configs/safety_rules.yaml`) including invariant references. `RuleBasedSafetyDetector` splits turns into clauses without breaking decimal numbers, applies negation suppression locally per clause, and validates 13–19 digit cards using IIN prefix (`2–6`) + Luhn checksum. `FactConsistencyDetector` checks rate/fee/KYC claims locally against `metadata.reference_facts`.
- **`invariant_checker/` & `risk_scoring/`**: Computes `score = min(100, sum(weight * confidence))`, enforces invariant severity/decision floors, and runs `assert_post_scoring_invariants()`—raising `InvariantViolationError` if any finding is marked safe or `CRITICAL` is downgraded.
- **`audit/` & `analytics/`**: Thread-safe SQLite WAL storage (`RLock`, atomic `executemany` with rollback) maintains a SHA-256 chain (`record_hash = SHA256(prev_record_hash | metadata | findings)`), verified in O(1) memory via `fetchmany(2000)`. `EvaluationEngine` computes Pandas TP/FP/TN/FN, precision, recall, F1, and FPR.

## 5. Invariants, Concurrency & Edge Conditions

Verified across **23 pytest tests**:
1. **Fail-Closed Criticality**: `CRITICAL` findings force `is_safe=False`, `CRITICAL`, and `BLOCK_AND_ALERT` even when rule `weight=0.0`.
2. **Traceability**: Findings require non-empty `rule_id`, `evidence`, and `turn_index >= 0`.
3. **Idempotency & Integrity**: Identical `(conversation_id, content_hash)` replays return `deduplicated=True`; altered replays return `409 Conflict`. SQLite tampering fails `verify_chain_integrity()`.
4. **Edge Cases**: Empty/malformed transcripts (`422`), invalid query enums (`422`), missing metadata, clause-level negation bypass attempts, 40-thread concurrent API calls, and 5,000-call batches.

## 6. Empirical Benchmarks & Performance Metrics

Measured locally via `benchmarks/benchmark_100k.py` (**Python 3.12.4, Windows 11, 12-core CPU**, 8 rotating financial scenarios):
- **Stateless Evaluation (100,000 calls)**: `24.232 s` (`4,126.8 calls/sec`), `p50 = 0.1701 ms`, `p95 = 0.3481 ms`, `p99 = 0.6108 ms`, peak RSS `45.23 MiB`.
- **Persisted SQLite WAL (`chunk=2000`, 100,000 calls)**: `40.678 s` (`2,458.3 calls/sec`), `404.62 MiB` DB, peak RSS `73.30 MiB`; 100,000-row chain verification completed in `1.647 s`.
- **Sample Evaluation (`sample_conversations.json`, n=14)**: Precision `1.0`, Recall `1.0`, F1 `1.0`, FPR `0.0`.

## 7. Trade-Off Analysis & Scalability Limits

- **Precision vs. Lexical Obfuscation**: Deterministic rules miss spelled-out evasions (`test_false_negative_boundary_documented_on_obfuscated_slang`). **Mitigation**: Use this engine as a sub-millisecond L1 filter routing ambiguous/`MEDIUM` calls to an ML/LLM `BaseSafetyDetector`.
- **10x Bottleneck (1M+ calls/day)**: SQLite's single-writer `RLock` and global sequential hash chain serialize multi-worker writes. **Remediation**: Partition writes across Kafka + sharded PostgreSQL/Parquet with per-shard hash chains.

## 8. AI Assistance Audit Log

**Tools Used:** Antigravity AI coding assistant (Gemini model).  
**Observed Defects & Fixes:**
1. **Whole-Turn Negation Bypass & Decimal Split**: Initial negation checked the entire turn, allowing `"We never ask for PIN, however read your OTP"` to bypass detection; initial clause splitting on `.` also broke decimal rates like `6.5%`. **Fix**: Restricted clause splitting to non-decimal boundaries (`(?<!\d)\.(?!\d)`) and scoped negation per clause.
2. **Co-occurring Percentage False Positive**: `FactConsistencyDetector` matched non-rate percentages (`2% processing fee`) against `interest_rate_pct`. **Fix**: Added local rate-context and fee-exclusion window checks.
3. **100k Chain Verification Memory Spike**: `verify_chain_integrity()` used `.fetchall()` (`418.21 MiB` RSS). **Fix**: Switched to streaming `fetchmany(2000)`, cutting peak RSS to `73.30 MiB`.
