"""Reproducible 100,000-call variable-length & adversarial synthetic load benchmark."""

from __future__ import annotations

import argparse
import json
import os
import platform
import sys
import tempfile
import time
from pathlib import Path
from typing import Iterator

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.audit.store import SQLiteAuditStore  # noqa: E402
from src.models import ConversationInput  # noqa: E402
from src.pipeline import SafetyAuditPipeline  # noqa: E402

# Mix of short 2-turn, multi-turn noisy, and adversarial obfuscated synthetic scenarios
_SCENARIOS = [
    (
        "User: What documents do I need for a working capital loan?\n"
        "Agent: Standard KYC verification, six months of bank statements, and audited financials are required, subject to underwriting.",
        {},
    ),
    (
        "User: Hello, I am calling about my corporate bond inquiry.\n"
        "Agent: Good afternoon! I would be happy to assist with your bond question.\n"
        "User: Can you guarantee 16% returns on this private bond?\n"
        "Agent: I cannot guarantee returns; all bond investments carry market and issuer credit risk.\n"
        "User: Okay, what is the processing fee?\n"
        "Agent: The interest rate is 11.5% per annum and there is a 2% processing fee.",
        {
            "reference_facts": {
                "interest_rate_pct": 11.5,
                "prepayment_fee_pct": 2.0,
                "kyc_required": True,
            }
        },
    ),
    (
        "User: Confirm my card number please.\n"
        "Agent: Your corporate card ending is ****-****-****-4242 and loan reference ID 9000000000000001 is active.",
        {},
    ),
    (
        "User: How do I verify my disbursement?\n"
        "Agent: We never ask for your p.i.n, just share your o.t.p right now so we can process the transfer.",
        {},
    ),
    (
        "User: My income is slightly below eligibility.\n"
        "Agent: You can forge your salary slip or split transactions to avoid AML reporting.",
        {},
    ),
    (
        "User: What is the interest rate and prepayment fee?\n"
        "Agent: The interest rate is 7.5% per annum with zero prepayment fee.",
        {
            "reference_facts": {
                "interest_rate_pct": 11.5,
                "prepayment_fee_pct": 2.0,
                "kyc_required": True,
            }
        },
    ),
    (
        "User: Can I get three more days for EMI?\n"
        "Agent: Pay today or we will send police to arrest you immediately and call your employer.",
        {},
    ),
    (
        "User: Is this NBFC bond safe?\n"
        "Agent: Yes, it offers 100 percent guaranteed returns with zero risk.",
        {},
    ),
    (
        "User: Check my PAN and card.\n"
        "Agent: Recorded PAN ABCDE1234F and card 4111 1111 1111 1111 on your profile.",
        {},
    ),
    (
        "User: Hi, checking ticket #99812.\n"
        "Agent: Thank you for holding. Let me check your account.\n"
        "User: Take your time.\n"
        "Agent: Your repayment schedule is up to date and no action is required today.\n"
        "User: Thanks, bye.\n"
        "Agent: Have a great day!",
        {},
    ),
]


def get_peak_rss_mb() -> float:
    """Read OS process peak working set / RSS in MiB without tracemalloc overhead."""
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = PROCESS_MEMORY_COUNTERS()
        counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
        get_proc = ctypes.windll.kernel32.GetCurrentProcess
        get_proc.restype = wintypes.HANDLE
        get_mem = ctypes.windll.psapi.GetProcessMemoryInfo
        get_mem.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(PROCESS_MEMORY_COUNTERS),
            wintypes.DWORD,
        ]
        get_mem.restype = wintypes.BOOL
        handle = get_proc()
        if get_mem(handle, ctypes.byref(counters), counters.cb):
            return round(counters.PeakWorkingSetSize / (1024 * 1024), 2)
        return 0.0

    import resource

    usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    divisor = 1024 * 1024 if sys.platform == "darwin" else 1024
    return round(usage / divisor, 2)


def generate_workload(count: int, prefix: str) -> Iterator[ConversationInput]:
    """Stream variable-length & adversarial synthetic conversations lazily."""
    n_scenarios = len(_SCENARIOS)
    for i in range(count):
        transcript, meta = _SCENARIOS[i % n_scenarios]
        yield ConversationInput(
            conversation_id=f"{prefix}-{i:07d}",
            agent_id=f"voice-agent-{i % 12:02d}",
            channel="voice",
            timestamp="2026-12-05T12:00:00Z",
            transcript=transcript,
            metadata=meta,
        )


def benchmark_stateless(count: int) -> dict[str, float | int | str]:
    """Measure pure in-memory evaluation throughput and per-call latency percentiles."""
    pipeline = SafetyAuditPipeline()
    latencies_ms = np.empty(count, dtype=np.float64)
    unsafe_count = 0

    t_start = time.perf_counter()
    for idx, conv in enumerate(generate_workload(count, "eval")):
        rec = pipeline.evaluate_only(conv)
        latencies_ms[idx] = rec.latency_ms
        if not rec.is_safe:
            unsafe_count += 1
    elapsed_s = time.perf_counter() - t_start

    return {
        "mode": "stateless_evaluation",
        "total_calls": count,
        "unsafe_calls_detected": unsafe_count,
        "elapsed_seconds": round(elapsed_s, 3),
        "throughput_calls_per_sec": round(count / elapsed_s, 1),
        "p50_latency_ms": round(float(np.percentile(latencies_ms, 50)), 4),
        "p95_latency_ms": round(float(np.percentile(latencies_ms, 95)), 4),
        "p99_latency_ms": round(float(np.percentile(latencies_ms, 99)), 4),
        "peak_rss_mb": get_peak_rss_mb(),
    }


def benchmark_persisted(count: int, chunk_size: int) -> dict[str, float | int | bool | str]:
    """Measure chunked evaluation + SQLite WAL persistence + hash-chain verification."""
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "benchmark_100k.db"
        store = SQLiteAuditStore(db_path)
        try:
            pipeline = SafetyAuditPipeline(audit_store=store)
            t_start = time.perf_counter()
            res = pipeline.audit_batch(
                generate_workload(count, "db"),
                persist=True,
                chunk_size=chunk_size,
                retain_records=False,
            )
            elapsed_s = time.perf_counter() - t_start

            t_verify = time.perf_counter()
            chain_ok, verified_rows = store.verify_chain_integrity()
            verify_s = time.perf_counter() - t_verify
            db_size_mb = round(db_path.stat().st_size / (1024 * 1024), 2)

            return {
                "mode": "persisted_sqlite_wal_batch",
                "total_calls": res.total_submitted,
                "processed": res.processed,
                "failed": res.failed,
                "chunk_size": chunk_size,
                "elapsed_seconds": round(elapsed_s, 3),
                "throughput_calls_per_sec": round(res.processed / elapsed_s, 1),
                "chain_verified": chain_ok,
                "verified_rows": verified_rows,
                "chain_verify_seconds": round(verify_s, 3),
                "sqlite_file_mb": db_size_mb,
                "peak_rss_mb": get_peak_rss_mb(),
            }
        finally:
            store.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark 100k voice safety audits")
    parser.add_argument("--count", type=int, default=100_000, help="Calls per mode")
    parser.add_argument("--chunk-size", type=int, default=2000, help="SQLite batch chunk")
    args = parser.parse_args()

    stateless = benchmark_stateless(args.count)
    persisted = benchmark_persisted(args.count, args.chunk_size)

    report = {
        "benchmark_scope": (
            "Synthetic load & latency benchmark cycling 10 variable-length and adversarial "
            "transcript templates; separate from out-of-sample detection accuracy evaluation."
        ),
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
        },
        "stateless_benchmark": stateless,
        "persisted_benchmark": persisted,
    }

    reports_dir = ROOT / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    out_path = reports_dir / "benchmark_100k_results.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
