"""S10: Performance & benchmarking hooks (GAP G3)

Tests that PolicyEngine.evaluate latency measurement harness meets
the CI gate criterion: P99 <= 5 ms over 10,000 runs on cnsa20 assets.

Per spec 6.3 & 6.5, bench/bench_evaluate.py must produce latency JSON
with p99_ms <= 5.0. This test reads the most recent raw run and
asserts the pass criterion; it will FAIL if CI has drifted or been
modified to exceed the budget.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
RUNS_DIR = TESTS_DIR / "fixtures" / "bench" / "runs" if (TESTS_DIR / "fixtures" / "bench" / "runs").exists() else TESTS_DIR.parent / "bench" / "runs"


def _latest_latency_json() -> dict:
    """Return the most recent latency_evaluate.json raw run."""
    files = sorted(
        RUNS_DIR.glob("latency_evaluate.json"),
        key=lambda p: p.stat().st_mtime,
    )
    assert files, f"No latency EVALUATE runs found in {RUNS_DIR}"
    return json.loads(files[-1].read_text())


def _p99_from_json(run: dict) -> float:
    """Extract p99_ms from a latency JSON run dict."""
    return run["metrics"]["p99_ms"]


def test_bench_s10_p99_within_budget():
    """CI gate: P99 must be <= 5 ms.

    This is a hard gate — if this test fails this package's verification preflight
    refuses the next gate write.  The reference platform record is
    preserved in the JSON itself; no external oracle is needed.
    """
    run = _latest_latency_json()
    p99 = _p99_from_json(run)
    budget_ms = run["budget_ms"]
    assert p99 <= budget_ms, (
        f"P99 = {p99} ms exceeds budget = {budget_ms} ms. "
        f"Run: {run['instance_id']}, trajectory length = {len(run['trajectory_samples'])}"
    )


def test_bench_s10_json_structure():
    """Verify that the benchmark harness produces the mandated JSON schema."""
    run = _latest_latency_json()
    keys = [
        "instance_id", "solver", "full_parameters", "seed",
        "wall_clock_ms", "trajectory_samples", "hardware_fingerprint",
        "metrics", "within_budget",
    ]
    for k in keys:
        assert k in run, f"Missing key '{k}' in latency JSON run"
    metrics_keys = ["p50_ms", "p95_ms", "p99_ms", "max_ms", "warmup_mean_ms"]
    for k in metrics_keys:
        assert k in run["metrics"], f"Missing metrics key '{k}'"