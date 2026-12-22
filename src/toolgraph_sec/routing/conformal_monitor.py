"""conformal_monitor.py -- Non-parametric latency drift & split-conformal coverage monitor.

Breakthrough P: detects empirical latency drift in `latency_ledger.jsonl` without
parametric assumptions, hand-tuned weights, or EMA decay multipliers:
  1. Exact two-sample Kolmogorov-Smirnov statistic `D_{m,n}` (tie-exact merge)
     and asymptotic Kolmogorov-Smirnov p-value (alternating series with
     Stephens' finite-sample effective-n adjustment).
  2. Exact finite-sample split-conformal prediction bound (`ceil((m+1)*0.9)`
     order statistic of the chronological baseline half) and empirical coverage
     evaluated on the recent half.
  3. Exact empirical p90 and `log2(1 + p90)` routing-cost shift in bits.

Pure Python stdlib + `latency_ledger` + `cost_model`. Zero magic weights,
zero hardcoded TOOL_P90 floats, zero PII.

    python conformal_monitor.py [--ledger PATH] [--alpha 0.05]
"""
from __future__ import annotations

import argparse
import json
import math
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import cost_model
import latency_ledger

__all__ = [
    "SCHEMA_VERSION",
    "analyze_ledger_drift",
    "ks_two_sample",
    "main",
    "split_conformal_coverage",
]

SCHEMA_VERSION = "rewb.drift_report.v1"
_MIN_SAMPLES = 4
_KS_SERIES_MAX_K = 200
_KS_SERIES_EPS = 1e-12


def ks_two_sample(xs: Sequence[float], ys: Sequence[float]) -> tuple[float, float]:
    """Compute exact tie-aware two-sample KS statistic `D_{m,n}` and asymptotic p-value."""
    m = len(xs)
    n = len(ys)
    if m == 0 or n == 0:
        return 0.0, 1.0

    sx = sorted(float(v) for v in xs)
    sy = sorted(float(v) for v in ys)

    i = 0
    j = 0
    max_diff = 0.0
    while i < m and j < n:
        v = sx[i] if sx[i] <= sy[j] else sy[j]
        while i < m and sx[i] <= v:
            i += 1
        while j < n and sy[j] <= v:
            j += 1
        diff = abs((i / m) - (j / n))
        if diff > max_diff:
            max_diff = diff

    if max_diff <= 0.0:
        return 0.0, 1.0

    # Stephens' finite-sample effective-n correction + Kolmogorov-Smirnov series
    n_eff = (m * n) / (m + n)
    sqrt_n = math.sqrt(n_eff)
    lam = (sqrt_n + 0.12 + (0.11 / sqrt_n)) * max_diff
    lam2 = -2.0 * lam * lam

    total = 0.0
    for k in range(1, _KS_SERIES_MAX_K + 1):
        term = math.exp(lam2 * k * k)
        if k % 2 == 1:
            total += term
        else:
            total -= term
        if term < _KS_SERIES_EPS:
            break

    p_val = max(0.0, min(1.0, 2.0 * total))
    return max_diff, p_val


def split_conformal_coverage(
    baseline: Sequence[float],
    recent: Sequence[float],
    *,
    target_coverage: float = 0.90,
) -> tuple[float | None, float]:
    """Compute exact finite-sample split-conformal upper bound and recent empirical coverage.

    Returns `(conformal_bound_s, empirical_coverage)` where `conformal_bound_s` is
    `None` (representing +inf) when `ceil((m + 1) * target_coverage) > m`.
    """
    m = len(baseline)
    n = len(recent)
    if m == 0 or n == 0:
        return None, 1.0

    sb = sorted(float(v) for v in baseline)
    q_idx = math.ceil((m + 1) * target_coverage)
    if q_idx > m:
        return None, 1.0
    bound = sb[max(0, q_idx - 1)]
    covered = sum(1 for y in recent if float(y) <= bound)
    return bound, covered / n


def analyze_ledger_drift(
    ledger_path: str | Path | None = None,
    *,
    alpha: float = 0.05,
    delta: float = 0.10,
    min_samples: int = _MIN_SAMPLES,
) -> dict[str, Any]:
    """Analyze chronological cold-sample latency drift across all tools in `latency_ledger`."""
    if isinstance(alpha, bool) or not (0.0 < float(alpha) < 1.0):
        raise ValueError(f"alpha must be in (0, 1), got {alpha!r}")
    if isinstance(delta, bool) or not (0.0 < float(delta) < 1.0):
        raise ValueError(f"delta must be in (0, 1), got {delta!r}")
    if isinstance(min_samples, bool) or int(min_samples) < 2:
        raise ValueError(f"min_samples must be >= 2, got {min_samples!r}")

    target_coverage = 1.0 - float(delta)
    started = time.perf_counter()
    samples_by_tool = latency_ledger.load_samples(ledger_path)

    tools_map: dict[str, dict[str, Any]] = {}
    insufficient: list[str] = []
    drifted_tools: list[str] = []
    improved_tools: list[str] = []
    coverages: list[float] = []

    for tool in sorted(samples_by_tool):
        vals = samples_by_tool[tool]
        n_total = len(vals)
        if n_total < int(min_samples):
            insufficient.append(tool)
            continue

        mid = n_total // 2
        baseline = vals[:mid]
        recent = vals[mid:]

        ks_stat, ks_p = ks_two_sample(baseline, recent)
        conf_upper, conf_cov = split_conformal_coverage(
            baseline, recent, target_coverage=target_coverage
        )
        coverages.append(conf_cov)

        base_p90 = latency_ledger.empirical_p90(baseline)
        rec_p90 = latency_ledger.empirical_p90(recent)
        cost_delta: float | None = None
        if base_p90 is not None and rec_p90 is not None:
            try:
                cost_delta = round(
                    cost_model.derive_cost(rec_p90) - cost_model.derive_cost(base_p90),
                    6,
                )
            except ValueError:
                cost_delta = None

        drifted = bool(ks_p < alpha and base_p90 is not None and rec_p90 is not None and rec_p90 > base_p90)
        improved = bool(ks_p < alpha and base_p90 is not None and rec_p90 is not None and rec_p90 < base_p90)
        if drifted:
            drifted_tools.append(tool)
        elif improved:
            improved_tools.append(tool)

        tools_map[tool] = {
            "tool": tool,
            "sample_count": n_total,
            "baseline_n": len(baseline),
            "recent_n": len(recent),
            "baseline_p90_s": round(base_p90, 6) if base_p90 is not None else None,
            "recent_p90_s": round(rec_p90, 6) if rec_p90 is not None else None,
            "cost_delta_bits": cost_delta,
            "ks_statistic": round(ks_stat, 6),
            "ks_p_value": round(ks_p, 6),
            "conformal_upper_s": round(conf_upper, 6) if conf_upper is not None else None,
            "conformal_unbounded": conf_upper is None,
            "empirical_coverage": round(conf_cov, 4),
            "drifted": drifted,
            "improved": improved,
        }

    mean_cov = round(sum(coverages) / len(coverages), 4) if coverages else None
    stable_count = len(tools_map) - len(drifted_tools) - len(improved_tools)

    return {
        "schema_version": SCHEMA_VERSION,
        "timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "alpha": float(alpha),
        "delta": float(delta),
        "target_coverage": round(target_coverage, 4),
        "min_samples": int(min_samples),
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
        "tools_total": len(samples_by_tool),
        "tools_analyzed": len(tools_map),
        "insufficient_samples": sorted(insufficient),
        "drifted_tools": sorted(drifted_tools),
        "improved_tools": sorted(improved_tools),
        "summary": {
            "drifted_count": len(drifted_tools),
            "improved_count": len(improved_tools),
            "stable_count": stable_count,
            "mean_empirical_coverage": mean_cov,
        },
        "tools": tools_map,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Non-parametric KS + split-conformal latency drift monitor.")
    parser.add_argument("--ledger", default=None, help="Path to latency_ledger.jsonl.")
    parser.add_argument("--alpha", type=float, default=0.05, help="KS significance level (default 0.05).")
    parser.add_argument("--delta", type=float, default=0.10, help="Split-conformal miscoverage rate (default 0.10).")
    parser.add_argument("--min-samples", type=int, default=_MIN_SAMPLES, help="Minimum cold samples per tool (default 4).")
    args = parser.parse_args(argv)

    report = analyze_ledger_drift(
        args.ledger,
        alpha=args.alpha,
        delta=args.delta,
        min_samples=args.min_samples,
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
