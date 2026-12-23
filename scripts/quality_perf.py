"""Cold source-package import only. Wall time includes isolated Python startup,
instrumentation and shutdown. CPU is child process time through import; peak is
tracemalloc bytes during import, not RSS. OS caches are not flushed.
"""

import argparse
import json
import math
import platform
import statistics
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
PROBE = """
import sys, time, tracemalloc
sys.path.insert(0, '.')
tracemalloc.start()
import toolgraph_sec
print(time.process_time_ns(), tracemalloc.get_traced_memory()[1])
"""
METRICS = ("p50_ms", "p95_ms", "p99_ms", "cpu_ms", "peak_bytes")
CONTEXT = ("schema", "workload", "python", "platform", "machine", "samples")


def _summary(wall, cpu, peaks):
    wall = sorted(wall)
    # Nearest-rank tails: for small samples both can be the observed maximum.
    return {
        "p50_ms": statistics.median(wall),
        "p95_ms": wall[math.ceil(len(wall) * 0.95) - 1],
        "p99_ms": wall[math.ceil(len(wall) * 0.99) - 1],
        "cpu_ms": statistics.median(cpu),
        "peak_bytes": max(peaks),
    }


def measure(samples: int = 5) -> dict:
    if type(samples) is not int or not 1 <= samples <= 1000:
        raise ValueError("samples must be an integer from 1 to 1000")
    wall, cpu, peaks = [], [], []
    for _ in range(samples):
        start = time.perf_counter_ns()
        try:
            run = subprocess.run(
                [sys.executable, "-ISB", "-c", PROBE], cwd=SRC, capture_output=True, check=True, timeout=30
            )
            wall.append((time.perf_counter_ns() - start) / 1e6)
            ns, peak = map(int, run.stdout.split())
        except (OSError, subprocess.SubprocessError, ValueError):
            raise RuntimeError("cold import probe failed") from None
        cpu.append(ns / 1e6)
        peaks.append(peak)
    return {
        "schema": "quality-perf/v1",
        "workload": "cold-import:toolgraph_sec",
        "python": f"{sys.implementation.name}-{platform.python_version()}",
        "platform": sys.platform,
        "machine": platform.machine(),
        "samples": samples,
        "measured_at": datetime.now(UTC).isoformat(),
        **_summary(wall, cpu, peaks),
    }


def _valid(value):
    return type(value) in (int, float) and 0 <= value < math.inf


def evaluate(current, baseline=None, budgets=None, max_regression_pct=None) -> dict:
    """Compare like-for-like runs. Budgets use metric keys and inclusive ceilings."""
    budgets = {} if budgets is None else budgets
    if not isinstance(budgets, dict) or any(k not in METRICS or not _valid(v) for k, v in budgets.items()):
        raise ValueError("invalid performance budget")
    if max_regression_pct is not None and (baseline is None or not _valid(max_regression_pct)):
        raise ValueError("regression limit requires a baseline and a non-negative percentage")
    violations = [k for k, limit in budgets.items() if current[k] > limit]
    delta = {}
    if baseline is not None:
        if (
            not isinstance(baseline, dict)
            or type(baseline.get("samples")) is not int
            or any(baseline.get(k) != current[k] for k in CONTEXT)
        ):
            raise ValueError("incompatible performance baseline")
        if not all(_valid(baseline.get(k)) for k in METRICS) or not (
            0 < baseline["p50_ms"] <= baseline["p95_ms"] <= baseline["p99_ms"] and baseline["peak_bytes"] > 0
        ):
            raise ValueError("invalid performance baseline metrics")
        for k in METRICS:
            old = baseline[k]
            delta[k] = (current[k] - old) * 100 / old if old else None
            if max_regression_pct is not None and (current[k] - old) * 100 > old * max_regression_pct:
                violations.append(f"{k}:regression")
    return {
        **current,
        "budgets": budgets,
        "max_regression_pct": max_regression_pct,
        "delta_pct": delta,
        "status": "FAIL" if violations else "PASS",
        "violations": violations,
    }


def _self_check():
    metrics = _summary(range(100, 0, -1), [1, 2, 3], [9, 8])
    assert metrics == dict(zip(METRICS, [50.5, 95, 99, 2, 9], strict=True))
    row = dict.fromkeys(CONTEXT, "synthetic") | metrics | {"samples": 100}
    assert evaluate(row, row, metrics, 0)["status"] == "PASS"
    result = evaluate(row | {"cpu_ms": 3}, row, {"peak_bytes": 8}, 10)
    assert result["violations"] == ["peak_bytes", "cpu_ms:regression"] and result["delta_pct"]["cpu_ms"] == 50
    for change in ({"samples": 1}, {"platform": "other"}, {"cpu_ms": math.nan}, {"p95_ms": 0}):
        try:
            evaluate(row, row | change)
        except ValueError:
            continue
        raise AssertionError("accepted invalid baseline")
    print("PASS=True")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-check", action="store_true")
    parser.add_argument("--samples", type=int, default=5)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--max-regression-pct", type=float)
    for k in METRICS:
        parser.add_argument("--max-" + k.replace("_", "-"), dest=k, type=float)
    args = parser.parse_args()
    if args.self_check:
        if not __debug__:
            parser.error('verification needs assertions enabled')
        _self_check()
        return 0
    budgets = {k: vars(args)[k] for k in METRICS if vars(args)[k] is not None}
    try:
        baseline = json.loads(args.baseline.read_text(encoding="utf-8-sig")) if args.baseline else None
        if args.baseline and not isinstance(baseline, dict):
            raise ValueError("expected baseline object")
        report = evaluate(measure(args.samples), baseline, budgets, args.max_regression_pct)
        print(json.dumps(report, sort_keys=True, allow_nan=False))
    except (OSError, OverflowError, RecursionError, ValueError, RuntimeError) as exc:
        parser.error(str(exc) if type(exc) in (ValueError, RuntimeError) else "cannot load or compare baseline")
    return int(report["status"] == "FAIL")


if __name__ == "__main__":
    sys.exit(main())
