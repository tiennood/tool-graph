"""ledger_recalibrator.py -- Surgical KS-drift-triggered latency ledger auto-recalibrator.

Breakthrough U: consumes `conformal_monitor.analyze_ledger_drift(...)` to build
an exact, minimal, surgical recalibration plan targeting ONLY tools that exhibit
statistically significant upward latency drift (`drifted == True`) or have
insufficient cold samples (`< min_samples`), ordered by `abs(cost_delta_bits)`
descending.

Strictly read-only by default — never mutates `latency_ledger.jsonl` unless
`--apply` (or `apply_recalibration(..., dry_run=False)`) is explicitly requested.

Pure Python stdlib + `conformal_monitor` + `cost_model`. Zero magic weights,
zero hardcoded TOOL_P90 floats, zero PII.

    python ledger_recalibrator.py [--ledger PATH] [--alpha 0.05] [--delta 0.10] [--apply]
"""
from __future__ import annotations

import sys as _tg_sys
from pathlib import Path as _tg_Path

_tg_src = _tg_Path(__file__).resolve().parent / "src"
if _tg_src.is_dir() and str(_tg_src) not in _tg_sys.path:
    _tg_sys.path.insert(0, str(_tg_src))
__import__("toolgraph_sec")

import argparse
import json
import os
import subprocess
import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import conformal_monitor

__all__ = [
    "SCHEMA_VERSION",
    "apply_recalibration",
    "main",
    "plan_recalibration",
]

SCHEMA_VERSION = "rewb.recalibration_plan.v1"
HERE = Path(__file__).resolve().parent


def plan_recalibration(
    ledger_path: str | Path | None = None,
    *,
    alpha: float = 0.05,
    delta: float = 0.10,
    min_samples: int = 4,
    include_insufficient: bool = True,
) -> dict[str, Any]:
    """Build a read-only surgical recalibration plan from non-parametric KS drift analysis."""
    started = time.perf_counter()
    drift = conformal_monitor.analyze_ledger_drift(
        ledger_path,
        alpha=alpha,
        delta=delta,
        min_samples=min_samples,
    )
    tools_info: dict[str, dict[str, Any]] = drift.get("tools") or {}

    drifted_entries: list[dict[str, Any]] = []
    for tool in drift.get("drifted_tools") or ():
        row = tools_info.get(tool, {})
        delta_bits = row.get("cost_delta_bits")
        abs_bits = abs(float(delta_bits)) if delta_bits is not None else 0.0
        drifted_entries.append({
            "tool": tool,
            "reason": "ks_drift",
            "priority": 0,
            "sample_count": int(row.get("sample_count") or 0),
            "baseline_p90_s": row.get("baseline_p90_s"),
            "recent_p90_s": row.get("recent_p90_s"),
            "cost_delta_bits": delta_bits,
            "abs_cost_delta_bits": round(abs_bits, 6),
            "ks_statistic": row.get("ks_statistic"),
            "ks_p_value": row.get("ks_p_value"),
            "empirical_coverage": row.get("empirical_coverage"),
            "recommended_reps": max(5, int(min_samples)),
        })

    drifted_entries.sort(
        key=lambda e: (-e["abs_cost_delta_bits"], e["ks_p_value"] if e["ks_p_value"] is not None else 1.0, e["tool"])
    )

    insufficient_entries: list[dict[str, Any]] = []
    if include_insufficient:
        for tool in sorted(drift.get("insufficient_samples") or ()):
            insufficient_entries.append({
                "tool": tool,
                "reason": "insufficient_samples",
                "priority": 1,
                "sample_count": None,
                "baseline_p90_s": None,
                "recent_p90_s": None,
                "cost_delta_bits": None,
                "abs_cost_delta_bits": 0.0,
                "ks_statistic": None,
                "ks_p_value": None,
                "empirical_coverage": None,
                "recommended_reps": max(5, int(min_samples)),
            })

    targets = drifted_entries + insufficient_entries
    target_names = [t["tool"] for t in targets]
    bench_args = (
        ["bench_tools.py", "--record", "--only", ",".join(target_names)]
        if target_names
        else []
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "read_only": True,
        "alpha": float(alpha),
        "delta": float(delta),
        "min_samples": int(min_samples),
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
        "tools_analyzed": int(drift.get("tools_analyzed") or 0),
        "drifted_count": len(drifted_entries),
        "insufficient_count": len(insufficient_entries),
        "recalibration_needed": bool(targets),
        "target_tools": target_names,
        "targets": targets,
        "env_overrides": {"REWB_CAS_ENABLED": "0"},
        "bench_command": [sys.executable, *bench_args] if bench_args else [],
    }


def apply_recalibration(
    plan: dict[str, Any],
    *,
    ledger_path: str | Path | None = None,
    dry_run: bool = True,
    runner_fn: Callable[[list[str], dict[str, str]], int] | None = None,
) -> dict[str, Any]:
    """Execute a recalibration plan (read-only no-op unless `dry_run=False`)."""
    started = time.perf_counter()
    targets = list(plan.get("target_tools") or [])
    cmd = list(plan.get("bench_command") or [])

    if dry_run or not targets:
        return {
            "schema_version": SCHEMA_VERSION,
            "applied": False,
            "dry_run": bool(dry_run),
            "target_count": len(targets),
            "target_tools": targets,
            "bench_command": cmd,
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
        }

    env = dict(os.environ)
    env["REWB_CAS_ENABLED"] = "0"
    if ledger_path is not None:
        env["REWB_LATENCY_LEDGER"] = str(Path(ledger_path).resolve())

    if runner_fn is not None:
        rc = int(runner_fn(cmd, env))
    else:
        proc = subprocess.run(
            cmd,
            cwd=str(HERE),
            env=env,
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=300,
            check=False,
        )
        rc = int(proc.returncode)

    import cost_model  # noqa: PLC0415

    audit = cost_model.audit()
    return {
        "schema_version": SCHEMA_VERSION,
        "applied": rc == 0,
        "dry_run": False,
        "returncode": rc,
        "target_count": len(targets),
        "target_tools": targets,
        "post_audit": {
            "tools_compared": int(audit.get("tools", 0)),
            "inversions": int(audit.get("inversions", 0)),
        },
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Surgical KS-drift-triggered latency ledger recalibrator.")
    parser.add_argument("--ledger", default=None, help="Path to latency_ledger.jsonl.")
    parser.add_argument("--alpha", type=float, default=0.05, help="KS significance level (default 0.05).")
    parser.add_argument("--delta", type=float, default=0.10, help="Split-conformal miscoverage rate (default 0.10).")
    parser.add_argument("--min-samples", type=int, default=4, help="Minimum cold samples per tool (default 4).")
    parser.add_argument("--no-insufficient", action="store_true", help="Exclude insufficient-sample tools.")
    parser.add_argument("--apply", action="store_true", help="Execute recalibration (default is read-only plan).")
    args = parser.parse_args(argv)

    plan = plan_recalibration(
        args.ledger,
        alpha=args.alpha,
        delta=args.delta,
        min_samples=args.min_samples,
        include_insufficient=not args.no_insufficient,
    )
    if args.apply:
        if args.ledger is None:
            parser.error("--apply requires an explicit --ledger PATH so committed repo ledger is never mutated accidentally")
        result = apply_recalibration(plan, ledger_path=args.ledger, dry_run=False)
        print(json.dumps({"plan": plan, "apply_result": result}, indent=2, ensure_ascii=False))
        return 0 if result["applied"] else 1

    print(json.dumps(plan, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
