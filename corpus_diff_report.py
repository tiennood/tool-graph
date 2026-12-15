"""corpus_diff_report.py -- Zero-weight deterministic corpus regression & verdict-delta diff.

Pure Python standard library only. Aligns baseline vs candidate corpus runs
(JSON array, `{results:[...]}`, or NDJSON) by artifact SHA-256 (fallback:
basename only, zero host path PII), computes the exact verdict transition
matrix, escalations/downgrades, rule deltas, and median latency ratio, and
fails closed on verdict downgrades or latency ratio breaches.
"""
from __future__ import annotations

import argparse
import json
import math
import statistics
import sys
import time
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

__all__ = [
    "SCHEMA_VERSION",
    "diff_corpus_runs",
    "load_scan_records",
]

SCHEMA_VERSION = "rewb.corpus_diff.v1"

_VERDICT_RANK: dict[str, int] = {
    "allow": 0,
    "inconclusive": 1,
    "warn": 2,
    "block": 3,
}


def _is_sha256_hex(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    cleaned = value.strip()
    if len(cleaned) != 64:
        return False
    return all(ch in "0123456789abcdefABCDEF" for ch in cleaned)


def _extract_sha256(record: Mapping[str, Any]) -> str | None:
    for key in ("sha256", "artifact_sha256"):
        val = record.get(key)
        if _is_sha256_hex(val):
            return str(val).strip().lower()
    exec_obj = record.get("execution")
    if isinstance(exec_obj, Mapping):
        for key in ("sha256", "artifact_sha256"):
            val = exec_obj.get(key)
            if _is_sha256_hex(val):
                return str(val).strip().lower()
    findings = record.get("findings")
    if isinstance(findings, list):
        for item in findings:
            if not isinstance(item, Mapping):
                continue
            ev = item.get("evidence")
            if isinstance(ev, Mapping):
                val = ev.get("artifact_sha256")
                if _is_sha256_hex(val):
                    return str(val).strip().lower()
    return None


def _safe_basename(raw_path: Any) -> str:
    if not isinstance(raw_path, str) or not raw_path.strip():
        return ""
    cleaned = raw_path.strip().replace("\\", "/")
    return cleaned.rsplit("/", 1)[-1]


def _artifact_key_and_label(record: Mapping[str, Any], index: int) -> tuple[str, str]:
    sha = _extract_sha256(record)
    base = _safe_basename(record.get("path"))
    if sha is not None:
        return f"sha256:{sha}", (base or sha[:16])
    if base:
        return f"name:{base}", base
    return f"idx:{index}", f"artifact_{index}"


def _extract_decision(record: Mapping[str, Any]) -> str:
    verdict = record.get("verdict")
    if isinstance(verdict, Mapping):
        dec = str(verdict.get("decision") or "inconclusive").strip().lower()
    elif isinstance(verdict, str):
        dec = verdict.strip().lower()
    else:
        dec = "inconclusive"
    return dec if dec in _VERDICT_RANK else "inconclusive"


def _extract_rules(record: Mapping[str, Any]) -> frozenset[str]:
    findings = record.get("findings")
    if not isinstance(findings, list):
        return frozenset()
    rules: set[str] = set()
    for item in findings:
        if isinstance(item, Mapping):
            rule = item.get("rule")
            if isinstance(rule, str) and rule.strip():
                rules.add(rule.strip())
    return frozenset(rules)


def _extract_latency_ms(record: Mapping[str, Any]) -> float | None:
    ms = record.get("elapsed_ms")
    if not isinstance(ms, bool) and isinstance(ms, (int, float)) and math.isfinite(float(ms)) and float(ms) >= 0.0:
        return float(ms)
    exec_obj = record.get("execution")
    if isinstance(exec_obj, Mapping):
        sec = exec_obj.get("elapsed_s")
        if (
            not isinstance(sec, bool)
            and isinstance(sec, (int, float))
            and math.isfinite(float(sec))
            and float(sec) >= 0.0
        ):
            return float(sec) * 1000.0
    return None


def load_scan_records(path: str | Path) -> list[dict[str, Any]]:
    """Load scan records from a JSON array, `{results:[...]}`, single envelope, or NDJSON file."""
    target = Path(path)
    raw = target.read_text(encoding="utf-8").strip()
    if not raw:
        return []

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        records: list[dict[str, Any]] = []
        for lineno, line in enumerate(raw.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid JSON on line {lineno} of {target.name}: {exc}") from exc
            if isinstance(obj, dict):
                records.append(obj)
        return records

    if isinstance(parsed, list):
        return [item for item in parsed if isinstance(item, dict)]
    if isinstance(parsed, dict):
        if isinstance(parsed.get("results"), list):
            return [item for item in parsed["results"] if isinstance(item, dict)]
        return [parsed]
    raise ValueError(f"unsupported JSON root type in {target.name}: {type(parsed).__name__}")


def _index_records(records: Sequence[Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for idx, rec in enumerate(records):
        if not isinstance(rec, Mapping):
            continue
        key, label = _artifact_key_and_label(rec, idx)
        indexed[key] = {
            "key": key,
            "artifact": label,
            "decision": _extract_decision(rec),
            "rules": _extract_rules(rec),
            "latency_ms": _extract_latency_ms(rec),
        }
    return indexed


def diff_corpus_runs(
    baseline_records: Sequence[Mapping[str, Any]],
    candidate_records: Sequence[Mapping[str, Any]],
    *,
    fail_on_downgrade: bool = True,
    max_latency_ratio: float | None = None,
) -> dict[str, Any]:
    """Compute exact deterministic verdict, rule, artifact, and latency diff between two runs."""
    started = time.perf_counter()
    if max_latency_ratio is not None and (
        isinstance(max_latency_ratio, bool)
        or not isinstance(max_latency_ratio, (int, float))
        or not math.isfinite(float(max_latency_ratio))
        or float(max_latency_ratio) <= 0.0
    ):
        raise ValueError(f"max_latency_ratio must be a finite number > 0, got {max_latency_ratio!r}")

    base_map = _index_records(baseline_records)
    cand_map = _index_records(candidate_records)

    base_keys = set(base_map)
    cand_keys = set(cand_map)
    matched_keys = sorted(base_keys & cand_keys)
    added_artifacts = sorted(cand_map[k]["artifact"] for k in (cand_keys - base_keys))
    removed_artifacts = sorted(base_map[k]["artifact"] for k in (base_keys - cand_keys))

    transitions: Counter[str] = Counter()
    escalations: list[dict[str, Any]] = []
    downgrades: list[dict[str, Any]] = []
    all_added_rules: set[str] = set()
    all_removed_rules: set[str] = set()
    unchanged_count = 0

    for key in matched_keys:
        b = base_map[key]
        c = cand_map[key]
        b_dec = b["decision"]
        c_dec = c["decision"]
        trans_label = f"{b_dec.upper()}->{c_dec.upper()}"
        transitions[trans_label] += 1

        added_r = sorted(c["rules"] - b["rules"])
        removed_r = sorted(b["rules"] - c["rules"])
        all_added_rules.update(added_r)
        all_removed_rules.update(removed_r)

        b_rank = _VERDICT_RANK[b_dec]
        c_rank = _VERDICT_RANK[c_dec]
        if c_rank > b_rank:
            escalations.append({
                "key": key,
                "artifact": c["artifact"],
                "from": b_dec,
                "to": c_dec,
                "added_rules": added_r,
                "removed_rules": removed_r,
            })
        elif c_rank < b_rank:
            downgrades.append({
                "key": key,
                "artifact": c["artifact"],
                "from": b_dec,
                "to": c_dec,
                "added_rules": added_r,
                "removed_rules": removed_r,
            })
        else:
            unchanged_count += 1

    base_lat = [v["latency_ms"] for v in base_map.values() if v["latency_ms"] is not None]
    cand_lat = [v["latency_ms"] for v in cand_map.values() if v["latency_ms"] is not None]
    base_med = round(statistics.median(base_lat), 4) if base_lat else None
    cand_med = round(statistics.median(cand_lat), 4) if cand_lat else None
    latency_ratio = (
        round(cand_med / base_med, 4)
        if base_med is not None and cand_med is not None and base_med > 0.0
        else None
    )

    downgrade_breach = bool(fail_on_downgrade and downgrades)
    latency_breach = bool(
        max_latency_ratio is not None
        and latency_ratio is not None
        and latency_ratio > float(max_latency_ratio)
    )
    regression_detected = downgrade_breach or latency_breach

    return {
        "schema_version": SCHEMA_VERSION,
        "baseline_count": len(base_map),
        "candidate_count": len(cand_map),
        "matched_count": len(matched_keys),
        "unchanged_count": unchanged_count,
        "transition_matrix": dict(sorted(transitions.items())),
        "escalations": escalations,
        "downgrades": downgrades,
        "added_rules": sorted(all_added_rules),
        "removed_rules": sorted(all_removed_rules),
        "added_artifacts": added_artifacts,
        "removed_artifacts": removed_artifacts,
        "latency": {
            "baseline_median_ms": base_med,
            "candidate_median_ms": cand_med,
            "ratio": latency_ratio,
            "max_latency_ratio": max_latency_ratio,
        },
        "fail_on_downgrade": bool(fail_on_downgrade),
        "regression_detected": regression_detected,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic corpus regression & verdict-delta diff report.",
    )
    parser.add_argument("baseline", help="Baseline scan output (JSON array, {results:[...]}, or NDJSON).")
    parser.add_argument("candidate", help="Candidate scan output (JSON array, {results:[...]}, or NDJSON).")
    parser.add_argument(
        "--allow-downgrade",
        action="store_true",
        help="Do not flag verdict downgrades (e.g. BLOCK->ALLOW) as regressions.",
    )
    parser.add_argument(
        "--max-latency-ratio",
        type=float,
        default=None,
        help="Maximum allowed candidate/baseline median latency ratio before failing.",
    )
    parser.add_argument("--out", type=Path, default=None, help="Optional file path to write JSON report.")
    opts = parser.parse_args(argv)

    base_records = load_scan_records(opts.baseline)
    cand_records = load_scan_records(opts.candidate)
    report = diff_corpus_runs(
        base_records,
        cand_records,
        fail_on_downgrade=not opts.allow_downgrade,
        max_latency_ratio=opts.max_latency_ratio,
    )
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if opts.out is not None:
        opts.out.parent.mkdir(parents=True, exist_ok=True)
        opts.out.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
        sys.stdout.flush()
    return 1 if report["regression_detected"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
