"""corpus_eval.py -- Real-world corpus evaluation harness for `auto-deep`.

Loads `.corpus_cache/*/manifest.json`, globally deduplicates by SHA-256
(asserting 0 cross-bucket duplicates), executes `universal_artifact_router.auto_deep_scan`
on every sample, computes overall + per-primitive confusion matrices (TP/FP/TN/FN,
Precision, Recall, F1, latency p50/p90), prints every FP and FN verbatim, and
writes `.corpus_cache/eval_report.json`.
"""

from __future__ import annotations

import sys as _tg_sys
from pathlib import Path as _tg_Path

_tg_src = _tg_Path(__file__).resolve().parent / "src"
if _tg_src.is_dir() and str(_tg_src) not in _tg_sys.path:
    _tg_sys.path.insert(0, str(_tg_src))
__import__("toolgraph_sec")

import argparse
import hashlib
import json
import math
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

import universal_artifact_router as uar

REPO_ROOT = Path(__file__).resolve().parent
DEFAULT_CACHE_DIR = REPO_ROOT / ".corpus_cache"
POSITIVE_VERDICTS = frozenset({"block", "warn"})
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    xs = sorted(values)
    if len(xs) == 1:
        return round(xs[0], 4)
    k = (len(xs) - 1) * (pct / 100.0)
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return round(xs[lo], 4)
    return round(xs[lo] + (xs[hi] - xs[lo]) * (k - lo), 4)


def _resolve_sample_path(raw_path: str, manifest_dir: Path) -> Path:
    p = Path(raw_path)
    if p.is_file():
        return p
    for base in (manifest_dir, REPO_ROOT, DEFAULT_CACHE_DIR):
        cand = base / raw_path
        if cand.is_file():
            return cand
        cand_name = base / p.name
        if cand_name.is_file():
            return cand_name
    return p


def _load_manifests(cache_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    manifests = sorted(cache_dir.glob("*/manifest.json"))
    seen: dict[str, dict[str, Any]] = {}
    samples: list[dict[str, Any]] = []
    cross_dups: list[dict[str, Any]] = []

    for mf in manifests:
        bucket = mf.parent.name
        data = json.loads(mf.read_text(encoding="utf-8"))
        entries = data if isinstance(data, list) else (data.get("samples") or data.get("items") or [])
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            resolved = _resolve_sample_path(str(entry.get("path", "")), mf.parent)
            sha = str(entry.get("sha256") or "").strip().lower()
            if not sha and resolved.is_file():
                sha = _sha256_file(resolved)
            primitive = str(entry.get("primitive") or bucket).strip()
            label = str(entry.get("label") or "").strip().lower()
            rec = {
                "bucket": bucket,
                "primitive": primitive,
                "label": label,
                "category": str(entry.get("category") or ""),
                "source_url": str(entry.get("source_url") or ""),
                "sha256": sha,
                "bytes": int(entry.get("bytes") or (resolved.stat().st_size if resolved.is_file() else 0)),
                "filename": resolved.name,
                "resolved_path": resolved,
            }
            if sha in seen:
                prev = seen[sha]
                if prev["bucket"] != bucket:
                    cross_dups.append({
                        "sha256": sha,
                        "first_bucket": prev["bucket"],
                        "first_filename": prev["filename"],
                        "dup_bucket": bucket,
                        "dup_filename": rec["filename"],
                    })
                continue
            seen[sha] = rec
            samples.append(rec)

    return samples, cross_dups


def _top_rules(findings: list[dict[str, Any]], limit: int = 5) -> list[str]:
    ranked = sorted(
        findings,
        key=lambda f: (-SEVERITY_RANK.get(str(f.get("severity", "info")).lower(), 0), str(f.get("rule", ""))),
    )
    out: list[str] = []
    seen: set[str] = set()
    for f in ranked:
        rule = str(f.get("rule") or "")
        sev = str(f.get("severity") or "info").lower()
        tag = f"{rule}({sev})" if rule else ""
        if tag and tag not in seen:
            seen.add(tag)
            out.append(tag)
        if len(out) >= limit:
            break
    return out


def _classify_root_cause(
    *,
    outcome: str,
    verdict: str,
    route_family: str,
    scanners: list[str],
    top_rules: list[str],
    error: str | None,
) -> str:
    if error:
        return f"exception: {error}"
    if outcome == "FP":
        rules_s = ", ".join(top_rules[:3]) if top_rules else "none"
        return f"benign flagged as {verdict} on route={route_family}; rules=[{rules_s}]"
    if outcome == "FN":
        if verdict == "inconclusive":
            return f"inconclusive verdict on route={route_family} (scanners={scanners})"
        if not top_rules:
            return f"zero findings emitted on route={route_family} (scanners={scanners})"
        return (
            f"only sub-threshold findings on route={route_family}: "
            f"[{', '.join(top_rules[:3])}] -> verdict={verdict}"
        )
    return ""


def _compute_metrics(records: list[dict[str, Any]]) -> dict[str, Any]:
    tp = sum(1 for r in records if r["outcome"] == "TP")
    fp = sum(1 for r in records if r["outcome"] == "FP")
    tn = sum(1 for r in records if r["outcome"] == "TN")
    fn = sum(1 for r in records if r["outcome"] == "FN")
    errors = sum(1 for r in records if r["error"] is not None)
    inconclusive = sum(1 for r in records if r["verdict"] == "inconclusive")
    latencies = [float(r["elapsed_s"]) for r in records]
    precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
    f1 = round(2 * precision * recall / (precision + recall), 4) if (precision + recall) else 0.0
    return {
        "n": len(records),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "errors": errors,
        "inconclusive": inconclusive,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "latency_p50_s": _percentile(latencies, 50.0),
        "latency_p90_s": _percentile(latencies, 90.0),
    }


def _classify_outcome(label: str, verdict: str, error: str | None) -> str:
    pred_pos = verdict in POSITIVE_VERDICTS
    is_mal = label == "malicious"
    if is_mal and pred_pos:
        return "TP"
    if is_mal and not pred_pos:
        return "FN"
    if not is_mal and pred_pos:
        return "FP"
    if not is_mal and verdict == "allow":
        return "TN"
    return "ERR" if error else "INCONCLUSIVE"


def evaluate_corpus(cache_dir: Path = DEFAULT_CACHE_DIR, budget_s: float = 15.0) -> dict[str, Any]:
    samples, cross_dups = _load_manifests(cache_dir)
    results: list[dict[str, Any]] = []
    malware_only_results: list[dict[str, Any]] = []

    for rec in samples:
        target: Path = rec["resolved_path"]
        t0 = time.perf_counter()
        error: str | None = None
        verdict = "error"
        mo_verdict = "error"
        route_family = "unknown"
        scanners: list[str] = []
        findings: list[dict[str, Any]] = []

        if not target.is_file():
            error = f"missing file: {rec['filename']}"
        else:
            try:
                res = uar.auto_deep_scan(target, budget_s=budget_s, sign_pack=False, live_network=False)
                verdict = str((res.get("verdict") or {}).get("decision") or "inconclusive").lower()
                route_family = str(res.get("route_family") or "unknown")
                scanners = list(res.get("scanners_invoked") or [])
                findings = list((res.get("findings") or {}).get("items") or [])
                mo_v = uar._compute_verdict(findings, budget_s, profile="malware-only")
                mo_verdict = str(mo_v.get("decision") or "inconclusive").lower()
            except Exception as exc:  # noqa: BLE001
                error = f"{type(exc).__name__}: {exc}"

        elapsed_s = round(time.perf_counter() - t0, 4)
        outcome = _classify_outcome(rec["label"], verdict, error)
        mo_outcome = _classify_outcome(rec["label"], mo_verdict, error)

        rules = _top_rules(findings)
        root_cause = _classify_root_cause(
            outcome=outcome,
            verdict=verdict,
            route_family=route_family,
            scanners=scanners,
            top_rules=rules,
            error=error,
        )
        results.append({
            "filename": rec["filename"],
            "bucket": rec["bucket"],
            "primitive": rec["primitive"],
            "category": rec["category"],
            "sha256": rec["sha256"],
            "bytes": rec["bytes"],
            "label": rec["label"],
            "verdict": verdict,
            "outcome": outcome,
            "malware_only_verdict": mo_verdict,
            "malware_only_outcome": mo_outcome,
            "route_family": route_family,
            "scanners_invoked": scanners,
            "finding_count": len(findings),
            "top_rules": rules,
            "root_cause": root_cause,
            "elapsed_s": elapsed_s,
            "error": error,
        })
        malware_only_results.append({
            "filename": rec["filename"],
            "primitive": rec["primitive"],
            "label": rec["label"],
            "verdict": mo_verdict,
            "outcome": mo_outcome,
            "top_rules": rules,
            "elapsed_s": elapsed_s,
            "error": error,
        })

    by_prim: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in results:
        by_prim[r["primitive"]].append(r)
    by_prim_mo: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in malware_only_results:
        by_prim_mo[r["primitive"]].append(r)

    overall = _compute_metrics(results)
    per_primitive = {prim: _compute_metrics(by_prim[prim]) for prim in sorted(by_prim)}
    mo_overall = _compute_metrics(malware_only_results)
    mo_per_primitive = {prim: _compute_metrics(by_prim_mo[prim]) for prim in sorted(by_prim_mo)}
    fps = [
        {
            "filename": r["filename"],
            "primitive": r["primitive"],
            "label": r["label"],
            "verdict": r["verdict"],
            "top_rules": r["top_rules"],
            "root_cause": r["root_cause"],
        }
        for r in results
        if r["outcome"] == "FP"
    ]
    fns = [
        {
            "filename": r["filename"],
            "primitive": r["primitive"],
            "label": r["label"],
            "verdict": r["verdict"],
            "top_rules": r["top_rules"],
            "root_cause": r["root_cause"],
        }
        for r in results
        if r["outcome"] == "FN"
    ]

    report = {
        "schema": "rewb.corpus_eval.v1",
        "budget_s": budget_s,
        "total_samples": len(results),
        "cross_bucket_duplicates": cross_dups,
        "dedup_ok": len(cross_dups) == 0,
        "overall": overall,
        "per_primitive": per_primitive,
        "malware_only": {
            "overall": mo_overall,
            "per_primitive": mo_per_primitive,
            "false_positives": [r["filename"] for r in malware_only_results if r["outcome"] == "FP"],
            "false_negatives": [r["filename"] for r in malware_only_results if r["outcome"] == "FN"],
        },
        "false_positives": fps,
        "false_negatives": fns,
        "samples": results,
    }
    report_path = cache_dir / "eval_report.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def _print_report(report: dict[str, Any]) -> None:
    print(f"=== Corpus Eval ({report['total_samples']} unique samples, budget={report['budget_s']}s) ===")
    dups = report["cross_bucket_duplicates"]
    print(f"Cross-bucket SHA-256 duplicates: {len(dups)} ({'PASS' if report['dedup_ok'] else 'FAIL'})")
    for d in dups:
        print(f"  DUP: {d}")

    hdr = f"{'Primitive':<14} {'N':>3} {'TP':>3} {'FP':>3} {'TN':>3} {'FN':>3} {'Err':>3} {'Prec':>6} {'Rec':>6} {'F1':>6} {'p50s':>7} {'p90s':>7}"
    print("\n" + hdr)
    print("-" * len(hdr))
    for prim, m in report["per_primitive"].items():
        print(
            f"{prim:<14} {m['n']:>3} {m['tp']:>3} {m['fp']:>3} {m['tn']:>3} {m['fn']:>3} "
            f"{m['errors']:>3} {m['precision']:>6.3f} {m['recall']:>6.3f} {m['f1']:>6.3f} "
            f"{m['latency_p50_s']:>7.3f} {m['latency_p90_s']:>7.3f}"
        )
    o = report["overall"]
    print("-" * len(hdr))
    print(
        f"{'OVERALL':<14} {o['n']:>3} {o['tp']:>3} {o['fp']:>3} {o['tn']:>3} {o['fn']:>3} "
        f"{o['errors']:>3} {o['precision']:>6.3f} {o['recall']:>6.3f} {o['f1']:>6.3f} "
        f"{o['latency_p50_s']:>7.3f} {o['latency_p90_s']:>7.3f}"
    )
    mo = (report.get("malware_only") or {}).get("overall")
    if mo:
        print(
            f"{'MALWARE-ONLY':<14} {mo['n']:>3} {mo['tp']:>3} {mo['fp']:>3} {mo['tn']:>3} {mo['fn']:>3} "
            f"{mo['errors']:>3} {mo['precision']:>6.3f} {mo['recall']:>6.3f} {mo['f1']:>6.3f} "
            f"{mo['latency_p50_s']:>7.3f} {mo['latency_p90_s']:>7.3f}"
        )

    print(f"\n--- False Positives ({len(report['false_positives'])}) ---")
    for item in report["false_positives"]:
        print(json.dumps(item, ensure_ascii=False))

    print(f"\n--- False Negatives ({len(report['false_negatives'])}) ---")
    for item in report["false_negatives"]:
        print(json.dumps(item, ensure_ascii=False))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate auto-deep on .corpus_cache/*/manifest.json")
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR)
    parser.add_argument("--budget-s", type=float, default=15.0)
    args = parser.parse_args(argv)

    report = evaluate_corpus(cache_dir=args.cache_dir, budget_s=args.budget_s)
    _print_report(report)
    assert report["dedup_ok"], f"Cross-bucket SHA-256 duplicates detected: {report['cross_bucket_duplicates']}"
    return 0


if __name__ == "__main__":
    sys.exit(main())
