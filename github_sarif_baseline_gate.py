"""github_sarif_baseline_gate.py -- Zero-dependency SARIF 2.1.0 fingerprint regression diff gate.

Pure Python standard library only. Extracts every result across OASIS SARIF 2.1.0
`runs[].results[]` with deterministic PII-free fingerprints `(ruleId, level,
basename_uri, primary_fingerprint_or_sha256)`, diffs baseline vs candidate SARIF
reports into exact `new_findings`, `fixed_findings`, and `persisting_findings`,
and fails closed (`regression_detected=True`, exit code `1`) when any new finding
matches `fail_on_levels`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from collections import Counter
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

__all__ = [
    "SCHEMA_VERSION",
    "diff_sarif_reports",
    "extract_sarif_findings",
]

SCHEMA_VERSION = "rewb.sarif_diff.v1"

_VALID_LEVELS = frozenset({"error", "warning", "note", "none"})
_LEVEL_RANK = {"error": 3, "warning": 2, "note": 1, "none": 0}


def _load_sarif_obj(sarif_doc: Mapping[str, Any] | str | Path) -> Mapping[str, Any]:
    if isinstance(sarif_doc, Mapping):
        return sarif_doc
    if isinstance(sarif_doc, Path):
        parsed = json.loads(sarif_doc.read_text(encoding="utf-8"))
        if not isinstance(parsed, Mapping):
            raise ValueError(f"SARIF root must be a JSON object in {sarif_doc.name}")
        return parsed
    if isinstance(sarif_doc, str):
        stripped = sarif_doc.strip()
        if stripped.startswith("{"):
            parsed = json.loads(stripped)
            if not isinstance(parsed, Mapping):
                raise ValueError("SARIF JSON root must be an object")
            return parsed
        p = Path(stripped)
        parsed = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(parsed, Mapping):
            raise ValueError(f"SARIF root must be a JSON object in {p.name}")
        return parsed
    raise TypeError(f"sarif_doc must be Mapping, str, or Path, got {type(sarif_doc).__name__}")


def _safe_basename_uri(uri: Any) -> str:
    if not isinstance(uri, str) or not uri.strip():
        return "unknown"
    cleaned = uri.strip()
    if "://" in cleaned:
        cleaned = cleaned.split("://", 1)[1]
    cleaned = cleaned.split("?", 1)[0].split("#", 1)[0]
    cleaned = cleaned.replace("\\", "/")
    base = cleaned.rsplit("/", 1)[-1].strip()
    return base or "unknown"


def _rule_default_levels(run: Mapping[str, Any]) -> dict[str, str]:
    levels: dict[str, str] = {}
    tool = run.get("tool")
    if not isinstance(tool, Mapping):
        return levels
    driver = tool.get("driver")
    if not isinstance(driver, Mapping):
        return levels
    rules = driver.get("rules")
    if not isinstance(rules, list):
        return levels
    for rule in rules:
        if not isinstance(rule, Mapping):
            continue
        rid = rule.get("id")
        cfg = rule.get("defaultConfiguration")
        if isinstance(rid, str) and rid and isinstance(cfg, Mapping):
            lvl = str(cfg.get("level") or "").strip().lower()
            if lvl in _VALID_LEVELS:
                levels[rid] = lvl
    return levels


def _extract_primary_fingerprint(
    result: Mapping[str, Any],
    rule_id: str,
    level: str,
    basename_uri: str,
    message: str,
) -> str:
    for container_key in ("partialFingerprints", "fingerprints"):
        fp_map = result.get(container_key)
        if not isinstance(fp_map, Mapping) or not fp_map:
            continue
        for preferred in ("primaryLocationLineHash", "toolGraphFingerprint/v1", "primary"):
            val = fp_map.get(preferred)
            if isinstance(val, str) and val.strip():
                return val.strip()
        for key in sorted(fp_map):
            val = fp_map.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    canonical = f"{rule_id}\x00{level}\x00{basename_uri}\x00{message}".encode()
    return hashlib.sha256(canonical).hexdigest()[:32]


def extract_sarif_findings(sarif_doc: Mapping[str, Any] | str | Path) -> list[dict[str, Any]]:
    """Extract normalized, PII-free findings across all `runs[].results[]` in a SARIF 2.1.0 doc."""
    doc = _load_sarif_obj(sarif_doc)
    runs = doc.get("runs")
    if not isinstance(runs, list):
        return []

    findings: list[dict[str, Any]] = []
    for run in runs:
        if not isinstance(run, Mapping):
            continue
        default_levels = _rule_default_levels(run)
        results = run.get("results")
        if not isinstance(results, list):
            continue
        for res in results:
            if not isinstance(res, Mapping):
                continue
            rule_id = str(
                res.get("ruleId")
                or (res.get("rule", {}).get("id") if isinstance(res.get("rule"), Mapping) else "")
                or "unknown"
            ).strip()
            raw_level = str(res.get("level") or default_levels.get(rule_id) or "warning").strip().lower()
            level = raw_level if raw_level in _VALID_LEVELS else "warning"

            basename_uri = "unknown"
            locations = res.get("locations")
            if isinstance(locations, list) and locations:
                loc0 = locations[0]
                if isinstance(loc0, Mapping):
                    phys = loc0.get("physicalLocation")
                    if isinstance(phys, Mapping):
                        art_loc = phys.get("artifactLocation")
                        if isinstance(art_loc, Mapping):
                            basename_uri = _safe_basename_uri(art_loc.get("uri"))

            msg_obj = res.get("message")
            if isinstance(msg_obj, Mapping):
                message = str(msg_obj.get("text") or msg_obj.get("markdown") or "").strip()
            elif isinstance(msg_obj, str):
                message = msg_obj.strip()
            else:
                message = ""

            primary_fp = _extract_primary_fingerprint(res, rule_id, level, basename_uri, message)
            fp_tuple = (rule_id, level, basename_uri, primary_fp)
            fp_key = hashlib.sha256("\x00".join(fp_tuple).encode()).hexdigest()[:32]

            findings.append({
                "rule_id": rule_id,
                "level": level,
                "artifact": basename_uri,
                "message": message,
                "primary_fingerprint": primary_fp,
                "fingerprint_key": fp_key,
            })

    findings.sort(
        key=lambda f: (
            -_LEVEL_RANK.get(f["level"], 0),
            f["artifact"],
            f["rule_id"],
            f["fingerprint_key"],
        )
    )
    return findings


def diff_sarif_reports(
    baseline_sarif: Mapping[str, Any] | str | Path,
    candidate_sarif: Mapping[str, Any] | str | Path,
    *,
    fail_on_levels: Iterable[str] = ("error",),
) -> dict[str, Any]:
    """Diff two SARIF 2.1.0 documents by fingerprint and fail closed on new severe findings."""
    started = time.perf_counter()
    fail_levels = tuple(
        sorted({str(lvl).strip().lower() for lvl in fail_on_levels if str(lvl).strip().lower() in _VALID_LEVELS})
    )

    base_list = extract_sarif_findings(baseline_sarif)
    cand_list = extract_sarif_findings(candidate_sarif)

    base_map: dict[str, dict[str, Any]] = {f["fingerprint_key"]: f for f in base_list}
    cand_map: dict[str, dict[str, Any]] = {f["fingerprint_key"]: f for f in cand_list}

    base_keys = set(base_map)
    cand_keys = set(cand_map)

    def _finding_sort_key(f: dict[str, Any]) -> tuple[int, str, str, str]:
        return (-_LEVEL_RANK.get(f["level"], 0), f["artifact"], f["rule_id"], f["fingerprint_key"])

    new_findings = sorted((cand_map[k] for k in (cand_keys - base_keys)), key=_finding_sort_key)
    fixed_findings = sorted((base_map[k] for k in (base_keys - cand_keys)), key=_finding_sort_key)
    persisting_findings = sorted((cand_map[k] for k in (base_keys & cand_keys)), key=_finding_sort_key)

    new_by_level = dict(sorted(Counter(f["level"] for f in new_findings).items()))
    regression_detected = any(f["level"] in fail_levels for f in new_findings)

    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "baseline_count": len(base_map),
        "candidate_count": len(cand_map),
        "new_count": len(new_findings),
        "fixed_count": len(fixed_findings),
        "persisting_count": len(persisting_findings),
        "new_by_level": new_by_level,
        "fail_on_levels": list(fail_levels),
        "regression_detected": regression_detected,
        "new_findings": new_findings,
        "fixed_findings": fixed_findings,
        "persisting_findings": persisting_findings,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def _run_self_check() -> dict[str, Any]:
    base_sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "tool-graph", "rules": []}},
                "results": [
                    {
                        "ruleId": "pe.dynamic_load",
                        "level": "warning",
                        "message": {"text": "LoadLibrary + GetProcAddress"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///C:/sandbox/intake/app.exe"}}}],
                        "partialFingerprints": {"primaryLocationLineHash": "fp_persist_1"},
                    },
                    {
                        "ruleId": "pe.antidebug",
                        "level": "note",
                        "message": {"text": "IsDebuggerPresent"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "/var/intake/old.exe"}}}],
                        "partialFingerprints": {"primaryLocationLineHash": "fp_fixed_1"},
                    },
                ],
            }
        ],
    }
    cand_sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "tool-graph", "rules": []}},
                "results": [
                    {
                        "ruleId": "pe.dynamic_load",
                        "level": "warning",
                        "message": {"text": "LoadLibrary + GetProcAddress"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "/ci/build/app.exe"}}}],
                        "partialFingerprints": {"primaryLocationLineHash": "fp_persist_1"},
                    },
                    {
                        "ruleId": "pe.injection.triplet",
                        "level": "error",
                        "message": {"text": "VirtualAllocEx + WriteProcessMemory + CreateRemoteThread"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": r"C:\sandbox\intake\dropper.exe"}}}],
                        "partialFingerprints": {"primaryLocationLineHash": "fp_new_err"},
                    },
                ],
            }
        ],
    }

    diff_err = diff_sarif_reports(base_sarif, cand_sarif)
    assert diff_err["schema"] == SCHEMA_VERSION
    assert diff_err["new_count"] == 1 and diff_err["fixed_count"] == 1 and diff_err["persisting_count"] == 1
    assert diff_err["regression_detected"] is True
    assert diff_err["new_by_level"] == {"error": 1}
    dumped = json.dumps(diff_err)
    assert "sandbox" not in dumped and "intake" not in dumped, "Host path PII leaked"

    # Warning-only candidate: clean under default ("error",), fails under ("error", "warning")
    cand_warn_only = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "tool-graph", "rules": []}},
                "results": [
                    {
                        "ruleId": "pe.overlay.high_entropy",
                        "level": "warning",
                        "message": {"text": "High entropy overlay"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "pkg.exe"}}}],
                    }
                ],
            }
        ],
    }
    diff_warn_default = diff_sarif_reports(base_sarif, cand_warn_only)
    diff_warn_strict = diff_sarif_reports(base_sarif, cand_warn_only, fail_on_levels=("error", "warning"))
    assert diff_warn_default["regression_detected"] is False
    assert diff_warn_strict["regression_detected"] is True

    return {
        "self_check": "PASS",
        "schema": SCHEMA_VERSION,
        "new_fixed_persisting": [diff_err["new_count"], diff_err["fixed_count"], diff_err["persisting_count"]],
        "pii_free": True,
        "elapsed_ms": diff_err["elapsed_ms"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="SARIF 2.1.0 fingerprint-based regression and new-finding diff gate.",
    )
    parser.add_argument("baseline", nargs="?", type=Path, help="Baseline SARIF 2.1.0 JSON file.")
    parser.add_argument("candidate", nargs="?", type=Path, help="Candidate SARIF 2.1.0 JSON file.")
    parser.add_argument(
        "--fail-on-warn",
        action="store_true",
        help="Fail closed on new warning-level findings in addition to error-level findings.",
    )
    parser.add_argument("--out", type=Path, default=None, help="Optional output JSON report path.")
    parser.add_argument("--self-check", action="store_true", help="Run built-in deterministic self-check.")
    opts = parser.parse_args(argv)

    if opts.self_check:
        report = _run_self_check()
        sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
        sys.stdout.flush()
        return 0

    if opts.baseline is None or opts.candidate is None:
        parser.error("baseline and candidate SARIF paths are required unless --self-check is specified")

    levels = ("error", "warning") if opts.fail_on_warn else ("error",)
    report = diff_sarif_reports(opts.baseline, opts.candidate, fail_on_levels=levels)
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
