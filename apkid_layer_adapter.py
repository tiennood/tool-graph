"""apkid_layer_adapter.py -- Isolated APKiD external deep-layer adapter for Android APKs.

Discovers `apkid` generically (REWB_APKID_BIN -> isolated `~/.tool-graph-venvs/apkid` -> PATH),
gracefully degrades with `available=False` when absent (CI-safe), and parses `apkid -j` JSON
into zero-weight deterministic findings:
  - `apk.apkid.packer_or_protector` (high): `packer` or `protector` (e.g. DexGuard, Appdome, Jiagu)
  - `apk.apkid.repackaged_compiler` (medium): DEX `compiler` matching dexlib / apktool / baksmali
  - `apk.apkid.anti_analysis` (high): `anti_hook`, `anti_debug`, `anti_vm`, or `obfuscator`

Standalone CLI:
    python apkid_layer_adapter.py <file.apk> [--timeout-s 30] [--compact] [--self-check]
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "rewb.apkid_layer.v1"
TOOL_NAME = "apkid_layer_adapter"

_REPACKAGED_COMPILER_TOKENS = ("dexlib", "apktool", "baksmali", "smali")
_ANTI_ANALYSIS_KEYS = ("anti_hook", "anti_debug", "anti_vm", "obfuscator")
_PACKER_PROTECTOR_KEYS = ("packer", "protector")


def resolve_apkid_binary() -> str | None:
    """Locate APKiD CLI binary via env override, isolated venv, or PATH."""
    env_bin = os.environ.get("REWB_APKID_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return env_bin

    venv_root = Path.home() / ".tool-graph-venvs" / "apkid"
    candidates = (
        venv_root / "Scripts" / "apkid.exe",
        venv_root / "Scripts" / "apkid",
        venv_root / "bin" / "apkid",
    )
    for cand in candidates:
        if cand.is_file():
            return str(cand)

    return shutil.which("apkid")


def _sanitize_apkid_filename(raw_name: str) -> str:
    """Strip any host directory prefix while preserving archive member suffix (`app.apk!classes.dex`)."""
    if not raw_name:
        return ""
    if "!" in raw_name:
        outer, inner = raw_name.split("!", 1)
        outer_base = outer.replace("\\", "/").rsplit("/", 1)[-1]
        inner_clean = inner.replace("\\", "/").lstrip("/")
        return f"{outer_base}!{inner_clean}"
    return raw_name.replace("\\", "/").rsplit("/", 1)[-1]


def _normalize_str_list(val: Any) -> list[str]:
    if isinstance(val, str):
        return [val] if val else []
    if isinstance(val, list):
        return [str(item) for item in val if item]
    return []


def parse_apkid_report(
    raw_report: dict[str, Any],
    *,
    artifact_name: str = "",
) -> dict[str, Any]:
    """Parse `apkid -j` JSON output into deterministic, PII-free findings."""
    files_list = raw_report.get("files") if isinstance(raw_report, dict) else []
    if not isinstance(files_list, list):
        files_list = []

    packer_hits: dict[str, set[str]] = {}
    repack_hits: dict[str, set[str]] = {}
    anti_hits: dict[str, set[str]] = {}

    for entry in files_list:
        if not isinstance(entry, dict):
            continue
        member = _sanitize_apkid_filename(str(entry.get("filename") or artifact_name))
        matches = entry.get("matches")
        if not isinstance(matches, dict):
            continue

        for key in _PACKER_PROTECTOR_KEYS:
            for item in _normalize_str_list(matches.get(key)):
                packer_hits.setdefault(f"{key}:{item}", set()).add(member)

        for comp in _normalize_str_list(matches.get("compiler")):
            low = comp.lower()
            if any(tok in low for tok in _REPACKAGED_COMPILER_TOKENS):
                repack_hits.setdefault(comp, set()).add(member)

        for key in _ANTI_ANALYSIS_KEYS:
            for item in _normalize_str_list(matches.get(key)):
                anti_hits.setdefault(f"{key}:{item}", set()).add(member)

    findings: list[dict[str, Any]] = []

    if packer_hits:
        matched_vals = sorted(packer_hits.keys())
        members = sorted({m for ms in packer_hits.values() for m in ms})
        findings.append({
            "rule": "apk.apkid.packer_or_protector",
            "severity": "high",
            "title": f"APKiD detected APK packer/protector: {', '.join(matched_vals)}",
            "evidence": {
                "matched_values": matched_vals,
                "members": members,
            },
            "tool": TOOL_NAME,
        })

    if repack_hits:
        matched_vals = sorted(repack_hits.keys())
        members = sorted({m for ms in repack_hits.values() for m in ms})
        findings.append({
            "rule": "apk.apkid.repackaged_compiler",
            "severity": "medium",
            "title": f"APKiD detected repackaging DEX compiler: {', '.join(matched_vals)}",
            "evidence": {
                "matched_values": matched_vals,
                "members": members,
            },
            "tool": TOOL_NAME,
        })

    if anti_hits:
        matched_vals = sorted(anti_hits.keys())
        members = sorted({m for ms in anti_hits.values() for m in ms})
        has_anti_hook = any(v.startswith("anti_hook:") for v in matched_vals)
        findings.append({
            "rule": "apk.apkid.anti_analysis",
            "severity": "high" if has_anti_hook else "medium",
            "title": f"APKiD detected anti-analysis/obfuscation: {', '.join(matched_vals)}",
            "evidence": {
                "matched_values": matched_vals,
                "members": members,
            },
            "tool": TOOL_NAME,
        })

    return {
        "schema": SCHEMA_VERSION,
        "artifact_name": _sanitize_apkid_filename(artifact_name),
        "apkid_version": str(raw_report.get("apkid_version") or "") if isinstance(raw_report, dict) else "",
        "entries_matched": len(files_list),
        "findings": findings,
    }


def run_apkid_layer(
    apk_path: str | Path,
    *,
    timeout_s: float = 30.0,
) -> dict[str, Any]:
    """Run external APKiD (`-j`) on an APK with bounded timeout and graceful CI fallback."""
    t0 = time.perf_counter()
    path = Path(apk_path)
    if not path.is_file():
        raise FileNotFoundError(f"APK file not found: {path.name}")

    apkid_bin = resolve_apkid_binary()
    if not apkid_bin:
        return {
            "schema": SCHEMA_VERSION,
            "available": False,
            "artifact_name": path.name,
            "apkid_version": "",
            "entries_matched": 0,
            "findings": [],
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }

    try:
        proc = subprocess.run(
            [apkid_bin, "-j", str(path)],
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "schema": SCHEMA_VERSION,
            "available": True,
            "error": "timeout",
            "artifact_name": path.name,
            "apkid_version": "",
            "entries_matched": 0,
            "findings": [],
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }
    except OSError as exc:
        return {
            "schema": SCHEMA_VERSION,
            "available": False,
            "error": str(exc),
            "artifact_name": path.name,
            "apkid_version": "",
            "entries_matched": 0,
            "findings": [],
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }

    raw_out = (proc.stdout or "").strip()
    if proc.returncode != 0 or not raw_out:
        return {
            "schema": SCHEMA_VERSION,
            "available": True,
            "error": f"apkid_rc_{proc.returncode}",
            "artifact_name": path.name,
            "apkid_version": "",
            "entries_matched": 0,
            "findings": [],
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }

    try:
        payload = json.loads(raw_out)
    except json.JSONDecodeError:
        return {
            "schema": SCHEMA_VERSION,
            "available": True,
            "error": "invalid_json",
            "artifact_name": path.name,
            "apkid_version": "",
            "entries_matched": 0,
            "findings": [],
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }

    parsed = parse_apkid_report(payload, artifact_name=path.name)
    parsed["available"] = True
    parsed["elapsed_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
    return parsed


def _self_check() -> dict[str, Any]:
    t0 = time.perf_counter()
    hooked_fixture = {
        "apkid_version": "3.2.0",
        "files": [
            {
                "filename": r"C:\sandbox\intake\modded_app.apk!classes.dex",
                "matches": {
                    "packer": ["DexGuard"],
                    "compiler": ["dexlib 2.x"],
                },
            },
            {
                "filename": r"C:\sandbox\intake\modded_app.apk!lib/arm64-v8a/libcore.so",
                "matches": {
                    "anti_hook": ["syscalls"],
                    "protector": ["Appdome"],
                },
            },
        ],
    }
    clean_fixture = {
        "apkid_version": "3.2.0",
        "files": [
            {
                "filename": "/var/intake/legit_app.apk!classes.dex",
                "matches": {
                    "compiler": ["r8"],
                    "manipulator": ["Resources Confusion"],
                },
            }
        ],
    }

    res_hooked = parse_apkid_report(hooked_fixture, artifact_name="modded_app.apk")
    res_clean = parse_apkid_report(clean_fixture, artifact_name="legit_app.apk")

    hooked_rules = sorted(f["rule"] for f in res_hooked["findings"])
    expected_rules = [
        "apk.apkid.anti_analysis",
        "apk.apkid.packer_or_protector",
        "apk.apkid.repackaged_compiler",
    ]
    serialized = json.dumps(res_hooked) + json.dumps(res_clean)
    pii_clean = "sandbox" not in serialized and "/var/intake" not in serialized
    ok = (
        res_hooked["schema"] == SCHEMA_VERSION
        and hooked_rules == expected_rules
        and len(res_clean["findings"]) == 0
        and pii_clean
    )
    return {
        "ok": ok,
        "schema": SCHEMA_VERSION,
        "binary_detected": resolve_apkid_binary() is not None,
        "hooked_rules": hooked_rules,
        "clean_findings": len(res_clean["findings"]),
        "pii_clean": pii_clean,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="APKiD external deep-layer adapter for Android APKs")
    parser.add_argument("apk", nargs="?", help="Path to APK archive")
    parser.add_argument("--timeout-s", type=float, default=30.0, help="APKiD execution timeout in seconds")
    parser.add_argument("--compact", action="store_true", help="Emit compact JSON")
    parser.add_argument("--self-check", action="store_true", help="Run built-in self-check")
    args = parser.parse_args(argv)

    if args.self_check:
        res = _self_check()
        print(json.dumps(res, indent=None if args.compact else 2))
        return 0 if res["ok"] else 1

    if not args.apk:
        parser.error("apk path required unless --self-check is specified")

    res = run_apkid_layer(args.apk, timeout_s=args.timeout_s)
    print(json.dumps(res, indent=None if args.compact else 2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
