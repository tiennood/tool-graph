"""osv_grype_vuln_adapter.py -- Pure-stdlib thin JSON adapter for OSV-Scanner & Grype.

Provides deterministic offline parsing (`parse_osv_json`, `parse_grype_json`) and
graceful subprocess adapters (`scan_osv_grype`, `scan_grype_sbom`) converting
OSV/CVE matches into canonical `models.normalize_finding` dicts with
`authority="enrichment"` (zero FP impact on `corpus_eval.py`).

Zero network I/O when `live_network=False` and in `--self-check`.
Basename-only evidence (zero host-path PII).

Standalone CLI:
    python osv_grype_vuln_adapter.py <path> [--live-network] [--timeout-s 15] [--compact]
    python osv_grype_vuln_adapter.py --self-check
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Annotated, Any

import setup_tools
import tools_re
from models import FindingsDoc, dedup_findings, dicts_to_findings, normalize_finding
from typed_graph import REG, Domain

__all__ = [
    "SCHEMA_VERSION",
    "TOOL_NAME",
    "audit_osv_grype_vulns",
    "find_grype_bin",
    "find_osv_scanner_bin",
    "main",
    "parse_grype_json",
    "parse_osv_json",
    "scan_grype_sbom",
    "scan_osv_grype",
]

SCHEMA_VERSION = "rewb.osv_grype_vuln.v1"
TOOL_NAME = "osv_grype_vuln_adapter"

_SEV_MAP: dict[str, str] = {
    "CRITICAL": "high",
    "HIGH": "high",
    "MODERATE": "medium",
    "MEDIUM": "medium",
    "LOW": "low",
    "NEGLIGIBLE": "info",
    "UNKNOWN": "info",
    "INFO": "info",
}
_MAX_FINDINGS = 200


def _safe_basename(path_or_name: str | Path) -> str:
    raw = str(path_or_name or "").strip()
    if not raw:
        return ""
    return raw.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]


def _map_severity(raw_sev: Any, *, numeric_score: Any = None) -> str:
    if isinstance(raw_sev, str) and raw_sev.strip():
        mapped = _SEV_MAP.get(raw_sev.strip().upper())
        if mapped:
            return mapped
    if numeric_score is not None:
        try:
            score = float(numeric_score)
            if score >= 7.0:
                return "high"
            if score >= 4.0:
                return "medium"
            if score > 0.0:
                return "low"
        except (TypeError, ValueError):
            pass
    return "medium"


def _offline_env(live_network: bool) -> dict[str, str]:
    env = dict(os.environ)
    if not live_network:
        env["GRYPE_DB_AUTO_UPDATE"] = "false"
        env["GRYPE_CHECK_FOR_APP_UPDATE"] = "false"
        # Grype may probe a platform default even with cache-dir overridden.
        # Resolve that read path only when the caller supplied a cache-dir.
        if env.get("GRYPE_DB_CACHE_DIR"):
            from setup_tools import find_installed_binary  # noqa: PLC0415

            grype = find_installed_binary("grype")
            if grype:
                probe = subprocess.run(
                    [grype, "config"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=15,
                    env=env,
                    check=False,
                )
                match = re.search(r"(?m)^\s*cache-dir:\s*['\"]?([^'\"\r\n]+)", probe.stdout or "")
                if probe.returncode == 0 and match:
                    env.setdefault("LOCALAPPDATA", match.group(1).strip().strip("'"))
    return env


def find_osv_scanner_bin() -> str | None:
    """Locate `osv-scanner` via `REWB_OSV_SCANNER_BIN` or `setup_tools.find_installed_binary`."""
    env_override = os.environ.get("REWB_OSV_SCANNER_BIN", "").strip()
    if env_override and Path(env_override).is_file():
        return str(Path(env_override))
    return setup_tools.find_installed_binary("osv-scanner")


def find_grype_bin() -> str | None:
    """Locate `grype` via `REWB_GRYPE_BIN` or `setup_tools.find_installed_binary`."""
    env_override = os.environ.get("REWB_GRYPE_BIN", "").strip()
    if env_override and Path(env_override).is_file():
        return str(Path(env_override))
    return setup_tools.find_installed_binary("grype")


def _coerce_json_dict(raw_json: str | dict[str, Any] | None) -> dict[str, Any]:
    if isinstance(raw_json, dict):
        return raw_json
    if isinstance(raw_json, str) and raw_json.strip():
        try:
            obj = json.loads(raw_json)
            return obj if isinstance(obj, dict) else {}
        except json.JSONDecodeError:
            return {}
    return {}


def parse_osv_json(
    raw_json: str | dict[str, Any],
    *,
    target_name: str = "",
) -> list[dict[str, Any]]:
    """Pure parser converting `osv-scanner --format json` output into canonical `Finding` dicts."""
    data = _coerce_json_dict(raw_json)
    results = data.get("results")
    if not isinstance(results, list):
        return []

    safe_target = _safe_basename(target_name)
    raw_findings: list[dict[str, Any]] = []
    for res in results:
        if not isinstance(res, dict):
            continue
        source = res.get("source") if isinstance(res.get("source"), dict) else {}
        source_file = _safe_basename(str(source.get("path") or "")) or safe_target
        packages = res.get("packages")
        if not isinstance(packages, list):
            continue
        for pkg_entry in packages:
            if not isinstance(pkg_entry, dict):
                continue
            pkg = pkg_entry.get("package") if isinstance(pkg_entry.get("package"), dict) else {}
            pkg_name = str(pkg.get("name") or "").strip()
            pkg_ver = str(pkg.get("version") or "").strip()
            ecosystem = str(pkg.get("ecosystem") or "").strip()

            group_scores: dict[str, Any] = {}
            for grp in pkg_entry.get("groups") or []:
                if not isinstance(grp, dict):
                    continue
                max_sev = grp.get("max_severity")
                for gid in grp.get("ids") or []:
                    if isinstance(gid, str):
                        group_scores[gid] = max_sev

            vulns = pkg_entry.get("vulnerabilities")
            if not isinstance(vulns, list):
                continue
            for vuln in vulns:
                if not isinstance(vuln, dict):
                    continue
                vuln_id = str(vuln.get("id") or "").strip()
                if not vuln_id:
                    continue
                aliases = [str(a) for a in (vuln.get("aliases") or []) if isinstance(a, str)][:8]
                db_spec = vuln.get("database_specific")
                raw_sev = db_spec.get("severity") if isinstance(db_spec, dict) else None
                severity = _map_severity(raw_sev, numeric_score=group_scores.get(vuln_id))
                summary = str(vuln.get("summary") or "").strip()
                pkg_label = f"{pkg_name}@{pkg_ver}" if pkg_ver else (pkg_name or "dependency")
                msg = f"OSV {vuln_id} in {pkg_label}" + (f": {summary[:160]}" if summary else "")
                item = {
                    "rule": "sca.osv.vulnerable_dependency",
                    "severity": severity,
                    "authority": "enrichment",
                    "tool": "osv_scanner",
                    "message": msg,
                    "evidence": {
                        "vuln_id": vuln_id,
                        "aliases": aliases,
                        "package": pkg_name,
                        "version": pkg_ver,
                        "ecosystem": ecosystem,
                        "source_file": source_file,
                    },
                }
                raw_findings.append(
                    normalize_finding(item, TOOL_NAME, strict_internal=False).model_dump()
                )
                if len(raw_findings) >= _MAX_FINDINGS:
                    break

    raw_findings.sort(
        key=lambda f: (
            f.get("evidence", {}).get("vuln_id", ""),
            f.get("evidence", {}).get("package", ""),
            f.get("evidence", {}).get("version", ""),
        )
    )
    return dedup_findings(raw_findings)


def parse_grype_json(
    raw_json: str | dict[str, Any],
    *,
    target_name: str = "",
) -> list[dict[str, Any]]:
    """Pure parser converting `grype -o json` output into canonical `Finding` dicts."""
    data = _coerce_json_dict(raw_json)
    matches = data.get("matches")
    if not isinstance(matches, list):
        return []

    safe_target = _safe_basename(target_name)
    raw_findings: list[dict[str, Any]] = []
    for match in matches:
        if not isinstance(match, dict):
            continue
        vuln = match.get("vulnerability") if isinstance(match.get("vulnerability"), dict) else {}
        art = match.get("artifact") if isinstance(match.get("artifact"), dict) else {}
        vuln_id = str(vuln.get("id") or "").strip()
        if not vuln_id:
            continue
        severity = _map_severity(vuln.get("severity"))
        pkg_name = str(art.get("name") or "").strip()
        pkg_ver = str(art.get("version") or "").strip()
        pkg_type = str(art.get("type") or "").strip()
        purl = str(art.get("purl") or "").strip()
        fix = vuln.get("fix") if isinstance(vuln.get("fix"), dict) else {}
        fix_versions = [str(v) for v in (fix.get("versions") or []) if isinstance(v, str)][:8]
        desc = str(vuln.get("description") or "").strip()
        pkg_label = f"{pkg_name}@{pkg_ver}" if pkg_ver else (pkg_name or "package")
        msg = f"Grype {vuln_id} in {pkg_label}" + (f": {desc[:160]}" if desc else "")
        item = {
            "rule": "sca.grype.vulnerable_package",
            "severity": severity,
            "authority": "enrichment",
            "tool": "grype",
            "message": msg,
            "evidence": {
                "vuln_id": vuln_id,
                "package": pkg_name,
                "version": pkg_ver,
                "package_type": pkg_type,
                "purl": purl,
                "fix_versions": fix_versions,
                "target": safe_target,
            },
        }
        raw_findings.append(
            normalize_finding(item, TOOL_NAME, strict_internal=False).model_dump()
        )
        if len(raw_findings) >= _MAX_FINDINGS:
            break

    raw_findings.sort(
        key=lambda f: (
            f.get("evidence", {}).get("vuln_id", ""),
            f.get("evidence", {}).get("package", ""),
            f.get("evidence", {}).get("version", ""),
        )
    )
    return dedup_findings(raw_findings)


def _run_subprocess_json(
    cmd: list[str],
    *,
    timeout_s: float,
    env: dict[str, str],
) -> tuple[dict[str, Any] | None, str | None]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(1.0, float(timeout_s)),
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, f"timeout after {timeout_s}s"
    except OSError as exc:
        return None, type(exc).__name__

    stdout = (proc.stdout or "").strip()
    # OSV 2.x can exit 127 with an empty results array on DB/matching errors.
    # Do not let a clean-looking envelope hide an incomplete database scan.
    if proc.returncode not in (0, 1):
        err = (proc.stderr or "").strip() or f"exit_code={proc.returncode}"
        return None, err[-800:]
    if not stdout:
        err = (proc.stderr or "").strip() or f"exit_code={proc.returncode}"
        return None, err[:200]
    try:
        parsed = json.loads(stdout)
    except json.JSONDecodeError:
        return None, "invalid_json"
    if not isinstance(parsed, dict):
        return None, "unexpected_json_root"
    return parsed, None


def _run_json_with_exit(
    cmd: list[str],
    *,
    timeout_s: float,
    env: dict[str, str],
) -> tuple[dict[str, Any] | None, str | None, int | None]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=max(1.0, float(timeout_s)), env=env, check=False)
    except subprocess.TimeoutExpired:
        return None, f"timeout after {timeout_s}s", None
    except OSError as exc:
        return None, type(exc).__name__, None
    rc = proc.returncode
    stdout = (proc.stdout or "").strip()
    if rc not in (0, 1):
        return None, ((proc.stderr or "").strip() or f"exit_code={rc}")[-800:], rc
    if not stdout:
        return None, ((proc.stderr or "").strip() or f"exit_code={rc}")[:200], rc
    try:
        parsed = json.loads(stdout)
    except json.JSONDecodeError:
        return None, "invalid_json", rc
    if not isinstance(parsed, dict):
        return None, "unexpected_json_root", rc
    return parsed, None, rc


def scan_grype_sbom(
    sbom: str | Path | dict[str, Any],
    *,
    target_name: str = "",
    live_network: bool = False,
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    """Scan a CycloneDX/Syft SBOM file or JSON dict with `grype` (graceful when absent)."""
    started = time.perf_counter()
    safe_target = _safe_basename(target_name or (sbom if isinstance(sbom, (str, Path)) else "sbom.cdx.json"))
    grype_bin = find_grype_bin()
    if not grype_bin:
        return {
            "schema": SCHEMA_VERSION,
            "tool": "grype_sbom",
            "available": False,
            "authority": "enrichment",
            "target": safe_target,
            "finding_count": 0,
            "findings": [],
            "error": "grype binary not found",
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }

    env = _offline_env(live_network)
    if isinstance(sbom, (str, Path)) and not (isinstance(sbom, str) and sbom.lstrip().startswith("{")):
        sbom_path = Path(sbom)
        if not sbom_path.is_file():
            return {
                "schema": SCHEMA_VERSION,
                "tool": "grype_sbom",
                "available": True,
                "authority": "enrichment",
                "target": safe_target,
                "finding_count": 0,
                "findings": [],
                "error": "sbom file not found",
                "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
            }
        cmd = [grype_bin, f"sbom:{sbom_path}", "-o", "json", "--add-cpes-if-none=false"]
        raw, err = _run_subprocess_json(cmd, timeout_s=timeout_s, env=env)
    else:
        payload = json.dumps(sbom) if isinstance(sbom, dict) else str(sbom)
        with tempfile.TemporaryDirectory(prefix="rewb_grype_") as tmp:
            sbom_file = Path(tmp) / "sbom.cdx.json"
            sbom_file.write_text(payload, encoding="utf-8")
            cmd = [grype_bin, f"sbom:{sbom_file}", "-o", "json", "--add-cpes-if-none=false"]
            raw, err = _run_subprocess_json(cmd, timeout_s=timeout_s, env=env)

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
    if err or raw is None:
        return {
            "schema": SCHEMA_VERSION,
            "tool": "grype_sbom",
            "available": True,
            "authority": "enrichment",
            "target": safe_target,
            "finding_count": 0,
            "findings": [],
            "error": err or "grype execution failed",
            "elapsed_ms": elapsed_ms,
        }

    findings = parse_grype_json(raw, target_name=safe_target)
    return {
        "schema": SCHEMA_VERSION,
        "tool": "grype_sbom",
        "available": True,
        "authority": "enrichment",
        "target": safe_target,
        "finding_count": len(findings),
        "findings": findings,
        "elapsed_ms": elapsed_ms,
    }


def scan_osv_grype(
    target: str | Path,
    *,
    live_network: bool = False,
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    """Run installed `osv-scanner` and/or `grype` offline against `target` (graceful when absent)."""
    started = time.perf_counter()
    target_path = Path(target)
    safe_target = _safe_basename(target_path)
    osv_bin = find_osv_scanner_bin()
    grype_bin = find_grype_bin()

    if not osv_bin and not grype_bin:
        return {
            "schema": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "available": False,
            "osv_available": False,
            "grype_available": False,
            "authority": "enrichment",
            "target": safe_target,
            "finding_count": 0,
            "findings": [],
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }

    if not target_path.exists():
        return {
            "schema": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "available": True,
            "osv_available": osv_bin is not None,
            "grype_available": grype_bin is not None,
            "authority": "enrichment",
            "target": safe_target,
            "finding_count": 0,
            "findings": [],
            "error": "target path does not exist",
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }

    findings: list[dict[str, Any]] = []
    errors: dict[str, str] = {}
    exit_codes: dict[str, int] = {}
    env = _offline_env(live_network)

    if osv_bin:
        osv_cmd = [osv_bin, "--format", "json"]
        if not live_network:
            osv_cmd.append("--offline")
        osv_cmd.append(str(target_path))
        osv_raw, osv_err, osv_rc = _run_json_with_exit(osv_cmd, timeout_s=timeout_s, env=env)
        if osv_rc is not None:
            exit_codes["osv_scanner"] = osv_rc
        if osv_raw is not None:
            findings.extend(parse_osv_json(osv_raw, target_name=safe_target))
        elif osv_err:
            errors["osv_scanner"] = osv_err

    if grype_bin:
        if target_path.is_file() and target_path.name.lower().endswith((".json", ".cdx", ".cdx.json", ".spdx", ".spdx.json")):
            grype_raw, grype_err, grype_rc = _run_json_with_exit([grype_bin, f"sbom:{target_path}", "-o", "json", "--add-cpes-if-none=false"], timeout_s=timeout_s, env=env)
            if grype_rc is not None:
                exit_codes["grype"] = grype_rc
        else:
            # A manifest is not an SBOM: passing it to Grype would only add a
            # noisy catalog error and make its availability look like a result.
            grype_raw, grype_err = None, None
        if grype_raw is not None:
            findings.extend(parse_grype_json(grype_raw, target_name=safe_target))
        elif grype_err:
            errors["grype"] = grype_err

    deduped = dedup_findings(findings)[:_MAX_FINDINGS]
    out: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "available": True,
        "osv_available": osv_bin is not None,
        "grype_available": grype_bin is not None,
        "authority": "enrichment",
        "target": safe_target,
        "finding_count": len(deduped),
        "findings": deduped,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }
    if errors:
        out["errors"] = errors
    if exit_codes:
        out["exit_codes"] = exit_codes
    return out


@REG.tool
def audit_osv_grype_vulns(
    f: Annotated[tools_re.ArtifactPath, Domain("artifact")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:vuln")]:
    """Offline enrichment SCA vulnerability scan via osv-scanner and/or grype."""
    report = scan_osv_grype(str(f), live_network=False)
    return FindingsDoc(
        findings=dicts_to_findings(report.get("findings") or (), source_tool=TOOL_NAME),
        authority="enrichment",
    )


tools_re.TOOL_P90["audit_osv_grype_vulns"] = None


def _run_self_check() -> dict[str, Any]:
    started = time.perf_counter()

    # 1. Pure OSV-Scanner parser test (including host-path basename sanitization)
    osv_fixture = {
        "results": [
            {
                "source": {"path": "/opt/repo/package-lock.json", "type": "lockfile"},
                "packages": [
                    {
                        "package": {"name": "lodash", "version": "4.17.20", "ecosystem": "npm"},
                        "vulnerabilities": [
                            {
                                "id": "GHSA-35jh-r3h4-6jhm",
                                "aliases": ["CVE-2021-23337"],
                                "summary": "Command Injection in lodash",
                                "database_specific": {"severity": "HIGH"},
                            }
                        ],
                    }
                ],
            }
        ]
    }
    osv_findings = parse_osv_json(osv_fixture, target_name="package-lock.json")
    assert len(osv_findings) == 1, osv_findings
    assert osv_findings[0]["rule"] == "sca.osv.vulnerable_dependency", osv_findings[0]
    assert osv_findings[0]["severity"] == "high", osv_findings[0]
    assert osv_findings[0]["authority"] == "enrichment", osv_findings[0]
    assert osv_findings[0]["evidence"]["source_file"] == "package-lock.json", osv_findings[0]

    # 2. Pure Grype parser test
    grype_fixture = {
        "matches": [
            {
                "vulnerability": {
                    "id": "CVE-2023-0286",
                    "severity": "High",
                    "description": "X.400 address type confusion in OpenSSL",
                    "fix": {"versions": ["3.0.8"], "state": "fixed"},
                },
                "artifact": {
                    "name": "openssl",
                    "version": "3.0.7",
                    "type": "apk",
                    "purl": "pkg:apk/alpine/openssl@3.0.7",
                },
            }
        ]
    }
    grype_findings = parse_grype_json(grype_fixture, target_name="image.tar")
    assert len(grype_findings) == 1, grype_findings
    assert grype_findings[0]["rule"] == "sca.grype.vulnerable_package", grype_findings[0]
    assert grype_findings[0]["severity"] == "high", grype_findings[0]
    assert grype_findings[0]["authority"] == "enrichment", grype_findings[0]
    assert grype_findings[0]["evidence"]["vuln_id"] == "CVE-2023-0286", grype_findings[0]

    # 3. Graceful missing-binary fallback test (deterministic regardless of host install state)
    orig_osv = globals()["find_osv_scanner_bin"]
    orig_grype = globals()["find_grype_bin"]
    try:
        globals()["find_osv_scanner_bin"] = lambda: None
        globals()["find_grype_bin"] = lambda: None
        fb = scan_osv_grype("package-lock.json", live_network=False)
        sbom_fb = scan_grype_sbom({"bomFormat": "CycloneDX", "components": []}, target_name="sbom.cdx.json")
    finally:
        globals()["find_osv_scanner_bin"] = orig_osv
        globals()["find_grype_bin"] = orig_grype

    assert fb["available"] is False and fb["findings"] == [], fb
    assert sbom_fb["available"] is False and sbom_fb["findings"] == [], sbom_fb

    # 4. REG registration check
    assert "audit_osv_grype_vulns" in REG.nodes, "audit_osv_grype_vulns not registered in REG"
    assert tools_re.TOOL_P90.get("audit_osv_grype_vulns") is None

    payload = {
        "self_check": "PASS",
        "pass": True,
        "schema": SCHEMA_VERSION,
        "osv_parser_ok": True,
        "grype_parser_ok": True,
        "missing_binary_fallback_ok": True,
        "osv_available": find_osv_scanner_bin() is not None,
        "grype_available": find_grype_bin() is not None,
        "osv_sample_rule": osv_findings[0]["rule"],
        "grype_sample_rule": grype_findings[0]["rule"],
        "network_io": False,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }
    serialized = json.dumps(payload, sort_keys=True) + json.dumps(osv_findings) + json.dumps(grype_findings)
    pii_clean = re.search(r"[A-Za-z]:[/\\]Users[/\\]", serialized) is None
    assert pii_clean is True, "Host path PII leaked!"
    payload["pii_clean"] = pii_clean
    return payload


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="Pure-stdlib thin JSON adapter for OSV-Scanner and Grype (offline by default).",
    )
    parser.add_argument("path", nargs="?", help="File, lockfile, or directory to scan.")
    parser.add_argument("--live-network", action="store_true", help="Allow online DB/API queries (off by default).")
    parser.add_argument("--timeout-s", type=float, default=15.0, help="Subprocess timeout in seconds.")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON.")
    parser.add_argument("--self-check", action="store_true", help="Run deterministic offline self-check.")
    opts = parser.parse_args(argv)

    if opts.self_check:
        report = _run_self_check()
    else:
        if not opts.path:
            parser.error("path is required unless --self-check is specified")
        report = scan_osv_grype(opts.path, live_network=opts.live_network, timeout_s=opts.timeout_s)

    rendered = (
        json.dumps(report, ensure_ascii=False, separators=(",", ":")) + "\n"
        if opts.compact
        else json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    )
    sys.stdout.write(rendered)
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
