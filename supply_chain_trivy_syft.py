"""supply_chain_trivy_syft.py -- External supply-chain & enrichment layer adapter.

Integrates standalone external open-source security tools with generic binary
discovery, graceful CI-safe fallback (`available=False`), bounded timeouts,
and basename-only zero-PII evidence:

  * Trivy (`aquasecurity/trivy`) -- offline secret exposure scanning (`trivy fs --scanners secret`)
  * Syft (`anchore/syft`)        -- CycloneDX SBOM component extraction (`.tar`, `.whl`, `.jar`, `.apk`, `.exe`, dirs)
  * Quark-Engine (optional `heavy_static`, strictly `authority="enrichment"` -- never emits `high` verdict-blocking findings)

CLI:
    python supply_chain_trivy_syft.py <path> [--budget-s 10] [--include-quark] [--compact]
    python supply_chain_trivy_syft.py --self-check
"""
import argparse
import concurrent.futures
import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "rewb.supply_chain_scan.v1"

_TRIVY_HIGH_SEVERITIES = frozenset({"CRITICAL", "HIGH"})
_MAX_COMPONENTS_REPORTED = 200
_MAX_SECRETS_REPORTED = 50
_MAX_CRIMES_REPORTED = 50


def _resolve_binary(env_var: str, local_bin_name: str, venv_name: str | None = None) -> str | None:
    """Resolve an external binary via env override -> standard user install dirs -> PATH."""
    env_val = os.environ.get(env_var, "").strip()
    if env_val and Path(env_val).is_file():
        return str(Path(env_val))

    exe_suffix = ".exe" if os.name == "nt" else ""
    bin_file = f"{local_bin_name}{exe_suffix}"

    local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app_data:
        cand = Path(local_app_data) / "tool-graph" / "bin" / bin_file
        if cand.is_file():
            return str(cand)

    posix_cand = Path.home() / ".local" / "bin" / bin_file
    if posix_cand.is_file():
        return str(posix_cand)

    if venv_name:
        scripts_dir = "Scripts" if os.name == "nt" else "bin"
        venv_cand = Path.home() / ".tool-graph-venvs" / venv_name / scripts_dir / bin_file
        if venv_cand.is_file():
            return str(venv_cand)

    found = shutil.which(local_bin_name)
    return str(found) if found else None


def find_trivy_bin() -> str | None:
    return _resolve_binary("REWB_TRIVY_BIN", "trivy")


def find_syft_bin() -> str | None:
    return _resolve_binary("REWB_SYFT_BIN", "syft")


def find_quark_bin() -> str | None:
    return _resolve_binary("REWB_QUARK_BIN", "quark", venv_name="quark")


def _safe_basename(path: str | Path) -> str:
    return str(path).replace("\\", "/").rstrip("/").rsplit("/", 1)[-1] if path else ""


def parse_trivy_secrets_report(
    report: dict[str, Any],
    *,
    target_name: str = "",
) -> dict[str, Any]:
    """Pure parser for `trivy fs --scanners secret --format json` output."""
    secrets: list[dict[str, Any]] = []
    results = report.get("Results") if isinstance(report, dict) else None
    if isinstance(results, list):
        for res in results:
            if not isinstance(res, dict):
                continue
            res_target = _safe_basename(str(res.get("Target", ""))) or target_name
            sec_list = res.get("Secrets")
            if not isinstance(sec_list, list):
                continue
            for sec in sec_list:
                if not isinstance(sec, dict):
                    continue
                secrets.append({
                    "rule_id": str(sec.get("RuleID", "")),
                    "category": str(sec.get("Category", "")),
                    "severity": str(sec.get("Severity", "MEDIUM")).upper(),
                    "title": str(sec.get("Title", "")),
                    "start_line": int(sec.get("StartLine", 0) or 0),
                    "target": res_target,
                })

    secrets.sort(key=lambda s: (s["severity"], s["rule_id"], s["target"], s["start_line"]))
    findings: list[dict[str, Any]] = []
    if secrets:
        has_high = any(s["severity"] in _TRIVY_HIGH_SEVERITIES for s in secrets)
        rule_ids = sorted({s["rule_id"] for s in secrets if s["rule_id"]})
        findings.append({
            "rule": "supply_chain.trivy.secret_exposed",
            "severity": "high" if has_high else "medium",
            "authority": "verdict",
            "tool": "trivy_secrets",
            "target": target_name,
            "count": len(secrets),
            "rule_ids": rule_ids[:20],
            "detail": f"Trivy detected {len(secrets)} embedded secret(s): {', '.join(rule_ids[:5])}",
        })

    return {
        "tool": "trivy_secrets",
        "authority": "verdict",
        "schema_version": report.get("SchemaVersion") if isinstance(report, dict) else None,
        "secret_count": len(secrets),
        "secrets": secrets[:_MAX_SECRETS_REPORTED],
        "findings": findings,
    }


def parse_syft_sbom_report(
    report: dict[str, Any],
    *,
    target_name: str = "",
) -> dict[str, Any]:
    """Pure parser for Syft CycloneDX JSON or native Syft JSON SBOM output."""
    components: list[dict[str, Any]] = []
    spec_version = ""

    if isinstance(report, dict):
        if isinstance(report.get("components"), list):
            spec_version = str(report.get("specVersion", ""))
            for comp in report["components"]:
                if not isinstance(comp, dict):
                    continue
                components.append({
                    "name": str(comp.get("name", "")),
                    "version": str(comp.get("version", "")),
                    "type": str(comp.get("type", "")),
                    "purl": str(comp.get("purl", "")),
                })
        elif isinstance(report.get("artifacts"), list):
            schema_obj = report.get("schema")
            if isinstance(schema_obj, dict):
                spec_version = str(schema_obj.get("version", ""))
            for art in report["artifacts"]:
                if not isinstance(art, dict):
                    continue
                components.append({
                    "name": str(art.get("name", "")),
                    "version": str(art.get("version", "")),
                    "type": str(art.get("type", "")),
                    "purl": str(art.get("purl", "")),
                })

    components.sort(key=lambda c: (c["name"], c["version"], c["type"], c["purl"]))
    type_counts: dict[str, int] = {}
    for c in components:
        t = c["type"] or "unknown"
        type_counts[t] = type_counts.get(t, 0) + 1

    findings: list[dict[str, Any]] = []
    if components:
        findings.append({
            "rule": "supply_chain.syft.sbom_enumerated",
            "severity": "info",
            "authority": "enrichment",
            "tool": "syft_sbom",
            "target": target_name,
            "count": len(components),
            "detail": f"Syft enumerated {len(components)} SBOM component(s)",
        })

    return {
        "tool": "syft_sbom",
        "authority": "enrichment",
        "spec_version": spec_version,
        "component_count": len(components),
        "type_counts": dict(sorted(type_counts.items())),
        "components": components[:_MAX_COMPONENTS_REPORTED],
        "findings": findings,
    }


def parse_quark_report(
    report: dict[str, Any],
    *,
    target_name: str = "",
) -> dict[str, Any]:
    """Pure parser for Quark-Engine JSON report. Strictly `authority='enrichment'`."""
    crimes: list[dict[str, Any]] = []
    threat_level = ""
    if isinstance(report, dict):
        threat_level = str(report.get("threat_level", ""))
        raw_crimes = report.get("crimes")
        if isinstance(raw_crimes, list):
            for c in raw_crimes:
                if not isinstance(c, dict):
                    continue
                crimes.append({
                    "crime": str(c.get("crime", "")),
                    "confidence": str(c.get("confidence", "")),
                    "permissions": [str(p) for p in (c.get("permissions") or []) if isinstance(p, str)],
                })

    crimes.sort(key=lambda c: (c["crime"], c["confidence"]))
    findings: list[dict[str, Any]] = []
    if crimes:
        findings.append({
            "rule": "supply_chain.quark.behavior_enrichment",
            "severity": "info",
            "authority": "enrichment",
            "tool": "quark_enrichment",
            "target": target_name,
            "count": len(crimes),
            "threat_level": threat_level,
            "detail": f"Quark enrichment matched {len(crimes)} Dalvik behavior crime(s)",
        })

    return {
        "tool": "quark_enrichment",
        "authority": "enrichment",
        "threat_level": threat_level,
        "crime_count": len(crimes),
        "crimes": crimes[:_MAX_CRIMES_REPORTED],
        "findings": findings,
    }


def _run_json_cmd(cmd: list[str], *, timeout_s: float) -> tuple[dict[str, Any] | None, str | None, float]:
    t0 = time.perf_counter_ns()
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(1, timeout_s),
            check=False,
        )
    except subprocess.TimeoutExpired:
        elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000
        return None, f"timeout after {timeout_s}s", elapsed_ms
    except OSError as exc:
        elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000
        return None, str(exc), elapsed_ms

    elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000
    stdout = (proc.stdout or "").strip()
    if not stdout:
        err = (proc.stderr or "").strip() or f"exit_code={proc.returncode}"
        return None, err[:240], elapsed_ms
    try:
        parsed = json.loads(stdout)
    except json.JSONDecodeError as exc:
        return None, f"invalid_json: {exc}", elapsed_ms
    if not isinstance(parsed, dict):
        return None, "unexpected_json_root", elapsed_ms
    return parsed, None, elapsed_ms


def run_trivy_secrets(path: str | Path, *, timeout_s: float = 15) -> dict[str, Any]:
    """Run offline Trivy secret scanner on a file or directory."""
    target = Path(path)
    target_name = _safe_basename(target)
    binary = find_trivy_bin()
    if not binary:
        return {
            "tool": "trivy_secrets",
            "available": False,
            "authority": "verdict",
            "target": target_name,
            "elapsed_ms": 0,
            "secret_count": 0,
            "secrets": [],
            "findings": [],
            "error": "trivy binary not found",
        }
    if not target.exists():
        return {
            "tool": "trivy_secrets",
            "available": True,
            "authority": "verdict",
            "target": target_name,
            "elapsed_ms": 0,
            "secret_count": 0,
            "secrets": [],
            "findings": [],
            "error": "target path does not exist",
        }

    cmd = [binary, "fs", "--scanners", "secret", "--format", "json", "--quiet", str(target)]
    raw, err, elapsed_ms = _run_json_cmd(cmd, timeout_s=timeout_s)
    if err or raw is None:
        return {
            "tool": "trivy_secrets",
            "available": True,
            "authority": "verdict",
            "target": target_name,
            "elapsed_ms": round(elapsed_ms, 2),
            "secret_count": 0,
            "secrets": [],
            "findings": [],
            "error": err or "trivy execution failed",
        }

    parsed = parse_trivy_secrets_report(raw, target_name=target_name)
    parsed["available"] = True
    parsed["target"] = target_name
    parsed["elapsed_ms"] = round(elapsed_ms, 2)
    return parsed


def run_syft_sbom(path: str | Path, *, timeout_s: float = 20) -> dict[str, Any]:
    """Run Syft CycloneDX SBOM extraction on files, archives, `.tar`, `.whl`, `.jar`, `.apk`, `.exe`, or dirs."""
    target = Path(path)
    target_name = _safe_basename(target)
    binary = find_syft_bin()
    if not binary:
        return {
            "tool": "syft_sbom",
            "available": False,
            "authority": "enrichment",
            "target": target_name,
            "elapsed_ms": 0,
            "component_count": 0,
            "type_counts": {},
            "components": [],
            "findings": [],
            "error": "syft binary not found",
        }
    if not target.exists():
        return {
            "tool": "syft_sbom",
            "available": True,
            "authority": "enrichment",
            "target": target_name,
            "elapsed_ms": 0,
            "component_count": 0,
            "type_counts": {},
            "components": [],
            "findings": [],
            "error": "target path does not exist",
        }

    scheme = "dir" if target.is_dir() else "file"
    cmd = [binary, "scan", f"{scheme}:{target}", "-o", "cyclonedx-json", "-q"]
    raw, err, elapsed_ms = _run_json_cmd(cmd, timeout_s=timeout_s)
    if err or raw is None:
        return {
            "tool": "syft_sbom",
            "available": True,
            "authority": "enrichment",
            "target": target_name,
            "elapsed_ms": round(elapsed_ms, 2),
            "component_count": 0,
            "type_counts": {},
            "components": [],
            "findings": [],
            "error": err or "syft execution failed",
        }

    parsed = parse_syft_sbom_report(raw, target_name=target_name)
    parsed["available"] = True
    parsed["target"] = target_name
    parsed["elapsed_ms"] = round(elapsed_ms, 2)
    return parsed


def chain_syft_to_grype(target: str | Path, *, timeout_s: float = 20.0) -> dict[str, Any]:
    """Run `syft -o cyclonedx-json` and feed the SBOM into `osv_grype_vuln_adapter.scan_grype_sbom()`.

    Returns graceful `{"available": False, ...}` when either `syft` or `grype` is absent.
    """
    import osv_grype_vuln_adapter as ogva  # noqa: PLC0415

    t0 = time.perf_counter_ns()
    target_path = Path(target)
    target_name = _safe_basename(target_path)
    syft_bin = find_syft_bin()
    grype_bin = ogva.find_grype_bin()

    if not syft_bin or not grype_bin:
        return {
            "schema": SCHEMA_VERSION,
            "tool": "syft_grype_chain",
            "available": False,
            "syft_available": syft_bin is not None,
            "grype_available": grype_bin is not None,
            "authority": "enrichment",
            "target": target_name,
            "component_count": 0,
            "finding_count": 0,
            "findings": [],
            "elapsed_ms": round((time.perf_counter_ns() - t0) / 1_000_000, 2),
            "error": "syft and/or grype binary not found",
        }

    if not target_path.exists():
        return {
            "schema": SCHEMA_VERSION,
            "tool": "syft_grype_chain",
            "available": True,
            "syft_available": True,
            "grype_available": True,
            "authority": "enrichment",
            "target": target_name,
            "component_count": 0,
            "finding_count": 0,
            "findings": [],
            "elapsed_ms": round((time.perf_counter_ns() - t0) / 1_000_000, 2),
            "error": "target path does not exist",
        }

    bounded = max(2.0, float(timeout_s))
    scheme = "dir" if target_path.is_dir() else "file"
    cmd = [syft_bin, "scan", f"{scheme}:{target_path}", "-o", "cyclonedx-json", "-q"]
    raw_sbom, syft_err, _ = _run_json_cmd(cmd, timeout_s=bounded * 0.5)
    if syft_err or raw_sbom is None:
        return {
            "schema": SCHEMA_VERSION,
            "tool": "syft_grype_chain",
            "available": True,
            "syft_available": True,
            "grype_available": True,
            "authority": "enrichment",
            "target": target_name,
            "component_count": 0,
            "finding_count": 0,
            "findings": [],
            "elapsed_ms": round((time.perf_counter_ns() - t0) / 1_000_000, 2),
            "error": syft_err or "syft execution failed",
        }

    syft_parsed = parse_syft_sbom_report(raw_sbom, target_name=target_name)
    elapsed_s = (time.perf_counter_ns() - t0) / 1_000_000_000
    rem_s = max(1.0, bounded - elapsed_s)
    grype_res = ogva.scan_grype_sbom(
        raw_sbom,
        target_name=target_name,
        live_network=False,
        timeout_s=rem_s,
    )
    findings = list(grype_res.get("findings") or [])
    out: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "tool": "syft_grype_chain",
        "available": True,
        "syft_available": True,
        "grype_available": True,
        "authority": "enrichment",
        "target": target_name,
        "component_count": syft_parsed["component_count"],
        "finding_count": len(findings),
        "findings": findings,
        "syft": syft_parsed,
        "grype": grype_res,
        "elapsed_ms": round((time.perf_counter_ns() - t0) / 1_000_000, 2),
    }
    if grype_res.get("error"):
        out["error"] = grype_res["error"]
    return out


def run_quark_enrichment(path: str | Path, *, timeout_s: float = 90) -> dict[str, Any]:
    """Run optional Quark-Engine Dalvik analysis (strictly `authority='enrichment'`, never blocks)."""
    target = Path(path)
    target_name = _safe_basename(target)
    binary = find_quark_bin()
    if not binary:
        return {
            "tool": "quark_enrichment",
            "available": False,
            "authority": "enrichment",
            "target": target_name,
            "elapsed_ms": 0,
            "crime_count": 0,
            "crimes": [],
            "findings": [],
            "error": "quark binary not found",
        }
    if not target.is_file():
        return {
            "tool": "quark_enrichment",
            "available": True,
            "authority": "enrichment",
            "target": target_name,
            "elapsed_ms": 0,
            "crime_count": 0,
            "crimes": [],
            "findings": [],
            "error": "target file does not exist",
        }

    t0 = time.perf_counter_ns()
    with tempfile.TemporaryDirectory() as tmp:
        out_json = Path(tmp) / "quark_report.json"
        cmd = [binary, "-a", str(target), "-o", str(out_json)]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=max(1, timeout_s),
                check=False,
            )
        except subprocess.TimeoutExpired:
            elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000
            return {
                "tool": "quark_enrichment",
                "available": True,
                "authority": "enrichment",
                "target": target_name,
                "elapsed_ms": round(elapsed_ms, 2),
                "crime_count": 0,
                "crimes": [],
                "findings": [],
                "error": f"timeout after {timeout_s}s",
            }
        except OSError as exc:
            elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000
            return {
                "tool": "quark_enrichment",
                "available": True,
                "authority": "enrichment",
                "target": target_name,
                "elapsed_ms": round(elapsed_ms, 2),
                "crime_count": 0,
                "crimes": [],
                "findings": [],
                "error": str(exc),
            }

        elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000
        if not out_json.is_file():
            err = (proc.stderr or proc.stdout or "").strip() or f"exit_code={proc.returncode}"
            return {
                "tool": "quark_enrichment",
                "available": True,
                "authority": "enrichment",
                "target": target_name,
                "elapsed_ms": round(elapsed_ms, 2),
                "crime_count": 0,
                "crimes": [],
                "findings": [],
                "error": err[:240],
            }
        try:
            raw = json.loads(out_json.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            return {
                "tool": "quark_enrichment",
                "available": True,
                "authority": "enrichment",
                "target": target_name,
                "elapsed_ms": round(elapsed_ms, 2),
                "crime_count": 0,
                "crimes": [],
                "findings": [],
                "error": f"invalid_json: {exc}",
            }

    parsed = parse_quark_report(raw, target_name=target_name)
    parsed["available"] = True
    parsed["target"] = target_name
    parsed["elapsed_ms"] = round(elapsed_ms, 2)
    return parsed


def scan_supply_chain(
    path: str | Path,
    *,
    budget_s: float = 10,
    include_quark: bool = False,
) -> dict[str, Any]:
    """Run Trivy secrets + Syft SBOM in parallel under `budget_s` (plus optional Quark enrichment)."""
    t0 = time.perf_counter_ns()
    target = Path(path)
    target_name = _safe_basename(target)
    bounded = max(1, budget_s)

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        f_trivy = pool.submit(run_trivy_secrets, target, timeout_s=bounded)
        f_syft = pool.submit(run_syft_sbom, target, timeout_s=bounded)
        trivy_res = f_trivy.result()
        syft_res = f_syft.result()

    quark_res: dict[str, Any] | None = None
    if include_quark and target.suffix.lower() == ".apk":
        elapsed_s = (time.perf_counter_ns() - t0) / 1_000_000_000
        rem_s = bounded - elapsed_s
        if rem_s >= 1:
            quark_res = run_quark_enrichment(target, timeout_s=rem_s)
        else:
            quark_res = {
                "tool": "quark_enrichment",
                "available": find_quark_bin() is not None,
                "authority": "enrichment",
                "target": target_name,
                "elapsed_ms": 0,
                "crime_count": 0,
                "crimes": [],
                "findings": [],
                "error": "budget_exhausted",
            }

    findings: list[dict[str, Any]] = []
    findings.extend(trivy_res.get("findings", []))
    findings.extend(syft_res.get("findings", []))
    if quark_res is not None:
        # Enforce authority isolation invariant: quark enrichment never emits high findings.
        for f in quark_res.get("findings", []):
            if f.get("authority") == "enrichment" and f.get("severity") != "high":
                findings.append(f)

    total_ms = (time.perf_counter_ns() - t0) / 1_000_000
    available = {
        "trivy": bool(trivy_res.get("available")),
        "syft": bool(syft_res.get("available")),
        "quark": bool(quark_res.get("available")) if quark_res is not None else (find_quark_bin() is not None),
    }

    result: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "target": target_name,
        "budget_s": bounded,
        "elapsed_ms": round(total_ms, 2),
        "available": available,
        "trivy": trivy_res,
        "syft": syft_res,
        "findings": findings,
    }
    if quark_res is not None:
        result["quark"] = quark_res
    return result


def _self_check() -> dict[str, Any]:
    # 1. Pure Trivy secret parser check
    trivy_fixture = {
        "SchemaVersion": 2,
        "Results": [
            {
                "Target": "dir/config.env",
                "Secrets": [
                    {
                        "RuleID": "aws-access-key-id",
                        "Category": "AWS",
                        "Severity": "CRITICAL",
                        "Title": "AWS Access Key ID",
                        "StartLine": 4,
                    }
                ],
            }
        ],
    }
    trivy_parsed = parse_trivy_secrets_report(trivy_fixture, target_name="config.env")
    trivy_parser_ok = (
        trivy_parsed["secret_count"] == 1
        and trivy_parsed["findings"][0]["rule"] == "supply_chain.trivy.secret_exposed"
        and trivy_parsed["findings"][0]["severity"] == "high"
        and trivy_parsed["secrets"][0]["target"] == "config.env"
    )

    # 2. Pure Syft CycloneDX parser check
    syft_fixture = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "components": [
            {"name": "openssl", "version": "3.0.12", "type": "library", "purl": "pkg:generic/openssl@3.0.12"},
            {"name": "zlib", "version": "1.3.1", "type": "library", "purl": "pkg:generic/zlib@1.3.1"},
        ],
    }
    syft_parsed = parse_syft_sbom_report(syft_fixture, target_name="sample.tar")
    syft_parser_ok = (
        syft_parsed["component_count"] == 2
        and syft_parsed["spec_version"] == "1.7"
        and syft_parsed["findings"][0]["authority"] == "enrichment"
    )

    # 3. Pure Quark enrichment parser check (strictly authority=enrichment, never high)
    quark_fixture = {
        "apk_filename": "sample.apk",
        "threat_level": "High Risk",
        "crimes": [
            {"crime": "Load external dex file", "confidence": "100%", "permissions": ["android.permission.INTERNET"]}
        ],
    }
    quark_parsed = parse_quark_report(quark_fixture, target_name="sample.apk")
    quark_parser_ok = (
        quark_parsed["authority"] == "enrichment"
        and quark_parsed["crime_count"] == 1
        and all(f["severity"] != "high" and f["authority"] == "enrichment" for f in quark_parsed["findings"])
    )

    # 4. Live Trivy/Syft smoke check in temp dir if installed
    live_ok = True
    live_trivy = False
    live_syft = False
    with tempfile.TemporaryDirectory() as tmp:
        sample_file = Path(tmp) / "clean_sample.txt"
        sample_file.write_text("tool-graph supply chain smoke check\n", encoding="utf-8")
        res = scan_supply_chain(sample_file, budget_s=15)
        live_trivy = bool(res["available"]["trivy"])
        live_syft = bool(res["available"]["syft"])
        if res["target"] != "clean_sample.txt":
            live_ok = False
        if live_trivy and res["trivy"].get("error"):
            live_ok = False
        if live_syft and res["syft"].get("error"):
            live_ok = False
        chain_res = chain_syft_to_grype(sample_file, timeout_s=10.0)
        chain_ok = isinstance(chain_res.get("available"), bool) and isinstance(chain_res.get("findings"), list)

    passed = trivy_parser_ok and syft_parser_ok and quark_parser_ok and live_ok and chain_ok
    return {
        "pass": passed,
        "schema": SCHEMA_VERSION,
        "trivy_parser_ok": trivy_parser_ok,
        "syft_parser_ok": syft_parser_ok,
        "quark_parser_ok": quark_parser_ok,
        "live_trivy_available": live_trivy,
        "live_syft_available": live_syft,
        "live_ok": live_ok,
        "chain_syft_to_grype_ok": chain_ok,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run Trivy secret scan, Syft CycloneDX SBOM, and optional Quark enrichment."
    )
    parser.add_argument("path", nargs="?", help="File or directory to scan")
    parser.add_argument("--budget-s", type=float, default=10, help="Wall-clock budget in seconds")
    parser.add_argument("--include-quark", action="store_true", help="Enable optional Quark enrichment on APKs")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON")
    parser.add_argument("--self-check", action="store_true", help="Run built-in parser & live tool self-check")
    args = parser.parse_args(argv)

    if args.self_check:
        report = _self_check()
        print(json.dumps(report, indent=None if args.compact else 2, sort_keys=True))
        return 0 if report["pass"] else 1

    if not args.path:
        parser.error("path is required unless --self-check is given")

    report = scan_supply_chain(args.path, budget_s=args.budget_s, include_quark=args.include_quark)
    print(json.dumps(report, indent=None if args.compact else 2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
