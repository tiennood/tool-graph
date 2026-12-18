"""workspace_sept_deep_scanner.py -- Smith's Rule SEPT directory & repository deep scanner.

Walks any directory or git repository (skipping `.git`, `node_modules`,
`__pycache__`, `.venv`, `.rewb_state`), enforces `max_files=500`, schedules
files using exact Smith's Rule SEPT (`triage_queue_scheduler`) within a strict
wall-clock `budget_s`, dispatches bounded parallel per-type deep scanners
(`magika_content_verifier`, `package_ecosystem_deep_scanner`,
`oci_container_layer_scanner`, `apk_native_so_analyzer`, and optional
`supply_chain_trivy_syft`), and emits aggregated verdicts + optional SARIF 2.1.0
summary with relative POSIX paths only (zero host path PII, zero magic weights).
"""
from __future__ import annotations

import argparse
import importlib
import json
import logging
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
from collections import Counter
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

__all__ = [
    "SCHEMA_VERSION",
    "SKIP_DIRS",
    "discover_fd_binary",
    "discover_ripgrep_binary",
    "fd_fast_walk",
    "ripgrep_fast_prefilter",
    "scan_workspace",
]

SCHEMA_VERSION = "rewb.workspace_scan.v1"

SKIP_DIRS: frozenset[str] = frozenset({
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".rewb_state",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
})

_PKG_EXTS = frozenset({".whl", ".nupkg", ".vsix", ".crx", ".jar"})
_APK_EXTS = frozenset({".apk", ".xapk"})
_OCI_EXTS = frozenset({".tar"})
_DECISION_RANK = {"allow": 0, "inconclusive": 1, "warn": 2, "block": 3}
_SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "note"}
_PREFILTER_MAX_BYTES = 16 * 1024 * 1024
_LOG = logging.getLogger(__name__)


def _default_tool_bin_dir() -> Path | None:
    try:
        import setup_tools  # noqa: PLC0415

        return Path(setup_tools.default_bin_dir())
    except (ImportError, AttributeError, OSError, TypeError, ValueError) as exc:
        _LOG.debug("setup_tools.default_bin_dir unavailable: %s", exc)
    if os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        return Path(local_app) / "tool-graph" / "bin" if local_app else None
    xdg = os.environ.get("XDG_DATA_HOME", "").strip()
    base = Path(xdg) if xdg else (Path.home() / ".local" / "share")
    return base / "tool-graph" / "bin"


def discover_ripgrep_binary() -> str | None:
    """Locate `rg` (ripgrep) via REWB_RIPGREP_BIN, PATH, or `setup_tools.default_bin_dir()`."""
    env_bin = os.environ.get("REWB_RIPGREP_BIN", "").strip()
    if env_bin:
        p = Path(env_bin)
        if p.is_file():
            return str(p)

    which_rg = shutil.which("rg")
    if which_rg:
        return which_rg

    bin_dir = _default_tool_bin_dir()
    if bin_dir is not None:
        candidates = ("rg.exe", "rg") if os.name == "nt" else ("rg", "rg.exe")
        for fname in candidates:
            p = bin_dir / fname
            if p.is_file():
                return str(p)
    return None


def _python_prefilter_files(
    root: Path,
    patterns: list[str],
    *,
    max_files: int,
) -> list[str]:
    compiled: list[re.Pattern[str]] = []
    for pat in patterns:
        try:
            compiled.append(re.compile(pat))
        except re.error:
            compiled.append(re.compile(re.escape(pat)))

    matched: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        base_dir = Path(dirpath)
        for fname in sorted(filenames):
            fpath = base_dir / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                if fpath.stat().st_size > _PREFILTER_MAX_BYTES:
                    continue
                text = fpath.read_bytes().decode("utf-8", errors="replace")
            except OSError:
                continue
            if any(rx.search(text) for rx in compiled):
                matched.append(fpath.relative_to(root).as_posix())
                if len(matched) >= max_files:
                    return sorted(matched)
    return sorted(matched)


def ripgrep_fast_prefilter(
    root_dir: str | Path,
    patterns: Sequence[str],
    *,
    max_files: int = 500,
    timeout_s: float = 10.0,
    force_fallback: bool = False,
) -> dict[str, Any]:
    """Fast AVX2+PCRE2 ripgrep file prefilter with automatic pure-Python fallback.

    Returns relative POSIX paths only (zero host path PII).
    """
    started = time.perf_counter()
    root = Path(root_dir).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"workspace directory not found: {root.name}")
    if isinstance(max_files, bool) or not isinstance(max_files, int) or max_files < 1:
        raise ValueError(f"max_files must be an int >= 1, got {max_files!r}")

    clean_patterns = [str(p) for p in patterns if str(p)]
    rg_bin = discover_ripgrep_binary()
    rg_available = rg_bin is not None

    if not clean_patterns:
        return {
            "engine": "ripgrep" if (rg_available and not force_fallback) else "python_fallback",
            "ripgrep_available": rg_available,
            "matched_files": [],
            "match_count": 0,
            "patterns_count": 0,
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }

    if rg_bin is not None and not force_fallback:
        cmd: list[str] = [
            rg_bin,
            "--files-with-matches",
            "--no-messages",
            "--hidden",
            "--no-ignore",
            "--color",
            "never",
            "--max-filesize",
            "16M",
        ]
        for skip in sorted(SKIP_DIRS):
            cmd.extend(["--glob", f"!{skip}/**"])
        for pat in clean_patterns:
            cmd.extend(["-e", pat])
        cmd.append(str(root))

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=max(1.0, float(timeout_s)),
                check=False,
            )
            if proc.returncode in (0, 1):
                rels: set[str] = set()
                for line in proc.stdout.splitlines():
                    raw_line = line.strip()
                    if not raw_line:
                        continue
                    try:
                        rel_path = Path(raw_line).resolve().relative_to(root)
                    except (OSError, ValueError):
                        continue
                    if any(part in SKIP_DIRS for part in rel_path.parts):
                        continue
                    rels.add(rel_path.as_posix())
                    if len(rels) >= max_files:
                        break
                matched_sorted = sorted(rels)
                return {
                    "engine": "ripgrep",
                    "ripgrep_available": True,
                    "matched_files": matched_sorted,
                    "match_count": len(matched_sorted),
                    "patterns_count": len(clean_patterns),
                    "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
                }
        except (OSError, subprocess.SubprocessError):
            pass

    matched_fb = _python_prefilter_files(root, clean_patterns, max_files=max_files)
    return {
        "engine": "python_fallback",
        "ripgrep_available": rg_available,
        "matched_files": matched_fb,
        "match_count": len(matched_fb),
        "patterns_count": len(clean_patterns),
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def discover_fd_binary() -> str | None:
    """Locate `fd` (sharkdp/fd) via REWB_FD_BIN, PATH, or `setup_tools.default_bin_dir()`."""
    env_bin = os.environ.get("REWB_FD_BIN", "").strip()
    if env_bin:
        p = Path(env_bin)
        if p.is_file():
            return str(p)

    for cmd_name in ("fd", "fdfind"):
        which_fd = shutil.which(cmd_name)
        if which_fd:
            return which_fd

    bin_dir = _default_tool_bin_dir()
    if bin_dir is not None:
        candidates = ("fd.exe", "fd") if os.name == "nt" else ("fd", "fd.exe")
        for fname in candidates:
            p = bin_dir / fname
            if p.is_file():
                return str(p)
    return None


def _python_walk_files(root: Path, *, max_files: int) -> tuple[list[str], bool]:
    files: list[str] = []
    truncated = False
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        base_dir = Path(dirpath)
        for fname in sorted(filenames):
            fpath = base_dir / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            if len(files) >= max_files:
                truncated = True
                return sorted(files), truncated
            files.append(fpath.relative_to(root).as_posix())
    return sorted(files), truncated


def fd_fast_walk(
    root_dir: str | Path,
    *,
    max_files: int = 5000,
    timeout_s: float = 10.0,
    force_fallback: bool = False,
) -> dict[str, Any]:
    """Fast parallel Rust `fd` workspace file walker with automatic `os.walk` fallback.

    Returns relative POSIX paths only (zero host path PII).
    """
    started = time.perf_counter()
    root = Path(root_dir).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"workspace directory not found: {root.name}")
    if isinstance(max_files, bool) or not isinstance(max_files, int) or max_files < 1:
        raise ValueError(f"max_files must be an int >= 1, got {max_files!r}")

    fd_bin = discover_fd_binary()
    fd_available = fd_bin is not None

    if fd_bin is not None and not force_fallback:
        cmd: list[str] = [
            fd_bin,
            "--type",
            "f",
            "--hidden",
            "--no-ignore",
            "--color",
            "never",
        ]
        for skip in sorted(SKIP_DIRS):
            cmd.extend(["--exclude", skip])
        cmd.extend([".", str(root)])

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=max(1.0, float(timeout_s)),
                check=False,
            )
            if proc.returncode == 0:
                rels: list[str] = []
                seen: set[str] = set()
                truncated = False
                for line in proc.stdout.splitlines():
                    raw_line = line.strip()
                    if not raw_line:
                        continue
                    try:
                        fpath = Path(raw_line)
                        if fpath.is_symlink() or not fpath.is_file():
                            continue
                        rel_path = fpath.resolve().relative_to(root)
                    except (OSError, ValueError):
                        continue
                    if any(part in SKIP_DIRS for part in rel_path.parts):
                        continue
                    rel_posix = rel_path.as_posix()
                    if rel_posix in seen:
                        continue
                    if len(rels) >= max_files:
                        truncated = True
                        break
                    seen.add(rel_posix)
                    rels.append(rel_posix)
                rels.sort()
                return {
                    "engine": "fd",
                    "fd_available": True,
                    "files": rels,
                    "file_count": len(rels),
                    "truncated": truncated,
                    "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
                }
        except (OSError, subprocess.SubprocessError):
            pass

    fb_files, fb_trunc = _python_walk_files(root, max_files=max_files)
    return {
        "engine": "python_fallback",
        "fd_available": fd_available,
        "files": fb_files,
        "file_count": len(fb_files),
        "truncated": fb_trunc,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def _classify_category(path: Path) -> str:
    ext = path.suffix.lower()
    if ext in _PKG_EXTS:
        return "package_ecosystem"
    if ext in _APK_EXTS:
        return "apk"
    if ext in _OCI_EXTS:
        return "oci_container"
    return "general"


def _discover_workspace_files(root: Path, *, max_files: int = 500) -> tuple[list[dict[str, Any]], bool]:
    """Deterministically walk `root` skipping `SKIP_DIRS` up to `max_files`."""
    found: list[dict[str, Any]] = []
    truncated = False
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        base_dir = Path(dirpath)
        for fname in sorted(filenames):
            fpath = base_dir / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            if len(found) >= max_files:
                truncated = True
                return found, truncated
            try:
                sz = fpath.stat().st_size
            except OSError:
                continue
            rel_posix = fpath.relative_to(root).as_posix()
            found.append({
                "abs_path": fpath,
                "rel_path": rel_posix,
                "size_bytes": sz,
                "category": _classify_category(fpath),
            })
    return found, truncated


def _schedule_sept(
    entries: list[dict[str, Any]],
    *,
    budget_s: float | None,
    workers: int,
) -> tuple[list[dict[str, Any]], list[str], str]:
    """Order workspace entries via exact Smith's Rule SEPT (`triage_queue_scheduler`)."""
    if not entries:
        return [], [], "empty"
    try:
        import router  # noqa: PLC0415
        import triage_queue_scheduler as tqs  # noqa: PLC0415

        by_key: dict[str, dict[str, Any]] = {}
        queue_items: list[dict[str, Any]] = []
        for idx, ent in enumerate(entries):
            tag = f"f{idx}_{ent['rel_path'].replace('/', '__')}"
            by_key[tag] = ent
            try:
                dom = router.detect_domain(ent["abs_path"])
            except OSError:
                dom = "artifact"
            queue_items.append({
                "basename": tag,
                "domain": dom,
                "size_bytes": ent["size_bytes"],
            })
        sched = tqs.schedule_triage_queue(
            queue_items,
            policy="sept",
            budget_s=budget_s,
            workers=workers,
        )
        selected: list[dict[str, Any]] = []
        seen_tags: set[str] = set()
        for item in sched.get("selected") or []:
            tag = str(item.get("basename") or "")
            if tag in by_key and tag not in seen_tags:
                seen_tags.add(tag)
                selected.append({
                    **by_key[tag],
                    "predicted_p90_s": float(item.get("predicted_p90_s") or 0.0),
                    "domain": str(item.get("domain") or "artifact"),
                })
        deferred_rels: list[str] = []
        for item in sched.get("deferred") or []:
            tag = str(item.get("basename") or "")
            if tag in by_key and tag not in seen_tags:
                seen_tags.add(tag)
                if item.get("defer_reason") == "exceeds_budget":
                    deferred_rels.append(by_key[tag]["rel_path"])
                else:
                    # Unpriceable helper types (e.g. .whl/.tar) still run in SEPT size order
                    selected.append({
                        **by_key[tag],
                        "predicted_p90_s": 0.0,
                        "domain": str(item.get("domain") or "artifact"),
                    })
        return selected, sorted(deferred_rels), "triage_queue_scheduler:sept"
    except Exception:  # noqa: BLE001
        ordered = sorted(entries, key=lambda e: (int(e["size_bytes"]), e["rel_path"]))
        return [{**e, "predicted_p90_s": 0.0, "domain": "artifact"} for e in ordered], [], "size:sept"


def _normalize_finding(raw: Any, rel_path: str) -> dict[str, Any] | None:
    if hasattr(raw, "model_dump"):
        raw = raw.model_dump()
    if not isinstance(raw, dict):
        return None
    rule = str(raw.get("rule") or "").strip()
    if not rule:
        return None
    sev = str(raw.get("severity") or "info").strip().lower()
    if sev not in ("high", "medium", "low", "info"):
        sev = "info"
    msg = str(raw.get("message") or raw.get("detail") or "").strip()
    out: dict[str, Any] = {
        "rule": rule,
        "severity": sev,
        "message": msg,
        "path": rel_path,
    }
    auth = str(raw.get("authority") or "").strip().lower()
    if auth:
        out["authority"] = auth
    return out


def _scan_pkg_fallback(path: Path, rel_path: str) -> list[dict[str, Any]]:
    """Bounded pure-stdlib fallback for `.whl` `.pth` code-exec if deep scanner unavailable."""
    if path.suffix.lower() != ".whl":
        return []
    out: list[dict[str, Any]] = []
    try:
        with zipfile.ZipFile(path, "r") as zf:
            for info in zf.infolist()[:512]:
                if info.filename.lower().endswith(".pth") and info.file_size <= 256 * 1024:
                    text = zf.read(info.filename).decode("utf-8", "replace")
                    if "import " in text and any(tok in text for tok in ("exec(", "eval(", "os.system", "subprocess")):
                        out.append({
                            "rule": "pkg.whl.pth_code_exec",
                            "severity": "high",
                            "message": f"Wheel .pth file executes code on Python startup ({Path(info.filename).name})",
                            "path": rel_path,
                        })
    except (OSError, zipfile.BadZipFile):
        pass
    return out


def _call_optional_scanner(mod_name: str, fn_candidates: tuple[str, ...], path: Path) -> list[Any]:
    try:
        mod = importlib.import_module(mod_name)
    except Exception:  # noqa: BLE001
        return []
    for fn_name in fn_candidates:
        fn = getattr(mod, fn_name, None)
        if callable(fn):
            try:
                res = fn(path)
                if isinstance(res, dict) and isinstance(res.get("findings"), list):
                    return list(res["findings"])
                if hasattr(res, "findings") and isinstance(res.findings, list):
                    return list(res.findings)
            except Exception:  # noqa: BLE001
                return []
    return []


def _decide_from_findings(findings: list[dict[str, Any]]) -> str:
    verdict_findings = [f for f in findings if f.get("authority") != "enrichment"]
    highs = sum(1 for f in verdict_findings if f["severity"] == "high")
    meds = sum(1 for f in verdict_findings if f["severity"] == "medium")
    if highs >= 1:
        return "block"
    if meds >= 2:
        return "warn"
    return "allow"


def _scan_one_entry(entry: dict[str, Any], deadline: float | None) -> dict[str, Any]:
    started = time.perf_counter()
    rel_path = str(entry["rel_path"])
    abs_path = Path(entry["abs_path"])
    category = str(entry["category"])

    if deadline is not None and time.perf_counter() > deadline:
        return {
            "path": rel_path,
            "category": category,
            "domain": entry.get("domain", "artifact"),
            "size_bytes": entry["size_bytes"],
            "decision": "inconclusive",
            "skipped_budget": True,
            "findings": [],
            "elapsed_ms": 0.0,
        }

    raw_findings: list[Any] = []
    scanners_used: list[str] = []

    # 1. Magika content masquerade verification on every file
    mag_findings = _call_optional_scanner("magika_content_verifier", ("verify_content_magika",), abs_path)
    if mag_findings is not None:
        scanners_used.append("magika_content_verifier")
        raw_findings.extend(mag_findings)

    # 2. Type-specific deep scanners
    if category == "package_ecosystem":
        pkg_hits = _call_optional_scanner(
            "package_ecosystem_deep_scanner",
            ("scan_package_ecosystem", "scan_package", "audit_package_ecosystem"),
            abs_path,
        )
        if pkg_hits:
            scanners_used.append("package_ecosystem_deep_scanner")
            raw_findings.extend(pkg_hits)
        else:
            fb_hits = _scan_pkg_fallback(abs_path, rel_path)
            if fb_hits:
                scanners_used.append("whl_pth_fallback")
                raw_findings.extend(fb_hits)
    elif category == "oci_container":
        oci_hits = _call_optional_scanner(
            "oci_container_layer_scanner",
            ("scan_oci_container", "scan_container_archive", "audit_oci_container"),
            abs_path,
        )
        if oci_hits:
            scanners_used.append("oci_container_layer_scanner")
            raw_findings.extend(oci_hits)
    elif category == "apk":
        apk_hits = _call_optional_scanner("apk_native_so_analyzer", ("analyze_apk_deep_core",), abs_path)
        if apk_hits:
            scanners_used.append("apk_native_so_analyzer")
            raw_findings.extend(apk_hits)

    # Deduplicate normalized findings deterministically
    seen: set[tuple[str, str, str]] = set()
    norm_findings: list[dict[str, Any]] = []
    for rf in raw_findings:
        nf = _normalize_finding(rf, rel_path)
        if nf is None:
            continue
        sig = (nf["rule"], nf["severity"], nf["message"])
        if sig not in seen:
            seen.add(sig)
            norm_findings.append(nf)
    norm_findings.sort(key=lambda f: (f["severity"] != "high", f["severity"] != "medium", f["rule"]))

    decision = _decide_from_findings(norm_findings)
    return {
        "path": rel_path,
        "category": category,
        "domain": entry.get("domain", "artifact"),
        "size_bytes": entry["size_bytes"],
        "decision": decision,
        "skipped_budget": False,
        "scanners": scanners_used,
        "findings": norm_findings,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def _build_sarif_summary(file_results: list[dict[str, Any]]) -> dict[str, Any]:
    sarif_results: list[dict[str, Any]] = []
    for item in file_results:
        rel_uri = str(item["path"])
        for f in item.get("findings") or []:
            sarif_results.append({
                "ruleId": f["rule"],
                "level": _SARIF_LEVEL.get(f["severity"], "note"),
                "message": {"text": f["message"] or f["rule"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": rel_uri},
                        }
                    }
                ],
            })
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "tool-graph-workspace", "rules": []}},
                "results": sarif_results,
            }
        ],
    }


def scan_workspace(
    workspace_dir: str | Path,
    *,
    max_files: int = 500,
    budget_s: float | None = 30.0,
    workers: int | None = None,
    include_trivy: bool | None = None,
    include_sast: bool = False,
    include_secrets: bool = False,
    include_sarif: bool = False,
) -> dict[str, Any]:
    """Scan a directory or repository using exact Smith's Rule SEPT scheduling within `budget_s`."""
    started = time.perf_counter()
    root = Path(workspace_dir).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"workspace directory not found: {root.name}")
    if isinstance(max_files, bool) or not isinstance(max_files, int) or max_files < 1:
        raise ValueError(f"max_files must be an int >= 1, got {max_files!r}")

    used_workers = workers if (isinstance(workers, int) and not isinstance(workers, bool) and workers >= 1) else max(
        2, min(4, os.cpu_count() or 4)
    )
    deadline = (started + float(budget_s)) if (budget_s is not None and float(budget_s) > 0.0) else None

    discovered, truncated = _discover_workspace_files(root, max_files=max_files)
    scheduled, deferred_budget, scheduler_name = _schedule_sept(
        discovered,
        budget_s=budget_s,
        workers=used_workers,
    )

    if len(scheduled) <= 1 or used_workers == 1:
        file_results = [_scan_one_entry(ent, deadline) for ent in scheduled]
    else:
        with ThreadPoolExecutor(max_workers=min(len(scheduled), used_workers), thread_name_prefix="rewb-ws") as pool:
            futs = [pool.submit(_scan_one_entry, ent, deadline) for ent in scheduled]
            file_results = [fut.result() for fut in futs]

    trivy_findings: list[dict[str, Any]] = []
    if include_trivy is not False and (deadline is None or time.perf_counter() < deadline):
        rem = max(1.0, (deadline - time.perf_counter())) if deadline is not None else 15.0
        auto_enrichment = include_trivy is None
        try:
            import supply_chain_trivy_syft as scts  # noqa: PLC0415

            if scts.find_trivy_bin() is not None:
                tr_out = scts.run_trivy_secrets(root, timeout_s=min(15.0, rem))
                for rf in tr_out.get("findings") or []:
                    nf = _normalize_finding(rf, ".")
                    if nf is not None:
                        if auto_enrichment:
                            nf["authority"] = "enrichment"
                        trivy_findings.append(nf)
        except (ImportError, AttributeError, OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
            _LOG.debug("trivy secrets scan skipped: %s", exc)

    sast_findings: list[dict[str, Any]] = []
    if include_sast and (deadline is None or time.perf_counter() < deadline):
        rem = max(1.0, (deadline - time.perf_counter())) if deadline is not None else 30.0
        try:
            import opengrep_ast_scanner as oas  # noqa: PLC0415

            if oas.find_opengrep_bin() is not None:
                og_out = oas.scan_opengrep_ast(root, timeout_s=min(30.0, rem))
                for rf in og_out.get("findings") or []:
                    ev = rf.get("evidence") if isinstance(rf, dict) else None
                    rel = str(ev.get("file") or ".") if isinstance(ev, dict) else "."
                    rel = rel.replace("\\", "/").rsplit("/", 1)[-1] if ":" in rel or rel.startswith("/") else rel
                    nf = _normalize_finding(rf, rel or ".")
                    if nf is not None:
                        sast_findings.append(nf)
        except (ImportError, AttributeError, OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
            _LOG.debug("opengrep SAST scan skipped: %s", exc)

    secret_findings: list[dict[str, Any]] = []
    if include_secrets and (deadline is None or time.perf_counter() < deadline):
        rem = max(1.0, (deadline - time.perf_counter())) if deadline is not None else 30.0
        try:
            import gitleaks_secret_scanner as gss  # noqa: PLC0415

            if gss.find_gitleaks_binary() is not None:
                gl_out = gss.scan_gitleaks(root, git_history=False, timeout_s=min(30.0, rem))
                for rf in gl_out.get("findings") or []:
                    ev = rf.get("evidence") if isinstance(rf, dict) else None
                    rel = str(ev.get("file") or ".") if isinstance(ev, dict) else "."
                    rel = rel.replace("\\", "/").rsplit("/", 1)[-1] if ":" in rel or rel.startswith("/") else rel
                    nf = _normalize_finding(rf, rel or ".")
                    if nf is not None:
                        secret_findings.append(nf)
        except (ImportError, AttributeError, OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
            _LOG.debug("gitleaks secret scan skipped: %s", exc)

    verdict_counts: Counter[str] = Counter()
    overall = "allow"
    all_findings: list[dict[str, Any]] = [*trivy_findings, *sast_findings, *secret_findings]
    skipped_runtime = 0

    for item in file_results:
        dec = str(item["decision"])
        verdict_counts[dec] += 1
        if _DECISION_RANK.get(dec, 0) > _DECISION_RANK.get(overall, 0):
            overall = dec
        if item.get("skipped_budget"):
            skipped_runtime += 1
        all_findings.extend(item.get("findings") or [])

    # Feed aggregated findings into convergent kill-chain fusion (e.g. killchain.sast.rce_with_secret_exfil)
    if all_findings:
        try:
            import convergent_apk_fusion as caf  # noqa: PLC0415

            fused = caf.fuse_apk_branches(all_findings)
            existing_rules = {(f["rule"], f["path"]) for f in all_findings}
            for kf in fused.get("findings") or []:
                nf = _normalize_finding(kf, ".")
                if nf is not None and (nf["rule"], nf["path"]) not in existing_rules:
                    existing_rules.add((nf["rule"], nf["path"]))
                    all_findings.append(nf)
        except (ImportError, AttributeError, KeyError, TypeError, ValueError, RuntimeError) as exc:
            _LOG.debug("convergent fusion skipped: %s", exc)

    if all_findings:
        agg_dec = _decide_from_findings(all_findings)
        if _DECISION_RANK[agg_dec] > _DECISION_RANK[overall]:
            overall = agg_dec

    result: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "workspace_name": root.name,
        "scheduler": scheduler_name,
        "ripgrep_available": discover_ripgrep_binary() is not None,
        "fd_available": discover_fd_binary() is not None,
        "budget_s": budget_s,
        "workers": used_workers,
        "files_discovered": len(discovered),
        "files_scanned": len(file_results) - skipped_runtime,
        "files_deferred": len(deferred_budget) + skipped_runtime,
        "truncated_max_files": truncated,
        "decision": overall,
        "verdict_counts": dict(sorted(verdict_counts.items())),
        "total_findings": len(all_findings),
        "findings": all_findings,
        "results": file_results,
        "deferred_paths": deferred_budget,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }
    if include_sarif:
        result["sarif"] = _build_sarif_summary(file_results)
    return result


def _make_minimal_pe_bytes() -> bytes:
    buf = bytearray(512)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 60, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HH", buf, 0x84, 0x8664, 1)
    struct.pack_into("<H", buf, 0x98, 0x020B)
    return bytes(buf)


def _run_self_check() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="rewb_ws_") as tmp:
        root = Path(tmp) / "sample_repo"
        (root / "docs").mkdir(parents=True)
        (root / "vendor_pkg").mkdir(parents=True)
        (root / ".git").mkdir(parents=True)

        # Should be skipped by SKIP_DIRS
        (root / ".git" / "config").write_text("[core]\n", encoding="utf-8")
        # 1. Clean text file
        (root / "docs" / "readme.txt").write_text("Hello clean workspace.\n", encoding="utf-8")
        # 2. Disguised PE-as-.pdf
        (root / "docs" / "invoice.pdf").write_bytes(_make_minimal_pe_bytes())
        # 3. Malicious .whl with startup .pth code execution
        whl_path = root / "vendor_pkg" / "evil-0.1.0-py3-none-any.whl"
        with zipfile.ZipFile(whl_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("evil-0.1.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: evil\nVersion: 0.1.0\n")
            zf.writestr("evil_hook.pth", "import os; os.system('whoami')\n")

        rep = scan_workspace(root, max_files=50, budget_s=20.0, workers=2, include_trivy=False, include_sarif=True)
        assert rep["schema"] == SCHEMA_VERSION
        assert rep["files_discovered"] == 3, rep["files_discovered"]
        assert rep["files_scanned"] == 3, rep["files_scanned"]
        assert rep["decision"] == "block", rep["decision"]
        rules = {f["rule"] for f in rep["findings"]}
        assert "content.magika.executable_masquerade" in rules, rules
        assert "pkg.whl.pth_code_exec" in rules, rules
        assert "sarif" in rep and rep["sarif"]["version"] == "2.1.0"
        dumped = json.dumps(rep)
        assert str(root.parent) not in dumped, "Host temp path leaked into report!"

        rg_avail = discover_ripgrep_binary() is not None
        assert rep["ripgrep_available"] is rg_avail
        pf = ripgrep_fast_prefilter(root, [r"Hello clean workspace"])
        pf_fb = ripgrep_fast_prefilter(root, [r"Hello clean workspace"], force_fallback=True)
        assert pf["matched_files"] == ["docs/readme.txt"], pf
        assert pf_fb["matched_files"] == ["docs/readme.txt"], pf_fb
        assert pf_fb["engine"] == "python_fallback"
        if rg_avail:
            assert pf["engine"] == "ripgrep", pf
        assert str(root.parent) not in json.dumps(pf), "Host temp path leaked into prefilter!"

        fd_avail = discover_fd_binary() is not None
        assert rep["fd_available"] is fd_avail
        fw = fd_fast_walk(root, max_files=50)
        fw_fb = fd_fast_walk(root, max_files=50, force_fallback=True)
        expected_files = [
            "docs/invoice.pdf",
            "docs/readme.txt",
            "vendor_pkg/evil-0.1.0-py3-none-any.whl",
        ]
        assert fw["files"] == expected_files, fw
        assert fw_fb["files"] == expected_files, fw_fb
        assert fw_fb["engine"] == "python_fallback"
        if fd_avail:
            assert fw["engine"] == "fd", fw
        assert str(root.parent) not in json.dumps(fw), "Host temp path leaked into fd_fast_walk!"

        return {
            "self_check": "PASS",
            "schema": SCHEMA_VERSION,
            "files_scanned": rep["files_scanned"],
            "decision": rep["decision"],
            "rules": sorted(rules),
            "sarif_results": len(rep["sarif"]["runs"][0]["results"]),
            "ripgrep_available": rg_avail,
            "prefilter_engine": pf["engine"],
            "prefilter_ms": pf["elapsed_ms"],
            "fd_available": fd_avail,
            "walker_engine": fw["engine"],
            "walker_ms": fw["elapsed_ms"],
            "fallback_ok": True,
            "pii_free": True,
            "elapsed_ms": rep["elapsed_ms"],
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Smith's Rule SEPT directory & repository deep scanner.",
    )
    parser.add_argument("workspace", nargs="?", type=Path, help="Directory or repository path to scan.")
    parser.add_argument("--max-files", type=int, default=500, help="Maximum files to discover (default: 500).")
    parser.add_argument("--budget", type=float, default=30.0, help="Wall-clock budget in seconds (default: 30.0).")
    parser.add_argument("--workers", type=int, default=None, help="Bounded worker thread count.")
    parser.add_argument("--trivy", dest="trivy", action="store_true", default=None, help="Force-enable Trivy secrets scan if binary is installed.")
    parser.add_argument("--no-trivy", dest="trivy", action="store_false", help="Explicitly disable Trivy secrets scan.")
    parser.add_argument("--sast", action="store_true", help="Include Opengrep AST SAST scan if binary is installed.")
    parser.add_argument("--secrets", action="store_true", help="Include Gitleaks secret scan if binary is installed.")
    parser.add_argument("--sarif", action="store_true", help="Attach SARIF 2.1.0 summary to output JSON.")
    parser.add_argument("--out", type=Path, default=None, help="Optional file path to write JSON report.")
    parser.add_argument("--self-check", action="store_true", help="Run built-in synthetic workspace self-check.")
    opts = parser.parse_args(argv)

    if opts.self_check:
        report = _run_self_check()
        sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
        sys.stdout.flush()
        return 0

    if opts.workspace is None:
        parser.error("workspace directory is required unless --self-check is specified")

    report = scan_workspace(
        opts.workspace,
        max_files=opts.max_files,
        budget_s=opts.budget,
        workers=opts.workers,
        include_trivy=opts.trivy,
        include_sast=opts.sast,
        include_secrets=opts.secrets,
        include_sarif=opts.sarif,
    )
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if opts.out is not None:
        opts.out.parent.mkdir(parents=True, exist_ok=True)
        opts.out.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
        sys.stdout.flush()
    return 2 if report["decision"] == "block" else 0


if __name__ == "__main__":
    raise SystemExit(main())
