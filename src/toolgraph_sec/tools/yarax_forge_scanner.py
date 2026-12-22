"""yarax_forge_scanner.py -- YARA-Forge Core + persistent .yrx bytecode cache scanner.

Loads compiled yara_x.Rules for `vendor/yara-forge` (or `REWB_YARAFORGE_DIR`)
through `yara_rule_compiler_cache.py` (persistent xxHash/BLAKE3-keyed `.yrx`
disk cache + in-memory LRU) with graceful fallback to `yara_builtin_rules` when
the external ruleset is absent. Scans files via bounded 64 MiB zero-copy mmap
using lock-free per-call `yara_x.Scanner` instances.
"""
import importlib
import logging
import mmap
import os
import threading
from pathlib import Path
from typing import Annotated, Any

import tools_re
import yara_builtin_rules
import yara_rule_compiler_cache as yr_cache
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

from ..core._paths import TOOLGRAPH_ROOT

DEFAULT_FORGE_DIR = TOOLGRAPH_ROOT / "vendor" / "yara-forge"
MAX_SCAN_BYTES = 64 * 1024 * 1024
DEFAULT_TIMEOUT_S = 15
MAX_FINDINGS = 64
_VALID_SEVERITIES = frozenset({"info", "low", "medium", "high"})

_FORGE_LOCK = threading.Lock()
_YARAX_MOD: Any = None
_CACHED_STATE: tuple[str, Any, dict[str, Any]] | None = None


def resolve_yaraforge_dir() -> Path | None:
    """Return directory containing YARA-Forge .yar/.yara files if present, else None."""
    override = os.environ.get("REWB_YARAFORGE_DIR", "").strip()
    candidate = Path(override) if override else DEFAULT_FORGE_DIR
    if not candidate.is_dir():
        return None
    for item in candidate.rglob("*"):
        if item.is_file() and item.suffix.lower() in (".yar", ".yara"):
            return candidate
    return None


def _ensure_yarax() -> Any:
    global _YARAX_MOD
    if _YARAX_MOD is not None:
        return _YARAX_MOD
    with _FORGE_LOCK:
        if _YARAX_MOD is None:
            try:
                _YARAX_MOD = importlib.import_module("yara_x")
            except ImportError:
                _YARAX_MOD = None
        return _YARAX_MOD


def reload_yaraforge_rules() -> None:
    """Clear process-wide singleton so newly downloaded vendor/yara-forge rules are picked up."""
    global _CACHED_STATE
    with _FORGE_LOCK:
        _CACHED_STATE = None


def get_yaraforge_rules(*, state_dir: str | Path | None = None) -> tuple[str, Any, dict[str, Any]]:
    """Return (source_kind, yara_x.Rules | None, cache_meta).

    `source_kind` is `"yara-forge"` when compiled/deserialized from `vendor/yara-forge`,
    `"builtin_fallback"` when falling back to `yara_builtin_rules.BUILTIN_YARA_SOURCE`,
    or `"unavailable"` if `yara_x` is not installed.
    """
    global _CACHED_STATE
    if state_dir is None and _CACHED_STATE is not None:
        return _CACHED_STATE

    yarax = _ensure_yarax()
    if yarax is None:
        return "unavailable", None, {"source": "unavailable"}

    forge_dir = resolve_yaraforge_dir()
    if forge_dir is not None:
        try:
            rules, meta = yr_cache.get_or_compile_dir(forge_dir, state_dir=state_dir)
            result = ("yara-forge", rules, meta)
            if state_dir is None:
                with _FORGE_LOCK:
                    _CACHED_STATE = result
            return result
        except Exception as exc:  # noqa: BLE001
            logging.getLogger(__name__).debug("yara-forge compile failed, falling back to builtin: %s", exc)

    try:
        rules, meta = yr_cache.get_or_compile_source(
            yara_builtin_rules.BUILTIN_YARA_SOURCE,
            namespace="builtin_fallback",
            state_dir=state_dir,
        )
        result = ("builtin_fallback", rules, meta)
        if state_dir is None:
            with _FORGE_LOCK:
                _CACHED_STATE = result
        return result
    except Exception:
        return "unavailable", None, {"source": "unavailable"}


def prewarm(*, state_dir: str | Path | None = None) -> dict[str, Any]:
    """Pre-load or compile YARA-Forge (or built-in fallback) into memory & .yrx cache."""
    kind, rules, meta = get_yaraforge_rules(state_dir=state_dir)
    return {
        "ok": rules is not None,
        "ruleset": kind,
        "cache_source": meta.get("source"),
        "elapsed_ms": meta.get("elapsed_ms"),
    }


def _read_bounded_mmap(path: Path, max_scan_bytes: int) -> tuple[bytes, bool]:
    file_size = path.stat().st_size
    if file_size <= 0:
        return b"", False
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        if file_size <= max_scan_bytes:
            mm = mmap.mmap(fd, file_size, access=mmap.ACCESS_READ)
            try:
                return bytes(mm[:file_size]), False
            finally:
                mm.close()
        half = max(1, max_scan_bytes // 2)
        mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
        try:
            head = bytes(mm[:half])
            tail = bytes(mm[file_size - half : file_size])
            return head + tail, True
        finally:
            mm.close()
    finally:
        os.close(fd)


def _extract_meta(matching_rule: Any) -> dict[str, Any]:
    raw_meta = getattr(matching_rule, "metadata", None)
    if not raw_meta:
        return {}
    if isinstance(raw_meta, dict):
        return raw_meta
    out: dict[str, Any] = {}
    for item in raw_meta:
        if isinstance(item, tuple) and len(item) == 2:
            out[str(item[0])] = item[1]
    return out


def _normalize_severity(meta: dict[str, Any]) -> str:
    raw_sev = str(meta.get("severity") or "").strip().lower()
    if raw_sev == "critical":
        return "high"
    if raw_sev in _VALID_SEVERITIES:
        return raw_sev
    score = meta.get("score")
    if isinstance(score, int) and not isinstance(score, bool):
        if score >= 80:
            return "high"
        if score >= 60:
            return "medium"
        if score >= 40:
            return "low"
        return "info"
    return "medium"


def scan_file_yaraforge(
    path: str | Path,
    *,
    state_dir: str | Path | None = None,
    max_scan_bytes: int = MAX_SCAN_BYTES,
    timeout_s: int = DEFAULT_TIMEOUT_S,
) -> FindingsDoc:
    """Scan a file against cached YARA-Forge rules (or built-in fallback), returning FindingsDoc."""
    target = Path(str(path))
    if not target.is_file():
        raise RuntimeError(f"scan_yaraforge_rules: expected regular file, got {target}")

    kind, rules, _meta = get_yaraforge_rules(state_dir=state_dir)
    yarax = _ensure_yarax()
    if rules is None or yarax is None:
        return FindingsDoc(findings=[], authority="signature")

    data, partial = _read_bounded_mmap(target, max_scan_bytes)
    if not data:
        return FindingsDoc(findings=[], authority="signature")

    scanner = yarax.Scanner(rules)
    scanner.set_timeout(int(timeout_s))
    result = scanner.scan(data)

    findings: list[Finding] = []
    for match in result.matching_rules:
        if len(findings) >= MAX_FINDINGS:
            break
        ident = str(match.identifier)
        meta = _extract_meta(match)
        sev = _normalize_severity(meta)
        desc = str(meta.get("description") or f"YARA-Forge rule {ident} matched")
        offsets: list[int] = []
        for pat in getattr(match, "patterns", ()):
            for inst in getattr(pat, "matches", ()):
                offsets.append(int(inst.offset))
                if len(offsets) >= 8:
                    break
            if len(offsets) >= 8:
                break
        findings.append(
            Finding(
                rule=f"yaraforge.{ident}",
                severity=sev,
                message=desc,
                evidence={
                    "ruleset": kind,
                    "author": str(meta.get("author") or ""),
                    "category": str(meta.get("category") or "signature"),
                    "offsets": sorted(offsets),
                    "bytes_scanned": len(data),
                    "partial": partial,
                },
            )
        )

    findings.sort(key=lambda f: (f.rule, f.severity))
    return FindingsDoc(findings=findings, authority="signature")


@REG.tool
def scan_yaraforge_rules(
    f: Annotated[tools_re.ArtifactPath, Domain("artifact")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:yaraforge")]:
    """Scan a file with persistent .yrx-cached YARA-Forge Core rules (built-in fallback)."""
    return scan_file_yaraforge(str(f))


tools_re.TOOL_P90["scan_yaraforge_rules"] = None
