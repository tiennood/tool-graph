"""cold_probe.py -- isolated cold-start auto-probe for unmeasured tools.

Pure Python standard library + repo modules only. Zero magic weights, zero
guessed p90 fallbacks:
  * Locates the smallest real local fixture matching the tool's declared
    input domain by header magic (never fabricates fake PE/ELF/APK files).
  * Executes 1 isolated cold invocation (fresh tempfile.tempdir so disk caches
    in %TEMP%\\rg_cache are neither hit nor wiped), bounded by timeout_s.
  * Validates output via typed_graph.post_assert() + NonEmpty check.
  * On PASS: records real cold sample #1 via cost_model.record_measurement(...,
    source="cold_probe") so TOOL_P90 and derived TOOL_COST become live.
  * On FAIL or missing fixture: keeps TOOL_P90[name] = None, pops TOOL_COST,
    writes nothing to latency_ledger.jsonl, and logs to reflexion_lessons.jsonl.
"""
from __future__ import annotations

import logging
import math
import os
import struct
import tempfile
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from contextlib import contextmanager
from pathlib import Path

import cost_model
import tools_re
from typed_graph import REG, ContractViolation, parse_port, post_assert

HERE = Path(__file__).resolve().parent


def _is_valid_pe(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            head = handle.read(64)
            if len(head) < 64 or head[:2] != b"MZ":
                return False
            e_lfanew = struct.unpack("<I", head[60:64])[0]
            handle.seek(e_lfanew)
            return handle.read(4) == b"PE\x00\x00"
    except (OSError, struct.error):
        return False


def _is_valid_elf(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(4) == b"\x7fELF"
    except OSError:
        return False


def _is_valid_zip(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(4) == b"PK\x03\x04"
    except OSError:
        return False


def _is_valid_apk(path: Path) -> bool:
    if not _is_valid_zip(path):
        return False
    if path.suffix.lower() == ".apk":
        return True
    try:
        with zipfile.ZipFile(path, "r") as zf:
            return "AndroidManifest.xml" in zf.namelist()
    except (OSError, zipfile.BadZipFile):
        return False


def _is_valid_pdf(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(5) == b"%PDF-"
    except OSError:
        return False


def _is_valid_ole2(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(8) == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    except OSError:
        return False


def _is_valid_xapk(path: Path) -> bool:
    if not _is_valid_zip(path):
        return False
    if path.suffix.lower() == ".xapk":
        return True
    try:
        with zipfile.ZipFile(path, "r") as zf:
            names = zf.namelist()
            return "manifest.json" in names and any(n.lower().endswith(".apk") for n in names)
    except (OSError, zipfile.BadZipFile):
        return False


def _is_valid_targz(path: Path) -> bool:
    name = path.name.lower()
    if not (name.endswith(".tar.gz") or name.endswith(".tgz")):
        return False
    try:
        with path.open("rb") as handle:
            return handle.read(2) == b"\x1f\x8b"
    except OSError:
        return False


def _is_valid_macho(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(4) in (
                b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
                b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
                b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
            )
    except OSError:
        return False


def _matches_domain(path: Path, in_domain: str) -> bool:
    dom = (in_domain or "artifact").strip().lower()
    if dom == "pe":
        return _is_valid_pe(path)
    if dom == "elf":
        return _is_valid_elf(path)
    if dom == "apk":
        return _is_valid_apk(path)
    if dom == "xapk":
        return _is_valid_xapk(path)
    if dom == "msi":
        return _is_valid_ole2(path) and path.suffix.lower() in (".msi", ".msp")
    if dom == "oledoc":
        return _is_valid_ole2(path) and path.suffix.lower() not in (".msi", ".msp")
    if dom == "targz":
        return _is_valid_targz(path)
    if dom == "macho":
        return _is_valid_macho(path)
    if dom == "zip":
        return _is_valid_zip(path) and path.suffix.lower() not in (".apk", ".xapk")
    if dom == "pdf":
        return _is_valid_pdf(path)
    if dom == "family:executable":
        return _is_valid_pe(path) or _is_valid_elf(path)
    if dom == "family:document":
        return _is_valid_pdf(path)
    if dom == "family:archive":
        return _is_valid_zip(path)
    if dom in ("artifact", "any"):
        return (
            _is_valid_pe(path)
            or _is_valid_elf(path)
            or _is_valid_pdf(path)
            or _is_valid_zip(path)
        )
    return False


def _candidate_roots(extra_roots: tuple[str | os.PathLike[str], ...] = ()) -> list[Path]:
    roots: list[Path] = []
    for raw in extra_roots:
        roots.append(Path(raw))
    env_roots = os.environ.get("REWB_PROBE_FIXTURES", "")
    if env_roots:
        for chunk in env_roots.split(os.pathsep):
            if chunk.strip():
                roots.append(Path(chunk.strip()))
    tmp = Path(tempfile.gettempdir())
    # Real samples on disk (repo, Downloads parent, staged real corpus).
    roots.extend([
        HERE / "_twins",
        HERE / "data",
        HERE.parent,
        tmp / "rg_samples",
        tmp / "rg_apk",
    ])
    return roots


def find_fixture(
    in_domain: str,
    *,
    extra_roots: tuple[str | os.PathLike[str], ...] = (),
) -> Path | None:
    """Return the smallest real local fixture matching `in_domain`, or None."""
    seen: set[Path] = set()
    matches: list[tuple[int, str, Path]] = []
    for root in _candidate_roots(extra_roots):
        if root.is_file():
            files = [root]
        elif root.is_dir():
            try:
                files = [p for p in root.iterdir() if p.is_file()]
            except OSError:
                continue
        else:
            continue
        for candidate in files:
            try:
                resolved = candidate.resolve()
            except OSError:
                continue
            if resolved in seen:
                continue
            seen.add(resolved)
            try:
                size = resolved.stat().st_size
            except OSError:
                continue
            if size <= 0:
                continue
            if _matches_domain(resolved, in_domain):
                matches.append((size, str(resolved), resolved))
    if not matches:
        return None
    matches.sort()
    return matches[0][2]


@contextmanager
def _isolated_tempdir():
    """Redirect tempfile.gettempdir() so disk-cached tools run strictly cold."""
    prev = tempfile.tempdir
    with tempfile.TemporaryDirectory(prefix="rg_cold_probe_") as tmp:
        tempfile.tempdir = tmp
        try:
            yield Path(tmp)
        finally:
            tempfile.tempdir = prev


def _is_empty_value(value: object) -> bool:
    if value is None:
        return True
    if isinstance(value, str):
        return not value.strip()
    if isinstance(value, (bytes, bytearray, list, tuple, dict, set, frozenset)):
        return len(value) == 0
    if hasattr(value, "model_dump"):
        dumped = value.model_dump()
        return not bool(dumped)
    return False


def _log_lesson(kind: str, detail: str) -> None:
    try:
        import plugin_loader  # noqa: PLC0415

        plugin_loader.lesson(kind, detail)
    except (ImportError, OSError, RuntimeError, ValueError, TypeError, AttributeError) as exc:
        logging.getLogger(__name__).debug("plugin_loader.lesson skipped: %s", exc)


def probe_tool(
    name: str,
    *,
    fixture: str | os.PathLike[str] | None = None,
    timeout_s: float = 30.0,
    ledger_path: str | os.PathLike[str] | None = None,
    extra_roots: tuple[str | os.PathLike[str], ...] = (),
) -> dict:
    """Run 1 isolated cold probe for `name`, record on pass, refuse on fail."""
    if (
        isinstance(timeout_s, bool)
        or not isinstance(timeout_s, (int, float))
        or not math.isfinite(float(timeout_s))
        or float(timeout_s) <= 0.0
    ):
        raise ValueError(f"timeout_s must be positive finite, got {timeout_s!r}")

    node = REG.nodes.get(name)
    if node is None:
        return {"tool": name, "status": "missing", "p90_s": None}
    if node.kind != "tool" or node.fn is None:
        return {"tool": name, "status": "not_callable", "p90_s": None}
    if len(node.ins) != 1:
        tools_re.TOOL_P90[name] = None
        tools_re.TOOL_COST.pop(name, None)
        return {"tool": name, "status": "unsupported_arity", "p90_s": None}

    in_domain = parse_port(node.ins[0]).dom
    if fixture is not None:
        fixture_path = Path(fixture)
        if not fixture_path.exists():
            fixture_path = None
    else:
        fixture_path = find_fixture(in_domain, extra_roots=extra_roots)

    if fixture_path is None:
        tools_re.TOOL_P90[name] = None
        tools_re.TOOL_COST.pop(name, None)
        _log_lesson("cold_probe_no_fixture", f"{name}: no local fixture for domain {in_domain}")
        return {
            "tool": name,
            "status": "no_fixture",
            "in_domain": in_domain,
            "p90_s": None,
        }

    def _invoke() -> tuple[object, float]:
        with _isolated_tempdir():
            started = time.perf_counter()
            out = node.fn(str(fixture_path))
            elapsed = time.perf_counter() - started
            return out, elapsed

    pool = ThreadPoolExecutor(max_workers=1)
    future = pool.submit(_invoke)
    try:
        raw_out, elapsed = future.result(timeout=float(timeout_s))
    except FutureTimeout:
        future.cancel()
        pool.shutdown(wait=False, cancel_futures=True)
        tools_re.TOOL_P90[name] = None
        tools_re.TOOL_COST.pop(name, None)
        reason = f"timeout after {timeout_s}s"
        _log_lesson("cold_probe_failed", f"{name} ({fixture_path.name}): {reason}")
        return {
            "tool": name,
            "status": "failed",
            "fixture": str(fixture_path),
            "error": reason,
            "p90_s": None,
        }
    except Exception as exc:  # noqa: BLE001
        pool.shutdown(wait=False, cancel_futures=True)
        tools_re.TOOL_P90[name] = None
        tools_re.TOOL_COST.pop(name, None)
        reason = f"{type(exc).__name__}: {str(exc)[:160]}"
        _log_lesson("cold_probe_failed", f"{name} ({fixture_path.name}): {reason}")
        return {
            "tool": name,
            "status": "failed",
            "fixture": str(fixture_path),
            "error": reason,
            "p90_s": None,
        }
    else:
        pool.shutdown(wait=False, cancel_futures=True)

    try:
        validated = post_assert(node, raw_out)
        if node.cardinality_min >= 1 and _is_empty_value(validated):
            raise ContractViolation(f"{name}: NonEmpty output was empty")
        if not math.isfinite(elapsed) or elapsed <= 0.0:
            raise ValueError(f"non-positive elapsed duration {elapsed!r}")
    except Exception as exc:  # noqa: BLE001
        tools_re.TOOL_P90[name] = None
        tools_re.TOOL_COST.pop(name, None)
        reason = f"{type(exc).__name__}: {str(exc)[:160]}"
        _log_lesson("cold_probe_failed", f"{name} ({fixture_path.name}): {reason}")
        return {
            "tool": name,
            "status": "failed",
            "fixture": str(fixture_path),
            "error": reason,
            "p90_s": None,
        }

    try:
        input_bytes = fixture_path.stat().st_size if fixture_path.is_file() else None
    except OSError:
        input_bytes = None

    p90 = cost_model.record_measurement(
        name,
        elapsed,
        cached=False,
        ok=True,
        input_bytes=input_bytes,
        source="cold_probe",
        path=ledger_path,
    )
    if p90 is None:
        tools_re.TOOL_P90[name] = None
        tools_re.TOOL_COST.pop(name, None)
        return {
            "tool": name,
            "status": "failed",
            "fixture": str(fixture_path),
            "error": "ledger did not produce a valid p90",
            "p90_s": None,
        }

    if name not in tools_re.TOOL_COST:
        tools_re.TOOL_COST[name] = cost_model.derive_cost(p90)

    return {
        "tool": name,
        "status": "ok",
        "fixture": str(fixture_path),
        "duration_s": elapsed,
        "p90_s": p90,
        "cost": tools_re.TOOL_COST.get(name),
    }


def probe_unmeasured(
    *,
    names: list[str] | tuple[str, ...] | set[str] | None = None,
    timeout_s: float = 30.0,
    ledger_path: str | os.PathLike[str] | None = None,
    extra_roots: tuple[str | os.PathLike[str], ...] = (),
) -> list[dict]:
    """Cold-probe all registered tools that currently have measured_p90 == None."""
    targets = (
        sorted(names)
        if names is not None
        else sorted(n for n, node in REG.nodes.items() if node.kind == "tool")
    )
    results: list[dict] = []
    for name in targets:
        if cost_model.measured_p90(name) is not None:
            continue
        results.append(
            probe_tool(
                name,
                timeout_s=timeout_s,
                ledger_path=ledger_path,
                extra_roots=extra_roots,
            )
        )
    return results
