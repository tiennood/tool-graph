"""hashing.py -- file identity, entropy and packing ratio, shared by planner and tools.

Kept in one module because two consumers drifted apart once already: the planner
needed a cheap state fingerprint and the tool cache needed the SAME identity. A
second copy of the head/tail rule would silently disagree one day.
"""
import collections
import hashlib
import math
import os
import struct
import threading
import zlib
from pathlib import Path
from typing import Any

_CHUNK = 32 * 1024
_BLOCK = 32 * 1024  # 8 disjoint blocks == the default 256KB measurement budget
_CACHE_MAX = 4096
_CACHE_LOCK = threading.Lock()
_STAT_CACHE: collections.OrderedDict[tuple[Any, ...], Any] = collections.OrderedDict()
_NP_SENTINEL = object()
_NP_MOD: Any = _NP_SENTINEL


def clear_cache() -> None:
    """Clear the bounded stat-keyed LRU cache (for tests and isolation)."""
    with _CACHE_LOCK:
        _STAT_CACHE.clear()


def _stat_key(path: str | Path) -> tuple[str, int, int]:
    norm = os.path.normcase(os.path.abspath(os.fspath(path)))
    st = os.stat(norm)
    return norm, st.st_size, st.st_mtime_ns


def _cache_get(key: tuple[Any, ...]) -> tuple[bool, Any]:
    with _CACHE_LOCK:
        val = _STAT_CACHE.get(key)
        if val is not None or key in _STAT_CACHE:
            _STAT_CACHE.move_to_end(key)
            return True, val
    return False, None


def _cache_put(key: tuple[Any, ...], value: Any) -> Any:
    with _CACHE_LOCK:
        _STAT_CACHE[key] = value
        _STAT_CACHE.move_to_end(key)
        while len(_STAT_CACHE) > _CACHE_MAX:
            _STAT_CACHE.popitem(last=False)
    return value


def _get_numpy() -> Any:
    global _NP_MOD
    if _NP_MOD is _NP_SENTINEL:
        try:
            import numpy as _np  # noqa: PLC0415
            _NP_MOD = _np
        except ImportError:
            _NP_MOD = None
    return _NP_MOD


def fingerprint(path: str | Path) -> str:
    """Content identity in O(64KB) -- head and tail, never the whole file.

    The tail matters: APK signing blocks, overlays and appended payloads live at
    the end, so head-only hashing would call a re-signed APK identical.
    """
    norm, size, mtime_ns = _stat_key(path)
    key = ("fp", norm, size, mtime_ns)
    hit, cached = _cache_get(key)
    if hit:
        return cached
    digest = hashlib.sha256()
    digest.update(str(size).encode())
    with open(norm, "rb") as handle:
        if size <= 2 * _CHUNK:
            digest.update(handle.read())
        else:
            digest.update(handle.read(_CHUNK))
            handle.seek(-_CHUNK, 2)
            digest.update(handle.read(_CHUNK))
    return _cache_put(key, f"file:{size}:{digest.hexdigest()[:16]}")


def _sample(file: Path, max_bytes: int = 8 * _BLOCK, limit_bytes: int | None = None) -> bytes:
    """Disjoint, evenly spaced blocks within [0 .. effective_size].

    Overlapping reads hand zlib the same bytes twice and fake redundancy: a
    298KB UPX PE measured a deflate ratio of 0.25 (i.e. "4x compressible") purely
    because the old sampler re-read the same 64KB four times.
    """
    size = file.stat().st_size
    effective = min(size, limit_bytes) if limit_bytes is not None else size
    if effective <= 0:
        return b""
    with file.open("rb") as handle:
        if effective <= max_bytes:
            return handle.read(effective)
        blocks = max(1, max_bytes // _BLOCK)
        step = (effective - _BLOCK) // (blocks - 1) if blocks > 1 else 0
        parts = []
        for index in range(blocks):
            handle.seek(index * step)
            parts.append(handle.read(_BLOCK))
        return b"".join(parts)


def _pe_section_spans(path: Path) -> list[tuple[str, int, int]] | None:
    """Return [(name, raw_ptr, raw_size), ...] for valid COFF sections, or None."""
    try:
        size = path.stat().st_size
        if size < 64:
            return None
        with path.open("rb") as handle:
            dos = handle.read(64)
            if len(dos) < 64 or dos[:2] != b"MZ":
                return None
            e_lfanew = struct.unpack("<I", dos[60:64])[0]
            if e_lfanew + 24 > size:
                return None
            handle.seek(e_lfanew)
            pe_hdr = handle.read(24)
            if len(pe_hdr) < 24 or pe_hdr[:4] != b"PE\x00\x00":
                return None
            num_sections = struct.unpack("<H", pe_hdr[6:8])[0]
            opt_size = struct.unpack("<H", pe_hdr[20:22])[0]
            if num_sections == 0 or num_sections > 256:
                return None
            sec_table = e_lfanew + 24 + opt_size
            table_bytes = num_sections * 40
            if sec_table + table_bytes > size:
                return None
            handle.seek(sec_table)
            raw_table = handle.read(table_bytes)
            if len(raw_table) < table_bytes:
                return None
    except (OSError, struct.error):
        return None

    spans: list[tuple[str, int, int]] = []
    for idx in range(num_sections):
        entry = raw_table[idx * 40:(idx + 1) * 40]
        name = entry[:8].split(b"\x00", 1)[0].decode("latin-1", "replace")
        raw_size = struct.unpack("<I", entry[16:20])[0]
        raw_ptr = struct.unpack("<I", entry[20:24])[0]
        if raw_size > 0 and raw_ptr < size:
            clamped = min(raw_size, size - raw_ptr)
            spans.append((name, raw_ptr, clamped))
    return spans if spans else None


def pe_mapped_end(path: str | Path) -> int | None:
    """Return max(PointerToRawData + SizeOfRawData) over COFF sections for a PE, or None."""
    try:
        norm, size, mtime_ns = _stat_key(path)
    except OSError:
        return None
    key = ("pe_end", norm, size, mtime_ns)
    hit, cached = _cache_get(key)
    if hit:
        return cached
    spans = _pe_section_spans(Path(norm))
    result = max(ptr + sz for _name, ptr, sz in spans) if spans else None
    return _cache_put(key, result)


def shannon(path: str | Path, max_bytes: int = 8 * _BLOCK) -> float:
    """Entropy over an evenly spaced SAMPLE, not the whole file.

    Iterating 143M bytes in Python costs ~10s per call and the router calls this
    more than once per scan, so 256KB sampled across the file answers the same
    question. Reported, no longer thresholded: `packing_ratio` decides packing.
    """
    norm, size, mtime_ns = _stat_key(path)
    key = ("shannon", norm, size, mtime_ns, max_bytes)
    hit, cached = _cache_get(key)
    if hit:
        return cached
    data = _sample(Path(norm), max_bytes)
    if not data:
        return _cache_put(key, 0.0)
    total = len(data)
    np = _get_numpy()
    if np is not None:
        counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
        nz = counts[counts > 0]
        probs = nz / total
        result = float(-np.sum(probs * np.log2(probs)))
    else:
        counts_map = collections.Counter(data)
        result = -sum((c / total) * math.log2(c / total) for c in counts_map.values())
    return _cache_put(key, result)


def packing_ratio(path: str | Path, max_bytes: int = 8 * _BLOCK) -> float:
    """deflate(sample) / len(sample): how much redundancy is left in the bytes.

    A MEASUREMENT with no threshold in it. Measured on this box: ordinary code
    0.04-0.52 (fake.exe 0.04, orig.exe 0.46, notepad 0.51, ntdll 0.52), an
    already-compressed payload 0.80-0.98 (UPX PE 0.98, 15MB APK 0.80). The
    decision boundary lives in [packing] as two measured bands, so the cut is
    minimax over data, not a number somebody liked.
    """
    norm, size, mtime_ns = _stat_key(path)
    key = ("pack", norm, size, mtime_ns, max_bytes)
    hit, cached = _cache_get(key)
    if hit:
        return cached
    data = _sample(Path(norm), max_bytes)
    if not data:
        return _cache_put(key, 0.0)
    return _cache_put(key, len(zlib.compress(data, 9)) / len(data))


def pe_section_packing_ratio(path: str | Path, max_bytes: int = 8 * _BLOCK) -> float:
    """Packing ratio over non-resource mapped COFF sections for PEs, full file otherwise.

    Excludes `.rsrc` (which legitimately stores compressed PNG/ICO installer
    icons) and appended overlays (NSIS/Inno/Electron SFX payloads) so clean
    installer stubs are not misclassified as UPX-packed while genuinely packed
    code sections (e.g. UPX1) still trip the measured minimax threshold.
    """
    norm, size, mtime_ns = _stat_key(path)
    key = ("pe_pack", norm, size, mtime_ns, max_bytes)
    hit, cached = _cache_get(key)
    if hit:
        return cached
    file = Path(norm)
    spans = _pe_section_spans(file)
    if not spans:
        return _cache_put(key, packing_ratio(file, max_bytes=max_bytes))

    non_rsrc = [(ptr, sz) for name, ptr, sz in spans if name.lower() != ".rsrc"]
    chosen = non_rsrc or [(ptr, sz) for _name, ptr, sz in spans]
    buf = bytearray()
    with open(norm, "rb") as handle:
        for ptr, sz in chosen:
            remaining = max_bytes - len(buf)
            if remaining <= 0:
                break
            handle.seek(ptr)
            buf.extend(handle.read(min(sz, remaining)))
    if not buf:
        return _cache_put(key, 0.0)
    return _cache_put(key, len(zlib.compress(bytes(buf), 9)) / len(buf))
