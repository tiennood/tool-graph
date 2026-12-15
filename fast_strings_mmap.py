"""fast_strings_mmap.py -- zero-copy mmap + SIMD/C-regex ASCII & UTF-16LE string extractor.

Bounds scan window to mapped COFF sections (floor 8 MiB) on PEs with huge
compressed installer overlays and 16 MiB on non-PE binaries so 460+ MiB SFX
installers scan in milliseconds without slurping compressed overlay payloads.
"""
import mmap
import os
import re
import threading
from pathlib import Path
from typing import Annotated

import tools_re
from hashing import pe_mapped_end
from models import StringEntry, StringsDoc
from typed_graph import REG, Domain, NonEmpty

try:
    import numpy as _np
except ImportError:  # pragma: no cover -- clean stdlib C-regex fallback
    _np = None

_MIN_CHARS = 8
_MIN_UTF16_BYTES = _MIN_CHARS * 2
_STRINGS_CAP = 50_000
_PE_OVERLAY_FLOOR_BYTES = 8 * 1024 * 1024
_MAX_NON_PE_SCAN_BYTES = 16 * 1024 * 1024
_SIMD_CHUNK_BYTES = 1024 * 1024

# Pre-compiled C-engine regex patterns over zero-copy mmap buffers.
# _UTF16LE_FAST_RE anchors on literal \x00 so CPython SRE dispatches UCRT SIMD memchr.
_ASCII_RE = re.compile(rb"[\x20-\x7e]{8,}")
_UTF16LE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){8,}")
_UTF16LE_FAST_RE = re.compile(
    rb"\x00" + (rb"[\x20-\x7e]\x00" * (_MIN_CHARS - 1)) + rb"(?:[\x20-\x7e]\x00)*"
)

_TLS = threading.local()


def _compute_scan_len(path: Path, file_size: int) -> int:
    mapped_end = pe_mapped_end(path)
    if mapped_end is not None and mapped_end < file_size:
        return min(file_size, max(mapped_end, _PE_OVERLAY_FLOOR_BYTES))
    return min(file_size, _MAX_NON_PE_SCAN_BYTES)


def _tls_buffers(needed: int):
    bufs = getattr(_TLS, "bufs", None)
    if bufs is None or len(bufs[0]) < needed:
        alloc = max(needed, _SIMD_CHUNK_BYTES + 128)
        bufs = (
            _np.empty(alloc, dtype=_np.uint8),
            _np.empty(alloc, dtype=_np.bool_),
            _np.empty(alloc, dtype=_np.bool_),
        )
        _TLS.bufs = bufs
    return bufs


def _scan_chunk_simd(mm: mmap.mmap, pos: int, n: int) -> list[tuple[int, int, int]]:
    u8_buf, diff_buf, zero_buf = _tls_buffers(n + 4)
    arr = _np.frombuffer(mm, dtype=_np.uint8, count=n, offset=pos)
    try:
        u = u8_buf[1 : n + 1]
        _np.subtract(arr, _np.uint8(0x20), out=u)
        if n >= _MIN_UTF16_BYTES:
            z = zero_buf[:n]
            _np.equal(arr, _np.uint8(0), out=z)
    finally:
        del arr  # release exported buffer pointer before mm.close()

    ok = u.view(_np.bool_)
    _np.less(u, _np.uint8(0x5F), out=ok)

    spans: list[tuple[int, int, int]] = []

    # 1. Contiguous stride-(2,4,8) SIMD erosion for even & odd UTF-16LE simultaneously.
    if n >= _MIN_UTF16_BYTES:
        p = zero_buf[: n - 1]
        _np.bitwise_and(ok[:-1], z[1:], out=p)
        _np.bitwise_and(p[:-2], p[2:], out=p[:-2])
        _np.bitwise_and(p[:-6], p[4 : n - 3], out=p[:-6])
        p8_len = n - 15
        p8 = p[:p8_len]
        _np.bitwise_and(p8, p[8 : n - 7], out=p8)
        hits = _np.flatnonzero(p8)
        if len(hits):
            hlist = hits.tolist()
            cur_s = cur_last = hlist[0]
            for h in hlist[1:]:
                if h == cur_last + 2:
                    cur_last = h
                else:
                    spans.append((pos + cur_s, 1, pos + cur_last + _MIN_UTF16_BYTES))
                    cur_s = cur_last = h
            spans.append((pos + cur_s, 1, pos + cur_last + _MIN_UTF16_BYTES))

    # 2. Zero-copy in-place doubling erosion for printable ASCII >= 8.
    _np.bitwise_and(ok[:-1], ok[1:], out=ok[:-1])
    _np.bitwise_and(ok[:-3], ok[2 : n - 1], out=ok[:-3])
    r8_len = n - 7
    _np.bitwise_and(ok[:r8_len], ok[4 : n - 3], out=ok[:r8_len])
    bpad = u8_buf[: r8_len + 2].view(_np.bool_)
    bpad[0] = False
    bpad[r8_len + 1] = False
    diff = diff_buf[: r8_len + 1]
    _np.not_equal(bpad[1:], bpad[:-1], out=diff)
    edges = _np.flatnonzero(diff)
    if len(edges):
        starts = (edges[0::2] + pos).tolist()
        ends = (edges[1::2] + (pos + 7)).tolist()
        spans.extend(zip(starts, [0] * len(starts), ends, strict=False))

    if len(spans) > 1:
        spans.sort()
    return spans


def _extract_simd(mm: mmap.mmap, scan_len: int) -> tuple[list[StringEntry], bool]:
    entries: list[StringEntry] = []
    truncated = False
    pos = 0
    while pos < scan_len:
        end = min(scan_len, pos + _SIMD_CHUNK_BYTES)
        if end < scan_len:
            while end < scan_len and (
                (0x20 <= mm[end] <= 0x7E)
                or (mm[end] == 0 and end > pos and 0x20 <= mm[end - 1] <= 0x7E)
            ):
                end += 1
        n = end - pos
        if n >= _MIN_CHARS:
            spans = _scan_chunk_simd(mm, pos, n)
            for start, is_utf16, stop in spans:
                if len(entries) >= _STRINGS_CAP:
                    truncated = True
                    return entries, truncated
                raw_size = stop - start
                if is_utf16:
                    text = mm[start:stop:2].decode("ascii")
                    entries.append(
                        StringEntry(
                            string=text,
                            paddr=start,
                            size=raw_size,
                            length=len(text),
                            type="utf16le",
                        )
                    )
                else:
                    text = mm[start:stop].decode("ascii")
                    entries.append(
                        StringEntry(
                            string=text,
                            paddr=start,
                            size=raw_size,
                            length=raw_size,
                            type="ascii",
                        )
                    )
        pos = end + 1
    return entries, truncated


def _extract_regex(mm: mmap.mmap, scan_len: int) -> tuple[list[StringEntry], bool]:
    spans: list[tuple[int, int, int]] = [
        (m.start(), 0, m.end()) for m in _ASCII_RE.finditer(mm, 0, scan_len)
    ]
    prev_end = 0
    for m in _UTF16LE_FAST_RE.finditer(mm, 0, scan_len):
        s = m.start()
        e = m.end()
        cand = s - 1
        real_s = cand if (cand >= prev_end and 0x20 <= mm[cand] <= 0x7E) else (s + 1)
        if e - real_s >= _MIN_UTF16_BYTES:
            spans.append((real_s, 1, e))
            prev_end = e
    spans.sort()

    truncated = len(spans) > _STRINGS_CAP
    if truncated:
        spans = spans[:_STRINGS_CAP]

    entries: list[StringEntry] = []
    for start, is_utf16, stop in spans:
        raw_size = stop - start
        if is_utf16:
            text = mm[start:stop:2].decode("ascii")
            entries.append(
                StringEntry(
                    string=text,
                    paddr=start,
                    size=raw_size,
                    length=len(text),
                    type="utf16le",
                )
            )
        else:
            text = mm[start:stop].decode("ascii")
            entries.append(
                StringEntry(
                    string=text,
                    paddr=start,
                    size=raw_size,
                    length=raw_size,
                    type="ascii",
                )
            )
    return entries, truncated


@REG.tool
def mmap_fast_strings(
    f: Annotated[tools_re.ArtifactPath, Domain("family:executable")],
) -> Annotated[StringsDoc, NonEmpty(), Domain("family:executable")]:
    """Zero-copy mmap + SIMD / C-regex ASCII & UTF-16LE (>= 8 chars) string extractor."""
    path = Path(str(f))
    if not path.is_file():
        raise RuntimeError(f"mmap_fast_strings: expected regular file, got {path}")
    file_size = path.stat().st_size
    if file_size < _MIN_CHARS:
        return StringsDoc(strings=[], truncated=False)

    scan_len = _compute_scan_len(path, file_size)
    if scan_len < _MIN_CHARS:
        return StringsDoc(strings=[], truncated=False)

    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        mm = mmap.mmap(fd, scan_len, access=mmap.ACCESS_READ)
        try:
            if _np is not None:
                entries, truncated = _extract_simd(mm, scan_len)
            else:
                entries, truncated = _extract_regex(mm, scan_len)
        finally:
            mm.close()
    finally:
        os.close(fd)

    return StringsDoc(strings=entries, truncated=truncated)


tools_re.TOOL_P90["mmap_fast_strings"] = None
