"""image_polyglot.py -- zero-copy mmap image polyglot, metadata & LSB stego inspector.

Parses PNG (IEND), JPEG (EOI/COM/APP1), GIF (0x3B trailer/Comment Extension),
BMP (bfSize/header gap/raw pixels), and WebP (RIFF end/EXIF/XMP) in sub-ms
without decoding full multi-megapixel bitmaps. Flags appended PE/ELF/ZIP/PDF/script
polyglots after logical EOF, suspicious comment/EXIF payloads, and LSB plane
hidden payloads.
"""
import mmap
import os
import re
import struct
import zlib
from pathlib import Path
from typing import Annotated

import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

try:
    import numpy as _np
except ImportError:  # pragma: no cover -- stdlib fallback
    _np = None

_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_JPEG_MAGIC = b"\xff\xd8\xff"
_GIF_MAGICS = (b"GIF87a", b"GIF89a")
_BMP_MAGIC = b"BM"
_RIFF_MAGIC = b"RIFF"
_WEBP_MAGIC = b"WEBP"

_MAX_CHUNKS = 65536
_MAX_TRAILING_SCAN = 1024 * 1024
_MAX_META_SLICE = 65536
_MAX_ZTXT_INFLATE = 256 * 1024
_MAX_IDAT_SAMPLE = 65536
_MAX_LSB_PIXELS = 32768
_MIN_TRAILING_OVERLAY = 64
_MIN_LSB_ASCII_RUN = 48
_MIN_LSB_UNIQUE_CHARS = 8

_PNG_CHUNK_STRUCT = struct.Struct(">I4s")
_BMP_FILE_HDR = struct.Struct("<IHHI")
_BMP_INFO_HDR = struct.Struct("<iiHHIIiiII")
_RIFF_CHUNK_STRUCT = struct.Struct("<4sI")
_GIF_LSD_STRUCT = struct.Struct("<HHBBB")
_U16_BE = struct.Struct(">H")
_U32_LE = struct.Struct("<I")

_SCRIPT_PAYLOAD_RE = re.compile(
    rb"(<\?php|<script\b|#!/bin/(?:ba)?sh|powershell(?:\.exe)?|cmd\.exe|mshta(?:\.exe)?"
    rb"|WScript\.Shell|Invoke-Expression|\bIEX\s*\(|base64_decode\s*\(|\beval\s*\("
    rb"|\b(?:curl|wget)\s+https?://)",
    re.IGNORECASE,
)
_LSB_ASCII_RE = re.compile(rb"[\x20-\x7e]{48,}")

_ARCHIVE_MAGICS: tuple[tuple[bytes, str], ...] = (
    (b"PK\x03\x04", "zip"),
    (b"%PDF-", "pdf"),
    (b"Rar!\x1a\x07", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"\x1f\x8b\x08", "gzip"),
)
_MACHO_MAGICS: tuple[bytes, ...] = (
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
)

# Register image magic prefixes for fast guard_check when image domain is routed.
tools_re.MAGIC.setdefault(
    "image",
    (_PNG_MAGIC, _JPEG_MAGIC, b"GIF87a", b"GIF89a", _BMP_MAGIC, _RIFF_MAGIC),
)


def _has_valid_pe(buf: bytes) -> int | None:
    """Return offset of a valid MZ + PE\\0\\0 header inside `buf`, or None."""
    pos = 0
    end = len(buf)
    while pos < end:
        idx = buf.find(b"MZ", pos)
        if idx < 0 or idx + 64 > end:
            return None
        pe_off = _U32_LE.unpack_from(buf, idx + 60)[0]
        if 4 <= pe_off <= 4096 and idx + pe_off + 4 <= end and buf[idx + pe_off : idx + pe_off + 4] == b"PE\x00\x00":
            return idx
        pos = idx + 2
    return None


def _scan_payload_blob(
    blob: bytes,
    *,
    fmt: str,
    location: str,
    base_offset: int,
    findings: list[Finding],
) -> bool:
    """Scan a trailing or hidden-gap byte slice for executable/archive/script polyglots."""
    matched = False

    pe_idx = _has_valid_pe(blob)
    if pe_idx is not None:
        matched = True
        findings.append(
            Finding(
                rule="image.polyglot.executable",
                severity="high",
                message=f"{fmt.upper()} contains appended PE executable after {location}",
                evidence={
                    "format": fmt,
                    "embedded_type": "pe",
                    "offset": base_offset + pe_idx,
                    "trailing_bytes": len(blob),
                },
            )
        )

    elf_idx = blob.find(b"\x7fELF")
    if elf_idx >= 0 and elf_idx + 16 <= len(blob):
        matched = True
        findings.append(
            Finding(
                rule="image.polyglot.executable",
                severity="high",
                message=f"{fmt.upper()} contains appended ELF executable after {location}",
                evidence={
                    "format": fmt,
                    "embedded_type": "elf",
                    "offset": base_offset + elf_idx,
                    "trailing_bytes": len(blob),
                },
            )
        )

    for m_magic in _MACHO_MAGICS:
        m_idx = blob.find(m_magic)
        if m_idx >= 0 and m_idx + 28 <= len(blob):
            matched = True
            findings.append(
                Finding(
                    rule="image.polyglot.executable",
                    severity="high",
                    message=f"{fmt.upper()} contains appended Mach-O executable after {location}",
                    evidence={
                        "format": fmt,
                        "embedded_type": "macho",
                        "offset": base_offset + m_idx,
                        "trailing_bytes": len(blob),
                    },
                )
            )
            break

    for magic, kind in _ARCHIVE_MAGICS:
        a_idx = blob.find(magic)
        if a_idx >= 0:
            matched = True
            findings.append(
                Finding(
                    rule="image.polyglot.archive",
                    severity="high",
                    message=f"{fmt.upper()} contains appended {kind.upper()} polyglot after {location}",
                    evidence={
                        "format": fmt,
                        "embedded_type": kind,
                        "offset": base_offset + a_idx,
                        "trailing_bytes": len(blob),
                    },
                )
            )
            break

    script_hits = sorted({m.group(0).decode("ascii", "replace") for m in _SCRIPT_PAYLOAD_RE.finditer(blob)})
    if script_hits:
        matched = True
        findings.append(
            Finding(
                rule="image.polyglot.script",
                severity="high",
                message=f"{fmt.upper()} contains appended script/command payload after {location}",
                evidence={
                    "format": fmt,
                    "location": location,
                    "markers": script_hits[:8],
                    "offset": base_offset,
                    "trailing_bytes": len(blob),
                },
            )
        )

    return matched


def _pack_lsb_streams(pixel_bytes: bytes) -> tuple[bytes, bytes]:
    """Extract MSB-first and LSB-first packed least-significant-bit streams."""
    sample = pixel_bytes[:_MAX_LSB_PIXELS]
    n_bits = (len(sample) // 8) * 8
    if n_bits < 64:
        return b"", b""
    sample = sample[:n_bits]
    if _np is not None:
        bits = _np.frombuffer(sample, dtype=_np.uint8) & 1
        msb = _np.packbits(bits, bitorder="big").tobytes()
        lsb = _np.packbits(bits, bitorder="little").tobytes()
        return msb, lsb

    msb_out = bytearray(n_bits // 8)
    lsb_out = bytearray(n_bits // 8)
    for out_i in range(n_bits // 8):
        base = out_i * 8
        m_val = 0
        l_val = 0
        for bit_i in range(8):
            bit = sample[base + bit_i] & 1
            m_val = (m_val << 1) | bit
            l_val |= bit << bit_i
        msb_out[out_i] = m_val
        lsb_out[out_i] = l_val
    return bytes(msb_out), bytes(lsb_out)


def _scan_lsb_pixels(pixel_bytes: bytes, fmt: str, findings: list[Finding]) -> None:
    """Detect magic-header or long printable-ASCII payloads hidden in LSB plane."""
    msb, lsb = _pack_lsb_streams(pixel_bytes)
    for order_name, stream in (("msb", msb), ("lsb", lsb)):
        if not stream:
            continue
        if _has_valid_pe(stream) is not None or b"\x7fELF" in stream:
            findings.append(
                Finding(
                    rule="image.stego.lsb_payload",
                    severity="high",
                    message=f"{fmt.upper()} LSB plane ({order_name}) contains embedded executable header",
                    evidence={"format": fmt, "bit_order": order_name, "kind": "executable"},
                )
            )
            return
        for magic, kind in _ARCHIVE_MAGICS:
            if magic in stream:
                findings.append(
                    Finding(
                        rule="image.stego.lsb_payload",
                        severity="high",
                        message=f"{fmt.upper()} LSB plane ({order_name}) contains embedded {kind.upper()} header",
                        evidence={"format": fmt, "bit_order": order_name, "kind": kind},
                    )
                )
                return
        script_m = _SCRIPT_PAYLOAD_RE.search(stream)
        if script_m is not None:
            findings.append(
                Finding(
                    rule="image.stego.lsb_payload",
                    severity="high",
                    message=f"{fmt.upper()} LSB plane ({order_name}) contains hidden script/command payload",
                    evidence={
                        "format": fmt,
                        "bit_order": order_name,
                        "marker": script_m.group(0).decode("ascii", "replace"),
                    },
                )
            )
            return
        for match in _LSB_ASCII_RE.finditer(stream):
            run = match.group(0)
            if len(run) >= _MIN_LSB_ASCII_RUN and len(set(run)) >= _MIN_LSB_UNIQUE_CHARS:
                findings.append(
                    Finding(
                        rule="image.stego.lsb_payload",
                        severity="medium",
                        message=f"{fmt.upper()} LSB plane ({order_name}) contains contiguous ASCII payload ({len(run)}B)",
                        evidence={
                            "format": fmt,
                            "bit_order": order_name,
                            "length": len(run),
                            "sample": run[:80].decode("ascii", "replace"),
                        },
                    )
                )
                return


def _parse_png(mm: mmap.mmap, file_size: int) -> tuple[int, list[bytes], bytes]:
    pos = 8
    meta_blobs: list[bytes] = []
    idat_parts: list[bytes] = []
    idat_total = 0
    logical_end = file_size

    for _ in range(_MAX_CHUNKS):
        if pos + 12 > file_size:
            break
        length, ctype = _PNG_CHUNK_STRUCT.unpack_from(mm, pos)
        data_off = pos + 8
        data_end = data_off + length
        next_pos = data_end + 4
        if next_pos > file_size:
            break

        if ctype in (b"tEXt", b"iTXt"):
            stop = data_end if length <= _MAX_META_SLICE else data_off + _MAX_META_SLICE
            meta_blobs.append(mm[data_off:stop])
        elif ctype == b"zTXt":
            nul = mm.find(b"\x00", data_off, min(data_end, data_off + 128))
            if nul != -1 and nul + 2 < data_end:
                comp = mm[nul + 2 : min(data_end, nul + 2 + _MAX_META_SLICE)]
                try:
                    decomp = zlib.decompressobj().decompress(comp, _MAX_ZTXT_INFLATE)
                    if decomp:
                        meta_blobs.append(decomp)
                except zlib.error:
                    pass
        elif ctype == b"IDAT" and idat_total < _MAX_IDAT_SAMPLE:
            take = min(length, _MAX_IDAT_SAMPLE - idat_total)
            idat_parts.append(mm[data_off : data_off + take])
            idat_total += take
        elif ctype == b"IEND":
            logical_end = next_pos
            break

        pos = next_pos

    pixel_sample = b""
    if idat_parts:
        try:
            pixel_sample = zlib.decompressobj().decompress(b"".join(idat_parts), _MAX_LSB_PIXELS)
        except zlib.error:
            pixel_sample = b""
    return logical_end, meta_blobs, pixel_sample


def _parse_jpeg(mm: mmap.mmap, file_size: int) -> tuple[int, list[bytes]]:
    pos = 2
    meta_blobs: list[bytes] = []
    logical_end = file_size

    for _ in range(_MAX_CHUNKS):
        if pos + 2 > file_size:
            break
        while pos < file_size and mm[pos] != 0xFF:
            pos += 1
        while pos < file_size and mm[pos] == 0xFF:
            pos += 1
        if pos >= file_size:
            break
        marker = mm[pos]
        pos += 1

        if marker == 0xD9:  # EOI
            logical_end = pos
            break
        if marker == 0xD8 or marker == 0x01 or (0xD0 <= marker <= 0xD7):
            continue
        if pos + 2 > file_size:
            break

        seg_len = _U16_BE.unpack_from(mm, pos)[0]
        if seg_len < 2 or pos + seg_len > file_size:
            break

        if marker in (0xFE, 0xE1, 0xED):  # COM, APP1 (EXIF/XMP), APP13
            data_start = pos + 2
            data_end = pos + seg_len
            stop = data_end if (data_end - data_start) <= _MAX_META_SLICE else data_start + _MAX_META_SLICE
            meta_blobs.append(mm[data_start:stop])

        pos += seg_len

        if marker == 0xDA:  # SOS -> scan entropy-coded data via C mm.find(b"\xff")
            scan = pos
            found_eoi = False
            while scan < file_size:
                ff_idx = mm.find(b"\xff", scan)
                if ff_idx < 0 or ff_idx + 1 >= file_size:
                    scan = file_size
                    break
                nxt = mm[ff_idx + 1]
                if nxt == 0x00 or (0xD0 <= nxt <= 0xD7):
                    scan = ff_idx + 2
                    continue
                if nxt == 0xFF:
                    scan = ff_idx + 1
                    continue
                if nxt == 0xD9:
                    logical_end = ff_idx + 2
                    found_eoi = True
                    break
                # Another marker (e.g., DHT/SOS in progressive JPEG)
                pos = ff_idx
                break
            if found_eoi or scan >= file_size:
                break

    return logical_end, meta_blobs


def _skip_gif_subblocks(mm: mmap.mmap, file_size: int, pos: int, collect: list[bytes] | None = None) -> int:
    collected = 0
    for _ in range(_MAX_CHUNKS):
        if pos >= file_size:
            return file_size
        sub_len = mm[pos]
        pos += 1
        if sub_len == 0:
            return pos
        end = pos + sub_len
        if end > file_size:
            return file_size
        if collect is not None and collected < _MAX_META_SLICE:
            collect.append(mm[pos:end])
            collected += sub_len
        pos = end
    return pos


def _parse_gif(mm: mmap.mmap, file_size: int) -> tuple[int, list[bytes]]:
    if file_size < 14:
        return file_size, []
    _w, _h, packed, _bg, _aspect = _GIF_LSD_STRUCT.unpack_from(mm, 6)
    pos = 13
    if packed & 0x80:
        gct_size = 3 * (1 << ((packed & 0x07) + 1))
        pos += gct_size

    meta_blobs: list[bytes] = []
    logical_end = file_size
    for _ in range(_MAX_CHUNKS):
        if pos >= file_size:
            break
        intro = mm[pos]
        if intro == 0x3B:  # Trailer
            logical_end = pos + 1
            break
        if intro == 0x21:  # Extension
            if pos + 2 > file_size:
                break
            label = mm[pos + 1]
            pos += 2
            if label == 0xFE:  # Comment Extension
                parts: list[bytes] = []
                pos = _skip_gif_subblocks(mm, file_size, pos, parts)
                if parts:
                    meta_blobs.append(b"".join(parts))
            else:
                pos = _skip_gif_subblocks(mm, file_size, pos)
        elif intro == 0x2C:  # Image Descriptor
            if pos + 10 > file_size:
                break
            img_packed = mm[pos + 9]
            pos += 10
            if img_packed & 0x80:
                pos += 3 * (1 << ((img_packed & 0x07) + 1))
            if pos >= file_size:
                break
            pos += 1  # LZW minimum code size
            pos = _skip_gif_subblocks(mm, file_size, pos)
        else:
            break

    return logical_end, meta_blobs


def _parse_bmp(mm: mmap.mmap, file_size: int, findings: list[Finding]) -> tuple[int, bytes]:
    if file_size < 54:
        raise RuntimeError("truncated BMP header")
    bf_size, _res1, _res2, bf_off_bits = _BMP_FILE_HDR.unpack_from(mm, 2)
    dib_size = _U32_LE.unpack_from(mm, 14)[0]
    if dib_size < 12 or 14 + dib_size > file_size:
        raise RuntimeError(f"invalid BMP DIB header size ({dib_size})")

    logical_end = bf_size if (14 + dib_size <= bf_size <= file_size) else file_size
    pixel_sample = b""

    if dib_size >= 40 and file_size >= 14 + 40:
        _w, _h, _planes, bit_count, compression, _img_sz, _x, _y, clr_used, _imp = (
            _BMP_INFO_HDR.unpack_from(mm, 18)
        )
        palette_entries = clr_used if clr_used > 0 else ((1 << bit_count) if bit_count <= 8 else 0)
        expected_pix_off = 14 + dib_size + palette_entries * 4
        if expected_pix_off + 64 < bf_off_bits <= file_size:
            gap_len = bf_off_bits - expected_pix_off
            findings.append(
                Finding(
                    rule="image.bmp.hidden_gap",
                    severity="medium",
                    message=f"BMP header declares {gap_len}B unreferenced gap before pixel array",
                    evidence={
                        "expected_offset": expected_pix_off,
                        "actual_offset": bf_off_bits,
                        "gap_bytes": gap_len,
                    },
                )
            )
            gap_blob = mm[expected_pix_off : min(bf_off_bits, expected_pix_off + _MAX_META_SLICE)]
            _scan_payload_blob(
                gap_blob,
                fmt="bmp",
                location="BMP header gap",
                base_offset=expected_pix_off,
                findings=findings,
            )
        if compression == 0 and bit_count in (24, 32) and bf_off_bits < file_size:
            pixel_sample = mm[bf_off_bits : min(file_size, bf_off_bits + _MAX_LSB_PIXELS)]

    return logical_end, pixel_sample


def _parse_webp(mm: mmap.mmap, file_size: int) -> tuple[int, list[bytes]]:
    if file_size < 12 or mm[8:12] != _WEBP_MAGIC:
        raise RuntimeError("RIFF container is not a WebP image")
    riff_size = _U32_LE.unpack_from(mm, 4)[0]
    logical_end = 8 + riff_size
    if logical_end > file_size or logical_end < 12:
        logical_end = file_size

    meta_blobs: list[bytes] = []
    pos = 12
    for _ in range(_MAX_CHUNKS):
        if pos + 8 > logical_end:
            break
        fourcc, chunk_sz = _RIFF_CHUNK_STRUCT.unpack_from(mm, pos)
        data_off = pos + 8
        data_end = data_off + chunk_sz
        if data_end > logical_end:
            break
        if fourcc in (b"EXIF", b"XMP "):
            stop = data_end if chunk_sz <= _MAX_META_SLICE else data_off + _MAX_META_SLICE
            meta_blobs.append(mm[data_off:stop])
        pos = data_end + (chunk_sz & 1)

    return logical_end, meta_blobs


@REG.tool
def audit_image_polyglot(
    f: Annotated[tools_re.ArtifactPath, Domain("image")],
) -> Annotated[FindingsDoc, Domain("findings:image")]:
    """Format-authoritative zero-copy mmap image polyglot, EXIF/comment & LSB stego auditor."""
    path = Path(str(f))
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    fd = os.open(os.fspath(path), flags)
    mm: mmap.mmap | None = None
    try:
        file_size = os.fstat(fd).st_size
        if file_size < 12:
            raise RuntimeError(f"{path.name}: file too small for image header ({file_size}B)")
        mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)

        head = mm[:12]
        findings: list[Finding] = []
        meta_blobs: list[bytes] = []
        pixel_sample = b""

        if head.startswith(_PNG_MAGIC):
            fmt = "png"
            eof_label = "PNG IEND"
            logical_end, meta_blobs, pixel_sample = _parse_png(mm, file_size)
        elif head.startswith(_JPEG_MAGIC):
            fmt = "jpeg"
            eof_label = "JPEG EOI"
            logical_end, meta_blobs = _parse_jpeg(mm, file_size)
        elif head[:6] in _GIF_MAGICS:
            fmt = "gif"
            eof_label = "GIF trailer"
            logical_end, meta_blobs = _parse_gif(mm, file_size)
        elif head.startswith(_BMP_MAGIC):
            fmt = "bmp"
            eof_label = "BMP bfSize"
            logical_end, pixel_sample = _parse_bmp(mm, file_size, findings)
        elif head[:4] == _RIFF_MAGIC and head[8:12] == _WEBP_MAGIC:
            fmt = "webp"
            eof_label = "WebP RIFF end"
            logical_end, meta_blobs = _parse_webp(mm, file_size)
        else:
            raise RuntimeError(f"{path.name}: unsupported image signature {head[:8]!r}")

        # 1. Trailing data / polyglot check after logical EOF
        if 0 < logical_end < file_size:
            trailing_total = file_size - logical_end
            scan_len = trailing_total if trailing_total < _MAX_TRAILING_SCAN else _MAX_TRAILING_SCAN
            trailing = mm[logical_end : logical_end + scan_len]
            polyglot_hit = _scan_payload_blob(
                trailing,
                fmt=fmt,
                location=eof_label,
                base_offset=logical_end,
                findings=findings,
            )
            if not polyglot_hit and trailing_total >= _MIN_TRAILING_OVERLAY:
                stripped = trailing.strip(b"\x00\x20\t\r\n")
                if len(stripped) >= _MIN_TRAILING_OVERLAY:
                    findings.append(
                        Finding(
                            rule="image.trailing.overlay",
                            severity="medium",
                            message=f"{fmt.upper()} has {trailing_total}B of trailing data after {eof_label}",
                            evidence={
                                "format": fmt,
                                "logical_end": logical_end,
                                "file_size": file_size,
                                "trailing_bytes": trailing_total,
                            },
                        )
                    )

        # 2. Metadata / EXIF / comment payload audit
        meta_hits: set[str] = set()
        for blob in meta_blobs:
            for match in _SCRIPT_PAYLOAD_RE.finditer(blob):
                meta_hits.add(match.group(0).decode("ascii", "replace"))
        if meta_hits:
            findings.append(
                Finding(
                    rule="image.metadata.suspicious_payload",
                    severity="high",
                    message=f"{fmt.upper()} metadata/comment contains active script or command markers",
                    evidence={"format": fmt, "markers": sorted(meta_hits)[:8]},
                )
            )

        # 3. LSB plane hidden payload audit (BMP raw pixels / small PNG scanlines)
        if pixel_sample:
            _scan_lsb_pixels(pixel_sample, fmt, findings)

        return FindingsDoc(findings=findings, authority="format")
    finally:
        if mm is not None:
            mm.close()
        os.close(fd)


tools_re.TOOL_P90["audit_image_polyglot"] = None
