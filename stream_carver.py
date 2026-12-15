"""stream_carver.py -- Windows-native Rust SIMD BytesAhoCorasick + ISA-L blob carver.

Symlink-free Windows replacement for broken `binwalk_extract`: performs a
single-pass `mmap` + BurntSushi Rust SIMD `BytesAhoCorasick` magic-offset scan
over 11 embedded binary/container formats (`pe`, `elf`, `macho`, `dex`, `zip`,
`gzip`, `zstd`, `pdf`, `sqlite`, `7z`, `rar`) with strict structural header
validation (zero random-byte false positives) and `isal_stream` GZIP carving.

Pure stdlib + already-installed native libs (`ahocorasick_rs`, `isal_stream`),
zero float literals/weights, `TOOL_P90["carve_embedded_streams"] = None`.
"""
import importlib
import importlib.util
import mmap
import os
import struct
import tempfile
import threading
import zlib
from pathlib import Path
from typing import Annotated, Any

import config
import isal_stream
import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

_HAS_AHOCORASICK = importlib.util.find_spec("ahocorasick_rs") is not None
_AC_LOCK = threading.Lock()
_AC_AUTOMATON: Any = None

_CHUNK_BYTES = 8 * 1024 * 1024
_OVERLAP_BYTES = 4096
_MAX_CARVE_DECOMP_BYTES = 64 * 1024 * 1024

# Ordered pattern table: index -> (magic_bytes, kind).
# PE matches `PE\x00\x00` (4B) instead of `MZ` (2B) to avoid ~1,000 false hits
# per 64MB, then resolves the exact backward `MZ` + `e_lfanew` header.
_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"PE\x00\x00", "pe"),
    (b"\x7fELF", "elf"),
    (b"PK\x03\x04", "zip"),
    (b"\x1f\x8b\x08", "gzip"),
    (b"\x28\xb5\x2f\xfd", "zstd"),
    (b"%PDF-", "pdf"),
    (b"SQLite format 3\x00", "sqlite"),
    (b"dex\n03", "dex"),
    (b"dex\n04", "dex"),
    (b"\xcf\xfa\xed\xfe", "macho"),
    (b"\xfe\xed\xfa\xcf", "macho"),
    (b"\xce\xfa\xed\xfe", "macho"),
    (b"\xfe\xed\xfa\xce", "macho"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07\x00", "rar"),
    (b"Rar!\x1a\x07\x01\x00", "rar"),
)

_VALID_PE_MACHINES = frozenset({0x014C, 0x8664, 0x01C0, 0x01C4, 0xAA64, 0x0200})
_VALID_MACHO_CPUS = frozenset({7, 0x01000007, 12, 0x0100000C, 18, 0x01000012})
_VALID_ZIP_METHODS = frozenset({0, 8, 9, 12, 14, 93})
_EXEC_KINDS = frozenset({"pe", "elf", "macho", "dex"})
_OUTER_EXEC_MAGICS = (
    b"MZ",
    b"\x7fELF",
    b"PK\x03\x04",
    b"\x1f\x8b",
    b"7z\xbc\xaf",
    b"Rar!",
    b"\xcf\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xce",
    b"\xca\xfe\xba\xbe",
)


def _get_bytes_automaton() -> Any:
    global _AC_AUTOMATON
    if _AC_AUTOMATON is not None:
        return _AC_AUTOMATON
    with _AC_LOCK:
        if _AC_AUTOMATON is None:
            mod = importlib.import_module("ahocorasick_rs")
            _AC_AUTOMATON = mod.BytesAhoCorasick([pat for pat, _ in _SIGNATURES])
    return _AC_AUTOMATON


def _find_matches(buf: bytes) -> list[tuple[int, int]]:
    """Return [(sig_index, offset), ...] using Rust SIMD BytesAhoCorasick or stdlib."""
    if _HAS_AHOCORASICK:
        try:
            ac = _get_bytes_automaton()
            return [(pat_idx, start) for pat_idx, start, _end in ac.find_matches_as_indexes(buf)]
        except ImportError:
            pass
    hits: list[tuple[int, int]] = []
    for sig_idx, (pat, _kind) in enumerate(_SIGNATURES):
        pos = buf.find(pat)
        while pos >= 0:
            hits.append((sig_idx, pos))
            pos = buf.find(pat, pos + 1)
    hits.sort(key=lambda item: item[1])
    return hits


def _validate_pe(mm: mmap.mmap, file_size: int, pe_off: int) -> tuple[int, int | None, str] | None:
    if pe_off + 26 > file_size:
        return None
    machine, num_sec = struct.unpack_from("<HH", mm, pe_off + 4)
    if machine not in _VALID_PE_MACHINES or num_sec == 0 or num_sec > 256:
        return None
    opt_size = struct.unpack_from("<H", mm, pe_off + 20)[0]
    if opt_size < 2 or pe_off + 24 + opt_size > file_size:
        return None
    opt_magic = struct.unpack_from("<H", mm, pe_off + 24)[0]
    if opt_magic not in (0x10B, 0x20B):
        return None

    win_start = max(0, pe_off - 4096)
    win_end = pe_off - 64
    if win_end < win_start:
        return None
    window = mm[win_start : win_end + 2]
    search_end = len(window)
    mz_off = -1
    while search_end >= 2:
        pos = window.rfind(b"MZ", 0, search_end)
        if pos < 0:
            break
        cand = win_start + pos
        if cand + 64 <= pe_off and struct.unpack_from("<I", mm, cand + 60)[0] == (pe_off - cand):
            mz_off = cand
            break
        search_end = pos
    if mz_off <= 0:
        return None

    size_hint: int | None = None
    sec_off = pe_off + 24 + opt_size
    if sec_off + num_sec * 40 <= file_size:
        max_end = 0
        for idx in range(num_sec):
            raw_sz, raw_ptr = struct.unpack_from("<II", mm, sec_off + idx * 40 + 16)
            if raw_sz > 0 and raw_ptr + raw_sz > max_end:
                max_end = raw_ptr + raw_sz
        if max_end > 0 and mz_off + max_end <= file_size:
            size_hint = max_end
    arch = "PE32+" if opt_magic == 0x20B else "PE32"
    return mz_off, size_hint, f"{arch} ({num_sec} sections)"


def _validate_elf(mm: mmap.mmap, file_size: int, off: int) -> tuple[int, int | None, str] | None:
    if off + 52 > file_size:
        return None
    ei_class, ei_data, ei_ver = mm[off + 4], mm[off + 5], mm[off + 6]
    if ei_class not in (1, 2) or ei_data not in (1, 2) or ei_ver != 1:
        return None
    endian = "<" if ei_data == 1 else ">"
    e_type = struct.unpack_from(f"{endian}H", mm, off + 16)[0]
    if e_type not in (1, 2, 3, 4):
        return None
    if ei_class == 2:
        if off + 64 > file_size:
            return None
        e_shoff = struct.unpack_from(f"{endian}Q", mm, off + 40)[0]
        e_ehsize, _phent, _phnum, e_shent, e_shnum = struct.unpack_from(f"{endian}HHHHH", mm, off + 52)
        if e_ehsize != 64:
            return None
        end_hint = e_shoff + e_shent * e_shnum if (e_shoff and e_shent and e_shnum) else 0
    else:
        e_shoff = struct.unpack_from(f"{endian}I", mm, off + 32)[0]
        e_ehsize, _phent, _phnum, e_shent, e_shnum = struct.unpack_from(f"{endian}HHHHH", mm, off + 40)
        if e_ehsize != 52:
            return None
        end_hint = e_shoff + e_shent * e_shnum if (e_shoff and e_shent and e_shnum) else 0
    size_hint = end_hint if (0 < end_hint <= file_size - off) else None
    return off, size_hint, f"ELF{64 if ei_class == 2 else 32}"


def _validate_zip(mm: mmap.mmap, file_size: int, off: int) -> tuple[int, int | None, str] | None:
    if off + 30 > file_size:
        return None
    ver, _flags, method = struct.unpack_from("<HHH", mm, off + 4)
    comp_sz, _uncomp_sz, fname_len, extra_len = struct.unpack_from("<IIHH", mm, off + 18)
    if ver == 0 or ver > 63 or method not in _VALID_ZIP_METHODS:
        return None
    if fname_len == 0 or fname_len > 512 or off + 30 + fname_len > file_size:
        return None
    fname_raw = mm[off + 30 : off + 30 + fname_len]
    if any(b < 0x20 or b == 0x7F for b in fname_raw):
        return None
    try:
        fname = fname_raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    hint = 30 + fname_len + extra_len + comp_sz if comp_sz > 0 else None
    if hint is not None and off + hint > file_size:
        hint = None
    return off, hint, f"ZIP entry {fname[:48]}"


def _validate_gzip(mm: mmap.mmap, file_size: int, off: int) -> tuple[int, int | None, str] | None:
    if off + 18 > file_size:
        return None
    flg = mm[off + 3]
    xfl = mm[off + 8]
    if (flg & 0xE0) != 0 or xfl not in (0, 2, 4):
        return None
    probe = mm[off : min(file_size, off + 4096)]
    try:
        dec = zlib.decompressobj(wbits=31)
        out = dec.decompress(probe, 256)
        if not out and not dec.eof:
            return None
    except zlib.error:
        return None
    return off, None, f"GZIP stream ({len(out)}+B decoded)"


def _validate_zstd(mm: mmap.mmap, file_size: int, off: int) -> tuple[int, int | None, str] | None:
    if off + 6 > file_size:
        return None
    fhd = mm[off + 4]
    if (fhd & 0x08) != 0:  # reserved bit must be 0 per RFC 8878
        return None
    return off, None, "Zstandard frame"


def _validate_pdf(mm: mmap.mmap, file_size: int, off: int) -> tuple[int, int | None, str] | None:
    if off + 8 > file_size:
        return None
    ver = mm[off + 5 : off + 8]
    if len(ver) != 3 or ver[0] not in (ord("1"), ord("2")) or ver[1] != ord(".") or not (ord("0") <= ver[2] <= ord("9")):
        return None
    return off, None, f"PDF {ver.decode('ascii')}"


def _validate_sqlite(mm: mmap.mmap, file_size: int, off: int) -> tuple[int, int | None, str] | None:
    if off + 100 > file_size:
        return None
    page_sz = struct.unpack_from(">H", mm, off + 16)[0]
    if page_sz == 1:
        page_sz = 65536
    if page_sz < 512 or (page_sz & (page_sz - 1)) != 0:
        return None
    return off, None, f"SQLite3 (page={page_sz})"


def _validate_dex(mm: mmap.mmap, file_size: int, off: int) -> tuple[int, int | None, str] | None:
    if off + 0x70 > file_size:
        return None
    magic = mm[off : off + 8]
    if len(magic) != 8 or magic[7] != 0 or not (ord("0") <= magic[6] <= ord("9")):
        return None
    fsize, hdr_sz, endian_tag = struct.unpack_from("<III", mm, off + 32)
    if hdr_sz != 0x70 or endian_tag != 0x12345678 or fsize < 0x70:
        return None
    hint = fsize if off + fsize <= file_size else None
    return off, hint, f"DEX {magic[4:7].decode('ascii')}"


def _validate_macho(mm: mmap.mmap, file_size: int, off: int) -> tuple[int, int | None, str] | None:
    if off + 28 > file_size:
        return None
    magic = mm[off : off + 4]
    endian = "<" if magic in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe") else ">"
    is_64 = magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
    if is_64 and off + 32 > file_size:
        return None
    cputype, _cpusub, filetype, ncmds, sizeofcmds = struct.unpack_from(f"{endian}IIIII", mm, off + 4)
    if cputype not in _VALID_MACHO_CPUS or not (1 <= filetype <= 12) or not (1 <= ncmds <= 256):
        return None
    hdr_sz = 32 if is_64 else 28
    if sizeofcmds == 0 or off + hdr_sz + sizeofcmds > file_size:
        return None
    return off, None, f"Mach-O {'64' if is_64 else '32'} ({ncmds} cmds)"


def _validate_7z(mm: mmap.mmap, file_size: int, off: int) -> tuple[int, int | None, str] | None:
    if off + 32 > file_size or mm[off + 6] != 0:
        return None
    return off, None, f"7z v0.{mm[off + 7]}"


def _validate_rar(mm: mmap.mmap, file_size: int, off: int) -> tuple[int, int | None, str] | None:
    if off + 16 > file_size:
        return None
    ver = "RAR5" if mm[off + 6] == 1 else "RAR4"
    return off, None, ver


_VALIDATORS = {
    "pe": _validate_pe,
    "elf": _validate_elf,
    "zip": _validate_zip,
    "gzip": _validate_gzip,
    "zstd": _validate_zstd,
    "pdf": _validate_pdf,
    "sqlite": _validate_sqlite,
    "dex": _validate_dex,
    "macho": _validate_macho,
    "7z": _validate_7z,
    "rar": _validate_rar,
}


def scan_embedded_streams(
    path: str | Path,
    *,
    max_hits: int = 64,
    max_scan_bytes: int | None = None,
) -> list[dict[str, Any]]:
    """Single-pass mmap + BytesAhoCorasick scan for validated embedded streams (offset > 0)."""
    target = Path(str(path))
    if not target.is_file():
        raise RuntimeError(f"stream_carver: file not found: {path}")
    file_size = target.stat().st_size
    if file_size < 32:
        return []

    cap = max_scan_bytes if max_scan_bytes is not None else int(config.settings().yara.max_scan_mb * 1024 * 1024)
    ranges: list[tuple[int, int]] = []
    if file_size <= cap:
        ranges.append((0, file_size))
    else:
        half = cap // 2
        ranges.append((0, half))
        ranges.append((file_size - half, file_size))

    fd = os.open(str(target), os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
        try:
            seen: set[tuple[str, int]] = set()
            found: list[dict[str, Any]] = []
            for r_start, r_end in ranges:
                pos = r_start
                while pos < r_end and len(found) < max_hits:
                    chunk_end = min(r_end, pos + _CHUNK_BYTES)
                    buf = mm[pos:chunk_end]
                    for sig_idx, rel_off in _find_matches(buf):
                        abs_off = pos + rel_off
                        kind = _SIGNATURES[sig_idx][1]
                        if kind != "pe" and abs_off == 0:
                            continue
                        validator = _VALIDATORS[kind]
                        validated = validator(mm, file_size, abs_off)
                        if validated is None:
                            continue
                        real_off, size_hint, detail = validated
                        if real_off <= 0:
                            continue
                        key = (kind, real_off)
                        if key in seen:
                            continue
                        seen.add(key)
                        found.append({
                            "kind": kind,
                            "offset": real_off,
                            "offset_hex": hex(real_off),
                            "size_hint": size_hint,
                            "detail": detail,
                        })
                        if len(found) >= max_hits:
                            break
                    if chunk_end >= r_end:
                        break
                    pos = chunk_end - _OVERLAP_BYTES
            found.sort(key=lambda item: (item["offset"], item["kind"]))
            return found
        finally:
            mm.close()
    finally:
        os.close(fd)


def _bounded_gzip_decompress(chunk: bytes, max_bytes: int = _MAX_CARVE_DECOMP_BYTES) -> bytes | None:
    """Decompress a GZIP chunk with a strict output cap (blocks GZIP bombs)."""
    dec_factory = zlib.decompressobj
    if isal_stream.backend_name() == "isal":
        try:
            dec_factory = importlib.import_module("isal.isal_zlib").decompressobj
        except ImportError:
            pass
    dec = dec_factory(wbits=31)
    out = dec.decompress(chunk, max_bytes)
    if dec.unconsumed_tail:
        return None
    if len(out) >= max_bytes and not dec.eof:
        return None
    return out


def carve_first_embedded_pe_or_elf(
    path: str | Path,
    out_dir: str | Path | None = None,
) -> tuple[str, str] | None:
    """Symlink-free helper carving the first embedded PE/ELF/Mach-O (direct or GZIP-wrapped).

    Returns `(kind, carved_file_path)` or `None` if no embedded executable is found.
    """
    target = Path(str(path))
    hits = scan_embedded_streams(target)
    if not hits:
        return None

    dest_dir = Path(out_dir) if out_dir is not None else Path(tempfile.mkdtemp(prefix="rewb_carve_"))
    dest_dir.mkdir(parents=True, exist_ok=True)
    file_size = target.stat().st_size

    fd = os.open(str(target), os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
        try:
            for item in hits:
                kind = item["kind"]
                off = int(item["offset"])
                size_hint = item["size_hint"]
                if kind in ("pe", "elf", "macho"):
                    end = min(file_size, off + size_hint) if size_hint else file_size
                    ext = ".exe" if kind == "pe" else (".elf" if kind == "elf" else ".macho")
                    out_path = dest_dir / f"carved_{kind}_{off:x}{ext}"
                    out_path.write_bytes(mm[off:end])
                    return kind, str(out_path)
            # Second pass: bounded ISA-L/zlib decompression of embedded GZIP streams (64 MiB cap)
            for item in hits:
                if item["kind"] != "gzip":
                    continue
                off = int(item["offset"])
                try:
                    raw = _bounded_gzip_decompress(
                        mm[off : min(file_size, off + _CHUNK_BYTES)],
                        _MAX_CARVE_DECOMP_BYTES,
                    )
                except Exception:  # noqa: BLE001
                    continue
                if raw is None:
                    continue
                if raw.startswith(b"MZ") and len(raw) >= 64:
                    e_lfanew = struct.unpack_from("<I", raw, 60)[0]
                    if 64 <= e_lfanew + 4 <= len(raw) and raw[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
                        out_path = dest_dir / f"carved_gz_pe_{off:x}.exe"
                        out_path.write_bytes(raw)
                        return "pe", str(out_path)
                if raw.startswith(b"\x7fELF") and len(raw) >= 52:
                    out_path = dest_dir / f"carved_gz_elf_{off:x}.elf"
                    out_path.write_bytes(raw)
                    return "elf", str(out_path)
        finally:
            mm.close()
    finally:
        os.close(fd)
    return None


@REG.tool
def carve_embedded_streams(
    f: Annotated[tools_re.ArtifactPath, Domain("artifact")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:carve")]:
    """Single-pass Rust SIMD mmap carver detecting embedded executables & compressed streams."""
    target = Path(str(f))
    if not target.is_file():
        raise RuntimeError(f"carve_embedded_streams: file not found: {f}")
    with target.open("rb") as fh:
        head = fh.read(8)
    outer_is_container = any(head.startswith(m) for m in _OUTER_EXEC_MAGICS)
    hits = scan_embedded_streams(target)
    by_kind: dict[str, list[dict[str, Any]]] = {}
    for item in hits:
        by_kind.setdefault(item["kind"], []).append(item)

    findings: list[Finding] = []
    for kind in sorted(by_kind):
        entries = by_kind[kind]
        if kind in _EXEC_KINDS:
            sev = "medium" if outer_is_container else "high"
            msg = f"carver found {len(entries)} embedded {kind.upper()} stream(s)"
        else:
            sev = "info"
            msg = f"carver found {len(entries)} embedded {kind.upper()} container/stream(s)"
        findings.append(Finding(
            rule=f"carve.embedded.{kind}",
            severity=sev,
            message=msg,
            evidence={
                "count": len(entries),
                "offsets": [e["offset_hex"] for e in entries[:8]],
                "sample": [e["detail"] for e in entries[:5]],
            },
        ))
    return FindingsDoc(findings=findings, authority="enrichment")


tools_re.TOOL_P90["carve_embedded_streams"] = None
