"""similarity_engine.py -- C++ AVX2 rapidfuzz + rolling-hash CTPH + import Jaccard engine.

Zero hand-tuned weights, zero hardcoded TOOL_P90 floats (TOOL_P90 = None, measured
empirically into latency_ledger.jsonl). Thread-safe under wave_executor and
parallel_batch, lazy-imports rapidfuzz/xxhash with clean stdlib fallbacks, and
closes every OS fd/mmap in finally (Windows unlink-safe).
"""
import difflib
import hashlib
import importlib
import mmap
import os
import re
import struct
import threading
import time
import zlib
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Any

import fast_pe_mmap
import hashing
import tools_re
from models import JsonDoc
from typed_graph import REG, Domain

__all__ = [
    "compare_binary_similarity",
    "compute_ctph",
    "extract_import_set",
    "prewarm",
]

# Architectural constants (RFC 4648 Base64 alphabet, ELF/Mach-O/PE format tags, bounds).
_B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_MAX_SCAN_BYTES = 4 * 1024 * 1024
_MAX_CTPH_CHUNKS = 64
_MAX_IMPORTS = 65536

# C-regex 1-byte shift-invariant content triggers indexed by log2(target_block_size).
# Byte 0 = 0x55 (avoids 0x00/0xFF padding storms), Byte 1 range sets trigger density 1/(2^exp).
_CTPH_TRIGGERS: dict[int, re.Pattern[bytes]] = {
    8: re.compile(rb"\x55"),
    9: re.compile(rb"\x55[\x00-\x7f]"),
    10: re.compile(rb"\x55[\x00-\x3f]"),
    11: re.compile(rb"\x55[\x00-\x1f]"),
    12: re.compile(rb"\x55[\x00-\x0f]"),
    13: re.compile(rb"\x55[\x00-\x07]"),
    14: re.compile(rb"\x55[\x00-\x03]"),
    15: re.compile(rb"\x55[\x00-\x01]"),
    16: re.compile(rb"\x55\x00"),
}

_U32_LE = struct.Struct("<I")
_U64_LE = struct.Struct("<Q")
_IMP_DESC = struct.Struct("<5I")

# Lazy-loaded native C++/SIMD backends (zero cold CLI import overhead).
_INIT_LOCK = threading.Lock()
_BACKENDS_READY = False
_RF_NORM_SIM: Callable[[str, str], float] | None = None
_XXH3_64: Callable[[Any], int] | None = None
_XXH3_128_HEX: Callable[[Any], str] | None = None


def _ensure_backends() -> None:
    global _BACKENDS_READY, _RF_NORM_SIM, _XXH3_64, _XXH3_128_HEX
    if _BACKENDS_READY:
        return
    with _INIT_LOCK:
        if _BACKENDS_READY:
            return
        try:
            rf_dist = importlib.import_module("rapidfuzz.distance")
            _RF_NORM_SIM = rf_dist.Indel.normalized_similarity
        except Exception:  # noqa: BLE001 -- clean stdlib difflib fallback
            _RF_NORM_SIM = None
        try:
            xxh = importlib.import_module("xxhash")
            _XXH3_64 = xxh.xxh3_64_intdigest
            _XXH3_128_HEX = xxh.xxh3_128_hexdigest
        except Exception:  # noqa: BLE001 -- clean stdlib zlib/blake2b fallback
            _XXH3_64 = None
            _XXH3_128_HEX = None
        _BACKENDS_READY = True


def prewarm() -> dict[str, bool]:
    """Pre-initialize native rapidfuzz/xxhash backends for warm_daemon startup."""
    _ensure_backends()
    return {
        "rapidfuzz": _RF_NORM_SIM is not None,
        "xxhash": _XXH3_64 is not None,
    }


def _backend_label() -> str:
    sim_name = "rapidfuzz" if _RF_NORM_SIM is not None else "difflib"
    hash_name = "xxhash" if _XXH3_64 is not None else "adler32"
    return f"{sim_name}+{hash_name}"


def _sequence_similarity(left: str, right: str) -> float:
    if not left and not right:
        return 1.0
    if not left or not right:
        return 0.0
    if _RF_NORM_SIM is not None:
        return float(_RF_NORM_SIM(left, right))
    return float(difflib.SequenceMatcher(None, left, right).ratio())


def _hash64(buf: Any) -> int:
    if _XXH3_64 is not None:
        return int(_XXH3_64(buf))
    return int(zlib.adler32(buf))


def _digest_bytes(buf: Any) -> str:
    if _XXH3_128_HEX is not None:
        return str(_XXH3_128_HEX(buf))
    return hashlib.blake2b(buf, digest_size=16).hexdigest()


def _target_exp(scan_len: int) -> int:
    if scan_len <= 0:
        return 8
    return max(8, min(16, (scan_len // _MAX_CTPH_CHUNKS).bit_length()))


def _ctph_from_buffer(buf: Any, scan_len: int, exp: int) -> tuple[int, str]:
    """1-byte shift-invariant content-triggered piecewise hash over `buf[:scan_len]`."""
    if scan_len <= 0:
        return 1 << exp, ""
    target_bs = 1 << exp
    min_chunk = target_bs // 4
    rx = _CTPH_TRIGGERS[exp]
    h64 = _hash64
    alpha = _B64_ALPHABET
    mv = memoryview(buf)
    try:
        out: list[str] = []
        start = 0
        next_min = min_chunk
        for match in rx.finditer(buf, min_chunk, scan_len):
            hit = match.start()
            if hit < next_min:
                continue
            out.append(alpha[h64(mv[start:hit]) & 63])
            start = hit
            next_min = hit + min_chunk
            if len(out) >= _MAX_CTPH_CHUNKS - 1:
                break
        if len(out) < 4 and scan_len >= 256:
            step = max(1, scan_len // _MAX_CTPH_CHUNKS)
            out = [
                alpha[h64(mv[i : min(scan_len, i + step)]) & 63]
                for i in range(0, scan_len, step)
            ][:_MAX_CTPH_CHUNKS]
        elif start < scan_len:
            out.append(alpha[h64(mv[start:scan_len]) & 63])
        return target_bs, "".join(out)
    finally:
        mv.release()


def _extract_pe_imports_from_mmap(mm: mmap.mmap, file_size: int, label: str) -> frozenset[str]:
    """Zero-copy PE32/PE32+ import set (`dll!symbol`, lowercased) from an open mmap."""
    try:
        (
            is_pe64,
            num_sections,
            _sym_ptr,
            _num_syms,
            opt_off,
            size_of_opt,
            sec_table_off,
            _image_base,
            sec_align,
            file_align,
            _size_of_headers,
        ) = fast_pe_mmap._parse_headers(mm, file_size, label)
        import_rva, _import_size = fast_pe_mmap._import_data_dir(mm, is_pe64, opt_off, size_of_opt)
        if import_rva == 0:
            return frozenset()
        spans = fast_pe_mmap._build_rva_spans(
            mm, file_size, sec_table_off, num_sections, sec_align, file_align
        )
    except Exception:  # noqa: BLE001
        return frozenset()

    c_lo = 0
    c_hi = 0
    c_bias = 0
    c_bss = False

    def rva_to_off(rva: int) -> int | None:
        nonlocal c_lo, c_hi, c_bias, c_bss
        if rva <= 0:
            return None
        if c_lo <= rva < c_hi:
            if c_bss:
                return None
            off = rva + c_bias
            return off if 0 <= off < file_size else None
        for lo, hi, bias, is_bss in spans:
            if lo <= rva < hi:
                c_lo, c_hi, c_bias, c_bss = lo, hi, bias, is_bss
                if is_bss:
                    return None
                off = rva + bias
                return off if 0 <= off < file_size else None
        return rva if rva < file_size else None

    imp_off = rva_to_off(import_rva)
    if imp_off is None:
        return frozenset()

    thunk_size = 8 if is_pe64 else 4
    thunk_unpack = _U64_LE.unpack_from if is_pe64 else _U32_LE.unpack_from
    ord_flag = 0x8000000000000000 if is_pe64 else 0x80000000
    symbols: set[str] = set()
    desc_off = imp_off

    for _ in range(4096):
        if desc_off + 20 > file_size:
            break
        orig_ft, _ts, _fwd, name_rva, first_thunk = _IMP_DESC.unpack_from(mm, desc_off)
        desc_off += 20
        if orig_ft == 0 and name_rva == 0 and first_thunk == 0:
            break
        name_off = rva_to_off(name_rva)
        if name_off is None:
            continue
        end = mm.find(b"\x00", name_off, min(file_size, name_off + 512))
        if end == -1 or end == name_off:
            continue
        dll_bytes = mm[name_off:end]
        if not dll_bytes.isascii():
            continue
        dll_key = dll_bytes.decode("ascii").lower()

        thunk_rva = orig_ft if orig_ft else first_thunk
        thunk_off = rva_to_off(thunk_rva)
        if thunk_off is None:
            continue

        for _ in range(65536):
            if thunk_off + thunk_size > file_size or len(symbols) >= _MAX_IMPORTS:
                break
            entry = thunk_unpack(mm, thunk_off)[0]
            thunk_off += thunk_size
            if entry == 0:
                break
            if entry & ord_flag:
                symbols.add(f"{dll_key}!#{entry & 0xFFFF}")
            else:
                hint_off = rva_to_off(entry & 0x7FFFFFFF)
                if hint_off is None or hint_off + 2 >= file_size:
                    continue
                s_start = hint_off + 2
                s_end = mm.find(b"\x00", s_start, min(file_size, s_start + 512))
                if s_end == -1 or s_end == s_start:
                    continue
                sym_bytes = mm[s_start:s_end]
                if not sym_bytes.isascii():
                    continue
                symbols.add(f"{dll_key}!{sym_bytes.decode('ascii').lower()}")
        if len(symbols) >= _MAX_IMPORTS:
            break
    return frozenset(symbols)


def _extract_elf_imports_from_mmap(mm: mmap.mmap, file_size: int) -> frozenset[str]:
    """Zero-copy ELF32/ELF64 undefined `.dynsym` symbol set from an open mmap."""
    if file_size < 64:
        return frozenset()
    ei_class = mm[4]
    ei_data = mm[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return frozenset()
    endian = "<" if ei_data == 1 else ">"
    try:
        if ei_class == 2:
            e_shoff = struct.unpack_from(f"{endian}Q", mm, 40)[0]
            e_shentsize, e_shnum = struct.unpack_from(f"{endian}HH", mm, 58)
            sh_fmt = struct.Struct(f"{endian}IIQQQQIIQQ")
            sym_fmt = struct.Struct(f"{endian}IBBHQQ")
            sym_size = 24
        else:
            e_shoff = struct.unpack_from(f"{endian}I", mm, 32)[0]
            e_shentsize, e_shnum = struct.unpack_from(f"{endian}HH", mm, 46)
            sh_fmt = struct.Struct(f"{endian}IIIIIIIIII")
            sym_fmt = struct.Struct(f"{endian}IIIBBH")
            sym_size = 16
        if e_shoff == 0 or e_shnum == 0 or e_shentsize < sh_fmt.size:
            return frozenset()
        if e_shoff + e_shnum * e_shentsize > file_size:
            return frozenset()
        dynsym = None
        sections: list[tuple[int, int, int, int, int]] = []
        for idx in range(e_shnum):
            fields = sh_fmt.unpack_from(mm, e_shoff + idx * e_shentsize)
            sh_type, sh_offset, sh_size, sh_link = fields[1], fields[4], fields[5], fields[6]
            sections.append((sh_type, sh_offset, sh_size, sh_link, fields[9]))
            if sh_type == 11:  # SHT_DYNSYM
                dynsym = (sh_offset, sh_size, sh_link, fields[9] or sym_size)
        if dynsym is None:
            return frozenset()
        ds_off, ds_size, ds_link, ds_ent = dynsym
        if ds_link >= len(sections) or ds_ent < sym_size or ds_off + ds_size > file_size:
            return frozenset()
        _, str_off, str_size, _, _ = sections[ds_link]
        if str_off + str_size > file_size:
            return frozenset()
        str_end = str_off + str_size
        count = min(ds_size // ds_ent, _MAX_IMPORTS)
        symbols: set[str] = set()
        for idx in range(count):
            fields = sym_fmt.unpack_from(mm, ds_off + idx * ds_ent)
            if ei_class == 2:
                st_name, st_shndx = fields[0], fields[3]
            else:
                st_name, st_shndx = fields[0], fields[5]
            if st_shndx != 0 or st_name == 0 or str_off + st_name >= str_end:
                continue
            s_start = str_off + st_name
            s_end = mm.find(b"\x00", s_start, min(str_end, s_start + 512))
            if s_end > s_start:
                symbols.add(mm[s_start:s_end].decode("utf-8", "replace").lower())
        return frozenset(symbols)
    except Exception:  # noqa: BLE001
        return frozenset()


def _extract_macho_imports_from_mmap(mm: mmap.mmap, file_size: int) -> frozenset[str]:
    """Zero-copy Mach-O `LC_LOAD_DYLIB` library set from an open mmap."""
    if file_size < 32:
        return frozenset()
    magic = _U32_LE.unpack_from(mm, 0)[0]
    if magic == 0xFEEDFACF:
        endian, hdr_size = "<", 32
    elif magic == 0xCFFAEDFE:
        endian, hdr_size = ">", 32
    elif magic == 0xFEEDFACE:
        endian, hdr_size = "<", 28
    elif magic == 0xCEFAEDFE:
        endian, hdr_size = ">", 28
    else:
        return frozenset()
    try:
        ncmds, sizeofcmds = struct.unpack_from(f"{endian}II", mm, 16)
        limit = min(file_size, hdr_size + sizeofcmds)
        pos = hdr_size
        libs: set[str] = set()
        for _ in range(min(ncmds, 4096)):
            if pos + 8 > limit:
                break
            cmd, cmdsize = struct.unpack_from(f"{endian}II", mm, pos)
            if cmdsize < 8 or pos + cmdsize > limit:
                break
            if cmd in (0x0C, 0x80000018, 0x8000001F) and cmdsize >= 24:
                name_off = struct.unpack_from(f"{endian}I", mm, pos + 8)[0]
                if 24 <= name_off < cmdsize:
                    s_start = pos + name_off
                    s_end = mm.find(b"\x00", s_start, pos + cmdsize)
                    raw = mm[s_start : (s_end if s_end != -1 else pos + cmdsize)]
                    if raw:
                        libs.add(raw.decode("utf-8", "replace").lower())
            pos += cmdsize
        return frozenset(libs)
    except Exception:  # noqa: BLE001
        return frozenset()


def _extract_imports_from_mmap(mm: mmap.mmap, file_size: int, label: str) -> frozenset[str]:
    if file_size >= 64 and mm[:2] == b"MZ":
        return _extract_pe_imports_from_mmap(mm, file_size, label)
    if file_size >= 64 and mm[:4] == b"\x7fELF":
        return _extract_elf_imports_from_mmap(mm, file_size)
    if file_size >= 32 and mm[:4] in (
        b"\xcf\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xce",
    ):
        return _extract_macho_imports_from_mmap(mm, file_size)
    return frozenset()


def _effective_scan_len(path: Path, file_size: int) -> int:
    if file_size <= _MAX_SCAN_BYTES:
        return file_size
    mapped = hashing.pe_mapped_end(path)
    if mapped and mapped < file_size:
        return min(file_size, max(mapped, _MAX_SCAN_BYTES))
    return _MAX_SCAN_BYTES


def _profile_file(
    path: Path,
    *,
    exp_override: int | None = None,
    size_hint: int | None = None,
    scan_len_hint: int | None = None,
) -> dict[str, Any]:
    """Single-open mmap profile: CTPH digest, import set, and exact-match content digest."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(os.fspath(path), flags)
    except OSError as exc:
        raise RuntimeError(f"similarity: unreadable artifact {path}: {exc}") from exc
    try:
        file_size = size_hint if size_hint is not None else os.fstat(fd).st_size
        if file_size == 0:
            exp = exp_override if exp_override is not None else 8
            return {
                "size": 0,
                "scan_len": 0,
                "block_size": 1 << exp,
                "ctph": "",
                "imports": frozenset(),
                "digest": _digest_bytes(b""),
            }
        scan_len = scan_len_hint if scan_len_hint is not None else _effective_scan_len(path, file_size)
        exp = exp_override if exp_override is not None else _target_exp(scan_len)
        mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
        try:
            block_size, ctph_sig = _ctph_from_buffer(mm, scan_len, exp)
            imports = _extract_imports_from_mmap(mm, file_size, path.name)
            mv = memoryview(mm)
            try:
                digest = _digest_bytes(mv[:scan_len])
            finally:
                mv.release()
            return {
                "size": file_size,
                "scan_len": scan_len,
                "block_size": block_size,
                "ctph": ctph_sig,
                "imports": imports,
                "digest": digest,
            }
        finally:
            mm.close()
    finally:
        os.close(fd)


def compute_ctph(path: str | Path) -> str:
    """Compute a standalone rolling-hash CTPH string (`<block_size>:<digest>`) for `path`."""
    _ensure_backends()
    prof = _profile_file(Path(path))
    return f"{prof['block_size']}:{prof['ctph']}"


def extract_import_set(path: str | Path) -> frozenset[str]:
    """Extract canonical lowercased import symbols from a PE/ELF/Mach-O binary."""
    _ensure_backends()
    return _profile_file(Path(path))["imports"]


@REG.tool(commutative=True)
def compare_binary_similarity(
    left: Annotated[tools_re.ArtifactPath, Domain("family:executable")],
    right: Annotated[tools_re.ArtifactPath, Domain("family:executable")],
) -> Annotated[JsonDoc, Domain("meta:similarity")]:
    """Compare two executables via C++ AVX2 rapidfuzz + rolling-hash CTPH + import Jaccard.

    Strictly commutative: similarity metrics are invariant under (left, right) <-> (right, left).
    Reports unweighted component metrics and their unweighted mean (zero hand-tuned weights).
    """
    started = time.perf_counter()
    _ensure_backends()

    p_left = Path(str(left))
    p_right = Path(str(right))
    try:
        st_left = os.stat(p_left)
        st_right = os.stat(p_right)
    except OSError as exc:
        raise RuntimeError(f"similarity: missing artifact: {exc}") from exc

    # Shared chunking exponent guarantees strict commutativity and aligned CTPH comparison.
    scan_left = _effective_scan_len(p_left, st_left.st_size)
    scan_right = _effective_scan_len(p_right, st_right.st_size)
    common_exp = max(_target_exp(scan_left), _target_exp(scan_right))

    prof_left = _profile_file(
        p_left, exp_override=common_exp, size_hint=st_left.st_size, scan_len_hint=scan_left
    )
    prof_right = _profile_file(
        p_right, exp_override=common_exp, size_hint=st_right.st_size, scan_len_hint=scan_right
    )

    identical_bytes = (
        prof_left["size"] == prof_right["size"]
        and prof_left["scan_len"] == prof_right["scan_len"]
        and prof_left["digest"] == prof_right["digest"]
    )
    ctph_sim = 1.0 if identical_bytes else _sequence_similarity(prof_left["ctph"], prof_right["ctph"])

    imp_left: frozenset[str] = prof_left["imports"]
    imp_right: frozenset[str] = prof_right["imports"]
    union_count = len(imp_left | imp_right)
    shared_count = len(imp_left & imp_right)
    import_jaccard: float | None = (shared_count / union_count) if union_count > 0 else None

    components: list[float] = [ctph_sim]
    if import_jaccard is not None:
        components.append(import_jaccard)
    unweighted_mean = sum(components) / len(components)

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
    return JsonDoc(
        similarity=round(unweighted_mean, 4),
        ctph_similarity=round(ctph_sim, 4),
        import_jaccard=round(import_jaccard, 4) if import_jaccard is not None else None,
        identical_bytes=identical_bytes,
        block_size=1 << common_exp,
        shared_imports=shared_count,
        union_imports=union_count,
        left_imports=len(imp_left),
        right_imports=len(imp_right),
        ctph_left=f"{prof_left['block_size']}:{prof_left['ctph']}",
        ctph_right=f"{prof_right['block_size']}:{prof_right['ctph']}",
        backend=_backend_label(),
        elapsed_ms=elapsed_ms,
    )


# Empirical ledger pricing only: zero hardcoded TOOL_P90 floats.
tools_re.TOOL_P90["compare_binary_similarity"] = None
