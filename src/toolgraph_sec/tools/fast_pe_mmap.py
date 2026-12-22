"""fast_pe_mmap.py -- zero-copy mmap PE32/PE32+ import and section parsers.

Parses COFF headers, OptionalHeader (PE32 0x10b and PE32+ 0x20b), section tables,
and IMAGE_DIRECTORY_ENTRY_IMPORT directly from a read-only OS memory map via
struct.unpack_from without loading multi-hundred-MB installer overlays into RAM.
"""
import mmap
import os
import struct
from pathlib import Path
from typing import Annotated

import tools_re
from models import ImportsDoc, SectionEntry, SectionsDoc
from typed_graph import REG, Domain, NonEmpty

# Architectural PE/COFF constants (Microsoft PE and COFF Specification).
_DOS_MAGIC = b"MZ"
_PE_MAGIC = b"PE\x00\x00"
_OPT_MAGIC_PE32 = 0x010B
_OPT_MAGIC_PE32_PLUS = 0x020B
_IMAGE_DIRECTORY_ENTRY_IMPORT = 1

_IMAGE_SCN_CNT_CODE = 0x00000020
_IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040
_IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x00000080
_IMAGE_SCN_MEM_DISCARDABLE = 0x02000000
_IMAGE_SCN_MEM_EXECUTE = 0x20000000
_IMAGE_SCN_MEM_READ = 0x40000000
_IMAGE_SCN_MEM_WRITE = 0x80000000

_ORDINAL_FLAG32 = 0x80000000
_ORDINAL_FLAG64 = 0x8000000000000000

# Structural bounds guards against malformed headers, RVA loops, and import bombs.
_MIN_DOS_SIZE = 64
_MAX_COFF_SECTIONS = 1024
_MAX_IMPORT_DESCRIPTORS = 4096
_MAX_THUNKS_PER_DLL = 65536
_MAX_TOTAL_IMPORTS = 262144
_MAX_DLL_NAME_LEN = 512
_MAX_SYMBOL_NAME_LEN = 4096

_COFF_HDR_STRUCT = struct.Struct("<HHIIIHH")
_SEC_HDR_STRUCT = struct.Struct("<8sIIII12xI")
_IMP_DESC_STRUCT = struct.Struct("<5I")
_U16_LE = struct.Struct("<H")
_U32_LE = struct.Struct("<I")
_U64_LE = struct.Struct("<Q")
_OPT32_ALIGN_STRUCT = struct.Struct("<III")
_OPT64_ALIGN_STRUCT = struct.Struct("<QII")
_DATA_DIR_STRUCT = struct.Struct("<II")

_VALID_DLL_BYTES = bytes(range(0x20, 0x7F))
_VALID_FUNC_BYTES = bytes(range(0x21, 0x7F))


def _open_ro_mmap(path: Path) -> tuple[int, mmap.mmap, int]:
    """Open `path` read-only and return `(fd, mm, file_size)`. Caller closes both."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    fd = os.open(os.fspath(path), flags)
    try:
        file_size = os.fstat(fd).st_size
        if file_size < _MIN_DOS_SIZE:
            raise RuntimeError(f"{path.name}: file too small for PE DOS header ({file_size}B)")
        mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
        return fd, mm, file_size
    except Exception:
        os.close(fd)
        raise


def _parse_headers(
    mm: mmap.mmap, file_size: int, label: str
) -> tuple[bool, int, int, int, int, int, int, int, int, int, int]:
    """Validate DOS, NT, COFF, and Optional headers.

    Returns:
      (is_pe64, num_sections, sym_ptr, num_syms, opt_off, size_of_opt,
       sec_table_off, image_base, sec_align, file_align, size_of_headers)
    """
    if mm[:2] != _DOS_MAGIC:
        raise RuntimeError(f"{label}: missing MZ signature")
    e_lfanew = _U32_LE.unpack_from(mm, 60)[0]
    if e_lfanew < 4 or e_lfanew + 24 > file_size:
        raise RuntimeError(f"{label}: invalid e_lfanew 0x{e_lfanew:x}")
    if mm[e_lfanew : e_lfanew + 4] != _PE_MAGIC:
        raise RuntimeError(f"{label}: missing PE\\0\\0 signature")

    (
        _machine,
        num_sections,
        _timedatestamp,
        sym_ptr,
        num_syms,
        size_of_opt,
        _characteristics,
    ) = _COFF_HDR_STRUCT.unpack_from(mm, e_lfanew + 4)

    if num_sections > _MAX_COFF_SECTIONS:
        raise RuntimeError(f"{label}: excessive COFF section count ({num_sections})")

    opt_off = e_lfanew + 24
    sec_table_off = opt_off + size_of_opt
    if size_of_opt < 2 or sec_table_off > file_size:
        raise RuntimeError(f"{label}: truncated OptionalHeader (size={size_of_opt})")
    if sec_table_off + num_sections * 40 > file_size:
        raise RuntimeError(f"{label}: truncated COFF section table")

    magic = _U16_LE.unpack_from(mm, opt_off)[0]
    if magic == _OPT_MAGIC_PE32:
        if size_of_opt < 96:
            raise RuntimeError(f"{label}: PE32 OptionalHeader smaller than 96B ({size_of_opt}B)")
        is_pe64 = False
        image_base, sec_align, file_align = _OPT32_ALIGN_STRUCT.unpack_from(mm, opt_off + 28)
        size_of_headers = _U32_LE.unpack_from(mm, opt_off + 60)[0]
    elif magic == _OPT_MAGIC_PE32_PLUS:
        if size_of_opt < 112:
            raise RuntimeError(f"{label}: PE32+ OptionalHeader smaller than 112B ({size_of_opt}B)")
        is_pe64 = True
        image_base, sec_align, file_align = _OPT64_ALIGN_STRUCT.unpack_from(mm, opt_off + 24)
        size_of_headers = _U32_LE.unpack_from(mm, opt_off + 60)[0]
    else:
        raise RuntimeError(f"{label}: unsupported OptionalHeader magic 0x{magic:x}")

    return (
        is_pe64,
        num_sections,
        sym_ptr,
        num_syms,
        opt_off,
        size_of_opt,
        sec_table_off,
        image_base,
        sec_align,
        file_align,
        size_of_headers,
    )


def _decode_section_name(
    mm: mmap.mmap, file_size: int, raw_name: bytes, sym_ptr: int, num_syms: int
) -> str:
    trimmed = raw_name.split(b"\x00", 1)[0]
    if len(trimmed) > 1 and trimmed[0] == 0x2F and trimmed[1:].isdigit() and sym_ptr > 0:
        str_tab_off = sym_ptr + num_syms * 18
        if str_tab_off + 4 <= file_size:
            str_tab_size = _U32_LE.unpack_from(mm, str_tab_off)[0]
            rel = int(trimmed[1:])
            if 4 <= rel < str_tab_size:
                start = str_tab_off + rel
                limit = min(file_size, str_tab_off + str_tab_size, start + 256)
                if start < limit:
                    end = mm.find(b"\x00", start, limit)
                    blob = mm[start : (end if end != -1 else limit)]
                    if blob:
                        return blob.decode("utf-8", "replace")
    return trimmed.decode("utf-8", "replace")


def _build_rva_spans(
    mm: mmap.mmap,
    file_size: int,
    sec_table_off: int,
    num_sections: int,
    sec_align: int,
    file_align: int,
) -> list[tuple[int, int, int, bool]]:
    """Precompute `(va_lo, va_hi, raw_minus_va_bias, is_unmapped_bss)` per section."""
    raw_secs: list[tuple[int, int, int, int]] = []
    unpack_sec = _SEC_HDR_STRUCT.unpack_from
    for idx in range(num_sections):
        _name, vsize, va, raw_size, raw_ptr, _chars = unpack_sec(mm, sec_table_off + idx * 40)
        raw_secs.append((va, vsize, raw_size, raw_ptr))

    eff_align = file_align if sec_align < 0x1000 else sec_align
    spans: list[tuple[int, int, int, bool]] = []
    for idx, (va, vsize, raw_size, raw_ptr) in enumerate(raw_secs):
        va_adj = (va // eff_align) * eff_align if (eff_align and va % eff_align) else va
        ptrd_adj = va if (sec_align < 0x1000 and raw_ptr == va) else (raw_ptr & ~0x1FF)
        span = vsize if file_size - ptrd_adj < raw_size else raw_size if raw_size >= vsize else vsize
        if idx + 1 < num_sections:
            next_va = raw_secs[idx + 1][0]
            if next_va > va and va_adj + span > next_va:
                span = next_va - va_adj
        is_bss = raw_size == 0 and raw_ptr == 0
        if span > 0:
            spans.append((va_adj, va_adj + span, ptrd_adj - va_adj, is_bss))
    return spans


def _import_data_dir(
    mm: mmap.mmap, is_pe64: bool, opt_off: int, size_of_opt: int
) -> tuple[int, int]:
    dd_rel = 112 if is_pe64 else 96
    rva_cnt_off = opt_off + (108 if is_pe64 else 92)
    declared_dirs = _U32_LE.unpack_from(mm, rva_cnt_off)[0]
    avail_dirs = (size_of_opt - dd_rel) // 8
    num_dirs = declared_dirs if declared_dirs < avail_dirs else avail_dirs
    if num_dirs <= _IMAGE_DIRECTORY_ENTRY_IMPORT:
        return 0, 0
    entry_off = opt_off + dd_rel + _IMAGE_DIRECTORY_ENTRY_IMPORT * 8
    return _DATA_DIR_STRUCT.unpack_from(mm, entry_off)


@REG.tool
def mmap_pe_imports(
    f: Annotated[tools_re.ArtifactPath, Domain("pe")],
) -> Annotated[ImportsDoc, NonEmpty(), Domain("pe:imports")]:
    """Zero-copy mmap PE32/PE32+ import directory parser returning shared ImportsDoc."""
    path = Path(str(f))
    fd, mm, file_size = _open_ro_mmap(path)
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
        ) = _parse_headers(mm, file_size, path.name)

        import_rva, _import_size = _import_data_dir(mm, is_pe64, opt_off, size_of_opt)
        if import_rva == 0:
            return ImportsDoc.from_dll_map({})

        spans = _build_rva_spans(mm, file_size, sec_table_off, num_sections, sec_align, file_align)

        # Single-slot last-section cache eliminates repeated linear scans across IAT/ILT walks.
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

        ptr_size = 8 if is_pe64 else 4
        unpack_thunk = _U64_LE.unpack_from if is_pe64 else _U32_LE.unpack_from
        ord_flag = _ORDINAL_FLAG64 if is_pe64 else _ORDINAL_FLAG32
        rva_mask = 0x7FFFFFFFFFFFFFFF if is_pe64 else 0x7FFFFFFF

        def parse_thunk_array(table_rva: int, budget: int) -> list[str] | None:
            start_off = rva_to_off(table_rva)
            if start_off is None or start_off + ptr_size > file_size:
                return None
            out: list[str] = []
            invalid_names = 0
            limit = budget if budget < _MAX_THUNKS_PER_DLL else _MAX_THUNKS_PER_DLL
            for idx in range(limit):
                entry_off = rva_to_off(table_rva + idx * ptr_size)
                if entry_off is None or entry_off + ptr_size > file_size:
                    return out if out else None
                val = unpack_thunk(mm, entry_off)[0]
                if val == 0:
                    break
                if val & ord_flag:
                    out.append(f"#{val & 0xFFFF}")
                    continue
                hn_rva = val & rva_mask
                if hn_rva > 0xFFFFFFFF:
                    return out if out else None
                name_off = rva_to_off(hn_rva + 2)
                if name_off is None or name_off >= file_size:
                    return out if out else None
                stop = name_off + _MAX_SYMBOL_NAME_LEN
                if stop > file_size:
                    stop = file_size
                nul = mm.find(b"\x00", name_off, stop)
                raw_sym = mm[name_off : (nul if nul != -1 else stop)]
                if not raw_sym or raw_sym.translate(None, _VALID_FUNC_BYTES):
                    invalid_names += 1
                    if invalid_names > 1000 and not out:
                        return None
                    continue
                out.append(raw_sym.decode("ascii"))
            return out

        dumped: dict[str, list[str]] = {}
        total_imports = 0
        error_count = 0
        unpack_desc = _IMP_DESC_STRUCT.unpack_from

        for desc_idx in range(_MAX_IMPORT_DESCRIPTORS):
            if total_imports >= _MAX_TOTAL_IMPORTS:
                break
            cur_desc_rva = import_rva + desc_idx * 20
            desc_off = rva_to_off(cur_desc_rva)
            if desc_off is None or desc_off + 20 > file_size:
                break
            oft, ts, fc, name_rva, ft = unpack_desc(mm, desc_off)
            if not (oft or ts or fc or name_rva or ft):
                break

            remaining = _MAX_TOTAL_IMPORTS - total_imports
            syms: list[str] | None = None
            if oft != 0:
                syms = parse_thunk_array(oft, remaining)
            if not syms and ft != 0 and ft != oft:
                syms = parse_thunk_array(ft, remaining)
            if not syms:
                error_count += 1
                if error_count > 5:
                    break
                continue

            dll_off = rva_to_off(name_rva)
            if dll_off is None or dll_off >= file_size:
                dll = "*invalid*"
            else:
                dll_stop = dll_off + _MAX_DLL_NAME_LEN
                if dll_stop > file_size:
                    dll_stop = file_size
                dll_nul = mm.find(b"\x00", dll_off, dll_stop)
                raw_dll = mm[dll_off : (dll_nul if dll_nul != -1 else dll_stop)]
                if not raw_dll or raw_dll.translate(None, _VALID_DLL_BYTES):
                    dll = "*invalid*"
                else:
                    dll = raw_dll.decode("ascii")

            dumped.setdefault(dll, []).extend(syms)
            total_imports += len(syms)

        return ImportsDoc.from_dll_map(dumped)
    finally:
        mm.close()
        os.close(fd)


@REG.tool
def mmap_pe_sections(
    f: Annotated[tools_re.ArtifactPath, Domain("pe")],
) -> Annotated[SectionsDoc, NonEmpty(), Domain("pe:sections")]:
    """Zero-copy mmap COFF section header parser returning SectionsDoc."""
    path = Path(str(f))
    fd, mm, file_size = _open_ro_mmap(path)
    try:
        (
            _is_pe64,
            num_sections,
            sym_ptr,
            num_syms,
            _opt_off,
            _size_of_opt,
            sec_table_off,
            image_base,
            _sec_align,
            _file_align,
            _size_of_headers,
        ) = _parse_headers(mm, file_size, path.name)

        if num_sections == 0:
            raise RuntimeError(f"{path.name}: PE header declares 0 COFF sections")

        sections: list[SectionEntry] = []
        unpack_sec = _SEC_HDR_STRUCT.unpack_from
        for idx in range(num_sections):
            raw_name, vsize, va, raw_size, raw_ptr, chars = unpack_sec(
                mm, sec_table_off + idx * 40
            )
            name = _decode_section_name(mm, file_size, raw_name, sym_ptr, num_syms)
            perm = (
                ("r" if chars & _IMAGE_SCN_MEM_READ else "")
                + ("w" if chars & _IMAGE_SCN_MEM_WRITE else "")
                + ("x" if chars & _IMAGE_SCN_MEM_EXECUTE else "")
            )
            flags: list[str] = []
            if chars & _IMAGE_SCN_CNT_CODE:
                flags.append("CNT_CODE")
            if chars & _IMAGE_SCN_CNT_INITIALIZED_DATA:
                flags.append("CNT_INITIALIZED_DATA")
            if chars & _IMAGE_SCN_CNT_UNINITIALIZED_DATA:
                flags.append("CNT_UNINITIALIZED_DATA")
            if chars & _IMAGE_SCN_MEM_DISCARDABLE:
                flags.append("MEM_DISCARDABLE")

            sections.append(
                SectionEntry(
                    name=name,
                    size=raw_size,
                    vsize=vsize,
                    paddr=raw_ptr,
                    vaddr=image_base + va,
                    perm=perm,
                    flags=flags,
                )
            )
        return SectionsDoc(sections=sections)
    finally:
        mm.close()
        os.close(fd)


tools_re.TOOL_P90["mmap_pe_imports"] = None
tools_re.TOOL_P90["mmap_pe_sections"] = None
