"""fast_elf_macho_mmap.py -- zero-copy mmap ELF32/64 & Mach-O 32/64/FAT section parsers.

Eliminates subprocess spawn overhead (rz-bin.exe ~200ms) on Mach-O and stream/object
allocation overhead on large ELFs (e.g. 96MB .so) by reading only header pages via
OS virtual-memory mmap and pre-compiled struct.Struct.unpack_from.
"""
import mmap
import os
import struct
from pathlib import Path
from typing import Annotated

import tools_re
from models import SectionEntry, SectionsDoc
from typed_graph import REG, Domain, NonEmpty

_ELF_MAGIC = b"\x7fELF"
_SHT_NULL = 0
_SHT_NOBITS = 8
_SHN_XINDEX = 0xFFFF
# Indexed by (sh_flags & 0x5) where SHF_WRITE=0x1, SHF_EXECINSTR=0x4.
_ELF_PERM_LUT = ("r", "rw", "", "", "rx", "rwx")

_U32 = {"<": struct.Struct("<I"), ">": struct.Struct(">I")}
_U64 = {"<": struct.Struct("<Q"), ">": struct.Struct(">Q")}
_HHH = {"<": struct.Struct("<HHH"), ">": struct.Struct(">HHH")}
_SHDR32 = {"<": struct.Struct("<10I"), ">": struct.Struct(">10I")}
_SHDR64 = {"<": struct.Struct("<IIQQQQIIQQ"), ">": struct.Struct(">IIQQQQIIQQ")}

_LC_SEGMENT = 0x1
_LC_SEGMENT_64 = 0x19
_MACHO_ZEROFILL_TYPES = frozenset({0x1, 0xC, 0x12})  # S_ZEROFILL, S_GB_ZEROFILL, S_THREAD_LOCAL_ZEROFILL
# Indexed by (initprot & 0x7) where VM_PROT_READ=1, WRITE=2, EXECUTE=4.
_MACHO_PERM_LUT = ("", "r", "w", "rw", "x", "rx", "wx", "rwx")

_MACHO_SINGLE_MAGICS: dict[bytes, tuple[bool, str]] = {
    b"\xfe\xed\xfa\xcf": (True, ">"),   # MH_MAGIC_64 (big-endian 64)
    b"\xcf\xfa\xed\xfe": (True, "<"),   # MH_CIGAM_64 (little-endian 64)
    b"\xfe\xed\xfa\xce": (False, ">"),  # MH_MAGIC    (big-endian 32)
    b"\xce\xfa\xed\xfe": (False, "<"),  # MH_CIGAM    (little-endian 32)
}
_MACHO_FAT_MAGICS: dict[bytes, tuple[bool, str]] = {
    b"\xca\xfe\xba\xbe": (False, ">"),  # FAT_MAGIC    (big-endian 32-bit arch records)
    b"\xbe\xba\xfe\xca": (False, "<"),  # FAT_CIGAM    (little-endian 32-bit arch records)
    b"\xca\xfe\xba\xbf": (True, ">"),   # FAT_MAGIC_64 (big-endian 64-bit arch records)
    b"\xbf\xba\xfe\xca": (True, "<"),   # FAT_CIGAM_64 (little-endian 64-bit arch records)
}

_MHDR = {"<": struct.Struct("<7I"), ">": struct.Struct(">7I")}
_LC_HDR = {"<": struct.Struct("<II"), ">": struct.Struct(">II")}
_SEG32_BODY = {"<": struct.Struct("<16s8I"), ">": struct.Struct(">16s8I")}
_SEC32 = {"<": struct.Struct("<16s16s9I"), ">": struct.Struct(">16s16s9I")}
_SEG64_BODY = {"<": struct.Struct("<16s4Q4I"), ">": struct.Struct(">16s4Q4I")}
_SEC64 = {"<": struct.Struct("<16s16s2Q8I"), ">": struct.Struct(">16s16s2Q8I")}
_FAT_ARCH32 = {"<": struct.Struct("<5I"), ">": struct.Struct(">5I")}
_FAT_ARCH64 = {"<": struct.Struct("<IIQQII"), ">": struct.Struct(">IIQQII")}


def _cstr16(raw: bytes) -> str:
    nul = raw.find(b"\x00")
    if nul != -1:
        raw = raw[:nul]
    return raw.decode("utf-8", "replace")


def _open_ro_mmap(path: str | os.PathLike[str], label: str, min_size: int) -> tuple[int, mmap.mmap, int]:
    p = Path(str(path))
    fd = os.open(os.fspath(p), os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        file_size = os.fstat(fd).st_size
        if file_size < min_size:
            raise RuntimeError(f"{label}: {p.name} too small ({file_size}B < {min_size}B)")
        mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
    except Exception:
        os.close(fd)
        raise
    return fd, mm, file_size


def _parse_elf_mmap(mm: mmap.mmap, file_size: int, name_hint: str) -> SectionsDoc:
    if mm[:4] != _ELF_MAGIC:
        raise RuntimeError(f"mmap_elf_sections: {name_hint} missing ELF magic")

    ei_class = mm[4]
    ei_data = mm[5]
    if ei_data == 1:
        endian = "<"
    elif ei_data == 2:
        endian = ">"
    else:
        raise RuntimeError(f"mmap_elf_sections: unsupported EI_DATA={ei_data} in {name_hint}")

    if ei_class == 1:
        e_shoff = _U32[endian].unpack_from(mm, 32)[0]
        e_shentsize, e_shnum, e_shstrndx = _HHH[endian].unpack_from(mm, 46)
        min_shent = 40
        shdr_struct = _SHDR32[endian]
    elif ei_class == 2:
        if file_size < 64:
            raise RuntimeError(f"mmap_elf_sections: truncated ELF64 header in {name_hint}")
        e_shoff = _U64[endian].unpack_from(mm, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = _HHH[endian].unpack_from(mm, 58)
        min_shent = 64
        shdr_struct = _SHDR64[endian]
    else:
        raise RuntimeError(f"mmap_elf_sections: unsupported EI_CLASS={ei_class} in {name_hint}")

    if e_shoff == 0:
        raise RuntimeError(f"mmap_elf_sections: {name_hint} has no section header table (e_shoff=0)")
    if e_shentsize < min_shent or e_shentsize > 4096:
        raise RuntimeError(f"mmap_elf_sections: invalid e_shentsize={e_shentsize} in {name_hint}")

    # ELF gABI extended numbering: shnum==0 -> shdr[0].sh_size; shstrndx==SHN_XINDEX -> shdr[0].sh_link.
    if e_shnum == 0 or e_shstrndx == _SHN_XINDEX:
        if e_shoff + e_shentsize > file_size:
            raise RuntimeError(f"mmap_elf_sections: section header 0 out of bounds in {name_hint}")
        shdr0 = shdr_struct.unpack_from(mm, e_shoff)
        if e_shnum == 0:
            e_shnum = shdr0[5]
        if e_shstrndx == _SHN_XINDEX:
            e_shstrndx = shdr0[6]

    if e_shnum <= 0 or e_shnum > 65536 or e_shoff + e_shnum * e_shentsize > file_size:
        raise RuntimeError(f"mmap_elf_sections: section header table out of bounds in {name_hint}")

    shstrtab = b""
    if e_shstrndx != 0:
        if e_shstrndx >= e_shnum:
            raise RuntimeError(f"mmap_elf_sections: e_shstrndx={e_shstrndx} >= e_shnum={e_shnum} in {name_hint}")
        str_hdr = shdr_struct.unpack_from(mm, e_shoff + e_shstrndx * e_shentsize)
        str_type, str_off, str_size = str_hdr[1], str_hdr[4], str_hdr[5]
        if str_type != _SHT_NOBITS:
            if str_off < 0 or str_size < 0 or str_off + str_size > file_size:
                raise RuntimeError(f"mmap_elf_sections: .shstrtab out of bounds in {name_hint}")
            shstrtab = mm[str_off : str_off + str_size]

    strtab_len = len(shstrtab)
    unpack_shdr = shdr_struct.unpack_from
    sections: list[SectionEntry] = []
    for idx in range(e_shnum):
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, *_ = unpack_shdr(
            mm, e_shoff + idx * e_shentsize
        )
        if strtab_len and 0 <= sh_name < strtab_len:
            nul = shstrtab.find(b"\x00", sh_name)
            raw_name = shstrtab[sh_name:nul] if nul != -1 else shstrtab[sh_name:]
            sec_name = raw_name.decode("utf-8", "replace")
        else:
            sec_name = ""

        is_nobits = sh_type == _SHT_NOBITS
        sections.append(
            SectionEntry(
                name=sec_name,
                size=0 if is_nobits else sh_size,
                vsize=sh_size,
                paddr=0 if (is_nobits or sh_type == _SHT_NULL) else sh_offset,
                vaddr=sh_addr,
                perm=_ELF_PERM_LUT[sh_flags & 0x5],
            )
        )
    return SectionsDoc(sections=sections)


def _parse_macho_slice(mm: mmap.mmap, slice_off: int, slice_len: int, name_hint: str) -> SectionsDoc:
    if slice_off < 0 or slice_len < 28 or slice_off + slice_len > len(mm):
        raise RuntimeError(f"mmap_macho_sections: slice out of bounds in {name_hint}")

    magic = mm[slice_off : slice_off + 4]
    spec = _MACHO_SINGLE_MAGICS.get(magic)
    if spec is None:
        raise RuntimeError(f"mmap_macho_sections: unrecognized Mach-O magic {magic.hex()} in {name_hint}")
    is_64, endian = spec
    hdr_size = 32 if is_64 else 28
    if slice_len < hdr_size:
        raise RuntimeError(f"mmap_macho_sections: truncated Mach-O header in {name_hint}")

    _, _, _, _, ncmds, sizeofcmds, _ = _MHDR[endian].unpack_from(mm, slice_off)
    cmds_start = slice_off + hdr_size
    cmds_end = cmds_start + sizeofcmds
    if ncmds > 16384 or sizeofcmds < 0 or cmds_end > slice_off + slice_len:
        raise RuntimeError(f"mmap_macho_sections: load commands out of bounds in {name_hint}")

    unpack_lc = _LC_HDR[endian].unpack_from
    unpack_seg32 = _SEG32_BODY[endian].unpack_from
    unpack_sec32 = _SEC32[endian].unpack_from
    unpack_seg64 = _SEG64_BODY[endian].unpack_from
    unpack_sec64 = _SEC64[endian].unpack_from

    sections: list[SectionEntry] = []
    fallback_segments: list[SectionEntry] = []
    cmd_off = cmds_start

    for _ in range(ncmds):
        if cmd_off + 8 > cmds_end:
            raise RuntimeError(f"mmap_macho_sections: truncated load command header in {name_hint}")
        cmd, cmdsize = unpack_lc(mm, cmd_off)
        if cmdsize < 8 or cmd_off + cmdsize > cmds_end:
            raise RuntimeError(f"mmap_macho_sections: malformed cmdsize={cmdsize} in {name_hint}")

        if cmd == _LC_SEGMENT_64:
            if cmdsize < 72:
                raise RuntimeError(f"mmap_macho_sections: truncated LC_SEGMENT_64 in {name_hint}")
            seg_raw, vmaddr, vmsize, fileoff, filesize, _maxprot, initprot, nsects, _sflags = unpack_seg64(
                mm, cmd_off + 8
            )
            if cmdsize < 72 + nsects * 80:
                raise RuntimeError(f"mmap_macho_sections: LC_SEGMENT_64 sections overflow cmdsize in {name_hint}")
            seg_name = _cstr16(seg_raw)
            perm = _MACHO_PERM_LUT[initprot & 0x7]
            if nsects == 0:
                seg_entry = SectionEntry(
                    name=seg_name or "__SEGMENT",
                    size=filesize,
                    vsize=vmsize,
                    paddr=fileoff,
                    vaddr=vmaddr,
                    perm=perm,
                )
                if "UPX" in seg_name.upper() or (initprot & 0x6) == 0x6:
                    sections.append(seg_entry)
                elif seg_name != "__PAGEZERO" and (vmsize > 0 or filesize > 0):
                    fallback_segments.append(seg_entry)
            else:
                sec_base = cmd_off + 72
                for idx in range(nsects):
                    s_name_raw, s_seg_raw, addr, size, offset, _align, _reloff, _nreloc, sec_flags, *_ = unpack_sec64(
                        mm, sec_base + idx * 80
                    )
                    eff_seg = _cstr16(s_seg_raw) or seg_name
                    sec_name = _cstr16(s_name_raw)
                    full_name = f"{eff_seg}.{sec_name}" if (eff_seg and sec_name) else (sec_name or eff_seg)
                    is_zf = (sec_flags & 0xFF) in _MACHO_ZEROFILL_TYPES
                    sections.append(
                        SectionEntry(
                            name=full_name,
                            size=0 if is_zf else size,
                            vsize=size,
                            paddr=0 if is_zf else offset,
                            vaddr=addr,
                            perm=perm,
                        )
                    )
        elif cmd == _LC_SEGMENT:
            if cmdsize < 56:
                raise RuntimeError(f"mmap_macho_sections: truncated LC_SEGMENT in {name_hint}")
            seg_raw, vmaddr, vmsize, fileoff, filesize, _maxprot, initprot, nsects, _sflags = unpack_seg32(
                mm, cmd_off + 8
            )
            if cmdsize < 56 + nsects * 68:
                raise RuntimeError(f"mmap_macho_sections: LC_SEGMENT sections overflow cmdsize in {name_hint}")
            seg_name = _cstr16(seg_raw)
            perm = _MACHO_PERM_LUT[initprot & 0x7]
            if nsects == 0:
                seg_entry = SectionEntry(
                    name=seg_name or "__SEGMENT",
                    size=filesize,
                    vsize=vmsize,
                    paddr=fileoff,
                    vaddr=vmaddr,
                    perm=perm,
                )
                if "UPX" in seg_name.upper() or (initprot & 0x6) == 0x6:
                    sections.append(seg_entry)
                elif seg_name != "__PAGEZERO" and (vmsize > 0 or filesize > 0):
                    fallback_segments.append(seg_entry)
            else:
                sec_base = cmd_off + 56
                for idx in range(nsects):
                    s_name_raw, s_seg_raw, addr, size, offset, _align, _reloff, _nreloc, sec_flags, *_ = unpack_sec32(
                        mm, sec_base + idx * 68
                    )
                    eff_seg = _cstr16(s_seg_raw) or seg_name
                    sec_name = _cstr16(s_name_raw)
                    full_name = f"{eff_seg}.{sec_name}" if (eff_seg and sec_name) else (sec_name or eff_seg)
                    is_zf = (sec_flags & 0xFF) in _MACHO_ZEROFILL_TYPES
                    sections.append(
                        SectionEntry(
                            name=full_name,
                            size=0 if is_zf else size,
                            vsize=size,
                            paddr=0 if is_zf else offset,
                            vaddr=addr,
                            perm=perm,
                        )
                    )

        cmd_off += cmdsize

    if not sections:
        if fallback_segments:
            sections = fallback_segments
        else:
            raise RuntimeError(f"mmap_macho_sections: no sections found in {name_hint}")
    return SectionsDoc(sections=sections)


def _parse_macho_mmap(mm: mmap.mmap, file_size: int, name_hint: str) -> SectionsDoc:
    magic = mm[:4]
    if magic in _MACHO_SINGLE_MAGICS:
        return _parse_macho_slice(mm, 0, file_size, name_hint)

    fat_spec = _MACHO_FAT_MAGICS.get(magic)
    if fat_spec is None:
        raise RuntimeError(f"mmap_macho_sections: invalid Mach-O/FAT magic {magic.hex()} in {name_hint}")

    fat_is_64, fat_endian = fat_spec
    if file_size < 8:
        raise RuntimeError(f"mmap_macho_sections: truncated FAT header in {name_hint}")
    nfat_arch = _U32[fat_endian].unpack_from(mm, 4)[0]
    # Java .class shares 0xCAFEBABE with major_version >= 45 at bytes 6..8, so
    # uint32 nfat_arch is always >= 45 (or > 0xFFFF when minor != 0). Cap at 32.
    if nfat_arch == 0 or nfat_arch > 32:
        raise RuntimeError(
            f"mmap_macho_sections: invalid nfat_arch={nfat_arch} in {name_hint} (not a Universal Mach-O)"
        )

    entry_struct = _FAT_ARCH64[fat_endian] if fat_is_64 else _FAT_ARCH32[fat_endian]
    entry_size = entry_struct.size
    table_end = 8 + nfat_arch * entry_size
    if table_end > file_size:
        raise RuntimeError(f"mmap_macho_sections: FAT arch table out of bounds in {name_hint}")

    last_err: Exception | None = None
    for idx in range(nfat_arch):
        fields = entry_struct.unpack_from(mm, 8 + idx * entry_size)
        arch_off, arch_size = fields[2], fields[3]
        if arch_off < table_end or arch_size < 28 or arch_off + arch_size > file_size:
            continue
        if mm[arch_off : arch_off + 4] not in _MACHO_SINGLE_MAGICS:
            continue
        try:
            return _parse_macho_slice(mm, arch_off, arch_size, f"{name_hint}[arch#{idx}]")
        except RuntimeError as exc:
            last_err = exc

    if last_err is not None:
        raise last_err
    raise RuntimeError(f"mmap_macho_sections: no valid Mach-O architecture slice in FAT binary {name_hint}")


@REG.tool
def mmap_elf_sections(
    f: Annotated[tools_re.ArtifactPath, Domain("elf")],
) -> Annotated[SectionsDoc, NonEmpty(), Domain("elf:sections")]:
    """Zero-copy mmap ELF32/ELF64 (LE/BE) section header parser."""
    fd, mm, file_size = _open_ro_mmap(f, "mmap_elf_sections", 52)
    try:
        return _parse_elf_mmap(mm, file_size, Path(str(f)).name)
    finally:
        mm.close()
        os.close(fd)


@REG.tool
def mmap_macho_sections(
    f: Annotated[tools_re.ArtifactPath, Domain("macho")],
) -> Annotated[SectionsDoc, NonEmpty(), Domain("macho:sections")]:
    """Zero-copy mmap Mach-O 32/64 & Universal FAT section parser."""
    fd, mm, file_size = _open_ro_mmap(f, "mmap_macho_sections", 28)
    try:
        return _parse_macho_mmap(mm, file_size, Path(str(f)).name)
    finally:
        mm.close()
        os.close(fd)


tools_re.TOOL_P90["mmap_elf_sections"] = None
tools_re.TOOL_P90["mmap_macho_sections"] = None
