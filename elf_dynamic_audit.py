"""elf_dynamic_audit.py -- Zero-copy mmap + LIEF ELF security hardening & dynamic import auditor.

Audits ELF32/ELF64 (LE/BE) binaries in sub-millisecond time without external CLI spawns:
  - NX / Executable Stack (`PT_GNU_STACK` with `PF_X`) & RWX `PT_LOAD` segments
  - PIE / ASLR (`ET_EXEC` vs `ET_DYN`)
  - Full / Partial / No `RELRO` (`PT_GNU_RELRO` + `DT_BIND_NOW` / `DF_BIND_NOW` / `DF_1_NOW`)
  - Stack Canary (`__stack_chk_fail` / `__stack_chk_guard` / `__intel_security_cookie`)
  - `DT_RPATH` / `DT_RUNPATH` library hijack vectors & suspicious `DT_NEEDED` paths
  - Suspicious dynamic imports (`ptrace`, `memfd_create`, `execveat`, `process_vm_writev`,
    `dlopen`, `dlsym`, `mprotect`, `system`, `popen`, `execve`)
"""
import importlib
import mmap
import os
import struct
import threading
from pathlib import Path
from typing import Annotated, Any

import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

_ELF_MAGIC = b"\x7fELF"
_ET_EXEC = 2
_ET_DYN = 3

_PT_LOAD = 1
_PT_DYNAMIC = 2
_PT_GNU_STACK = 0x6474E551
_PT_GNU_RELRO = 0x6474E552

_PF_X = 0x1
_PF_W = 0x2

_DT_NULL = 0
_DT_NEEDED = 1
_DT_STRTAB = 5
_DT_SYMTAB = 6
_DT_STRSZ = 10
_DT_RPATH = 15
_DT_BIND_NOW = 24
_DT_RUNPATH = 29
_DT_FLAGS = 30
_DT_FLAGS_1 = 0x6FFFFFFB

_DF_BIND_NOW = 0x8
_DF_1_NOW = 0x1

_SHT_DYNSYM = 11
_SHT_STRTAB = 3

_U16 = {"<": struct.Struct("<H"), ">": struct.Struct(">H")}
_U32 = {"<": struct.Struct("<I"), ">": struct.Struct(">I")}
_U64 = {"<": struct.Struct("<Q"), ">": struct.Struct(">Q")}
_HH = {"<": struct.Struct("<HH"), ">": struct.Struct(">HH")}
_HHH = {"<": struct.Struct("<HHH"), ">": struct.Struct(">HHH")}
_PHDR32 = {"<": struct.Struct("<8I"), ">": struct.Struct(">8I")}
_PHDR64 = {"<": struct.Struct("<IIQQQQQQ"), ">": struct.Struct(">IIQQQQQQ")}
_SHDR32 = {"<": struct.Struct("<10I"), ">": struct.Struct(">10I")}
_SHDR64 = {"<": struct.Struct("<IIQQQQIIQQ"), ">": struct.Struct(">IIQQQQIIQQ")}
_DYN32 = {"<": struct.Struct("<iI"), ">": struct.Struct(">iI")}
_DYN64 = {"<": struct.Struct("<qQ"), ">": struct.Struct(">qQ")}
_SYM32 = {"<": struct.Struct("<IIIBBH"), ">": struct.Struct(">IIIBBH")}
_SYM64 = {"<": struct.Struct("<IBBHQQ"), ">": struct.Struct(">IBBHQQ")}

_MAX_PHDRS = 512
_MAX_SHDRS = 65536
_MAX_DYN_ENTRIES = 4096
_MAX_DYNSYMS = 65536
_MAX_STRTAB_BYTES = 16 * 1024 * 1024

_CANARY_SYMS = frozenset({
    "__stack_chk_fail",
    "__stack_chk_fail_local",
    "__stack_chk_guard",
    "__intel_security_cookie",
})
_HIGH_RISK_IMPORTS = frozenset({
    "ptrace",
    "memfd_create",
    "execveat",
    "process_vm_writev",
    "process_vm_readv",
})
_DYNAMIC_RWX_IMPORTS = frozenset({
    "dlopen",
    "dlsym",
    "dlmopen",
    "mprotect",
    "mmap",
    "mmap64",
})
_COMMAND_EXEC_IMPORTS = frozenset({
    "system",
    "popen",
    "execve",
    "execl",
    "execlp",
    "execvp",
    "execvpe",
    "posix_spawn",
})
_WATCHED_IMPORTS = _CANARY_SYMS | _HIGH_RISK_IMPORTS | _DYNAMIC_RWX_IMPORTS | _COMMAND_EXEC_IMPORTS

_LIEF_LOCK = threading.Lock()
_LIEF_MOD: Any = None
_LIEF_PROBED = False


def _get_lief() -> Any:
    global _LIEF_MOD, _LIEF_PROBED
    if _LIEF_PROBED:
        return _LIEF_MOD
    with _LIEF_LOCK:
        if not _LIEF_PROBED:
            try:
                _LIEF_MOD = importlib.import_module("lief")
            except ImportError:
                _LIEF_MOD = None
            _LIEF_PROBED = True
    return _LIEF_MOD


def _vaddr_to_offset(vaddr: int, loads: list[tuple[int, int, int]]) -> int | None:
    """Translate virtual address using PT_LOAD (p_vaddr, p_offset, p_filesz) tuples."""
    for p_vaddr, p_offset, p_filesz in loads:
        if p_vaddr <= vaddr < p_vaddr + p_filesz:
            return p_offset + (vaddr - p_vaddr)
    return None


def _read_cstr(buf: bytes, off: int) -> str:
    if off < 0 or off >= len(buf):
        return ""
    nul = buf.find(b"\x00", off)
    raw = buf[off:nul] if nul != -1 else buf[off:]
    return raw.decode("utf-8", "replace")


def _is_hijackable_rpath(val: str) -> bool:
    for entry in val.split(":"):
        e = entry.strip()
        if not e or e == "." or e.startswith("./") or "/../" in e or e.endswith("/.."):
            return True
        low = e.lower()
        if low.startswith(("/tmp", "/var/tmp", "/dev/shm", "/home/", "/data/local/tmp")):
            return True
    return False


def _lief_supplement_symbols(path: Path) -> tuple[set[str], list[str], list[str], list[str]]:
    """Fallback dynamic symbol/rpath extraction via C++ LIEF when section headers are stripped."""
    lief = _get_lief()
    if lief is None:
        return set(), [], [], []
    with _LIEF_LOCK:
        try:
            cfg = lief.ELF.ParserConfig()
            cfg.parse_symtab_symbols = False
            cfg.parse_relocations = False
            cfg.parse_notes = False
            cfg.parse_overlay = False
            binary = lief.ELF.parse(str(path), cfg)
        except Exception:
            return set(), [], [], []
        if binary is None:
            return set(), [], [], []
        syms: set[str] = set()
        for sym in binary.dynamic_symbols:
            if sym.name:
                syms.add(sym.name.split("@", 1)[0])
        needed = [str(lib) for lib in binary.libraries]
        rpaths: list[str] = []
        runpaths: list[str] = []
        for entry in binary.dynamic_entries:
            tag = entry.tag
            if tag == lief.ELF.DynamicEntry.TAG.RPATH:
                rpaths.append(str(getattr(entry, "name", "") or ""))
            elif tag == lief.ELF.DynamicEntry.TAG.RUNPATH:
                runpaths.append(str(getattr(entry, "name", "") or ""))
        return syms, needed, rpaths, runpaths


def _audit_elf_mmap(mm: mmap.mmap, file_size: int, path: Path) -> FindingsDoc:
    if file_size < 52 or mm[:4] != _ELF_MAGIC:
        raise RuntimeError(f"audit_elf_hardening: {path.name} is not a valid ELF binary")

    ei_class = mm[4]
    ei_data = mm[5]
    if ei_data == 1:
        endian = "<"
    elif ei_data == 2:
        endian = ">"
    else:
        raise RuntimeError(f"audit_elf_hardening: unsupported EI_DATA={ei_data} in {path.name}")

    e_type = _U16[endian].unpack_from(mm, 16)[0]
    if ei_class == 1:
        e_phoff = _U32[endian].unpack_from(mm, 28)[0]
        e_shoff = _U32[endian].unpack_from(mm, 32)[0]
        e_phentsize, e_phnum = _HH[endian].unpack_from(mm, 42)
        e_shentsize, e_shnum, _e_shstrndx = _HHH[endian].unpack_from(mm, 46)
        phdr_s = _PHDR32[endian]
        shdr_s = _SHDR32[endian]
        dyn_s = _DYN32[endian]
        sym_s = _SYM32[endian]
        min_ph, min_sh, dyn_sz, sym_sz = 32, 40, 8, 16
    elif ei_class == 2:
        if file_size < 64:
            raise RuntimeError(f"audit_elf_hardening: truncated ELF64 header in {path.name}")
        e_phoff = _U64[endian].unpack_from(mm, 32)[0]
        e_shoff = _U64[endian].unpack_from(mm, 40)[0]
        e_phentsize, e_phnum = _HH[endian].unpack_from(mm, 54)
        e_shentsize, e_shnum, _e_shstrndx = _HHH[endian].unpack_from(mm, 58)
        phdr_s = _PHDR64[endian]
        shdr_s = _SHDR64[endian]
        dyn_s = _DYN64[endian]
        sym_s = _SYM64[endian]
        min_ph, min_sh, dyn_sz, sym_sz = 56, 64, 16, 24
    else:
        raise RuntimeError(f"audit_elf_hardening: unsupported EI_CLASS={ei_class} in {path.name}")

    # 1. Walk program headers: PT_LOAD, PT_DYNAMIC, PT_GNU_STACK, PT_GNU_RELRO
    loads: list[tuple[int, int, int]] = []
    dyn_off = 0
    dyn_filesz = 0
    has_gnu_relro = False
    exec_stack = False
    rwx_load_count = 0

    if e_phoff > 0 and e_phnum > 0 and min_ph <= e_phentsize <= 1024:
        ph_count = min(e_phnum, _MAX_PHDRS)
        if e_phoff + ph_count * e_phentsize <= file_size:
            unpack_ph = phdr_s.unpack_from
            for idx in range(ph_count):
                row = unpack_ph(mm, e_phoff + idx * e_phentsize)
                if ei_class == 1:
                    p_type, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, p_flags, _p_align = row
                else:
                    p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = row
                if p_type == _PT_LOAD:
                    loads.append((p_vaddr, p_offset, p_filesz))
                    if (p_flags & (_PF_W | _PF_X)) == (_PF_W | _PF_X):
                        rwx_load_count += 1
                elif p_type == _PT_DYNAMIC:
                    dyn_off, dyn_filesz = p_offset, p_filesz
                elif p_type == _PT_GNU_STACK:
                    if p_flags & _PF_X:
                        exec_stack = True
                elif p_type == _PT_GNU_RELRO:
                    has_gnu_relro = True

    # 2. Walk PT_DYNAMIC entries
    has_dynamic = dyn_off > 0 and dyn_filesz >= dyn_sz and dyn_off + dyn_filesz <= file_size
    has_bind_now = False
    dt_needed_offs: list[int] = []
    dt_rpath_offs: list[int] = []
    dt_runpath_offs: list[int] = []
    dt_strtab_va = 0
    dt_strsz = 0

    if has_dynamic:
        unpack_dyn = dyn_s.unpack_from
        max_entries = min(dyn_filesz // dyn_sz, _MAX_DYN_ENTRIES)
        for idx in range(max_entries):
            d_tag, d_val = unpack_dyn(mm, dyn_off + idx * dyn_sz)
            if d_tag == _DT_NULL:
                break
            if d_tag == _DT_BIND_NOW or d_tag == _DT_FLAGS and (d_val & _DF_BIND_NOW) or d_tag == _DT_FLAGS_1 and (d_val & _DF_1_NOW):
                has_bind_now = True
            elif d_tag == _DT_NEEDED:
                dt_needed_offs.append(d_val)
            elif d_tag == _DT_RPATH:
                dt_rpath_offs.append(d_val)
            elif d_tag == _DT_RUNPATH:
                dt_runpath_offs.append(d_val)
            elif d_tag == _DT_STRTAB:
                dt_strtab_va = d_val
            elif d_tag == _DT_STRSZ:
                dt_strsz = d_val

    # Resolve DT_STRTAB bytes for DT_NEEDED / DT_RPATH / DT_RUNPATH
    dynstr_bytes = b""
    if dt_strtab_va and 0 < dt_strsz <= _MAX_STRTAB_BYTES:
        str_off = _vaddr_to_offset(dt_strtab_va, loads)
        if str_off is not None and str_off + dt_strsz <= file_size:
            dynstr_bytes = mm[str_off : str_off + dt_strsz]

    needed_libs = [_read_cstr(dynstr_bytes, o) for o in dt_needed_offs if dynstr_bytes]
    rpaths = [_read_cstr(dynstr_bytes, o) for o in dt_rpath_offs if dynstr_bytes]
    runpaths = [_read_cstr(dynstr_bytes, o) for o in dt_runpath_offs if dynstr_bytes]

    # 3. Walk .dynsym + linked .dynstr via section headers (zero-copy fast path)
    imported_syms: set[str] = set()
    all_dynsym_count = 0
    found_dynsym_section = False

    if e_shoff > 0 and e_shnum > 0 and min_sh <= e_shentsize <= 4096:
        sh_count = min(e_shnum, _MAX_SHDRS)
        if e_shoff + sh_count * e_shentsize <= file_size:
            unpack_sh = shdr_s.unpack_from
            for idx in range(sh_count):
                sh = unpack_sh(mm, e_shoff + idx * e_shentsize)
                sh_type, sh_offset, sh_size, sh_link, sh_entsize = sh[1], sh[4], sh[5], sh[6], sh[9]
                if sh_type != _SHT_DYNSYM:
                    continue
                found_dynsym_section = True
                if sh_link >= sh_count:
                    break
                str_sh = unpack_sh(mm, e_shoff + sh_link * e_shentsize)
                if str_sh[1] != _SHT_STRTAB:
                    break
                s_off, s_size = str_sh[4], str_sh[5]
                if s_off + s_size > file_size or s_size > _MAX_STRTAB_BYTES:
                    break
                strtab = mm[s_off : s_off + s_size]
                if not dynstr_bytes:
                    dynstr_bytes = strtab
                    needed_libs = [_read_cstr(dynstr_bytes, o) for o in dt_needed_offs]
                    rpaths = [_read_cstr(dynstr_bytes, o) for o in dt_rpath_offs]
                    runpaths = [_read_cstr(dynstr_bytes, o) for o in dt_runpath_offs]
                stride = sh_entsize if sh_entsize >= sym_sz else sym_sz
                if sh_offset + sh_size > file_size or stride <= 0:
                    break
                n_syms = min(sh_size // stride, _MAX_DYNSYMS)
                all_dynsym_count = n_syms
                unpack_sym = sym_s.unpack_from
                strtab_len = len(strtab)
                for s_idx in range(n_syms):
                    sym = unpack_sym(mm, sh_offset + s_idx * stride)
                    st_name = sym[0]
                    st_shndx = sym[5] if ei_class == 1 else sym[3]
                    if st_shndx != 0 or st_name == 0 or st_name >= strtab_len:
                        continue
                    nul = strtab.find(b"\x00", st_name)
                    raw_sym = strtab[st_name:nul] if nul != -1 else strtab[st_name:]
                    if not raw_sym:
                        continue
                    sym_name = raw_sym.decode("utf-8", "replace").split("@", 1)[0]
                    if sym_name in _WATCHED_IMPORTS:
                        imported_syms.add(sym_name)
                break

    # Fallback to LIEF if stripped of section headers but dynamic table exists
    if not found_dynsym_section and has_dynamic:
        lief_syms, lief_needed, lief_rpaths, lief_runpaths = _lief_supplement_symbols(path)
        all_dynsym_count = len(lief_syms)
        imported_syms.update(lief_syms & _WATCHED_IMPORTS)
        if not needed_libs:
            needed_libs = lief_needed
        if not rpaths:
            rpaths = lief_rpaths
        if not runpaths:
            runpaths = lief_runpaths

    # 4. Assemble findings
    findings: list[Finding] = []
    if exec_stack:
        findings.append(Finding(
            rule="elf.hardening.exec_stack",
            severity="high",
            message="ELF PT_GNU_STACK is executable (NX disabled)",
            evidence={"pt_gnu_stack_exec": True},
        ))
    if rwx_load_count > 0:
        findings.append(Finding(
            rule="elf.hardening.rwx_segment",
            severity="high",
            message=f"{rwx_load_count} writable+executable (RWX) PT_LOAD segment(s) present",
            evidence={"rwx_segments": rwx_load_count},
        ))
    if e_type == _ET_EXEC:
        findings.append(Finding(
            rule="elf.hardening.no_pie",
            severity="medium",
            message="ELF executable is non-PIE (ET_EXEC, fixed load address)",
            evidence={"e_type": "ET_EXEC"},
        ))
    if has_dynamic:
        if not has_gnu_relro:
            findings.append(Finding(
                rule="elf.hardening.no_relro",
                severity="medium",
                message="ELF dynamic binary has no PT_GNU_RELRO segment (GOT writable)",
                evidence={"relro": "none"},
            ))
        elif not has_bind_now:
            findings.append(Finding(
                rule="elf.hardening.partial_relro",
                severity="low",
                message="ELF binary has Partial RELRO (PT_GNU_RELRO without BIND_NOW)",
                evidence={"relro": "partial"},
            ))

    if all_dynsym_count > 0 and not (_CANARY_SYMS & imported_syms):
        findings.append(Finding(
            rule="elf.hardening.no_canary",
            severity="low",
            message="no stack canary symbol (__stack_chk_fail / __stack_chk_guard) in dynamic imports",
            evidence={"dynsym_count": all_dynsym_count},
        ))

    rpath_clean = [r for r in rpaths if r]
    runpath_clean = [r for r in runpaths if r]
    hijack_entries = [r for r in (rpath_clean + runpath_clean) if _is_hijackable_rpath(r)]
    if hijack_entries:
        findings.append(Finding(
            rule="elf.dynamic.rpath_hijack",
            severity="high",
            message="ELF DT_RPATH/DT_RUNPATH contains relative or world-writable directory (library hijack risk)",
            evidence={"rpath": rpath_clean[:5], "runpath": runpath_clean[:5], "hijackable": hijack_entries[:5]},
        ))
    elif rpath_clean:
        findings.append(Finding(
            rule="elf.dynamic.rpath_present",
            severity="medium",
            message="ELF declares legacy DT_RPATH (overrides LD_LIBRARY_PATH)",
            evidence={"rpath": rpath_clean[:5]},
        ))

    high_imp = sorted(_HIGH_RISK_IMPORTS & imported_syms)
    rwx_imp = sorted(_DYNAMIC_RWX_IMPORTS & imported_syms)
    cmd_imp = sorted(_COMMAND_EXEC_IMPORTS & imported_syms)
    if high_imp or cmd_imp or len(rwx_imp) >= 2:
        findings.append(Finding(
            rule="elf.dynamic.suspicious_imports",
            severity="high" if high_imp else "medium",
            message="ELF imports sensitive process/memory/dynamic-loading APIs",
            evidence={
                "high_risk": high_imp,
                "dynamic_rwx": rwx_imp,
                "command_exec": cmd_imp,
                "needed": needed_libs[:10],
            },
        ))

    return FindingsDoc(findings=findings, authority="enrichment")


@REG.tool
def audit_elf_hardening(
    f: Annotated[tools_re.ArtifactPath, Domain("elf")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:elf_hardening")]:
    """Enrichment ELF32/ELF64 hardening (NX, PIE, RELRO, Canary, RPATH) & dynamic import audit."""
    path = Path(str(f))
    fd = os.open(os.fspath(path), os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        file_size = os.fstat(fd).st_size
        if file_size < 52:
            raise RuntimeError(f"audit_elf_hardening: {path.name} too small ({file_size}B < 52B)")
        mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
    except Exception:
        os.close(fd)
        raise

    try:
        return _audit_elf_mmap(mm, file_size, path)
    finally:
        mm.close()
        os.close(fd)


# Measured empirically in latency_ledger.jsonl (zero hardcoded p90s).
tools_re.TOOL_P90["audit_elf_hardening"] = None
