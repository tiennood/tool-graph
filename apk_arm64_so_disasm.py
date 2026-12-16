"""apk_arm64_so_disasm.py -- Unconditional bounded ARM64/ARM32 ELF .so disassembler for APKs.

Inspects all `lib/*/*.so` native libraries inside an Android APK strictly in-memory
(zero-copy `mmap` slices for `ZIP_STORED` libraries; bounded ZIP reads with zip-bomb
and disk-ratio guards for compressed libraries; zero disk extraction, zero external CLI
spawns). Parses ELF32/ELF64 `.init_array` constructors, `PT_DYNAMIC` `DT_INIT_ARRAY`,
and `SHT_DYNSYM` exported function virtual addresses (prioritizing `JNI_OnLoad`,
`RegisterNatives`, `hook*`, `trampoline*`, `init*`, plus top exported functions),
mapping vaddrs via `PT_LOAD` (`p_vaddr -> p_offset`) so Capstone (`CS_ARCH_ARM64` +
`CS_ARCH_ARM`, with pure-opcode 4-byte LE fallback) disassembles real entry/hook
functions inside large `.so`s in addition to `.text` / executable `PT_LOAD` head:
  - `apk.arm64.inline_hook_trampoline` (`high`, MITRE `T1574`):
      AArch64 `ADRP+ADD+BR x16/x17` or `LDR x16/x17, #imm + BR x16/x17` inline hook
      trampolines (and ARM32 `LDR pc, [pc, #-4]` / `LDR ip, [pc, #imm] + BX ip`).
  - `apk.arm64.raw_syscall_evasion` (`medium`, MITRE `T1106`):
      Direct `SVC #0` raw syscall instructions bypassing libc/ART hooks.

Standalone CLI:
    python apk_arm64_so_disasm.py [<file.apk>] [--max-insns 4096] [--compact] [--self-check]
"""
from __future__ import annotations

import argparse
import importlib
import json
import mmap
import os
import shutil
import struct
import tempfile
import threading
import zipfile
from collections.abc import Sequence
from fractions import Fraction
from pathlib import Path
from typing import Any

__all__ = [
    "SCHEMA_VERSION",
    "TOOL_NAME",
    "analyze_apk_arm64_disasm",
    "disasm_arm64_bytes",
    "main",
]

SCHEMA_VERSION = "rewb.apk_arm64_disasm.v1"
TOOL_NAME = "apk_arm64_so_disasm"

# Bounded in-memory safety caps (zero hand-tuned weights)
_DEFAULT_MAX_INSNS_PER_SO = 4096
_DEFAULT_MAX_SO = 32
_DEFAULT_MAX_DISK_RATIO = Fraction(3, 20)
_MAX_SO_READ_BYTES = 16 * 1024 * 1024
_MAX_TOTAL_INSPECT_BYTES = 128 * 1024 * 1024
_BOMB_RATIO_LIMIT = 100
_BOMB_MIN_UNCOMPRESSED = 1024 * 1024
_MAX_SAMPLE_GADGETS = 16
_MAX_INIT_ARRAY_ENTRIES = 32
_MAX_DYNSYMS = 32768
_MAX_TARGET_FUNCS = 24
_FUNC_WINDOW_INSNS = 192
_MIN_FUNC_WINDOW_INSNS = 16

# ELF constants
_ELF_MAGIC = b"\x7fELF"
_ZIP_LOCAL_HDR_MAGIC = b"PK\x03\x04"
_EM_ARM = 40
_EM_AARCH64 = 183
_PT_LOAD = 1
_PT_DYNAMIC = 2
_PF_X = 0x1
_SHF_EXECINSTR = 0x4
_SHT_STRTAB = 3
_SHT_DYNSYM = 11
_SHT_INIT_ARRAY = 14
_DT_NULL = 0
_DT_INIT_ARRAY = 25
_DT_INIT_ARRAYSZ = 27
_STT_NOTYPE = 0
_STT_FUNC = 2
_STB_GLOBAL = 1
_STB_WEAK = 2
_MAX_PHDRS = 512
_MAX_SHDRS = 4096
_MAX_DYN_ENTRIES = 2048
_MAX_SHSTRTAB_BYTES = 2 * 1024 * 1024
_MAX_DYNSTR_BYTES = 8 * 1024 * 1024

_U16 = {"<": struct.Struct("<H"), ">": struct.Struct(">H")}
_U32 = {"<": struct.Struct("<I"), ">": struct.Struct(">I")}
_U64 = {"<": struct.Struct("<Q"), ">": struct.Struct(">Q")}
_PHDR32 = {"<": struct.Struct("<8I"), ">": struct.Struct(">8I")}
_PHDR64 = {"<": struct.Struct("<IIQQQQQQ"), ">": struct.Struct("<IIQQQQQQ")}
_SHDR32 = {"<": struct.Struct("<10I"), ">": struct.Struct("<10I")}
_SHDR64 = {"<": struct.Struct("<IIQQQQIIQQ"), ">": struct.Struct("<IIQQQQIIQQ")}
_DYN32 = {"<": struct.Struct("<iI"), ">": struct.Struct(">iI")}
_DYN64 = {"<": struct.Struct("<qQ"), ">": struct.Struct(">qQ")}
_SYM32 = {"<": struct.Struct("<IIIBBH"), ">": struct.Struct(">IIIBBH")}
_SYM64 = {"<": struct.Struct("<IBBHQQ"), ">": struct.Struct(">IBBHQQ")}

_TRAMPOLINE_REGS = frozenset({"x16", "x17"})
_ARM32_IP_REGS = frozenset({"ip", "r12"})

_PRIORITY_EXACT_SYMS = frozenset({
    "JNI_OnLoad",
    "RegisterNatives",
    "JNI_OnUnload",
})
_PRIORITY_SYM_TOKENS = (
    "hook",
    "trampoline",
    "dobby",
    "frida",
    "substrate",
    "inject",
    "bypass",
    "init",
)

_CS_LOCK = threading.Lock()
_CS_MOD: Any = False


def _get_capstone() -> Any:
    global _CS_MOD  # noqa: PLW0603
    if _CS_MOD is not False:
        return _CS_MOD
    with _CS_LOCK:
        if _CS_MOD is False:
            try:
                _CS_MOD = importlib.import_module("capstone")
            except ImportError:
                _CS_MOD = None
    return _CS_MOD


def _read_cstr(buf: bytes | memoryview, offset: int, limit: int = 256) -> str:
    buf_len = len(buf)
    if offset < 0 or offset >= buf_len:
        return ""
    chunk = bytes(buf[offset : min(buf_len, offset + limit)])
    nul = chunk.find(b"\x00")
    if nul != -1:
        chunk = chunk[:nul]
    return chunk.decode("ascii", errors="replace")


def _vaddr_to_offset(
    pt_loads: list[tuple[int, int, int, int]],
    vaddr: int,
    file_size: int,
    *,
    require_exec: bool,
) -> tuple[int, int] | None:
    """Map an ELF virtual address to (file_offset, available_bytes) via PT_LOAD."""
    for p_vaddr, p_offset, p_filesz, p_flags in pt_loads:
        if require_exec and not (p_flags & _PF_X):
            continue
        if p_vaddr <= vaddr < p_vaddr + p_filesz:
            delta = vaddr - p_vaddr
            file_off = p_offset + delta
            if 0 <= file_off < file_size:
                avail = min(p_filesz - delta, file_size - file_off)
                if avail > 0:
                    return file_off, avail
    return None


def _is_priority_symbol(name: str) -> bool:
    if name in _PRIORITY_EXACT_SYMS:
        return True
    low = name.lower()
    return any(tok in low for tok in _PRIORITY_SYM_TOKENS)


def _extract_elf_disasm_plan(raw: bytes | memoryview, *, max_insns: int) -> dict[str, Any]:
    """Parse ELF32/ELF64 headers, .init_array, and SHT_DYNSYM into bounded disasm windows."""
    empty = {
        "valid_elf": False,
        "arch": "unknown",
        "bits": 0,
        "source": "",
        "windows": [],
        "targeted_funcs": [],
        "init_array_count": 0,
        "dynsym_targets_count": 0,
    }
    size = len(raw)
    if size < 52 or bytes(raw[:4]) != _ELF_MAGIC:
        return empty

    ei_class = raw[4]
    ei_data = raw[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return empty

    end = "<" if ei_data == 1 else ">"
    bits = 32 if ei_class == 1 else 64
    if bits == 64 and size < 64:
        return empty

    e_machine = _U16[end].unpack_from(raw, 18)[0]
    if e_machine == _EM_AARCH64:
        arch = "arm64"
    elif e_machine == _EM_ARM:
        arch = "arm"
    else:
        arch = f"other_{e_machine}"

    if bits == 64:
        e_phoff = _U64[end].unpack_from(raw, 32)[0]
        e_shoff = _U64[end].unpack_from(raw, 40)[0]
        e_phentsize = _U16[end].unpack_from(raw, 54)[0]
        e_phnum = _U16[end].unpack_from(raw, 56)[0]
        e_shentsize = _U16[end].unpack_from(raw, 58)[0]
        e_shnum = _U16[end].unpack_from(raw, 60)[0]
        e_shstrndx = _U16[end].unpack_from(raw, 62)[0]
        shdr_struct = _SHDR64[end]
        phdr_struct = _PHDR64[end]
        dyn_struct = _DYN64[end]
        sym_struct = _SYM64[end]
        ptr_struct = _U64[end]
        ptr_size = 8
        min_sh_sz = 64
        min_ph_sz = 56
        dyn_ent_sz = 16
        sym_ent_sz = 24
        sentinel_ptr = 0xFFFFFFFFFFFFFFFF
    else:
        e_phoff = _U32[end].unpack_from(raw, 28)[0]
        e_shoff = _U32[end].unpack_from(raw, 32)[0]
        e_phentsize = _U16[end].unpack_from(raw, 42)[0]
        e_phnum = _U16[end].unpack_from(raw, 44)[0]
        e_shentsize = _U16[end].unpack_from(raw, 46)[0]
        e_shnum = _U16[end].unpack_from(raw, 48)[0]
        e_shstrndx = _U16[end].unpack_from(raw, 50)[0]
        shdr_struct = _SHDR32[end]
        phdr_struct = _PHDR32[end]
        dyn_struct = _DYN32[end]
        sym_struct = _SYM32[end]
        ptr_struct = _U32[end]
        ptr_size = 4
        min_sh_sz = 40
        min_ph_sz = 32
        dyn_ent_sz = 8
        sym_ent_sz = 16
        sentinel_ptr = 0xFFFFFFFF

    if arch not in ("arm64", "arm"):
        return {**empty, "valid_elf": True, "arch": arch, "bits": bits}

    # 1. Collect PT_LOAD segments and optional PT_DYNAMIC location
    pt_loads: list[tuple[int, int, int, int]] = []
    pt_dynamic: tuple[int, int] | None = None
    first_exec_load: tuple[int, int, int] | None = None
    if e_phoff > 0 and e_phnum > 0 and e_phentsize >= min_ph_sz:
        ph_count = min(e_phnum, _MAX_PHDRS)
        for idx in range(ph_count):
            off = e_phoff + idx * e_phentsize
            if off + min_ph_sz > size:
                break
            if bits == 64:
                p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz = phdr_struct.unpack_from(raw, off)[:6]
            else:
                p_type, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, p_flags = phdr_struct.unpack_from(raw, off)[:7]
            if p_type == _PT_LOAD and p_filesz > 0 and p_offset < size:
                pt_loads.append((p_vaddr, p_offset, p_filesz, p_flags))
                if (p_flags & _PF_X) and first_exec_load is None:
                    first_exec_load = (p_offset, p_filesz, p_vaddr)
            elif p_type == _PT_DYNAMIC and p_filesz > 0 and p_offset < size:
                pt_dynamic = (p_offset, p_filesz)

    # 2. Parse section headers for .text, .init_array, and SHT_DYNSYM
    text_span: tuple[int, int, int, str] | None = None
    fallback_exec: tuple[int, int, int, str] | None = None
    init_array_spans: list[tuple[int, int]] = []
    dynsym_sec: tuple[int, int, int, int] | None = None  # (off, sz, entsize, link)
    sections_raw: list[tuple[int, int, int, int, int, int, int, int]] = []

    if e_shoff > 0 and e_shnum > 0 and e_shentsize >= min_sh_sz and e_shoff + min_sh_sz <= size:
        sh_count = min(e_shnum, _MAX_SHDRS)
        shstrtab: bytes | memoryview = b""
        if 0 <= e_shstrndx < sh_count:
            str_off = e_shoff + e_shstrndx * e_shentsize
            if str_off + min_sh_sz <= size:
                sh_fields = shdr_struct.unpack_from(raw, str_off)
                st_off = sh_fields[4]
                st_sz = min(sh_fields[5], _MAX_SHSTRTAB_BYTES)
                if 0 <= st_off < size and st_sz > 0:
                    shstrtab = raw[st_off : min(size, st_off + st_sz)]

        for idx in range(sh_count):
            off = e_shoff + idx * e_shentsize
            if off + min_sh_sz > size:
                break
            fields = shdr_struct.unpack_from(raw, off)
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link = fields[:7]
            sh_entsize = fields[9]
            sections_raw.append((sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_entsize))
            name = _read_cstr(shstrtab, sh_name) if shstrtab else ""

            if sh_size > 0 and sh_offset < size:
                if sh_type == _SHT_INIT_ARRAY or name == ".init_array":
                    init_array_spans.append((sh_offset, min(sh_size, size - sh_offset)))
                elif sh_type == _SHT_DYNSYM and dynsym_sec is None:
                    dynsym_sec = (sh_offset, min(sh_size, size - sh_offset), sh_entsize or sym_ent_sz, sh_link)
                elif sh_flags & _SHF_EXECINSTR:
                    if name == ".text":
                        text_span = (sh_offset, sh_size, sh_addr, ".text")
                    elif fallback_exec is None and name != ".plt":
                        fallback_exec = (sh_offset, sh_size, sh_addr, name or "exec_section")

    # 2b. Stripped ELF fallback: PT_DYNAMIC DT_INIT_ARRAY
    if not init_array_spans and pt_dynamic is not None and pt_loads:
        dyn_off, dyn_sz = pt_dynamic
        dyn_count = min(dyn_sz // dyn_ent_sz, _MAX_DYN_ENTRIES)
        dt_init_vaddr = 0
        dt_init_sz = 0
        for idx in range(dyn_count):
            ent_off = dyn_off + idx * dyn_ent_sz
            if ent_off + dyn_ent_sz > size:
                break
            d_tag, d_val = dyn_struct.unpack_from(raw, ent_off)
            if d_tag == _DT_NULL:
                break
            if d_tag == _DT_INIT_ARRAY:
                dt_init_vaddr = d_val
            elif d_tag == _DT_INIT_ARRAYSZ:
                dt_init_sz = d_val
        if dt_init_vaddr > 0 and dt_init_sz >= ptr_size:
            mapped = _vaddr_to_offset(pt_loads, dt_init_vaddr, size, require_exec=False)
            if mapped is not None:
                arr_off, avail = mapped
                init_array_spans.append((arr_off, min(dt_init_sz, avail)))

    # 3. Collect prioritized target vaddrs: (priority_tier, label, vaddr, st_size)
    # Tier 0: JNI_OnLoad / RegisterNatives / hook* / trampoline* / init*
    # Tier 1: .init_array constructors
    # Tier 2: Top exported SHT_DYNSYM functions
    align_mask = ~1 if arch == "arm" else ~3
    candidates: list[tuple[int, str, int, int]] = []
    init_array_count = 0
    dynsym_targets_count = 0

    for arr_off, arr_sz in init_array_spans:
        entries = min(arr_sz // ptr_size, _MAX_INIT_ARRAY_ENTRIES)
        for idx in range(entries):
            ptr_off = arr_off + idx * ptr_size
            if ptr_off + ptr_size > size:
                break
            fn_vaddr = ptr_struct.unpack_from(raw, ptr_off)[0]
            if fn_vaddr in (0, sentinel_ptr):
                continue
            norm_vaddr = fn_vaddr & align_mask
            if _vaddr_to_offset(pt_loads, norm_vaddr, size, require_exec=True) is not None:
                candidates.append((1, f"init_array[{init_array_count}]", norm_vaddr, 0))
                init_array_count += 1

    if dynsym_sec is not None and pt_loads:
        sym_off, sym_sz, ent_sz, str_link = dynsym_sec
        dynstr: bytes | memoryview = b""
        if 0 <= str_link < len(sections_raw):
            _, s_type, _, _, s_off, s_sz, _, _ = sections_raw[str_link]
            if s_type == _SHT_STRTAB and 0 <= s_off < size and s_sz > 0:
                dynstr = raw[s_off : min(size, s_off + min(s_sz, _MAX_DYNSTR_BYTES))]

        if ent_sz >= sym_ent_sz and dynstr:
            sym_count = min(sym_sz // ent_sz, _MAX_DYNSYMS)
            tier0: list[tuple[int, str, int, int]] = []
            tier2: list[tuple[int, str, int, int]] = []
            for idx in range(sym_count):
                pos = sym_off + idx * ent_sz
                if pos + sym_ent_sz > size:
                    break
                if bits == 64:
                    st_name, st_info, _st_other, st_shndx, st_value, st_size = sym_struct.unpack_from(raw, pos)
                else:
                    st_name, st_value, st_size, st_info, _st_other, st_shndx = sym_struct.unpack_from(raw, pos)
                if st_shndx == 0 or st_value == 0:
                    continue
                sym_type = st_info & 0xF
                sym_bind = (st_info >> 4) & 0xF
                if sym_type not in (_STT_FUNC, _STT_NOTYPE):
                    continue
                norm_vaddr = st_value & align_mask
                if _vaddr_to_offset(pt_loads, norm_vaddr, size, require_exec=True) is None:
                    continue
                name = _read_cstr(dynstr, st_name)
                if not name:
                    continue
                if _is_priority_symbol(name):
                    tier0.append((0, name, norm_vaddr, st_size))
                elif sym_type == _STT_FUNC and sym_bind in (_STB_GLOBAL, _STB_WEAK) and len(tier2) < _MAX_TARGET_FUNCS:
                    tier2.append((2, name, norm_vaddr, st_size))

            candidates.extend(tier0)
            candidates.extend(tier2)
            dynsym_targets_count = len(tier0) + len(tier2)

    # Sort by priority tier, deduplicate by vaddr, cap at _MAX_TARGET_FUNCS
    candidates.sort(key=lambda item: (item[0], item[1], item[2]))
    selected: list[tuple[str, int, int]] = []
    seen_vaddrs: set[int] = set()
    for _tier, label, vaddr, st_size in candidates:
        if vaddr in seen_vaddrs:
            continue
        seen_vaddrs.add(vaddr)
        selected.append((label, vaddr, st_size))
        if len(selected) >= _MAX_TARGET_FUNCS:
            break

    # 4. Build bounded disassembly windows within `max_insns`
    bounded_total = max(1, int(max_insns))
    windows: list[tuple[str, int, bytes, int]] = []
    targeted_funcs: list[str] = []
    target_insns_used = 0
    target_insns_cap = (bounded_total * 3) // 4 if selected else 0

    for label, vaddr, st_size in selected:
        if target_insns_used >= target_insns_cap:
            break
        mapped = _vaddr_to_offset(pt_loads, vaddr, size, require_exec=True)
        if mapped is None:
            continue
        file_off, avail = mapped
        if st_size > 0:
            want_insns = min(_FUNC_WINDOW_INSNS, max(_MIN_FUNC_WINDOW_INSNS, (st_size + 3) // 4))
        else:
            want_insns = _FUNC_WINDOW_INSNS
        budget = min(want_insns, target_insns_cap - target_insns_used, avail // 4)
        if budget <= 0:
            continue
        code_slice = bytes(raw[file_off : file_off + budget * 4])
        windows.append((label, vaddr, code_slice, budget))
        targeted_funcs.append(label)
        target_insns_used += budget

    # 5. Append `.text` / `exec_section` / `pt_load_x` head with remaining instruction budget
    head_span = text_span or fallback_exec
    if head_span is None and first_exec_load is not None:
        head_span = (first_exec_load[0], first_exec_load[1], first_exec_load[2], "pt_load_x")

    source = head_span[3] if head_span is not None else ""
    head_budget = max(0, bounded_total - target_insns_used)
    if head_span is not None and head_budget > 0:
        h_off, h_sz, h_vaddr, h_name = head_span
        end_pos = min(size, h_off + min(h_sz, head_budget * 4))
        if end_pos > h_off:
            windows.append((h_name, h_vaddr, bytes(raw[h_off:end_pos]), head_budget))

    return {
        "valid_elf": True,
        "arch": arch,
        "bits": bits,
        "source": source or ("dynsym_init_array" if windows else ""),
        "windows": windows,
        "targeted_funcs": targeted_funcs[:16],
        "init_array_count": init_array_count,
        "dynsym_targets_count": dynsym_targets_count,
    }


def _scan_capstone(
    cs: Any,
    window: bytes,
    *,
    arch: str,
    base_addr: int,
    max_insns: int,
    func_label: str | None = None,
) -> tuple[int, list[dict[str, Any]], list[dict[str, Any]]]:
    """Disassemble bounded ARM64/ARM32 code with Capstone and detect gadgets."""
    cs_arch = cs.CS_ARCH_ARM64 if arch == "arm64" else cs.CS_ARCH_ARM
    trampolines: list[dict[str, Any]] = []
    syscalls: list[dict[str, Any]] = []
    insns_decoded = 0

    adrp_seen: dict[str, tuple[int, int]] = {}
    adrp_add_seen: dict[str, tuple[int, int]] = {}
    ldr_lit_seen: dict[str, tuple[int, int]] = {}

    def _tag(item: dict[str, Any]) -> dict[str, Any]:
        if func_label:
            item["func"] = func_label
        return item

    with _CS_LOCK:
        md = cs.Cs(cs_arch, cs.CS_MODE_ARM)
        md.detail = False
        md.skipdata = True
        for insn in md.disasm(window, base_addr, count=max_insns):
            step = insns_decoded
            insns_decoded += 1
            mn = insn.mnemonic.lower()
            op = insn.op_str.strip().lower()

            if arch == "arm64":
                if mn == "svc" and op in ("#0", "#0x0", "0"):
                    if len(syscalls) < _MAX_SAMPLE_GADGETS:
                        syscalls.append(_tag({"addr": hex(insn.address), "insn": f"{mn} {op}"}))
                elif mn == "adrp":
                    reg = op.split(",", 1)[0].strip()
                    if reg in _TRAMPOLINE_REGS:
                        adrp_seen[reg] = (step, insn.address)
                elif mn == "add":
                    parts = [p.strip() for p in op.split(",")]
                    if len(parts) >= 2 and parts[0] in _TRAMPOLINE_REGS and parts[0] == parts[1]:
                        prev = adrp_seen.get(parts[0])
                        if prev is not None and 0 < step - prev[0] <= 3:
                            adrp_add_seen[parts[0]] = (step, prev[1])
                elif mn == "ldr" and "[" not in op:
                    parts = [p.strip() for p in op.split(",")]
                    if len(parts) == 2 and parts[0] in _TRAMPOLINE_REGS and parts[1].startswith("#"):
                        ldr_lit_seen[parts[0]] = (step, insn.address)
                elif mn == "br" and op in _TRAMPOLINE_REGS:
                    prev_ldr = ldr_lit_seen.get(op)
                    prev_adrp = adrp_add_seen.get(op)
                    if prev_ldr is not None and 0 < step - prev_ldr[0] <= 2:
                        if len(trampolines) < _MAX_SAMPLE_GADGETS:
                            trampolines.append(_tag({
                                "addr": hex(prev_ldr[1]),
                                "pattern": f"ldr_{op}_lit+br_{op}",
                            }))
                        ldr_lit_seen.pop(op, None)
                    elif prev_adrp is not None and 0 < step - prev_adrp[0] <= 2:
                        if len(trampolines) < _MAX_SAMPLE_GADGETS:
                            trampolines.append(_tag({
                                "addr": hex(prev_adrp[1]),
                                "pattern": f"adrp+add+br_{op}",
                            }))
                        adrp_add_seen.pop(op, None)
            else:
                if mn == "svc" and op in ("#0", "#0x0", "0"):
                    if len(syscalls) < _MAX_SAMPLE_GADGETS:
                        syscalls.append(_tag({"addr": hex(insn.address), "insn": f"{mn} {op}"}))
                elif mn == "ldr" and op.startswith("pc, [pc, #-4]"):
                    if len(trampolines) < _MAX_SAMPLE_GADGETS:
                        trampolines.append(_tag({
                            "addr": hex(insn.address),
                            "pattern": "arm32_ldr_pc_lit",
                        }))
                elif mn == "ldr":
                    parts = [p.strip() for p in op.split(",", 1)]
                    if len(parts) == 2 and parts[0] in _ARM32_IP_REGS and "[pc" in parts[1]:
                        ldr_lit_seen["ip"] = (step, insn.address)
                elif mn == "bx" and op in _ARM32_IP_REGS:
                    prev_ldr = ldr_lit_seen.get("ip")
                    if prev_ldr is not None and 0 < step - prev_ldr[0] <= 2:
                        if len(trampolines) < _MAX_SAMPLE_GADGETS:
                            trampolines.append(_tag({
                                "addr": hex(prev_ldr[1]),
                                "pattern": "arm32_ldr_ip+bx_ip",
                            }))
                        ldr_lit_seen.pop("ip", None)

            if insns_decoded >= max_insns:
                break

    return insns_decoded, trampolines, syscalls


def _scan_opcodes_fallback(
    window: bytes,
    *,
    arch: str,
    base_addr: int,
    max_insns: int,
    func_label: str | None = None,
) -> tuple[int, list[dict[str, Any]], list[dict[str, Any]]]:
    """Pure-opcode 4-byte LE pattern scanner used when Capstone is unavailable."""
    trampolines: list[dict[str, Any]] = []
    syscalls: list[dict[str, Any]] = []
    word_count = min(len(window) // 4, max_insns)

    adrp_seen: dict[int, tuple[int, int]] = {}
    adrp_add_seen: dict[int, tuple[int, int]] = {}
    ldr_lit_seen: dict[int, tuple[int, int]] = {}

    def _tag(item: dict[str, Any]) -> dict[str, Any]:
        if func_label:
            item["func"] = func_label
        return item

    for step in range(word_count):
        word = struct.unpack_from("<I", window, step * 4)[0]
        addr = base_addr + step * 4

        if arch == "arm64":
            if word == 0xD4000001:
                if len(syscalls) < _MAX_SAMPLE_GADGETS:
                    syscalls.append(_tag({"addr": hex(addr), "insn": "svc #0"}))
            elif (word & 0x9F000000) == 0x90000000:
                rd = word & 0x1F
                if rd in (16, 17):
                    adrp_seen[rd] = (step, addr)
            elif (word & 0xFF800000) == 0x91000000:
                rd = word & 0x1F
                rn = (word >> 5) & 0x1F
                if rd in (16, 17) and rd == rn:
                    prev = adrp_seen.get(rd)
                    if prev is not None and 0 < step - prev[0] <= 3:
                        adrp_add_seen[rd] = (step, prev[1])
            elif (word & 0xFF000000) == 0x58000000:
                rt = word & 0x1F
                if rt in (16, 17):
                    ldr_lit_seen[rt] = (step, addr)
            elif (word & 0xFFFFFC1F) == 0xD61F0000:
                rn = (word >> 5) & 0x1F
                if rn in (16, 17):
                    prev_ldr = ldr_lit_seen.get(rn)
                    prev_adrp = adrp_add_seen.get(rn)
                    if prev_ldr is not None and 0 < step - prev_ldr[0] <= 2:
                        if len(trampolines) < _MAX_SAMPLE_GADGETS:
                            trampolines.append(_tag({
                                "addr": hex(prev_ldr[1]),
                                "pattern": f"ldr_x{rn}_lit+br_x{rn}",
                            }))
                        ldr_lit_seen.pop(rn, None)
                    elif prev_adrp is not None and 0 < step - prev_adrp[0] <= 2:
                        if len(trampolines) < _MAX_SAMPLE_GADGETS:
                            trampolines.append(_tag({
                                "addr": hex(prev_adrp[1]),
                                "pattern": f"adrp+add+br_x{rn}",
                            }))
                        adrp_add_seen.pop(rn, None)
        else:
            if word == 0xEF000000:
                if len(syscalls) < _MAX_SAMPLE_GADGETS:
                    syscalls.append(_tag({"addr": hex(addr), "insn": "svc #0"}))
            elif word == 0xE51FF004:
                if len(trampolines) < _MAX_SAMPLE_GADGETS:
                    trampolines.append(_tag({"addr": hex(addr), "pattern": "arm32_ldr_pc_lit"}))
            elif (word & 0xFFFFF000) == 0xE59FC000:
                ldr_lit_seen[12] = (step, addr)
            elif word == 0xE12FFF1C:
                prev_ldr = ldr_lit_seen.get(12)
                if prev_ldr is not None and 0 < step - prev_ldr[0] <= 2:
                    if len(trampolines) < _MAX_SAMPLE_GADGETS:
                        trampolines.append(_tag({"addr": hex(prev_ldr[1]), "pattern": "arm32_ldr_ip+bx_ip"}))
                    ldr_lit_seen.pop(12, None)

    return word_count, trampolines, syscalls


def _build_lib_findings(
    *,
    clean_name: str,
    arch: str,
    trampolines: list[dict[str, Any]],
    syscalls: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if trampolines:
        findings.append({
            "rule": "apk.arm64.inline_hook_trampoline",
            "severity": "high",
            "mitre": ["T1574"],
            "title": f"ARM inline hook trampoline gadget detected in `{clean_name}`",
            "evidence": {
                "library": clean_name,
                "arch": arch,
                "trampoline_count": len(trampolines),
                "samples": trampolines[:8],
            },
            "tool": TOOL_NAME,
        })
    if syscalls:
        findings.append({
            "rule": "apk.arm64.raw_syscall_evasion",
            "severity": "medium",
            "mitre": ["T1106"],
            "title": f"Direct `SVC #0` raw syscall instruction detected in `{clean_name}`",
            "evidence": {
                "library": clean_name,
                "arch": arch,
                "raw_syscall_count": len(syscalls),
                "samples": syscalls[:8],
            },
            "tool": TOOL_NAME,
        })
    return findings


def disasm_arm64_bytes(
    code_bytes: bytes,
    *,
    lib_name: str = "lib.so",
    arch: str = "arm64",
    base_addr: int = 0,
    max_insns: int = _DEFAULT_MAX_INSNS_PER_SO,
    force_fallback: bool = False,
) -> dict[str, Any]:
    """Disassemble bounded ARM64/ARM32 bytes and emit deterministic hook/syscall findings."""
    clean_name = Path(lib_name).name or "lib.so"
    bounded_insns = max(1, int(max_insns))
    window = code_bytes[: bounded_insns * 4]
    norm_arch = "arm" if arch.lower() == "arm" else "arm64"

    cs = None if force_fallback else _get_capstone()
    if cs is not None and window:
        backend = "capstone"
        insns_decoded, trampolines, syscalls = _scan_capstone(
            cs,
            window,
            arch=norm_arch,
            base_addr=base_addr,
            max_insns=bounded_insns,
        )
    else:
        backend = "opcode_fallback"
        insns_decoded, trampolines, syscalls = _scan_opcodes_fallback(
            window,
            arch=norm_arch,
            base_addr=base_addr,
            max_insns=bounded_insns,
        )

    findings = _build_lib_findings(
        clean_name=clean_name,
        arch=norm_arch,
        trampolines=trampolines,
        syscalls=syscalls,
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "lib_name": clean_name,
        "arch": norm_arch,
        "backend": backend,
        "insns_decoded": insns_decoded,
        "trampoline_count": len(trampolines),
        "raw_syscall_count": len(syscalls),
        "trampoline_gadgets": trampolines,
        "raw_syscalls": syscalls,
        "findings": findings,
    }


def _zip_stored_data_span(mm: mmap.mmap, info: zipfile.ZipInfo) -> tuple[int, int] | None:
    """Return (data_offset, file_size) inside mmap for an uncompressed ZIP_STORED member."""
    if info.compress_type != zipfile.ZIP_STORED or info.file_size <= 0:
        return None
    hdr_off = info.header_offset
    mm_len = len(mm)
    if hdr_off < 0 or hdr_off + 30 > mm_len:
        return None
    if mm[hdr_off : hdr_off + 4] != _ZIP_LOCAL_HDR_MAGIC:
        return None
    fname_len, extra_len = struct.unpack_from("<HH", mm, hdr_off + 26)
    data_off = hdr_off + 30 + fname_len + extra_len
    if data_off + info.file_size > mm_len:
        return None
    return data_off, info.file_size


def _abi_sort_key(member_name: str) -> tuple[int, str]:
    low = member_name.lower()
    if "/arm64-v8a/" in low:
        return (0, member_name)
    if "/armeabi-v7a/" in low:
        return (1, member_name)
    return (2, member_name)


def analyze_apk_arm64_disasm(
    apk_path: str | os.PathLike[str],
    *,
    max_insns_per_so: int = _DEFAULT_MAX_INSNS_PER_SO,
    max_so: int = _DEFAULT_MAX_SO,
    max_disk_ratio: float | Fraction = _DEFAULT_MAX_DISK_RATIO,
) -> dict[str, Any]:
    """Unconditionally inspect all `lib/*/*.so` inside an APK in-memory."""
    path = Path(apk_path)
    if not path.is_file():
        return {
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "artifact": path.name,
            "ok": False,
            "error": "file_not_found",
            "libraries": [],
            "findings": [],
            "summary": {"total_so_found": 0, "total_so_analyzed": 0},
        }

    try:
        free_bytes = shutil.disk_usage(path.parent).free
    except OSError:
        free_bytes = _MAX_TOTAL_INSPECT_BYTES
    ratio_frac = Fraction(max_disk_ratio).limit_denominator(1000)
    disk_budget = int(free_bytes * ratio_frac)
    total_budget = min(_MAX_TOTAL_INSPECT_BYTES, max(_MAX_SO_READ_BYTES, disk_budget))

    libraries: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    skipped_zip_bomb = 0
    skipped_budget = 0
    total_read = 0
    cs = _get_capstone()
    backend = "capstone" if cs is not None else "opcode_fallback"

    fd = -1
    mm: mmap.mmap | None = None
    try:
        file_size = path.stat().st_size
        if file_size > 0:
            fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_BINARY", 0))
            mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)

        with zipfile.ZipFile(path, "r") as zf:
            so_infos = [
                info
                for info in zf.infolist()
                if not info.is_dir()
                and info.filename.startswith("lib/")
                and info.filename.endswith(".so")
            ]
            so_infos.sort(key=lambda i: _abi_sort_key(i.filename))
            total_so_found = len(so_infos)

            for info in so_infos[: max(1, int(max_so))]:
                if (
                    info.file_size > _BOMB_MIN_UNCOMPRESSED
                    and info.file_size > _BOMB_RATIO_LIMIT * max(info.compress_size, 1)
                ):
                    skipped_zip_bomb += 1
                    continue

                so_base = info.filename.rsplit("/", 1)[-1]
                stored_span = _zip_stored_data_span(mm, info) if mm is not None else None
                mv_full: memoryview | None = None
                mv_slice: memoryview | None = None
                try:
                    if stored_span is not None and mm is not None:
                        data_off, data_sz = stored_span
                        mv_full = memoryview(mm)
                        mv_slice = mv_full[data_off : data_off + data_sz]
                        plan = _extract_elf_disasm_plan(mv_slice, max_insns=max_insns_per_so)
                    else:
                        read_cap = min(info.file_size, _MAX_SO_READ_BYTES)
                        if total_read + read_cap > total_budget:
                            skipped_budget += 1
                            continue
                        with zf.open(info, "r") as member_fp:
                            so_bytes = member_fp.read(read_cap)
                        total_read += len(so_bytes)
                        plan = _extract_elf_disasm_plan(so_bytes, max_insns=max_insns_per_so)
                finally:
                    if mv_slice is not None:
                        mv_slice.release()
                    if mv_full is not None:
                        mv_full.release()

                if not plan["valid_elf"] or plan["arch"] not in ("arm64", "arm") or not plan["windows"]:
                    libraries.append({
                        "member": info.filename,
                        "lib_name": so_base,
                        "valid_elf": plan["valid_elf"],
                        "arch": plan["arch"],
                        "source": plan["source"],
                        "insns_decoded": 0,
                        "trampoline_count": 0,
                        "raw_syscall_count": 0,
                        "targeted_funcs": plan["targeted_funcs"],
                        "init_array_count": plan["init_array_count"],
                        "dynsym_targets_count": plan["dynsym_targets_count"],
                    })
                    continue

                total_insns = 0
                lib_trampolines: list[dict[str, Any]] = []
                lib_syscalls: list[dict[str, Any]] = []
                seen_tramp_addrs: set[str] = set()
                seen_svc_addrs: set[str] = set()

                for label, base_addr, code_slice, budget in plan["windows"]:
                    if cs is not None:
                        n_dec, tramps, svcs = _scan_capstone(
                            cs,
                            code_slice,
                            arch=plan["arch"],
                            base_addr=base_addr,
                            max_insns=budget,
                            func_label=label,
                        )
                    else:
                        n_dec, tramps, svcs = _scan_opcodes_fallback(
                            code_slice,
                            arch=plan["arch"],
                            base_addr=base_addr,
                            max_insns=budget,
                            func_label=label,
                        )
                    total_insns += n_dec
                    for item in tramps:
                        if item["addr"] not in seen_tramp_addrs and len(lib_trampolines) < _MAX_SAMPLE_GADGETS:
                            seen_tramp_addrs.add(item["addr"])
                            lib_trampolines.append(item)
                    for item in svcs:
                        if item["addr"] not in seen_svc_addrs and len(lib_syscalls) < _MAX_SAMPLE_GADGETS:
                            seen_svc_addrs.add(item["addr"])
                            lib_syscalls.append(item)

                libraries.append({
                    "member": info.filename,
                    "lib_name": so_base,
                    "valid_elf": True,
                    "arch": plan["arch"],
                    "source": plan["source"],
                    "backend": backend,
                    "insns_decoded": total_insns,
                    "trampoline_count": len(lib_trampolines),
                    "raw_syscall_count": len(lib_syscalls),
                    "targeted_funcs": plan["targeted_funcs"],
                    "init_array_count": plan["init_array_count"],
                    "dynsym_targets_count": plan["dynsym_targets_count"],
                })
                for finding in _build_lib_findings(
                    clean_name=so_base,
                    arch=plan["arch"],
                    trampolines=lib_trampolines,
                    syscalls=lib_syscalls,
                ):
                    finding["evidence"]["member"] = info.filename
                    findings.append(finding)
    except zipfile.BadZipFile:
        return {
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "artifact": path.name,
            "ok": False,
            "error": "bad_zip_file",
            "libraries": [],
            "findings": [],
            "summary": {"total_so_found": 0, "total_so_analyzed": 0},
        }
    finally:
        if mm is not None:
            mm.close()
        if fd != -1:
            os.close(fd)

    trampoline_libs = [lib["lib_name"] for lib in libraries if lib["trampoline_count"] > 0]
    raw_syscall_libs = [lib["lib_name"] for lib in libraries if lib["raw_syscall_count"] > 0]
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "artifact": path.name,
        "ok": True,
        "libraries": libraries,
        "findings": findings,
        "summary": {
            "total_so_found": total_so_found,
            "total_so_analyzed": len(libraries),
            "skipped_zip_bomb": skipped_zip_bomb,
            "skipped_budget": skipped_budget,
            "trampoline_libs": trampoline_libs,
            "raw_syscall_libs": raw_syscall_libs,
            "high_findings": sum(1 for f in findings if f["severity"] == "high"),
            "medium_findings": sum(1 for f in findings if f["severity"] == "medium"),
        },
    }


def _build_synthetic_arm64_elf(code_bytes: bytes) -> bytes:
    """Build a minimal valid ELF64 AArch64 binary with one executable PT_LOAD segment."""
    ehdr_size = 64
    phdr_size = 56
    code_off = ehdr_size + phdr_size
    code_vaddr = 0x1000
    e_ident = b"\x7fELF\x02\x01\x01" + (b"\x00" * 9)
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        3,  # ET_DYN
        _EM_AARCH64,
        1,  # EV_CURRENT
        code_vaddr,
        ehdr_size,  # e_phoff
        0,  # e_shoff (stripped -> exercises PT_LOAD PF_X path)
        0,  # e_flags
        ehdr_size,
        phdr_size,
        1,  # e_phnum
        0,
        0,
        0,
    )
    phdr = struct.pack(
        "<IIQQQQQQ",
        _PT_LOAD,
        _PF_X | 0x4,  # PF_R | PF_X
        code_off,
        code_vaddr,
        code_vaddr,
        len(code_bytes),
        len(code_bytes),
        0x1000,
    )
    return ehdr + phdr + code_bytes


def _build_synthetic_deep_dynsym_elf(
    *,
    nop_prefix_count: int,
    jni_code: bytes,
    init_code: bytes,
) -> bytes:
    """Build an ELF64 AArch64 .so whose JNI_OnLoad and .init_array lie deep past 4096 NOPs."""
    ehdr_size = 64
    phdr_size = 56
    code_off = ehdr_size + phdr_size
    code_vaddr = 0x1000

    nop_sled = bytes.fromhex("1f2003d5") * nop_prefix_count
    jni_vaddr = code_vaddr + len(nop_sled)
    init_vaddr = jni_vaddr + len(jni_code)
    text_bytes = nop_sled + jni_code + init_code

    init_arr_off = code_off + len(text_bytes)
    init_arr_bytes = struct.pack("<Q", init_vaddr)

    dynstr_off = init_arr_off + len(init_arr_bytes)
    dynstr_bytes = b"\x00JNI_OnLoad\x00"

    dynsym_off = dynstr_off + len(dynstr_bytes)
    # Null sym + JNI_OnLoad (GLOBAL STT_FUNC in section 1)
    dynsym_bytes = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0) + struct.pack(
        "<IBBHQQ",
        1,  # st_name -> "JNI_OnLoad"
        (_STB_GLOBAL << 4) | _STT_FUNC,
        0,
        1,  # st_shndx -> .text
        jni_vaddr,
        len(jni_code),
    )

    shstrtab_off = dynsym_off + len(dynsym_bytes)
    shstrtab_bytes = b"\x00.text\x00.init_array\x00.dynstr\x00.dynsym\x00.shstrtab\x00"

    shoff = shstrtab_off + len(shstrtab_bytes)
    shdrs = [
        # 0: SHT_NULL
        struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        # 1: .text
        struct.pack("<IIQQQQIIQQ", 1, 1, _SHF_EXECINSTR | 2, code_vaddr, code_off, len(text_bytes), 0, 0, 4, 0),
        # 2: .init_array
        struct.pack("<IIQQQQIIQQ", 7, _SHT_INIT_ARRAY, 3, 0, init_arr_off, len(init_arr_bytes), 0, 0, 8, 8),
        # 3: .dynstr
        struct.pack("<IIQQQQIIQQ", 19, _SHT_STRTAB, 2, 0, dynstr_off, len(dynstr_bytes), 0, 0, 1, 0),
        # 4: .dynsym (sh_link = 3 -> .dynstr)
        struct.pack("<IIQQQQIIQQ", 27, _SHT_DYNSYM, 2, 0, dynsym_off, len(dynsym_bytes), 3, 1, 8, 24),
        # 5: .shstrtab
        struct.pack("<IIQQQQIIQQ", 35, _SHT_STRTAB, 0, 0, shstrtab_off, len(shstrtab_bytes), 0, 0, 1, 0),
    ]

    e_ident = b"\x7fELF\x02\x01\x01" + (b"\x00" * 9)
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        3,
        _EM_AARCH64,
        1,
        code_vaddr,
        ehdr_size,
        shoff,
        0,
        ehdr_size,
        phdr_size,
        1,
        64,
        len(shdrs),
        5,  # e_shstrndx -> .shstrtab
    )
    phdr = struct.pack(
        "<IIQQQQQQ",
        _PT_LOAD,
        _PF_X | 0x4,
        code_off,
        code_vaddr,
        code_vaddr,
        len(text_bytes),
        len(text_bytes),
        0x1000,
    )
    return ehdr + phdr + text_bytes + init_arr_bytes + dynstr_bytes + dynsym_bytes + shstrtab_bytes + b"".join(shdrs)


def _run_self_check() -> dict[str, Any]:
    """Verify ARM64 trampoline + raw syscall detection, fallback parity, clean code, and deep dynsym/init_array."""
    # ldr x16, #8; br x16; svc #0
    ldr_br_svc = bytes.fromhex("5000005800021fd6010000d4")
    # ldr x16, #8; br x16
    ldr_br_only = bytes.fromhex("5000005800021fd6")
    # svc #0; ret
    svc_ret = bytes.fromhex("010000d4c0035fd6")
    # adrp x16, #0; add x16, x16, #0x10; br x16
    adrp_add_br = bytes.fromhex("100000901042009100021fd6")
    # nop; ret
    clean_code = bytes.fromhex("1f2003d5c0035fd6")

    res_ldr = disasm_arm64_bytes(ldr_br_svc, lib_name="libtrampoline.so")
    res_adrp = disasm_arm64_bytes(adrp_add_br, lib_name="libhook.so")
    res_fb = disasm_arm64_bytes(ldr_br_svc, lib_name="libtrampoline.so", force_fallback=True)
    res_clean = disasm_arm64_bytes(clean_code, lib_name="libclean.so")

    ldr_rules = sorted(f["rule"] for f in res_ldr["findings"])
    adrp_rules = sorted(f["rule"] for f in res_adrp["findings"])
    fb_rules = sorted(f["rule"] for f in res_fb["findings"])
    clean_rules = sorted(f["rule"] for f in res_clean["findings"])

    deep_elf = _build_synthetic_deep_dynsym_elf(
        nop_prefix_count=5000,
        jni_code=ldr_br_only,
        init_code=svc_ret,
    )

    with tempfile.TemporaryDirectory() as td:
        apk_path = Path(td) / "synthetic_arm64.apk"
        with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("lib/arm64-v8a/libtrampoline.so", _build_synthetic_arm64_elf(ldr_br_svc))
            zf.writestr("lib/arm64-v8a/libclean.so", _build_synthetic_arm64_elf(clean_code))
        apk_report = analyze_apk_arm64_disasm(apk_path)

        deep_apk_path = Path(td) / "synthetic_deep_stored.apk"
        with zipfile.ZipFile(deep_apk_path, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("lib/arm64-v8a/libdeephook.so", deep_elf)
        deep_report = analyze_apk_arm64_disasm(deep_apk_path, max_insns_per_so=4096)

    apk_rules = sorted(f["rule"] for f in apk_report["findings"])
    deep_rules = sorted(f["rule"] for f in deep_report["findings"])
    deep_funcs = deep_report["libraries"][0]["targeted_funcs"] if deep_report["libraries"] else []
    ok = (
        ldr_rules == ["apk.arm64.inline_hook_trampoline", "apk.arm64.raw_syscall_evasion"]
        and adrp_rules == ["apk.arm64.inline_hook_trampoline"]
        and fb_rules == ldr_rules
        and clean_rules == []
        and apk_report["ok"] is True
        and apk_rules == ["apk.arm64.inline_hook_trampoline", "apk.arm64.raw_syscall_evasion"]
        and apk_report["summary"]["total_so_analyzed"] == 2
        and deep_report["ok"] is True
        and deep_rules == ["apk.arm64.inline_hook_trampoline", "apk.arm64.raw_syscall_evasion"]
        and "JNI_OnLoad" in deep_funcs
        and "init_array[0]" in deep_funcs
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "pass": ok,
        "backend": res_ldr["backend"],
        "ldr_br_svc_rules": ldr_rules,
        "adrp_add_br_rules": adrp_rules,
        "fallback_rules": fb_rules,
        "clean_rules": clean_rules,
        "apk_e2e_rules": apk_rules,
        "apk_so_analyzed": apk_report["summary"]["total_so_analyzed"],
        "deep_dynsym_init_rules": deep_rules,
        "deep_targeted_funcs": deep_funcs,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Unconditional bounded ARM64/ARM32 ELF .so disassembler for Android APKs.",
    )
    parser.add_argument("apk_path", nargs="?", help="Path to target APK archive")
    parser.add_argument("--max-insns", type=int, default=_DEFAULT_MAX_INSNS_PER_SO, help="Max instructions per .so")
    parser.add_argument("--compact", action="store_true", help="Emit single-line JSON")
    parser.add_argument("--self-check", action="store_true", help="Run built-in synthetic self-check")
    args = parser.parse_args(argv)

    if args.self_check:
        report = _run_self_check()
        print(json.dumps(report, indent=None if args.compact else 2, sort_keys=True))
        return 0 if report["pass"] else 1

    if not args.apk_path:
        parser.error("apk_path is required unless --self-check is specified")

    report = analyze_apk_arm64_disasm(args.apk_path, max_insns_per_so=args.max_insns)
    print(json.dumps(report, indent=None if args.compact else 2, sort_keys=True))
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
