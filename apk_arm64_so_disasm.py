"""apk_arm64_so_disasm.py -- Unconditional bounded ARM64/ARM32 ELF .so disassembler for APKs.

Inspects all `lib/*/*.so` native libraries inside an Android APK strictly in-memory
with bounded ZIP reads and zip-bomb guards (zero disk extraction, zero external CLI
spawns). Disassembles `.text` or executable `PT_LOAD` segments via Capstone
(`CS_ARCH_ARM64` + `CS_ARCH_ARM`, with a pure-opcode 4-byte LE fallback when Capstone
is unavailable) to emit deterministic, zero-weight findings:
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

# ELF constants
_ELF_MAGIC = b"\x7fELF"
_EM_ARM = 40
_EM_AARCH64 = 183
_PT_LOAD = 1
_PF_X = 0x1
_SHF_EXECINSTR = 0x4
_MAX_PHDRS = 512
_MAX_SHDRS = 4096
_MAX_SHSTRTAB_BYTES = 2 * 1024 * 1024

_U16 = {"<": struct.Struct("<H"), ">": struct.Struct(">H")}
_U32 = {"<": struct.Struct("<I"), ">": struct.Struct(">I")}
_U64 = {"<": struct.Struct("<Q"), ">": struct.Struct(">Q")}
_PHDR32 = {"<": struct.Struct("<8I"), ">": struct.Struct(">8I")}
_PHDR64 = {"<": struct.Struct("<IIQQQQQQ"), ">": struct.Struct("<IIQQQQQQ")}
_SHDR32 = {"<": struct.Struct("<10I"), ">": struct.Struct("<10I")}
_SHDR64 = {"<": struct.Struct("<IIQQQQIIQQ"), ">": struct.Struct("<IIQQQQIIQQ")}

_TRAMPOLINE_REGS = frozenset({"x16", "x17"})
_ARM32_IP_REGS = frozenset({"ip", "r12"})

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


def _read_cstr(buf: bytes, offset: int, limit: int = 256) -> str:
    if offset < 0 or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset, min(len(buf), offset + limit))
    if end == -1:
        end = min(len(buf), offset + limit)
    return buf[offset:end].decode("ascii", errors="replace")


def _extract_elf_exec_code(raw: bytes, *, max_bytes: int) -> dict[str, Any]:
    """Extract executable code bytes (`.text` or `PT_LOAD` PF_X) from ELF32/ELF64."""
    size = len(raw)
    if size < 52 or raw[:4] != _ELF_MAGIC:
        return {"valid_elf": False, "arch": "unknown", "bits": 0, "base_addr": 0, "source": "", "code": b""}

    ei_class = raw[4]
    ei_data = raw[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return {"valid_elf": False, "arch": "unknown", "bits": 0, "base_addr": 0, "source": "", "code": b""}

    end = "<" if ei_data == 1 else ">"
    bits = 32 if ei_class == 1 else 64
    if bits == 64 and size < 64:
        return {"valid_elf": False, "arch": "unknown", "bits": 0, "base_addr": 0, "source": "", "code": b""}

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
        min_sh_sz = 64
        min_ph_sz = 56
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
        min_sh_sz = 40
        min_ph_sz = 32

    if arch not in ("arm64", "arm"):
        return {"valid_elf": True, "arch": arch, "bits": bits, "base_addr": 0, "source": "", "code": b""}

    # 1. Prefer `.text` section, else first SHF_EXECINSTR section (excluding `.plt`)
    if e_shoff > 0 and e_shnum > 0 and e_shentsize >= min_sh_sz:
        sh_count = min(e_shnum, _MAX_SHDRS)
        shstrtab = b""
        if 0 <= e_shstrndx < sh_count:
            str_off = e_shoff + e_shstrndx * e_shentsize
            if str_off + min_sh_sz <= size:
                sh_fields = shdr_struct.unpack_from(raw, str_off)
                st_off = sh_fields[4]
                st_sz = min(sh_fields[5], _MAX_SHSTRTAB_BYTES)
                if 0 <= st_off < size and st_sz > 0:
                    shstrtab = raw[st_off : min(size, st_off + st_sz)]

        fallback_exec: tuple[int, int, int, str] | None = None
        for idx in range(sh_count):
            off = e_shoff + idx * e_shentsize
            if off + min_sh_sz > size:
                break
            sh_name, _sh_type, sh_flags, sh_addr, sh_offset, sh_size = shdr_struct.unpack_from(raw, off)[:6]
            if sh_size <= 0 or sh_offset >= size or not (sh_flags & _SHF_EXECINSTR):
                continue
            name = _read_cstr(shstrtab, sh_name) if shstrtab else ""
            if name == ".text":
                end_pos = min(size, sh_offset + min(sh_size, max_bytes))
                return {
                    "valid_elf": True,
                    "arch": arch,
                    "bits": bits,
                    "base_addr": sh_addr,
                    "source": ".text",
                    "code": raw[sh_offset:end_pos],
                }
            if fallback_exec is None and name != ".plt":
                fallback_exec = (sh_offset, sh_size, sh_addr, name or "exec_section")

        if fallback_exec is not None:
            sh_offset, sh_size, sh_addr, sec_name = fallback_exec
            end_pos = min(size, sh_offset + min(sh_size, max_bytes))
            return {
                "valid_elf": True,
                "arch": arch,
                "bits": bits,
                "base_addr": sh_addr,
                "source": sec_name,
                "code": raw[sh_offset:end_pos],
            }

    # 2. Stripped ELF fallback: first executable PT_LOAD segment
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
            if p_type == _PT_LOAD and (p_flags & _PF_X) and p_filesz > 0 and p_offset < size:
                end_pos = min(size, p_offset + min(p_filesz, max_bytes))
                return {
                    "valid_elf": True,
                    "arch": arch,
                    "bits": bits,
                    "base_addr": p_vaddr,
                    "source": "pt_load_x",
                    "code": raw[p_offset:end_pos],
                }

    return {"valid_elf": True, "arch": arch, "bits": bits, "base_addr": 0, "source": "", "code": b""}


def _scan_capstone(
    cs: Any,
    window: bytes,
    *,
    arch: str,
    base_addr: int,
    max_insns: int,
) -> tuple[int, list[dict[str, Any]], list[dict[str, Any]]]:
    """Disassemble bounded ARM64/ARM32 code with Capstone and detect gadgets."""
    cs_arch = cs.CS_ARCH_ARM64 if arch == "arm64" else cs.CS_ARCH_ARM
    trampolines: list[dict[str, Any]] = []
    syscalls: list[dict[str, Any]] = []
    insns_decoded = 0

    # Per-register state trackers: reg -> (step_idx, address)
    adrp_seen: dict[str, tuple[int, int]] = {}
    adrp_add_seen: dict[str, tuple[int, int]] = {}
    ldr_lit_seen: dict[str, tuple[int, int]] = {}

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
                        syscalls.append({"addr": hex(insn.address), "insn": f"{mn} {op}"})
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
                            trampolines.append({
                                "addr": hex(prev_ldr[1]),
                                "pattern": f"ldr_{op}_lit+br_{op}",
                            })
                        ldr_lit_seen.pop(op, None)
                    elif prev_adrp is not None and 0 < step - prev_adrp[0] <= 2:
                        if len(trampolines) < _MAX_SAMPLE_GADGETS:
                            trampolines.append({
                                "addr": hex(prev_adrp[1]),
                                "pattern": f"adrp+add+br_{op}",
                            })
                        adrp_add_seen.pop(op, None)
            else:
                if mn == "svc" and op in ("#0", "#0x0", "0"):
                    if len(syscalls) < _MAX_SAMPLE_GADGETS:
                        syscalls.append({"addr": hex(insn.address), "insn": f"{mn} {op}"})
                elif mn == "ldr" and op.startswith("pc, [pc, #-4]"):
                    if len(trampolines) < _MAX_SAMPLE_GADGETS:
                        trampolines.append({
                            "addr": hex(insn.address),
                            "pattern": "arm32_ldr_pc_lit",
                        })
                elif mn == "ldr":
                    parts = [p.strip() for p in op.split(",", 1)]
                    if len(parts) == 2 and parts[0] in _ARM32_IP_REGS and "[pc" in parts[1]:
                        ldr_lit_seen["ip"] = (step, insn.address)
                elif mn == "bx" and op in _ARM32_IP_REGS:
                    prev_ldr = ldr_lit_seen.get("ip")
                    if prev_ldr is not None and 0 < step - prev_ldr[0] <= 2:
                        if len(trampolines) < _MAX_SAMPLE_GADGETS:
                            trampolines.append({
                                "addr": hex(prev_ldr[1]),
                                "pattern": "arm32_ldr_ip+bx_ip",
                            })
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
) -> tuple[int, list[dict[str, Any]], list[dict[str, Any]]]:
    """Pure-opcode 4-byte LE pattern scanner used when Capstone is unavailable."""
    trampolines: list[dict[str, Any]] = []
    syscalls: list[dict[str, Any]] = []
    word_count = min(len(window) // 4, max_insns)

    adrp_seen: dict[int, tuple[int, int]] = {}
    adrp_add_seen: dict[int, tuple[int, int]] = {}
    ldr_lit_seen: dict[int, tuple[int, int]] = {}

    for step in range(word_count):
        word = struct.unpack_from("<I", window, step * 4)[0]
        addr = base_addr + step * 4

        if arch == "arm64":
            if word == 0xD4000001:
                if len(syscalls) < _MAX_SAMPLE_GADGETS:
                    syscalls.append({"addr": hex(addr), "insn": "svc #0"})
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
                            trampolines.append({
                                "addr": hex(prev_ldr[1]),
                                "pattern": f"ldr_x{rn}_lit+br_x{rn}",
                            })
                        ldr_lit_seen.pop(rn, None)
                    elif prev_adrp is not None and 0 < step - prev_adrp[0] <= 2:
                        if len(trampolines) < _MAX_SAMPLE_GADGETS:
                            trampolines.append({
                                "addr": hex(prev_adrp[1]),
                                "pattern": f"adrp+add+br_x{rn}",
                            })
                        adrp_add_seen.pop(rn, None)
        else:
            if word == 0xEF000000:
                if len(syscalls) < _MAX_SAMPLE_GADGETS:
                    syscalls.append({"addr": hex(addr), "insn": "svc #0"})
            elif word == 0xE51FF004:
                if len(trampolines) < _MAX_SAMPLE_GADGETS:
                    trampolines.append({"addr": hex(addr), "pattern": "arm32_ldr_pc_lit"})
            elif (word & 0xFFFFF000) == 0xE59FC000:
                ldr_lit_seen[12] = (step, addr)
            elif word == 0xE12FFF1C:
                prev_ldr = ldr_lit_seen.get(12)
                if prev_ldr is not None and 0 < step - prev_ldr[0] <= 2:
                    if len(trampolines) < _MAX_SAMPLE_GADGETS:
                        trampolines.append({"addr": hex(prev_ldr[1]), "pattern": "arm32_ldr_ip+bx_ip"})
                    ldr_lit_seen.pop(12, None)

    return word_count, trampolines, syscalls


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

    findings: list[dict[str, Any]] = []
    if trampolines:
        findings.append({
            "rule": "apk.arm64.inline_hook_trampoline",
            "severity": "high",
            "mitre": ["T1574"],
            "title": f"ARM inline hook trampoline gadget detected in `{clean_name}`",
            "evidence": {
                "library": clean_name,
                "arch": norm_arch,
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
                "arch": norm_arch,
                "raw_syscall_count": len(syscalls),
                "samples": syscalls[:8],
            },
            "tool": TOOL_NAME,
        })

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

    # Disk-ratio guard clamped by hard in-memory cap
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

    try:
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

                read_cap = min(info.file_size, _MAX_SO_READ_BYTES)
                if total_read + read_cap > total_budget:
                    skipped_budget += 1
                    continue

                with zf.open(info, "r") as member_fp:
                    so_bytes = member_fp.read(read_cap)
                total_read += len(so_bytes)

                so_base = info.filename.rsplit("/", 1)[-1]
                elf_code = _extract_elf_exec_code(so_bytes, max_bytes=max(1, int(max_insns_per_so)) * 4)
                if not elf_code["valid_elf"] or elf_code["arch"] not in ("arm64", "arm") or not elf_code["code"]:
                    libraries.append({
                        "member": info.filename,
                        "lib_name": so_base,
                        "valid_elf": elf_code["valid_elf"],
                        "arch": elf_code["arch"],
                        "source": elf_code["source"],
                        "insns_decoded": 0,
                        "trampoline_count": 0,
                        "raw_syscall_count": 0,
                    })
                    continue

                res = disasm_arm64_bytes(
                    elf_code["code"],
                    lib_name=so_base,
                    arch=elf_code["arch"],
                    base_addr=elf_code["base_addr"],
                    max_insns=max_insns_per_so,
                )
                libraries.append({
                    "member": info.filename,
                    "lib_name": so_base,
                    "valid_elf": True,
                    "arch": res["arch"],
                    "source": elf_code["source"],
                    "backend": res["backend"],
                    "insns_decoded": res["insns_decoded"],
                    "trampoline_count": res["trampoline_count"],
                    "raw_syscall_count": res["raw_syscall_count"],
                })
                for finding in res["findings"]:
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


def _run_self_check() -> dict[str, Any]:
    """Verify ARM64 trampoline + raw syscall detection, opcode fallback parity, clean code, and APK E2E."""
    # ldr x16, #8; br x16; svc #0
    ldr_br_svc = bytes.fromhex("5000005800021fd6010000d4")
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

    with tempfile.TemporaryDirectory() as td:
        apk_path = Path(td) / "synthetic_arm64.apk"
        with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("lib/arm64-v8a/libtrampoline.so", _build_synthetic_arm64_elf(ldr_br_svc))
            zf.writestr("lib/arm64-v8a/libclean.so", _build_synthetic_arm64_elf(clean_code))
        apk_report = analyze_apk_arm64_disasm(apk_path)

    apk_rules = sorted(f["rule"] for f in apk_report["findings"])
    ok = (
        ldr_rules == ["apk.arm64.inline_hook_trampoline", "apk.arm64.raw_syscall_evasion"]
        and adrp_rules == ["apk.arm64.inline_hook_trampoline"]
        and fb_rules == ldr_rules
        and clean_rules == []
        and apk_report["ok"] is True
        and apk_rules == ["apk.arm64.inline_hook_trampoline", "apk.arm64.raw_syscall_evasion"]
        and apk_report["summary"]["total_so_analyzed"] == 2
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
