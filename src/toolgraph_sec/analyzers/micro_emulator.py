"""micro_emulator.py -- bounded in-memory CPU micro-emulator via Unicorn + Capstone.

Emulates up to 10,000 instructions of x86/x64/ARM/ARM64 PE or ELF code inside an
isolated Unicorn CPU instance with zero real OS syscalls (syscalls/interrupts are
trapped in-memory) to recover decoded stack/heap strings, self-modifying code
(SMC) decryption loops, and dynamically reached API/IAT calls.
"""
import importlib
import logging
import mmap
import os
import re
import struct
import threading
from pathlib import Path
from typing import Annotated, Any

import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

MAX_INSTRUCTIONS = 10_000
MAX_EMU_TIMEOUT_US = 50_000  # 50 ms hard C-level Unicorn timeout guard
MAX_IMAGE_MAP_BYTES = 2 * 1024 * 1024
MAX_DYNAMIC_PAGES = 16
PAGE_SIZE = 0x1000
STACK_BASE = 0x7000_0000
STACK_SIZE = 0x4_0000  # 256 KiB
STUB_BASE = 0x6000_0000
STUB_SIZE = 0x1_0000  # 64 KiB
STUB_STRIDE = 8
STOP_ADDR = STUB_BASE + STUB_SIZE - STUB_STRIDE
TEB_BASE = 0x5000_0000
TEB_SIZE = 0x1_0000
DEFAULT_PIE_BASE = 0x40_0000
_LOG = logging.getLogger(__name__)

_ASCII_RE = re.compile(rb"[\x20-\x7e]{6,}")
_UTF16LE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")
_IOC_HIGH_RE = re.compile(
    r"(https?://[^\s'\"<>]{4,}|cmd\.exe|powershell(?:\.exe)?|/bin/(?:ba)?sh\b|"
    r"VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|"
    r"WinExec|URLDownloadToFile|CurrentVersion\\Run|/etc/shadow)",
    re.IGNORECASE,
)
_IOC_MED_RE = re.compile(
    r"(LoadLibrary[AW]?|GetProcAddress|VirtualProtect|IsDebuggerPresent|"
    r"kernel32\.dll|ntdll\.dll|wininet\.dll|ws2_32\.dll|advapi32\.dll|"
    r"rundll32|regsvr32|certutil)",
    re.IGNORECASE,
)
_HIGH_APIS = frozenset({
    "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
    "NtCreateThreadEx", "WinExec", "ShellExecuteA", "ShellExecuteW",
    "URLDownloadToFileA", "URLDownloadToFileW", "CreateProcessA", "CreateProcessW",
})
_MED_APIS = frozenset({
    "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
    "GetProcAddress", "VirtualAlloc", "VirtualProtect",
    "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
})
_ALLOC_LIKE_APIS = frozenset({
    "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
    "GetModuleHandleA", "GetModuleHandleW", "VirtualAlloc", "HeapAlloc",
    "GetProcessHeap", "LocalAlloc", "GlobalAlloc",
})

# Unicorn QEMU/TCG backend uses process-global JIT state; serialize emulation calls
# for deterministic crash-free thread safety under wave_executor & parallel_batch.
_EMU_LOCK = threading.Lock()
_UC_MOD: Any = None
_CS_MOD: Any = None
_IMPORTS_TRIED = False


def _ensure_engines() -> tuple[Any, Any]:
    global _UC_MOD, _CS_MOD, _IMPORTS_TRIED
    if not _IMPORTS_TRIED:
        _IMPORTS_TRIED = True
        try:
            _UC_MOD = importlib.import_module("unicorn")
        except ImportError:
            _UC_MOD = None
        try:
            _CS_MOD = importlib.import_module("capstone")
        except ImportError:
            _CS_MOD = None
    return _UC_MOD, _CS_MOD


def _align_down(val: int) -> int:
    return val & ~(PAGE_SIZE - 1)


def _align_up(val: int) -> int:
    return (val + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)


def _extract_strings_bytes(buf: bytes | bytearray, limit: int = 2048) -> set[str]:
    out: set[str] = set()
    for m in _ASCII_RE.finditer(buf):
        out.add(m.group(0).decode("ascii"))
        if len(out) >= limit:
            return out
    for m in _UTF16LE_RE.finditer(buf):
        out.add(m.group(0)[::2].decode("ascii"))
        if len(out) >= limit:
            return out
    return out


def _read_cstr(buf: bytes | mmap.mmap, offset: int, limit: int = 128) -> str:
    end = buf.find(b"\x00", offset, min(len(buf), offset + limit))
    if end <= offset:
        return ""
    raw = buf[offset:end]
    return raw.decode("ascii", "ignore")


def _rva_to_raw(rva: int, sections: list[tuple[int, int, int, int, bool]]) -> int | None:
    for vaddr, vsize, raw_ptr, raw_size, _is_exec in sections:
        span = max(vsize, raw_size)
        if vaddr <= rva < vaddr + span:
            delta = rva - vaddr
            if delta < raw_size:
                return raw_ptr + delta
            return None
    return None


def _parse_pe_image(mm: mmap.mmap, file_size: int) -> dict[str, Any] | None:
    if file_size < 0x40 or mm[:2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", mm, 0x3C)[0]
    if e_lfanew + 24 > file_size or mm[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return None
    machine, num_sec = struct.unpack_from("<HH", mm, e_lfanew + 4)
    opt_size = struct.unpack_from("<H", mm, e_lfanew + 20)[0]
    if num_sec == 0 or num_sec > 256 or opt_size < 0x60:
        return None

    opt_off = e_lfanew + 24
    if opt_off + opt_size > file_size:
        return None
    opt_magic = struct.unpack_from("<H", mm, opt_off)[0]
    if opt_magic == 0x10B and machine == 0x14C:
        arch = "x86"
        entry_rva = struct.unpack_from("<I", mm, opt_off + 16)[0]
        image_base = struct.unpack_from("<I", mm, opt_off + 28)[0]
        dd_off = opt_off + 96
        num_dd = struct.unpack_from("<I", mm, opt_off + 92)[0]
        ptr_size = 4
    elif opt_magic == 0x20B and machine in (0x8664, 0xAA64):
        arch = "x64" if machine == 0x8664 else "arm64"
        entry_rva = struct.unpack_from("<I", mm, opt_off + 16)[0]
        image_base = struct.unpack_from("<Q", mm, opt_off + 24)[0]
        dd_off = opt_off + 112
        num_dd = struct.unpack_from("<I", mm, opt_off + 108)[0]
        ptr_size = 8
    else:
        return None

    # Keep high 64-bit ImageBase inside a safe non-colliding canonical range
    if image_base == 0 or image_base >= 0x4000_0000:
        image_base = 0x1000_0000 if arch == "x86" else 0x0040_0000

    sec_off = opt_off + opt_size
    if sec_off + num_sec * 40 > file_size:
        return None
    sections: list[tuple[int, int, int, int, bool]] = []
    for idx in range(num_sec):
        off = sec_off + idx * 40
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", mm, off + 8)
        chars = struct.unpack_from("<I", mm, off + 36)[0]
        is_exec = bool(chars & 0x2000_0000)
        raw_size = min(raw_size, file_size - raw_ptr) if raw_ptr < file_size else 0
        sections.append((vaddr, vsize, raw_ptr, raw_size, is_exec))

    if entry_rva == 0:
        return None

    # Prioritize entrypoint section first, then remaining sections up to MAX_IMAGE_MAP_BYTES.
    ordered = sorted(
        sections,
        key=lambda s: (0 if s[0] <= entry_rva < s[0] + max(s[1], s[3]) else 1, s[0]),
    )
    segments: list[tuple[int, bytes, bool]] = []
    budget = MAX_IMAGE_MAP_BYTES
    for vaddr, _vsize, raw_ptr, raw_size, is_exec in ordered:
        if budget <= 0 or raw_size <= 0:
            continue
        take = min(raw_size, budget)
        segments.append((image_base + vaddr, bytes(mm[raw_ptr : raw_ptr + take]), is_exec))
        budget -= take

    if not segments:
        return None

    # Parse PE Import Directory to build synthetic IAT stubs: iat_va -> (stub_va, "dll!api")
    iat_patches: list[tuple[int, int, int]] = []  # (iat_va, ptr_size, stub_va)
    stub_map: dict[int, str] = {}
    max_stubs = (STUB_SIZE // STUB_STRIDE) - 2
    if num_dd >= 2 and dd_off + 16 <= opt_off + opt_size:
        imp_rva, _imp_sz = struct.unpack_from("<II", mm, dd_off + 8)
        imp_raw = _rva_to_raw(imp_rva, sections) if imp_rva else None
        stub_idx = 0
        if imp_raw is not None:
            for d_idx in range(128):
                desc_off = imp_raw + d_idx * 20
                if desc_off + 20 > file_size:
                    break
                oft_rva, _ts, _fwd, name_rva, ft_rva = struct.unpack_from("<IIIII", mm, desc_off)
                if oft_rva == 0 and name_rva == 0 and ft_rva == 0:
                    break
                name_raw = _rva_to_raw(name_rva, sections)
                dll_name = _read_cstr(mm, name_raw) if name_raw is not None else "?"
                thunk_rva = oft_rva or ft_rva
                thunk_raw = _rva_to_raw(thunk_rva, sections)
                if thunk_raw is None or ft_rva == 0:
                    continue
                for t_idx in range(256):
                    if stub_idx >= max_stubs:
                        break
                    t_off = thunk_raw + t_idx * ptr_size
                    if t_off + ptr_size > file_size:
                        break
                    val = struct.unpack_from("<Q" if ptr_size == 8 else "<I", mm, t_off)[0]
                    if val == 0:
                        break
                    ord_flag = (1 << 63) if ptr_size == 8 else (1 << 31)
                    if val & ord_flag:
                        api_name = f"#{val & 0xFFFF}"
                    else:
                        hn_raw = _rva_to_raw(val & 0x7FFF_FFFF, sections)
                        api_name = _read_cstr(mm, hn_raw + 2) if (hn_raw is not None and hn_raw + 2 < file_size) else ""
                    if api_name:
                        stub_va = STUB_BASE + stub_idx * STUB_STRIDE
                        iat_va = image_base + ft_rva + t_idx * ptr_size
                        stub_map[stub_va] = f"{dll_name}!{api_name}"
                        iat_patches.append((iat_va, ptr_size, stub_va))
                        stub_idx += 1

    return {
        "format": "pe",
        "arch": arch,
        "entry": image_base + entry_rva,
        "segments": segments,
        "iat_patches": iat_patches,
        "stub_map": stub_map,
    }


def _parse_elf_image(mm: mmap.mmap, file_size: int) -> dict[str, Any] | None:
    if file_size < 64 or mm[:4] != b"\x7fELF":
        return None
    ei_class, ei_data = mm[4], mm[5]
    if ei_data != 1 or ei_class not in (1, 2):  # little-endian ELF32/ELF64
        return None
    if ei_class == 1:
        e_type, e_machine = struct.unpack_from("<HH", mm, 16)
        e_entry, e_phoff = struct.unpack_from("<II", mm, 24)
        e_phentsize, e_phnum = struct.unpack_from("<HH", mm, 42)
    else:
        e_type, e_machine = struct.unpack_from("<HH", mm, 16)
        e_entry, e_phoff = struct.unpack_from("<QQ", mm, 24)
        e_phentsize, e_phnum = struct.unpack_from("<HH", mm, 54)

    arch_map = {3: "x86", 62: "x64", 40: "arm", 183: "arm64"}
    arch = arch_map.get(e_machine)
    if arch is None or e_phnum == 0 or e_phnum > 128 or e_phoff == 0:
        return None
    if e_phoff + e_phnum * e_phentsize > file_size:
        return None

    rebase = DEFAULT_PIE_BASE if (e_type == 3 and e_entry < 0x10_0000) else 0
    loads: list[tuple[int, int, int, bool]] = []
    for idx in range(e_phnum):
        off = e_phoff + idx * e_phentsize
        if ei_class == 1:
            p_type, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, p_flags = struct.unpack_from("<IIIIIII", mm, off)
        else:
            p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz = struct.unpack_from("<IIQQQQ", mm, off)
        if p_type != 1 or p_filesz == 0 or p_offset >= file_size:
            continue
        take = min(p_filesz, file_size - p_offset)
        loads.append((p_vaddr, p_offset, take, bool(p_flags & 1)))

    if not loads:
        return None

    # For shared libraries with e_entry == 0, start at the first executable PT_LOAD segment.
    if e_entry == 0:
        exec_loads = [seg for seg in loads if seg[3]]
        if not exec_loads:
            return None
        e_entry = exec_loads[0][0]

    loads.sort(key=lambda s: (0 if s[0] <= e_entry < s[0] + s[2] else 1, s[0]))
    segments: list[tuple[int, bytes, bool]] = []
    budget = MAX_IMAGE_MAP_BYTES
    for p_vaddr, p_offset, take, is_exec in loads:
        if budget <= 0:
            break
        n = min(take, budget)
        segments.append((rebase + p_vaddr, bytes(mm[p_offset : p_offset + n]), is_exec))
        budget -= n

    if not segments:
        return None

    return {
        "format": "elf",
        "arch": arch,
        "entry": rebase + e_entry,
        "segments": segments,
        "iat_patches": [],
        "stub_map": {},
    }


def _load_binary_image(path: Path) -> dict[str, Any] | None:
    file_size = path.stat().st_size
    if file_size < 64:
        return None
    # Bound mmap to 16 MiB for header + code extraction (PE sections live near head;
    # for large ELFs whose .text starts further in, map full file size read-only).
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
        try:
            head = mm[:4]
            if head[:2] == b"MZ":
                return _parse_pe_image(mm, file_size)
            if head == b"\x7fELF":
                return _parse_elf_image(mm, file_size)
            return None
        finally:
            mm.close()
    finally:
        os.close(fd)


def _capstone_sample(cs_mod: Any, arch: str, code: bytes, addr: int, limit: int = 8) -> list[str]:
    if cs_mod is None or not code:
        return []
    cfg = {
        "x86": (cs_mod.CS_ARCH_X86, cs_mod.CS_MODE_32),
        "x64": (cs_mod.CS_ARCH_X86, cs_mod.CS_MODE_64),
        "arm": (cs_mod.CS_ARCH_ARM, cs_mod.CS_MODE_THUMB if (addr & 1) else cs_mod.CS_MODE_ARM),
        "arm64": (cs_mod.CS_ARCH_ARM64, cs_mod.CS_MODE_ARM),
    }.get(arch)
    if cfg is None:
        return []
    md = cs_mod.Cs(*cfg)
    md.detail = False
    out: list[str] = []
    for insn in md.disasm(code[:64], addr & ~1 if arch == "arm" else addr):
        out.append(f"{insn.mnemonic} {insn.op_str}".strip())
        if len(out) >= limit:
            break
    return out


def _peek_mem_string(uc: Any, ptr: int, max_len: int = 96) -> str:
    if ptr < 0x1000:
        return ""
    try:
        raw = bytes(uc.mem_read(ptr, max_len))
    except Exception:
        return ""
    # Check UTF-16LE first if second byte is NUL
    if len(raw) >= 6 and 0x20 <= raw[0] <= 0x7E and raw[1] == 0:
        m = _UTF16LE_RE.match(raw)
        if m:
            return m.group(0)[::2].decode("ascii")
    m = _ASCII_RE.match(raw)
    if m:
        return m.group(0).decode("ascii")
    return ""


def _run_unicorn_image(
    image: dict[str, Any],
    *,
    max_insns: int = MAX_INSTRUCTIONS,
) -> dict[str, Any]:
    uc_mod, cs_mod = _ensure_engines()
    if uc_mod is None:
        return {"available": False, "error": "unicorn not installed"}

    arch = image["arch"]
    entry = int(image["entry"])
    segments: list[tuple[int, bytes, bool]] = image["segments"]
    iat_patches: list[tuple[int, int, int]] = image.get("iat_patches", [])
    stub_map: dict[int, str] = image.get("stub_map", {})

    if arch == "x86":
        uc_arch, uc_mode = uc_mod.UC_ARCH_X86, uc_mod.UC_MODE_32
        sp_reg = uc_mod.x86_const.UC_X86_REG_ESP
        ret_reg = uc_mod.x86_const.UC_X86_REG_EAX
        ret_insn = b"\xc3"
    elif arch == "x64":
        uc_arch, uc_mode = uc_mod.UC_ARCH_X86, uc_mod.UC_MODE_64
        sp_reg = uc_mod.x86_const.UC_X86_REG_RSP
        ret_reg = uc_mod.x86_const.UC_X86_REG_RAX
        ret_insn = b"\xc3"
    elif arch == "arm":
        uc_arch = uc_mod.UC_ARCH_ARM
        uc_mode = uc_mod.UC_MODE_THUMB if (entry & 1) else uc_mod.UC_MODE_ARM
        sp_reg = uc_mod.arm_const.UC_ARM_REG_SP
        ret_reg = uc_mod.arm_const.UC_ARM_REG_R0
        ret_insn = b"\x70\x47" if (entry & 1) else b"\x1e\xff\x2f\xe1"  # bx lr
    elif arch == "arm64":
        uc_arch, uc_mode = uc_mod.UC_ARCH_ARM64, uc_mod.UC_MODE_ARM
        sp_reg = uc_mod.arm64_const.UC_ARM64_REG_SP
        ret_reg = uc_mod.arm64_const.UC_ARM64_REG_X0
        ret_insn = b"\xc0\x03\x5f\xd6"  # ret
    else:
        return {"available": True, "error": f"unsupported arch {arch}"}

    with _EMU_LOCK:
        mu = uc_mod.Uc(uc_arch, uc_mode)
        mapped_ranges: list[tuple[int, int]] = []
        exec_ranges: list[tuple[int, int]] = []
        dynamic_pages: list[int] = []
        smc_writes: list[tuple[int, int]] = []
        api_calls: list[dict[str, Any]] = []
        syscalls: list[dict[str, Any]] = []
        block_count = 0
        stop_reason = "completed"

        def _is_mapped(addr: int) -> bool:
            return any(lo <= addr < hi for lo, hi in mapped_ranges)

        def _map_coalesced(uc: Any, intervals: list[tuple[int, int]]) -> None:
            if not intervals:
                return
            aligned = sorted((_align_down(lo), _align_up(hi)) for lo, hi in intervals)
            merged: list[tuple[int, int]] = [aligned[0]]
            for lo, hi in aligned[1:]:
                prev_lo, prev_hi = merged[-1]
                if lo <= prev_hi:
                    merged[-1] = (prev_lo, max(prev_hi, hi))
                else:
                    merged.append((lo, hi))
            for lo, hi in merged:
                uc.mem_map(lo, hi - lo)
                mapped_ranges.append((lo, hi))

        try:
            # 1. Map coalesced image segments, stack, TEB/scratch, and synthetic IAT stub page.
            base_intervals: list[tuple[int, int]] = [
                (seg_va, seg_va + max(1, len(blob))) for seg_va, blob, _ in segments
            ]
            base_intervals.extend([
                (STACK_BASE, STACK_BASE + STACK_SIZE),
                (TEB_BASE, TEB_BASE + TEB_SIZE),
                (STUB_BASE, STUB_BASE + STUB_SIZE),
            ])
            _map_coalesced(mu, base_intervals)

            for seg_va, blob, is_exec in segments:
                mu.mem_write(seg_va, blob)
                if is_exec:
                    exec_ranges.append((seg_va, seg_va + len(blob)))

            # Populate synthetic stub page with architecture-native `ret` instructions.
            stub_page = bytearray(STUB_SIZE)
            for off in range(0, STUB_SIZE, STUB_STRIDE):
                stub_page[off : off + len(ret_insn)] = ret_insn
            mu.mem_write(STUB_BASE, bytes(stub_page))

            # Patch mapped PE IAT slots to point at our synthetic stub addresses.
            for iat_va, ptr_size, stub_va in iat_patches:
                if _is_mapped(iat_va) and _is_mapped(iat_va + ptr_size - 1):
                    packed = struct.pack("<Q" if ptr_size == 8 else "<I", stub_va)
                    mu.mem_write(iat_va, packed)

            # Initialize stack pointer + sentinel return address so top-level `ret` stops cleanly.
            init_sp = STACK_BASE + STACK_SIZE - 0x1000
            mu.reg_write(sp_reg, init_sp)
            if arch == "x64":
                mu.mem_write(init_sp, struct.pack("<Q", STOP_ADDR))
            elif arch == "x86":
                mu.mem_write(init_sp, struct.pack("<I", STOP_ADDR))
            elif arch == "arm":
                mu.reg_write(uc_mod.arm_const.UC_ARM_REG_LR, STOP_ADDR)
            elif arch == "arm64":
                mu.reg_write(uc_mod.arm64_const.UC_ARM64_REG_LR, STOP_ADDR)

            # 2. Install safety & telemetry hooks (ZERO host OS syscalls!).
            def _on_intr(uc: Any, intno: int, _user: Any) -> None:
                nonlocal stop_reason
                if len(syscalls) < 32:
                    num = int(uc.reg_read(ret_reg))
                    syscalls.append({"kind": "intr", "intno": int(intno), "reg": num})
                uc.reg_write(ret_reg, 0)
                stop_reason = f"intr:{intno}"
                uc.emu_stop()

            mu.hook_add(uc_mod.UC_HOOK_INTR, _on_intr)

            if arch in ("x86", "x64"):
                def _on_syscall(uc: Any, _user: Any) -> None:
                    if len(syscalls) < 32:
                        num = int(uc.reg_read(ret_reg))
                        syscalls.append({"kind": "syscall", "num": num})
                    uc.reg_write(ret_reg, 0)

                mu.hook_add(
                    uc_mod.UC_HOOK_INSN,
                    _on_syscall,
                    None,
                    1,
                    0,
                    uc_mod.x86_const.UC_X86_INS_SYSCALL,
                )
                mu.hook_add(
                    uc_mod.UC_HOOK_INSN,
                    _on_syscall,
                    None,
                    1,
                    0,
                    uc_mod.x86_const.UC_X86_INS_SYSENTER,
                )

            def _on_stub_code(uc: Any, address: int, _size: int, _user: Any) -> None:
                if address == STOP_ADDR:
                    uc.emu_stop()
                    return
                label = stub_map.get(address)
                if label is None:
                    return
                api_short = label.split("!", 1)[-1]
                arg_str = ""
                if arch == "x64":
                    for reg_id in (uc_mod.x86_const.UC_X86_REG_RCX, uc_mod.x86_const.UC_X86_REG_RDX):
                        s = _peek_mem_string(uc, int(uc.reg_read(reg_id)))
                        if s:
                            arg_str = s
                            break
                elif arch == "x86":
                    cur_sp = int(uc.reg_read(sp_reg))
                    for delta in (4, 8):
                        try:
                            ptr = struct.unpack("<I", bytes(uc.mem_read(cur_sp + delta, 4)))[0]
                            s = _peek_mem_string(uc, ptr)
                            if s:
                                arg_str = s
                                break
                        except Exception:
                            break
                if len(api_calls) < 64:
                    api_calls.append({"api": label, "arg": arg_str})
                if api_short in _ALLOC_LIKE_APIS:
                    uc.reg_write(ret_reg, TEB_BASE + 0x1000 + (len(api_calls) * 0x100) % 0x8000)
                else:
                    uc.reg_write(ret_reg, 0)

            mu.hook_add(uc_mod.UC_HOOK_CODE, _on_stub_code, None, STUB_BASE, STUB_BASE + STUB_SIZE - 1)

            # Track self-modifying writes to executable code pages.
            if exec_ranges:
                def _on_exec_write(_uc: Any, _access: int, address: int, size: int, _value: int, _user: Any) -> None:
                    if len(smc_writes) < 4096:
                        smc_writes.append((address, size))

                for lo, hi in exec_ranges:
                    mu.hook_add(uc_mod.UC_HOOK_MEM_WRITE, _on_exec_write, None, lo, hi - 1)

            def _on_unmapped(uc: Any, access: int, address: int, _size: int, _value: int, _user: Any) -> bool:
                nonlocal stop_reason
                if access == uc_mod.UC_MEM_FETCH_UNMAPPED or address < PAGE_SIZE:
                    stop_reason = "fetch_unmapped" if access == uc_mod.UC_MEM_FETCH_UNMAPPED else "null_deref"
                    return False
                if len(dynamic_pages) >= MAX_DYNAMIC_PAGES:
                    stop_reason = "dynamic_page_cap"
                    return False
                page = _align_down(address)
                if not _is_mapped(page):
                    try:
                        uc.mem_map(page, PAGE_SIZE)
                    except Exception:
                        stop_reason = "map_error"
                        return False
                    mapped_ranges.append((page, page + PAGE_SIZE))
                    dynamic_pages.append(page)
                    return True
                return False

            mu.hook_add(uc_mod.UC_HOOK_MEM_UNMAPPED, _on_unmapped)

            # Hook basic-block entries (once per BB, not per instruction) for low-overhead telemetry.
            def _on_block(_uc: Any, _addr: int, _sz: int, _user: Any) -> None:
                nonlocal block_count
                block_count += 1

            mu.hook_add(uc_mod.UC_HOOK_BLOCK, _on_block)

            try:
                mu.emu_start(entry, STOP_ADDR, timeout=MAX_EMU_TIMEOUT_US, count=max_insns)
            except uc_mod.UcError as exc:
                if stop_reason == "completed":
                    stop_reason = f"uc_err:{exc.errno}"

            # 3. Recover decoded strings from stack, dynamic scratch pages, and SMC-written code.
            final_sp = int(mu.reg_read(sp_reg))
            recovered: set[str] = set()
            if STACK_BASE <= final_sp < STACK_BASE + STACK_SIZE:
                scan_lo = max(STACK_BASE, min(final_sp, init_sp) - 0x400)
                scan_hi = min(STACK_BASE + STACK_SIZE, max(final_sp, init_sp) + 0x400)
                if scan_hi > scan_lo:
                    stack_bytes = bytes(mu.mem_read(scan_lo, scan_hi - scan_lo))
                    recovered.update(_extract_strings_bytes(stack_bytes, limit=1024))

            for page in dynamic_pages:
                try:
                    recovered.update(_extract_strings_bytes(bytes(mu.mem_read(page, PAGE_SIZE)), limit=256))
                except (uc_mod.UcError, ValueError, OverflowError, RuntimeError) as exc:
                    _LOG.debug("dynamic page read 0x%x skipped: %s", page, exc)

            smc_disasm: list[str] = []
            if smc_writes:
                smc_lo = min(a for a, _ in smc_writes)
                smc_hi = min(smc_lo + 4096, max(a + s for a, s in smc_writes))
                cs_err = (cs_mod.CsError,) if cs_mod is not None and hasattr(cs_mod, "CsError") else ()
                try:
                    smc_bytes = bytes(mu.mem_read(smc_lo, smc_hi - smc_lo))
                    recovered.update(_extract_strings_bytes(smc_bytes, limit=512))
                    smc_disasm = _capstone_sample(cs_mod, arch, smc_bytes, smc_lo, limit=8)
                except (uc_mod.UcError, *cs_err, ValueError, OverflowError, RuntimeError, AttributeError) as exc:
                    _LOG.debug("smc read/disasm 0x%x..0x%x skipped: %s", smc_lo, smc_hi, exc)

            # Lazy O(1)-when-empty static filtering via C fastsearch (avoids scanning 2 MiB upfront).
            new_strings: list[str] = []
            if recovered:
                for cand in sorted(recovered):
                    b_asc = cand.encode("ascii")
                    b_u16 = cand.encode("utf-16-le")
                    if not any((b_asc in blob or b_u16 in blob) for _, blob, _ in segments):
                        new_strings.append(cand)

            entry_bytes = b""
            try:
                entry_bytes = bytes(mu.mem_read(entry & ~1 if arch == "arm" else entry, 64))
            except (uc_mod.UcError, ValueError, OverflowError, RuntimeError) as exc:
                _LOG.debug("entry mem_read 0x%x skipped: %s", entry, exc)
            entry_disasm = _capstone_sample(cs_mod, arch, entry_bytes, entry, limit=6)

            return {
                "available": True,
                "arch": arch,
                "format": image.get("format", "raw"),
                "entry": hex(entry),
                "blocks": block_count,
                "max_instructions": max_insns,
                "stop_reason": stop_reason,
                "decoded_strings": new_strings,
                "api_calls": api_calls,
                "syscalls": syscalls,
                "smc_write_count": len(smc_writes),
                "smc_disasm": smc_disasm,
                "entry_disasm": entry_disasm,
            }
        finally:
            del mu


def _findings_from_report(report: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    if not report.get("available") or report.get("error"):
        return findings

    decoded: list[str] = report.get("decoded_strings") or []
    if decoded:
        high_hits = [s for s in decoded if _IOC_HIGH_RE.search(s)]
        med_hits = [s for s in decoded if _IOC_MED_RE.search(s)]
        severity = "high" if high_hits else "medium"
        sample = (high_hits + med_hits + [s for s in decoded if s not in high_hits and s not in med_hits])[:10]
        findings.append(
            Finding(
                rule="emulation.decoded_strings",
                severity=severity,
                message=f"micro-emulation recovered {len(decoded)} runtime-decoded string(s)",
                evidence={
                    "count": len(decoded),
                    "sample": sample,
                    "arch": report["arch"],
                    "blocks": report["blocks"],
                },
            )
        )

    smc_count = int(report.get("smc_write_count") or 0)
    if smc_count >= 4:
        findings.append(
            Finding(
                rule="emulation.self_modifying_code",
                severity="high",
                message=f"emulated code wrote {smc_count} time(s) into executable memory (in-memory decryption/SMC)",
                evidence={
                    "writes": smc_count,
                    "arch": report["arch"],
                    "blocks": report["blocks"],
                    "decrypted_disasm": report.get("smc_disasm", [])[:6],
                },
            )
        )

    api_calls: list[dict[str, Any]] = report.get("api_calls") or []
    if api_calls:
        high_apis = sorted({c["api"] for c in api_calls if c["api"].split("!", 1)[-1] in _HIGH_APIS})
        med_apis = sorted({c["api"] for c in api_calls if c["api"].split("!", 1)[-1] in _MED_APIS})
        if high_apis or med_apis:
            findings.append(
                Finding(
                    rule="emulation.dynamic_api",
                    severity="high" if high_apis else "medium",
                    message=f"micro-emulation reached {len(high_apis) + len(med_apis)} suspicious API call(s)",
                    evidence={
                        "high_apis": high_apis[:10],
                        "medium_apis": med_apis[:10],
                        "args": [c for c in api_calls if c.get("arg")][:8],
                        "blocks": report["blocks"],
                    },
                )
            )

    syscalls: list[dict[str, Any]] = report.get("syscalls") or []
    if syscalls:
        findings.append(
            Finding(
                rule="emulation.syscall_trap",
                severity="medium",
                message=f"micro-emulation intercepted {len(syscalls)} direct syscall/interrupt trap(s) in-memory",
                evidence={
                    "count": len(syscalls),
                    "sample": syscalls[:8],
                    "arch": report["arch"],
                    "blocks": report["blocks"],
                    "entry_disasm": report.get("entry_disasm", [])[:6],
                },
            )
        )

    return findings


def emulate_shellcode(
    code: bytes,
    arch: str = "x64",
    *,
    max_insns: int = MAX_INSTRUCTIONS,
) -> dict[str, Any]:
    """Emulate a raw x86/x64/arm/arm64 shellcode buffer in memory (zero OS syscalls)."""
    base = 0x10_0000
    image = {
        "format": "raw",
        "arch": arch,
        "entry": base,
        "segments": [(base, bytes(code), True)],
        "iat_patches": [],
        "stub_map": {},
    }
    report = _run_unicorn_image(image, max_insns=max_insns)
    report["findings"] = _findings_from_report(report)
    return report


@REG.tool
def emulate_binary_micro(
    f: Annotated[tools_re.ArtifactPath, Domain("family:executable")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:emulation")]:
    """Bounded 10k-instruction in-memory Unicorn + Capstone CPU micro-emulator."""
    path = Path(str(f))
    if not path.is_file():
        raise RuntimeError(f"emulate_binary_micro: expected regular file, got {path}")
    image = _load_binary_image(path)
    if image is None:
        return FindingsDoc(findings=[], authority="enrichment")
    report = _run_unicorn_image(image, max_insns=MAX_INSTRUCTIONS)
    return FindingsDoc(findings=_findings_from_report(report), authority="enrichment")


tools_re.TOOL_P90["emulate_binary_micro"] = None
