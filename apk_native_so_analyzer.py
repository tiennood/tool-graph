"""apk_native_so_analyzer.py -- Zero-extraction deep APK .dex & native lib/*/*.so ELF analyzer.

Inspects Android APK archives strictly in-memory with bounded reads and zip-bomb guards:
  - Scans all `classes*.dex` entries for dynamic code loading, native library loading,
    reflection abuse, hooking frameworks, and anti-tamper / bypass / executor indicators.
  - Parses `lib/*/*.so` ELF32/ELF64 (LE/BE) program headers and dynamic symbols in pure
    Python `struct.unpack_from` (zero external CLI spawns, zero unbounded disk extraction)
    for trampoline/hook libraries, RWX `PT_LOAD` segments, missing NX/RELRO hardening,
    measured minimax packing ratio (`config.settings().packing.threshold`), and optional
    compiled YARA-X / YARA-Forge signature matches.

Standalone CLI:
    python apk_native_so_analyzer.py <file.apk> [--compact] [--no-yarax] [--self-check]
"""
from __future__ import annotations

import argparse
import importlib
import io
import json
import os
import struct
import sys
import tempfile
import time
import zipfile
import zlib
from pathlib import Path
from typing import Any

import config

SCHEMA_VERSION = "rewb.apk_native_core.v1"
TOOL_NAME = "apk_native_so_analyzer"

# Bounded in-memory safety limits (zero unbounded disk extraction)
_MAX_DEX_READ_BYTES = 24 * 1024 * 1024
_MAX_SO_READ_BYTES = 16 * 1024 * 1024
_MAX_TOTAL_INSPECT_BYTES = 128 * 1024 * 1024
_MAX_YARA_MEMBER_BYTES = 8 * 1024 * 1024
_BOMB_RATIO_LIMIT = 100
_BOMB_MIN_UNCOMPRESSED = 1024 * 1024
_MIN_PACKING_SO_BYTES = 8192
_PACKING_SAMPLE_BLOCK = 32 * 1024
_PACKING_SAMPLE_BUDGET = 8 * _PACKING_SAMPLE_BLOCK

# ELF constants (matching elf_dynamic_audit.py)
_ELF_MAGIC = b"\x7fELF"
_PT_LOAD = 1
_PT_DYNAMIC = 2
_PT_GNU_STACK = 0x6474E551
_PT_GNU_RELRO = 0x6474E552
_PF_X = 0x1
_PF_W = 0x2
_PF_R = 0x4
_DT_NULL = 0
_DT_NEEDED = 1
_DT_STRTAB = 5
_DT_STRSZ = 10
_SHT_STRTAB = 3
_SHT_DYNSYM = 11
_MAX_PHDRS = 512
_MAX_SHDRS = 4096
_MAX_DYN_ENTRIES = 2048
_MAX_DYNSYMS = 32768
_MAX_STRTAB_BYTES = 8 * 1024 * 1024

_U16 = {"<": struct.Struct("<H"), ">": struct.Struct(">H")}
_U32 = {"<": struct.Struct("<I"), ">": struct.Struct(">I")}
_U64 = {"<": struct.Struct("<Q"), ">": struct.Struct(">Q")}
_HH = {"<": struct.Struct("<HH"), ">": struct.Struct(">HH")}
_HHH = {"<": struct.Struct("<HHH"), ">": struct.Struct(">HHH")}
_PHDR32 = {"<": struct.Struct("<8I"), ">": struct.Struct(">8I")}
_PHDR64 = {"<": struct.Struct("<IIQQQQQQ"), ">": struct.Struct("<IIQQQQQQ")}
_SHDR32 = {"<": struct.Struct("<10I"), ">": struct.Struct(">10I")}
_SHDR64 = {"<": struct.Struct("<IIQQQQIIQQ"), ">": struct.Struct("<IIQQQQIIQQ")}
_DYN32 = {"<": struct.Struct("<iI"), ">": struct.Struct(">iI")}
_DYN64 = {"<": struct.Struct("<qQ"), ">": struct.Struct(">qQ")}
_SYM32 = {"<": struct.Struct("<IIIBBH"), ">": struct.Struct(">IIIBBH")}
_SYM64 = {"<": struct.Struct("<IBBHQQ"), ">": struct.Struct("<IBBHQQ")}

# Native library & symbol behavioral indicators
_SUSPICIOUS_SO_NAME_TOKENS = (
    "trampoline",
    "frida",
    "dobby",
    "substrate",
    "xposed",
    "andhook",
    "inlinehook",
    "plthook",
    "zygisk",
    "riru",
    "injector",
    "hook",
    "inject",
)
_INJECTION_LOADER_SYMS = frozenset({
    "ptrace",
    "mprotect",
    "dlopen",
    "dlsym",
    "process_vm_writev",
    "JNI_OnLoad",
})
_HOOK_PATCH_SYM_SUBSTRS = (
    "dobby",
    "frida",
    "substrate",
    "mshook",
    "andhook",
    "trampoline",
    "inline_hook",
    "plt_hook",
    "xhook",
    "bytehook",
    "shadowhook",
)

# DEX behavioral token tables (exact byte patterns -- zero regex backtracking)
_DEX_DYNAMIC_TOKENS: tuple[tuple[str, bytes], ...] = (
    ("DexClassLoader", b"DexClassLoader"),
    ("InMemoryDexClassLoader", b"InMemoryDexClassLoader"),
    ("PathClassLoader", b"PathClassLoader"),
    ("loadDex", b"loadDex"),
)
_DEX_REFLECTION_TOKENS: tuple[tuple[str, bytes], ...] = (
    ("getDeclaredMethod", b"getDeclaredMethod"),
    ("setAccessible", b"setAccessible"),
)
_DEX_HOOKING_TOKENS: tuple[tuple[str, bytes], ...] = (
    ("libtrampoline", b"libtrampoline"),
    ("frida-gadget", b"frida-gadget"),
    ("frida-agent", b"frida-agent"),
    ("frida-server", b"frida-server"),
    ("xposed", b"de/robv/android/xposed"),
    ("lsposed", b"lsposed"),
    ("substrate", b"cydia/substrate"),
    ("libsubstrate", b"libsubstrate"),
    ("dobby", b"libdobby"),
    ("dobbyhook", b"dobbyhook"),
    ("andhook", b"andhook"),
)
_DEX_ANTI_TAMPER_BYPASS_TOKENS: tuple[tuple[str, bytes], ...] = (
    ("keyless", b"keyless"),
    ("key_bypass", b"key_bypass"),
    ("sig_bypass", b"sig_bypass"),
    ("tamper_bypass", b"tamper_bypass"),
    ("delta_executor", b"delta_executor"),
    ("script_executor", b"script_executor"),
    ("lua_injector", b"lua_injector"),
    ("dex_injector", b"dex_injector"),
)

_AC_PROBED = False
_AC_MATCHER: Any = None
_AC_INDEX_MAP: list[tuple[str, str]] = []


def _get_dex_ac() -> tuple[Any, list[tuple[str, str]]]:
    """Lazily build a single-pass Rust ahocorasick_rs automaton for DEX lowercase tokens."""
    global _AC_PROBED, _AC_MATCHER, _AC_INDEX_MAP
    if _AC_PROBED:
        return _AC_MATCHER, _AC_INDEX_MAP
    _AC_PROBED = True
    try:
        ac_mod = importlib.import_module("ahocorasick_rs")
        patterns: list[bytes] = []
        index_map: list[tuple[str, str]] = []
        for label, needle in _DEX_HOOKING_TOKENS:
            patterns.append(needle)
            index_map.append(("hook", label))
        for label, needle in _DEX_ANTI_TAMPER_BYPASS_TOKENS:
            patterns.append(needle)
            index_map.append(("bypass", label))
        _AC_MATCHER = ac_mod.BytesAhoCorasick(patterns)
        _AC_INDEX_MAP = index_map
    except Exception:
        _AC_MATCHER = None
        _AC_INDEX_MAP = []
    return _AC_MATCHER, _AC_INDEX_MAP


def _is_safe_member_name(name: str) -> bool:
    if not name or name.startswith(("/", "\\")):
        return False
    if "\\" in name:
        return False
    parts = name.split("/")
    return ".." not in parts


def _packing_ratio_bytes(data: bytes) -> float:
    """Measure deflate(sample) / len(sample) over disjoint 32KB blocks (matches hashing.packing_ratio)."""
    n = len(data)
    if n <= 0:
        return 0.0
    if n <= _PACKING_SAMPLE_BUDGET:
        sample = data
    else:
        blocks = max(1, _PACKING_SAMPLE_BUDGET // _PACKING_SAMPLE_BLOCK)
        step = (n - _PACKING_SAMPLE_BLOCK) // (blocks - 1) if blocks > 1 else 0
        parts = [data[i * step : i * step + _PACKING_SAMPLE_BLOCK] for i in range(blocks)]
        sample = b"".join(parts)
    if not sample:
        return 0.0
    return len(zlib.compress(sample, 9)) / len(sample)


def _vaddr_to_offset(vaddr: int, loads: list[tuple[int, int, int]]) -> int | None:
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


def _parse_elf_bytes(data: bytes) -> dict[str, Any]:
    """Parse ELF32/ELF64 headers, PT_LOAD/PT_GNU_STACK/PT_GNU_RELRO, and dynamic symbols in-memory."""
    size = len(data)
    if size < 52 or data[:4] != _ELF_MAGIC:
        return {"valid_elf": False}

    ei_class = data[4]
    ei_data = data[5]
    if ei_data == 1:
        endian = "<"
    elif ei_data == 2:
        endian = ">"
    else:
        return {"valid_elf": False}

    if ei_class == 1:
        e_phoff = _U32[endian].unpack_from(data, 28)[0]
        e_shoff = _U32[endian].unpack_from(data, 32)[0]
        e_phentsize, e_phnum = _HH[endian].unpack_from(data, 42)
        e_shentsize, e_shnum, _ = _HHH[endian].unpack_from(data, 46)
        phdr_s, shdr_s, dyn_s, sym_s = _PHDR32[endian], _SHDR32[endian], _DYN32[endian], _SYM32[endian]
        min_ph, min_sh, dyn_sz, sym_sz = 32, 40, 8, 16
        bits = 32
    elif ei_class == 2:
        if size < 64:
            return {"valid_elf": False}
        e_phoff = _U64[endian].unpack_from(data, 32)[0]
        e_shoff = _U64[endian].unpack_from(data, 40)[0]
        e_phentsize, e_phnum = _HH[endian].unpack_from(data, 54)
        e_shentsize, e_shnum, _ = _HHH[endian].unpack_from(data, 58)
        phdr_s, shdr_s, dyn_s, sym_s = _PHDR64[endian], _SHDR64[endian], _DYN64[endian], _SYM64[endian]
        min_ph, min_sh, dyn_sz, sym_sz = 56, 64, 16, 24
        bits = 64
    else:
        return {"valid_elf": False}

    loads: list[tuple[int, int, int]] = []
    dyn_off = 0
    dyn_filesz = 0
    has_gnu_stack = False
    exec_stack = False
    has_gnu_relro = False
    rwx_segments = 0

    if e_phoff > 0 and e_phnum > 0 and min_ph <= e_phentsize <= 1024:
        ph_count = min(e_phnum, _MAX_PHDRS)
        if e_phoff + ph_count * e_phentsize <= size:
            for idx in range(ph_count):
                row = phdr_s.unpack_from(data, e_phoff + idx * e_phentsize)
                if ei_class == 1:
                    p_type, p_offset, p_vaddr, _, p_filesz, _, p_flags, _ = row
                else:
                    p_type, p_flags, p_offset, p_vaddr, _, p_filesz, _, _ = row
                if p_type == _PT_LOAD:
                    loads.append((p_vaddr, p_offset, p_filesz))
                    if (p_flags & (_PF_R | _PF_W | _PF_X)) == (_PF_R | _PF_W | _PF_X):
                        rwx_segments += 1
                elif p_type == _PT_DYNAMIC:
                    dyn_off, dyn_filesz = p_offset, p_filesz
                elif p_type == _PT_GNU_STACK:
                    has_gnu_stack = True
                    if p_flags & _PF_X:
                        exec_stack = True
                elif p_type == _PT_GNU_RELRO:
                    has_gnu_relro = True

    needed_libs: list[str] = []
    if dyn_off > 0 and dyn_filesz >= dyn_sz and dyn_off + dyn_filesz <= size:
        dt_needed_offs: list[int] = []
        dt_strtab_va = 0
        dt_strsz = 0
        max_entries = min(dyn_filesz // dyn_sz, _MAX_DYN_ENTRIES)
        for idx in range(max_entries):
            d_tag, d_val = dyn_s.unpack_from(data, dyn_off + idx * dyn_sz)
            if d_tag == _DT_NULL:
                break
            if d_tag == _DT_NEEDED:
                dt_needed_offs.append(d_val)
            elif d_tag == _DT_STRTAB:
                dt_strtab_va = d_val
            elif d_tag == _DT_STRSZ:
                dt_strsz = d_val
        if dt_strtab_va and dt_needed_offs:
            str_off = _vaddr_to_offset(dt_strtab_va, loads)
            if str_off is not None and 0 <= str_off < size:
                str_end = min(size, str_off + min(dt_strsz or _MAX_STRTAB_BYTES, _MAX_STRTAB_BYTES))
                str_blob = data[str_off:str_end]
                for off in dt_needed_offs:
                    lib = _read_cstr(str_blob, off)
                    if lib:
                        needed_libs.append(lib)

    # Extract dynamic symbols via SHT_DYNSYM if section table fits in buffer
    loader_syms: set[str] = set()
    hook_syms: set[str] = set()
    if e_shoff > 0 and e_shnum > 0 and min_sh <= e_shentsize <= 1024:
        sh_count = min(e_shnum, _MAX_SHDRS)
        if e_shoff + sh_count * e_shentsize <= size:
            shdrs = [shdr_s.unpack_from(data, e_shoff + idx * e_shentsize) for idx in range(sh_count)]
            for sh in shdrs:
                if ei_class == 1:
                    _, sh_type, _, _, sh_off, sh_sz, sh_link, _, _, sh_entsz = sh
                else:
                    _, sh_type, _, _, sh_off, sh_sz, sh_link, _, _, sh_entsz = sh
                if sh_type != _SHT_DYNSYM or sh_link >= len(shdrs):
                    continue
                str_sh = shdrs[sh_link]
                str_type, str_off, str_sz = str_sh[1], str_sh[4], str_sh[5]
                if str_type != _SHT_STRTAB or str_off + str_sz > size or str_sz > _MAX_STRTAB_BYTES:
                    continue
                if sh_off + sh_sz > size or sh_entsz < sym_sz:
                    continue
                str_blob = data[str_off : str_off + str_sz]
                sym_count = min(sh_sz // sh_entsz, _MAX_DYNSYMS)
                for s_idx in range(sym_count):
                    st_name = sym_s.unpack_from(data, sh_off + s_idx * sh_entsz)[0]
                    if st_name == 0:
                        continue
                    sym_name = _read_cstr(str_blob, st_name).split("@", 1)[0]
                    if not sym_name:
                        continue
                    if sym_name in _INJECTION_LOADER_SYMS:
                        loader_syms.add(sym_name)
                    low = sym_name.lower()
                    if any(sub in low for sub in _HOOK_PATCH_SYM_SUBSTRS):
                        hook_syms.add(sym_name)

    return {
        "valid_elf": True,
        "bits": bits,
        "rwx_segments": rwx_segments,
        "has_gnu_stack": has_gnu_stack,
        "exec_stack": exec_stack,
        "has_gnu_relro": has_gnu_relro,
        "needed_libs": sorted(set(needed_libs)),
        "loader_syms": sorted(loader_syms),
        "hook_syms": sorted(hook_syms),
    }


def _scan_bytes_yarax(data: bytes, member_name: str, rules: Any, yarax_mod: Any) -> list[dict[str, Any]]:
    if rules is None or yarax_mod is None or not data:
        return []
    bounded = data[:_MAX_YARA_MEMBER_BYTES]
    try:
        scanner = yarax_mod.Scanner(rules)
        scanner.set_timeout(5)
        res = scanner.scan(bounded)
    except Exception:
        return []
    out: list[dict[str, Any]] = []
    for match in getattr(res, "matching_rules", ())[:8]:
        ident = str(getattr(match, "identifier", "") or "unknown")
        ns = str(getattr(match, "namespace", "") or "default")
        msg = f"YARA-X match `{ident}` inside APK member `{member_name}`"
        out.append({
            "rule": "apk.native.yara_match",
            "severity": "high",
            "title": msg,
            "message": msg,
            "evidence": {
                "member": member_name,
                "yara_rule": ident,
                "yara_namespace": ns,
            },
            "tool": TOOL_NAME,
        })
    return out


def _so_priority_key(info: zipfile.ZipInfo) -> tuple[int, int, str]:
    base = info.filename.rsplit("/", 1)[-1].lower()
    suspicious = 0 if any(tok in base for tok in _SUSPICIOUS_SO_NAME_TOKENS) else 1
    return (suspicious, -info.file_size, info.filename)


def analyze_apk_deep_core(
    apk_path: str | Path,
    *,
    max_disk_ratio: float = 0.15,
    max_so_files: int = 16,
    max_dex_files: int = 8,
    run_yarax: bool = True,
) -> dict[str, Any]:
    """Deep in-memory inspection of all APK `.dex` and `lib/*/*.so` native libraries."""
    t0 = time.perf_counter()
    path = Path(apk_path)
    if not path.is_file():
        raise FileNotFoundError(f"APK file not found: {path.name}")
    if max_disk_ratio < 0:
        raise ValueError("max_disk_ratio must be >= 0")

    packing_threshold = float(config.settings().packing.threshold)
    findings: list[dict[str, Any]] = []
    dex_analyzed: list[dict[str, Any]] = []
    so_analyzed: list[dict[str, Any]] = []

    yara_rules = None
    yarax_mod = None
    if run_yarax:
        try:
            import yarax_forge_scanner as yfs  # noqa: PLC0415

            _kind, yara_rules, _meta = yfs.get_yaraforge_rules()
            if yara_rules is not None:
                yarax_mod = yfs._ensure_yarax()
        except Exception:
            yara_rules = None
            yarax_mod = None

    total_read = 0
    dex_hits_dynamic: dict[str, int] = {}
    dex_hits_native: dict[str, int] = {}
    dex_hits_reflect: dict[str, int] = {}
    dex_hits_hook: dict[str, int] = {}
    dex_hits_bypass: dict[str, int] = {}
    dex_files_dynamic: set[str] = set()
    dex_files_native: set[str] = set()
    dex_files_reflect: set[str] = set()
    dex_files_hook: set[str] = set()
    dex_files_bypass: set[str] = set()

    with zipfile.ZipFile(path, "r") as zf:
        infos = [info for info in zf.infolist() if _is_safe_member_name(info.filename)]
        dex_infos = sorted(
            [i for i in infos if i.filename.lower().endswith(".dex") and "/" not in i.filename],
            key=lambda i: (i.filename != "classes.dex", i.filename),
        )
        so_infos = sorted(
            [i for i in infos if i.filename.startswith("lib/") and i.filename.lower().endswith(".so")],
            key=_so_priority_key,
        )

        # 1. Inspect DEX entries (bounded in-memory reads)
        for info in dex_infos[: max(0, max_dex_files)]:
            if (
                info.compress_size > 0
                and info.file_size > _BOMB_MIN_UNCOMPRESSED
                and (info.file_size / info.compress_size) > _BOMB_RATIO_LIMIT
            ):
                msg = f"Skipped high-compression APK entry `{info.filename}`"
                findings.append({
                    "rule": "apk.zip.bomb_entry_skipped",
                    "severity": "medium",
                    "title": msg,
                    "message": msg,
                    "evidence": {
                        "member": info.filename,
                        "file_size": info.file_size,
                        "compress_size": info.compress_size,
                    },
                    "tool": TOOL_NAME,
                })
                continue
            remaining = _MAX_TOTAL_INSPECT_BYTES - total_read
            if remaining <= 0:
                break
            read_cap = min(_MAX_DEX_READ_BYTES, remaining)
            with zf.open(info, "r") as stream:
                dex_bytes = stream.read(read_cap)
            total_read += len(dex_bytes)
            dex_analyzed.append({
                "name": info.filename,
                "size_bytes": info.file_size,
                "inspected_bytes": len(dex_bytes),
                "valid_dex_magic": dex_bytes[:4] == b"dex\n",
            })

            for label, needle in _DEX_DYNAMIC_TOKENS:
                cnt = dex_bytes.count(needle)
                if cnt > 0:
                    dex_hits_dynamic[label] = dex_hits_dynamic.get(label, 0) + cnt
                    dex_files_dynamic.add(info.filename)

            has_loadlib = dex_bytes.count(b"loadLibrary")
            if has_loadlib > 0:
                dex_hits_native["System.loadLibrary"] = dex_hits_native.get("System.loadLibrary", 0) + has_loadlib
                dex_files_native.add(info.filename)
            if b"Ljava/lang/System;" in dex_bytes and b"\x04load\x00" in dex_bytes:
                dex_hits_native["System.load"] = dex_hits_native.get("System.load", 0) + 1
                dex_files_native.add(info.filename)

            for label, needle in _DEX_REFLECTION_TOKENS:
                cnt = dex_bytes.count(needle)
                if cnt > 0:
                    dex_hits_reflect[label] = dex_hits_reflect.get(label, 0) + cnt
                    dex_files_reflect.add(info.filename)

            dex_lower = dex_bytes.lower()
            ac_matcher, ac_map = _get_dex_ac()
            if ac_matcher is not None:
                for pat_idx, _s, _e in ac_matcher.find_matches_as_indexes(dex_lower):
                    kind, label = ac_map[pat_idx]
                    if kind == "hook":
                        dex_hits_hook[label] = dex_hits_hook.get(label, 0) + 1
                        dex_files_hook.add(info.filename)
                    else:
                        dex_hits_bypass[label] = dex_hits_bypass.get(label, 0) + 1
                        dex_files_bypass.add(info.filename)
            else:
                for label, needle in _DEX_HOOKING_TOKENS:
                    cnt = dex_lower.count(needle)
                    if cnt > 0:
                        dex_hits_hook[label] = dex_hits_hook.get(label, 0) + cnt
                        dex_files_hook.add(info.filename)
                for label, needle in _DEX_ANTI_TAMPER_BYPASS_TOKENS:
                    cnt = dex_lower.count(needle)
                    if cnt > 0:
                        dex_hits_bypass[label] = dex_hits_bypass.get(label, 0) + cnt
                        dex_files_bypass.add(info.filename)

            if yara_rules is not None:
                findings.extend(_scan_bytes_yarax(dex_bytes, info.filename, yara_rules, yarax_mod))

        # 2. Inspect native lib/*/*.so ELF libraries (bounded in-memory reads)
        for info in so_infos[: max(0, max_so_files)]:
            if (
                info.compress_size > 0
                and info.file_size > _BOMB_MIN_UNCOMPRESSED
                and (info.file_size / info.compress_size) > _BOMB_RATIO_LIMIT
            ):
                msg = f"Skipped high-compression APK native library `{info.filename}`"
                findings.append({
                    "rule": "apk.zip.bomb_entry_skipped",
                    "severity": "medium",
                    "title": msg,
                    "message": msg,
                    "evidence": {
                        "member": info.filename,
                        "file_size": info.file_size,
                        "compress_size": info.compress_size,
                    },
                    "tool": TOOL_NAME,
                })
                continue
            remaining = _MAX_TOTAL_INSPECT_BYTES - total_read
            if remaining <= 0:
                break
            read_cap = min(_MAX_SO_READ_BYTES, remaining)
            with zf.open(info, "r") as stream:
                so_bytes = stream.read(read_cap)
            total_read += len(so_bytes)

            so_base = info.filename.rsplit("/", 1)[-1]
            elf_info = _parse_elf_bytes(so_bytes)
            ratio = _packing_ratio_bytes(so_bytes) if len(so_bytes) >= _MIN_PACKING_SO_BYTES else 0.0
            so_record = {
                "member": info.filename,
                "name": so_base,
                "size_bytes": info.file_size,
                "inspected_bytes": len(so_bytes),
                "valid_elf": bool(elf_info.get("valid_elf")),
                "bits": elf_info.get("bits"),
                "packing_ratio": round(ratio, 4),
                "rwx_segments": elf_info.get("rwx_segments", 0),
                "has_gnu_relro": elf_info.get("has_gnu_relro", False),
                "exec_stack": elf_info.get("exec_stack", False),
                "loader_syms": elf_info.get("loader_syms", []),
                "hook_syms": elf_info.get("hook_syms", []),
            }
            so_analyzed.append(so_record)

            # 2a. Trampoline / hooking library name OR injection+hook symbol combination
            low_name = so_base.lower()
            matched_name_toks = [tok for tok in _SUSPICIOUS_SO_NAME_TOKENS if tok in low_name]
            loader_syms = elf_info.get("loader_syms", [])
            hook_syms = elf_info.get("hook_syms", [])
            if matched_name_toks or (loader_syms and hook_syms):
                msg = f"Native hooking/trampoline library detected: `{so_base}`"
                findings.append({
                    "rule": "apk.native.trampoline_or_hook",
                    "severity": "high",
                    "title": msg,
                    "message": msg,
                    "evidence": {
                        "member": info.filename,
                        "matched_name_tokens": matched_name_toks,
                        "loader_syms": loader_syms,
                        "hook_syms": hook_syms,
                    },
                    "tool": TOOL_NAME,
                })

            # 2b. RWX PT_LOAD segment
            if elf_info.get("valid_elf") and elf_info.get("rwx_segments", 0) > 0:
                msg = f"Native library `{so_base}` maps writable+executable (RWX) PT_LOAD segment"
                findings.append({
                    "rule": "apk.native.rwx_segment",
                    "severity": "high",
                    "title": msg,
                    "message": msg,
                    "evidence": {
                        "member": info.filename,
                        "rwx_segments": elf_info["rwx_segments"],
                    },
                    "tool": TOOL_NAME,
                })

            # 2c. Missing ELF hardening (executable/missing NX stack or missing PT_GNU_RELRO)
            if elf_info.get("valid_elf") and (
                elf_info.get("exec_stack") or not elf_info.get("has_gnu_stack") or not elf_info.get("has_gnu_relro")
            ):
                missing_flags: list[str] = []
                if elf_info.get("exec_stack") or not elf_info.get("has_gnu_stack"):
                    missing_flags.append("no_nx_stack")
                if not elf_info.get("has_gnu_relro"):
                    missing_flags.append("no_gnu_relro")
                msg = f"Native library `{so_base}` missing ELF hardening ({', '.join(missing_flags)})"
                findings.append({
                    "rule": "apk.native.missing_hardening",
                    "severity": "low",
                    "title": msg,
                    "message": msg,
                    "evidence": {
                        "member": info.filename,
                        "missing": missing_flags,
                    },
                    "tool": TOOL_NAME,
                })

            # 2d. High packing ratio (strictly measured minimax threshold from config.py)
            if len(so_bytes) >= _MIN_PACKING_SO_BYTES and ratio > packing_threshold:
                msg = f"Native library `{so_base}` exceeds measured packing ratio ({ratio:.3f} > {packing_threshold:.3f})"
                findings.append({
                    "rule": "apk.native.high_packing_ratio",
                    "severity": "medium",
                    "title": msg,
                    "message": msg,
                    "evidence": {
                        "member": info.filename,
                        "packing_ratio": round(ratio, 4),
                        "threshold": round(packing_threshold, 4),
                    },
                    "tool": TOOL_NAME,
                })

            # 2e. YARA-X / YARA-Forge scan on native library bytes
            if yara_rules is not None:
                findings.extend(_scan_bytes_yarax(so_bytes, info.filename, yara_rules, yarax_mod))

    # Emit aggregated DEX behavioral findings
    if dex_hits_dynamic:
        msg = "DEX bytecode invokes dynamic class/DEX loading APIs"
        findings.append({
            "rule": "apk.dex.dynamic_code_loading",
            "severity": "medium",
            "title": msg,
            "message": msg,
            "evidence": {
                "matched_tokens": sorted(dex_hits_dynamic.keys()),
                "token_counts": dex_hits_dynamic,
                "dex_files": sorted(dex_files_dynamic),
            },
            "tool": TOOL_NAME,
        })
    if dex_hits_native:
        msg = "DEX bytecode loads native shared libraries via System.loadLibrary/load"
        findings.append({
            "rule": "apk.dex.native_loader",
            "severity": "info",
            "title": msg,
            "message": msg,
            "evidence": {
                "matched_tokens": sorted(dex_hits_native.keys()),
                "token_counts": dex_hits_native,
                "dex_files": sorted(dex_files_native),
            },
            "tool": TOOL_NAME,
        })
    if "getDeclaredMethod" in dex_hits_reflect and "setAccessible" in dex_hits_reflect:
        msg = "DEX bytecode combines getDeclaredMethod + setAccessible reflection"
        findings.append({
            "rule": "apk.dex.reflection_abuse",
            "severity": "low",
            "title": msg,
            "message": msg,
            "evidence": {
                "matched_tokens": sorted(dex_hits_reflect.keys()),
                "token_counts": dex_hits_reflect,
                "dex_files": sorted(dex_files_reflect),
            },
            "tool": TOOL_NAME,
        })
    if dex_hits_hook:
        msg = "DEX bytecode references hooking/trampoline framework tokens"
        findings.append({
            "rule": "apk.dex.hooking_framework",
            "severity": "medium",
            "title": msg,
            "message": msg,
            "evidence": {
                "matched_tokens": sorted(dex_hits_hook.keys()),
                "token_counts": dex_hits_hook,
                "dex_files": sorted(dex_files_hook),
            },
            "tool": TOOL_NAME,
        })
    if dex_hits_bypass:
        msg = "DEX bytecode contains anti-tamper bypass / injector / executor indicators"
        findings.append({
            "rule": "apk.dex.anti_tamper_bypass",
            "severity": "medium",
            "title": msg,
            "message": msg,
            "evidence": {
                "matched_tokens": sorted(dex_hits_bypass.keys()),
                "token_counts": dex_hits_bypass,
                "dex_files": sorted(dex_files_bypass),
            },
            "tool": TOOL_NAME,
        })

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return {
        "schema": SCHEMA_VERSION,
        "artifact_name": path.name,
        "dex_count": len(dex_infos),
        "dex_analyzed": dex_analyzed,
        "so_count": len(so_infos),
        "so_analyzed": so_analyzed,
        "coverage": {
            "dex_total": len(dex_infos),
            "dex_scanned": len(dex_analyzed),
            "dex_scan_complete": len(dex_analyzed) == len(dex_infos),
            "so_total": len(so_infos),
            "so_scanned": len(so_analyzed),
            "so_scan_complete": len(so_analyzed) == len(so_infos),
            "max_dex": max_dex_files,
            "max_so": max_so_files,
        },
        "findings": findings,
        "elapsed_ms": elapsed_ms,
    }


def _build_synthetic_elf64_rwx() -> bytes:
    """Build a minimal valid ELF64 LE shared object with an RWX PT_LOAD segment (for --self-check)."""
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    e_hdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        3,     # ET_DYN
        183,   # EM_AARCH64
        1,     # EV_CURRENT
        0,     # e_entry
        64,    # e_phoff
        0,     # e_shoff
        0,     # e_flags
        64,    # e_ehsize
        56,    # e_phentsize
        1,     # e_phnum
        64,    # e_shentsize
        0,     # e_shnum
        0,     # e_shstrndx
    )
    phdr = struct.pack(
        "<IIQQQQQQ",
        _PT_LOAD,
        _PF_R | _PF_W | _PF_X,
        0,
        0,
        0,
        120,
        120,
        0x1000,
    )
    return e_hdr + phdr


def _self_check() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="rewb_apk_core_") as tmp:
        apk_path = Path(tmp) / "synthetic_mod.apk"
        dex_payload = (
            b"dex\n035\x00"
            b"Ldalvik/system/DexClassLoader;loadLibrary;getDeclaredMethod;setAccessible;"
            b"libtrampoline;keyless;key_bypass;delta_executor;"
        )
        elf_payload = _build_synthetic_elf64_rwx()
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("classes.dex", dex_payload)
            zf.writestr("lib/arm64-v8a/libtrampoline.so", elf_payload)
        apk_path.write_bytes(buf.getvalue())

        report = analyze_apk_deep_core(apk_path, run_yarax=False)
        rules = {f["rule"] for f in report["findings"]}
        expected = {
            "apk.dex.dynamic_code_loading",
            "apk.dex.native_loader",
            "apk.dex.reflection_abuse",
            "apk.dex.hooking_framework",
            "apk.dex.anti_tamper_bypass",
            "apk.native.trampoline_or_hook",
            "apk.native.rwx_segment",
            "apk.native.missing_hardening",
        }
        missing = sorted(expected - rules)
        pii_clean = os.sep not in report["artifact_name"] and "/" not in report["artifact_name"]
        ok = (
            report["schema"] == SCHEMA_VERSION
            and report["dex_count"] == 1
            and report["so_count"] == 1
            and report["coverage"]["dex_scan_complete"]
            and report["coverage"]["so_scan_complete"]
            and not missing
            and pii_clean
        )
        return {
            "ok": ok,
            "schema": report["schema"],
            "rules_fired": sorted(rules),
            "missing": missing,
            "pii_clean": pii_clean,
            "elapsed_ms": report["elapsed_ms"],
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Deep in-memory APK .dex & native .so ELF analyzer")
    parser.add_argument("apk", nargs="?", help="Path to APK archive")
    parser.add_argument("--max-so", type=int, default=16, help="Maximum .so files to analyze")
    parser.add_argument("--max-dex", type=int, default=8, help="Maximum .dex files to analyze")
    parser.add_argument("--no-yarax", action="store_true", help="Skip YARA-X / YARA-Forge scan")
    parser.add_argument("--compact", action="store_true", help="Emit compact JSON")
    parser.add_argument("--self-check", action="store_true", help="Run built-in self-check")
    args = parser.parse_args(argv)

    if args.self_check:
        res = _self_check()
        print(json.dumps(res, indent=None if args.compact else 2))
        return 0 if res["ok"] else 1

    if not args.apk:
        parser.error("apk path required unless --self-check is specified")

    res = analyze_apk_deep_core(
        args.apk,
        max_so_files=args.max_so,
        max_dex_files=args.max_dex,
        run_yarax=not args.no_yarax,
    )
    print(json.dumps(res, indent=None if args.compact else 2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
