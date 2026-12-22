"""apk_jni_bridge_tracer.py -- Pure-Python DEX ACC_NATIVE <-> ELF .so JNI bridge tracer.

Parses Android DEX class_data tables (`ACC_NATIVE = 0x0100`) and native ELF32/ELF64 `SHT_DYNSYM`
/ `PT_DYNAMIC` symbol tables strictly in-memory with bounded reads to construct the exact Java
native <-> `.so` JNI bridge table:
  - `matched_static_bridges`: DEX `native` methods matched to exported `Java_*` ELF symbols
  - `dynamic_jni_onload_libs`: native libraries exporting `JNI_OnLoad`
  - `unmatched_native_methods`: DEX `native` methods without static `Java_*` exports

Deterministic zero-weight findings:
  - `apk.jni.dynamic_register_natives` (medium, MITRE T1027): `JNI_OnLoad` + `RegisterNatives`
    dynamic binding
  - `apk.jni.hooked_native_bridge` (high, MITRE T1574): `JNI_OnLoad` + `RegisterNatives`
    co-occurring with `dlopen`/`dlsym`/`mprotect` or trampoline/hook name/symbols

Standalone CLI:
    python apk_jni_bridge_tracer.py <file.apk> [--compact] [--self-check]
"""
from __future__ import annotations

import argparse
import io
import json
import struct
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "rewb.apk_jni_bridge.v1"
TOOL_NAME = "apk_jni_bridge_tracer"

_DEX_MAGIC = b"dex\n"
_ACC_NATIVE = 0x0100
_MAX_DEX_FILES = 8
_MAX_SO_FILES = 32
_MAX_DEX_READ_BYTES = 24 * 1024 * 1024
_MAX_SO_READ_BYTES = 16 * 1024 * 1024
_MAX_TOTAL_INSPECT_BYTES = 128 * 1024 * 1024
_BOMB_RATIO_LIMIT = 100
_BOMB_MIN_UNCOMPRESSED = 1024 * 1024
_MAX_CLASS_DEFS = 32768
_MAX_NATIVE_METHODS = 4096

# ELF constants
_ELF_MAGIC = b"\x7fELF"
_PT_LOAD = 1
_PT_DYNAMIC = 2
_DT_NULL = 0
_DT_STRTAB = 5
_DT_SYMTAB = 6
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
_PHDR32 = {"<": struct.Struct("<8I"), ">": struct.Struct("<8I")}
_PHDR64 = {"<": struct.Struct("<IIQQQQQQ"), ">": struct.Struct("<IIQQQQQQ")}
_SHDR32 = {"<": struct.Struct("<10I"), ">": struct.Struct("<10I")}
_SHDR64 = {"<": struct.Struct("<IIQQQQIIQQ"), ">": struct.Struct("<IIQQQQIIQQ")}
_DYN32 = {"<": struct.Struct("<iI"), ">": struct.Struct("<iI")}
_DYN64 = {"<": struct.Struct("<qQ"), ">": struct.Struct("<qQ")}
_SYM32 = {"<": struct.Struct("<IIIBBH"), ">": struct.Struct("<IIIBBH")}
_SYM64 = {"<": struct.Struct("<IBBHQQ"), ">": struct.Struct("<IBBHQQ")}

_LOADER_SYMS = frozenset({"dlopen", "dlsym", "mprotect", "ptrace", "process_vm_writev"})
_HOOK_TOKENS = (
    "trampoline",
    "dobby",
    "frida",
    "substrate",
    "mshook",
    "andhook",
    "inline_hook",
    "plt_hook",
    "xhook",
    "shadowhook",
    "bytehook",
    "inject",
)


def _is_safe_member(name: str) -> bool:
    if not name or name.startswith(("/", "\\")) or "\\" in name:
        return False
    return ".." not in name.split("/")


def _read_uleb128(data: bytes, off: int) -> tuple[int, int]:
    result = 0
    shift = 0
    n = len(data)
    for _ in range(5):
        if off >= n:
            return result, off
        byte = data[off]
        off += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, off
        shift += 7
    return result, off


def _read_dex_string(data: bytes, string_ids_off: int, string_ids_size: int, idx: int) -> str:
    if idx < 0 or idx >= string_ids_size:
        return ""
    entry_off = string_ids_off + idx * 4
    if entry_off + 4 > len(data):
        return ""
    str_data_off = struct.unpack_from("<I", data, entry_off)[0]
    if str_data_off <= 0 or str_data_off >= len(data):
        return ""
    _, pos = _read_uleb128(data, str_data_off)
    nul = data.find(b"\x00", pos, min(len(data), pos + 512))
    if nul == -1:
        return ""
    return data[pos:nul].decode("utf-8", "replace")


def _jni_mangle(component: str) -> str:
    out: list[str] = []
    for ch in component:
        if ch == "_":
            out.append("_1")
        elif ch == ";":
            out.append("_2")
        elif ch == "[":
            out.append("_3")
        elif ch == "$":
            out.append("_00024")
        elif ch in ("/", "."):
            out.append("_")
        else:
            out.append(ch)
    return "".join(out)


def _descriptor_to_jni_prefix(descriptor: str) -> str:
    raw = descriptor
    if raw.startswith("L") and raw.endswith(";"):
        raw = raw[1:-1]
    return _jni_mangle(raw)


def parse_dex_native_methods(dex_bytes: bytes, *, dex_name: str = "classes.dex") -> list[dict[str, str]]:
    """Extract ACC_NATIVE methods from a DEX buffer without external tools."""
    n = len(dex_bytes)
    if n < 112 or dex_bytes[:4] != _DEX_MAGIC:
        return []

    string_ids_size, string_ids_off = struct.unpack_from("<II", dex_bytes, 56)
    type_ids_size, type_ids_off = struct.unpack_from("<II", dex_bytes, 64)
    method_ids_size, method_ids_off = struct.unpack_from("<II", dex_bytes, 88)
    class_defs_size, class_defs_off = struct.unpack_from("<II", dex_bytes, 96)

    if class_defs_size == 0 or class_defs_off + class_defs_size * 32 > n:
        return []

    str_cache: dict[int, str] = {}

    def get_str(idx: int) -> str:
        val = str_cache.get(idx)
        if val is None:
            val = _read_dex_string(dex_bytes, string_ids_off, string_ids_size, idx)
            str_cache[idx] = val
        return val

    def get_type(t_idx: int) -> str:
        if t_idx < 0 or t_idx >= type_ids_size:
            return ""
        off = type_ids_off + t_idx * 4
        if off + 4 > n:
            return ""
        s_idx = struct.unpack_from("<I", dex_bytes, off)[0]
        return get_str(s_idx)

    def get_method_name(m_idx: int) -> str:
        if m_idx < 0 or m_idx >= method_ids_size:
            return ""
        off = method_ids_off + m_idx * 8
        if off + 8 > n:
            return ""
        name_idx = struct.unpack_from("<I", dex_bytes, off + 4)[0]
        return get_str(name_idx)

    natives: list[dict[str, str]] = []
    max_cls = min(class_defs_size, _MAX_CLASS_DEFS)
    for c_i in range(max_cls):
        if len(natives) >= _MAX_NATIVE_METHODS:
            break
        cd_off = class_defs_off + c_i * 32
        class_idx = struct.unpack_from("<I", dex_bytes, cd_off)[0]
        class_data_off = struct.unpack_from("<I", dex_bytes, cd_off + 24)[0]
        if class_data_off == 0 or class_data_off >= n:
            continue

        pos = class_data_off
        static_fields_sz, pos = _read_uleb128(dex_bytes, pos)
        inst_fields_sz, pos = _read_uleb128(dex_bytes, pos)
        direct_methods_sz, pos = _read_uleb128(dex_bytes, pos)
        virtual_methods_sz, pos = _read_uleb128(dex_bytes, pos)

        # Skip encoded fields (2 ULEB128s each)
        for _ in range((static_fields_sz + inst_fields_sz) * 2):
            _, pos = _read_uleb128(dex_bytes, pos)
            if pos >= n:
                break
        if pos >= n:
            continue

        class_desc = ""
        for count in (direct_methods_sz, virtual_methods_sz):
            method_idx = 0
            for _ in range(count):
                if pos >= n or len(natives) >= _MAX_NATIVE_METHODS:
                    break
                m_diff, pos = _read_uleb128(dex_bytes, pos)
                access_flags, pos = _read_uleb128(dex_bytes, pos)
                _, pos = _read_uleb128(dex_bytes, pos)  # code_off
                method_idx += m_diff
                if access_flags & _ACC_NATIVE:
                    if not class_desc:
                        class_desc = get_type(class_idx)
                    m_name = get_method_name(method_idx)
                    if class_desc and m_name:
                        jni_sym = f"Java_{_descriptor_to_jni_prefix(class_desc)}_{_jni_mangle(m_name)}"
                        natives.append({
                            "dex": dex_name,
                            "class": class_desc,
                            "method": m_name,
                            "jni_symbol": jni_sym,
                        })
    return natives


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


def parse_elf_jni_symbols(so_bytes: bytes, *, member_name: str = "lib.so") -> dict[str, Any]:
    """Parse ELF32/ELF64 dynamic symbols (SHT_DYNSYM or PT_DYNAMIC fallback) for JNI & hook APIs."""
    size = len(so_bytes)
    if size < 52 or so_bytes[:4] != _ELF_MAGIC:
        return {"valid_elf": False, "member": member_name}

    ei_class = so_bytes[4]
    ei_data = so_bytes[5]
    if ei_data == 1:
        endian = "<"
    elif ei_data == 2:
        endian = ">"
    else:
        return {"valid_elf": False, "member": member_name}

    if ei_class == 1:
        e_phoff = _U32[endian].unpack_from(so_bytes, 28)[0]
        e_shoff = _U32[endian].unpack_from(so_bytes, 32)[0]
        e_phentsize, e_phnum = _HH[endian].unpack_from(so_bytes, 42)
        e_shentsize, e_shnum, _ = _HHH[endian].unpack_from(so_bytes, 46)
        phdr_s, shdr_s, dyn_s, sym_s = _PHDR32[endian], _SHDR32[endian], _DYN32[endian], _SYM32[endian]
        min_ph, min_sh, dyn_sz, sym_sz = 32, 40, 8, 16
    elif ei_class == 2:
        if size < 64:
            return {"valid_elf": False, "member": member_name}
        e_phoff = _U64[endian].unpack_from(so_bytes, 32)[0]
        e_shoff = _U64[endian].unpack_from(so_bytes, 40)[0]
        e_phentsize, e_phnum = _HH[endian].unpack_from(so_bytes, 54)
        e_shentsize, e_shnum, _ = _HHH[endian].unpack_from(so_bytes, 58)
        phdr_s, shdr_s, dyn_s, sym_s = _PHDR64[endian], _SHDR64[endian], _DYN64[endian], _SYM64[endian]
        min_ph, min_sh, dyn_sz, sym_sz = 56, 64, 16, 24
    else:
        return {"valid_elf": False, "member": member_name}

    java_exports: set[str] = set()
    has_jni_onload = False
    has_register_natives = False
    loader_syms: set[str] = set()
    hook_syms: set[str] = set()

    def _record_sym(name: str, defined: bool) -> None:
        nonlocal has_jni_onload, has_register_natives
        clean = name.split("@", 1)[0]
        if not clean:
            return
        if clean.startswith("Java_") and defined:
            java_exports.add(clean)
        if clean == "JNI_OnLoad":
            has_jni_onload = True
        if clean == "RegisterNatives" or "RegisterNatives" in clean:
            has_register_natives = True
        if clean in _LOADER_SYMS:
            loader_syms.add(clean)
        low = clean.lower()
        if any(tok in low for tok in _HOOK_TOKENS):
            hook_syms.add(clean)

    parsed_via_shdr = False
    if e_shoff > 0 and e_shnum > 0 and min_sh <= e_shentsize <= 1024:
        sh_count = min(e_shnum, _MAX_SHDRS)
        if e_shoff + sh_count * e_shentsize <= size:
            shdrs = [shdr_s.unpack_from(so_bytes, e_shoff + i * e_shentsize) for i in range(sh_count)]
            for sh in shdrs:
                sh_type, sh_off, sh_sz, sh_link, sh_entsz = sh[1], sh[4], sh[5], sh[6], sh[9]
                if sh_type != _SHT_DYNSYM or sh_link >= len(shdrs):
                    continue
                str_sh = shdrs[sh_link]
                str_type, str_off, str_sz = str_sh[1], str_sh[4], str_sh[5]
                if str_type != _SHT_STRTAB or str_off + str_sz > size or str_sz > _MAX_STRTAB_BYTES:
                    continue
                if sh_off + sh_sz > size or sh_entsz < sym_sz:
                    continue
                parsed_via_shdr = True
                str_blob = so_bytes[str_off : str_off + str_sz]
                sym_count = min(sh_sz // sh_entsz, _MAX_DYNSYMS)
                for s_i in range(sym_count):
                    row = sym_s.unpack_from(so_bytes, sh_off + s_i * sh_entsz)
                    st_name = row[0]
                    st_shndx = row[5] if ei_class == 1 else row[3]
                    if st_name:
                        _record_sym(_read_cstr(str_blob, st_name), st_shndx != 0)

    # PT_DYNAMIC fallback for stripped or >16 MiB truncated ELF buffers
    if not parsed_via_shdr and e_phoff > 0 and e_phnum > 0 and min_ph <= e_phentsize <= 1024:
        ph_count = min(e_phnum, _MAX_PHDRS)
        loads: list[tuple[int, int, int]] = []
        dyn_off = 0
        dyn_sz_bytes = 0
        if e_phoff + ph_count * e_phentsize <= size:
            for i in range(ph_count):
                row = phdr_s.unpack_from(so_bytes, e_phoff + i * e_phentsize)
                if ei_class == 1:
                    p_type, p_offset, p_vaddr, _, p_filesz, _, _, _ = row
                else:
                    p_type, _, p_offset, p_vaddr, _, p_filesz, _, _ = row
                if p_type == _PT_LOAD:
                    loads.append((p_vaddr, p_offset, p_filesz))
                elif p_type == _PT_DYNAMIC:
                    dyn_off, dyn_sz_bytes = p_offset, p_filesz
        if dyn_off > 0 and dyn_sz_bytes >= dyn_sz and dyn_off + dyn_sz_bytes <= size:
            dt_strtab_va = 0
            dt_symtab_va = 0
            dt_strsz = 0
            for i in range(min(dyn_sz_bytes // dyn_sz, _MAX_DYN_ENTRIES)):
                d_tag, d_val = dyn_s.unpack_from(so_bytes, dyn_off + i * dyn_sz)
                if d_tag == _DT_NULL:
                    break
                if d_tag == _DT_STRTAB:
                    dt_strtab_va = d_val
                elif d_tag == _DT_SYMTAB:
                    dt_symtab_va = d_val
                elif d_tag == _DT_STRSZ:
                    dt_strsz = d_val
            str_off = _vaddr_to_offset(dt_strtab_va, loads) if dt_strtab_va else None
            sym_off = _vaddr_to_offset(dt_symtab_va, loads) if dt_symtab_va else None
            if str_off is not None and sym_off is not None and 0 <= str_off < size and 0 <= sym_off < size:
                str_end = min(size, str_off + min(dt_strsz or _MAX_STRTAB_BYTES, _MAX_STRTAB_BYTES))
                str_blob = so_bytes[str_off:str_end]
                max_span = str_off - sym_off if str_off > sym_off else min(size - sym_off, _MAX_DYNSYMS * sym_sz)
                sym_count = min(max(0, max_span) // sym_sz, _MAX_DYNSYMS)
                for s_i in range(sym_count):
                    row = sym_s.unpack_from(so_bytes, sym_off + s_i * sym_sz)
                    st_name = row[0]
                    st_shndx = row[5] if ei_class == 1 else row[3]
                    if 0 < st_name < len(str_blob):
                        _record_sym(_read_cstr(str_blob, st_name), st_shndx != 0)

    # Also detect literal RegisterNatives marker in .rodata / string table when JNI_OnLoad is present
    if has_jni_onload and not has_register_natives and b"RegisterNatives" in so_bytes:
        has_register_natives = True

    return {
        "valid_elf": True,
        "member": member_name,
        "name": member_name.rsplit("/", 1)[-1],
        "java_exports": sorted(java_exports),
        "has_jni_onload": has_jni_onload,
        "has_register_natives": has_register_natives,
        "loader_syms": sorted(loader_syms),
        "hook_syms": sorted(hook_syms),
    }


def trace_apk_jni_bridges(apk_path: str | Path) -> dict[str, Any]:
    """Trace all DEX ACC_NATIVE <-> lib/*/*.so JNI bridges inside an APK."""
    t0 = time.perf_counter()
    path = Path(apk_path)
    if not path.is_file():
        raise FileNotFoundError(f"APK file not found: {path.name}")

    native_methods: list[dict[str, str]] = []
    so_reports: list[dict[str, Any]] = []
    total_read = 0

    with zipfile.ZipFile(path, "r") as zf:
        infos = [i for i in zf.infolist() if _is_safe_member(i.filename)]
        dex_infos = sorted(
            [i for i in infos if i.filename.lower().endswith(".dex") and "/" not in i.filename],
            key=lambda i: (i.filename != "classes.dex", i.filename),
        )
        so_infos = sorted(
            [i for i in infos if i.filename.startswith("lib/") and i.filename.lower().endswith(".so")],
            key=lambda i: (
                0 if any(tok in i.filename.rsplit("/", 1)[-1].lower() for tok in _HOOK_TOKENS) else 1,
                -i.file_size,
                i.filename,
            ),
        )

        for info in dex_infos[:_MAX_DEX_FILES]:
            if (
                info.compress_size > 0
                and info.file_size > _BOMB_MIN_UNCOMPRESSED
                and (info.file_size / info.compress_size) > _BOMB_RATIO_LIMIT
            ):
                continue
            rem = _MAX_TOTAL_INSPECT_BYTES - total_read
            if rem <= 0:
                break
            with zf.open(info, "r") as stream:
                dex_bytes = stream.read(min(_MAX_DEX_READ_BYTES, rem))
            total_read += len(dex_bytes)
            native_methods.extend(parse_dex_native_methods(dex_bytes, dex_name=info.filename))

        for info in so_infos[:_MAX_SO_FILES]:
            if (
                info.compress_size > 0
                and info.file_size > _BOMB_MIN_UNCOMPRESSED
                and (info.file_size / info.compress_size) > _BOMB_RATIO_LIMIT
            ):
                continue
            rem = _MAX_TOTAL_INSPECT_BYTES - total_read
            if rem <= 0:
                break
            with zf.open(info, "r") as stream:
                so_bytes = stream.read(min(_MAX_SO_READ_BYTES, rem))
            total_read += len(so_bytes)
            rep = parse_elf_jni_symbols(so_bytes, member_name=info.filename)
            if rep.get("valid_elf"):
                so_reports.append(rep)

    # Index exported Java_* symbols across all .so libraries
    export_index: dict[str, list[str]] = {}
    for rep in so_reports:
        for sym in rep["java_exports"]:
            export_index.setdefault(sym, []).append(rep["member"])

    matched_static_bridges: list[dict[str, Any]] = []
    unmatched_native_methods: list[dict[str, str]] = []
    for meth in native_methods:
        libs = export_index.get(meth["jni_symbol"])
        if libs:
            matched_static_bridges.append({
                "dex": meth["dex"],
                "class": meth["class"],
                "method": meth["method"],
                "jni_symbol": meth["jni_symbol"],
                "so_members": sorted(libs),
            })
        else:
            unmatched_native_methods.append(meth)

    dynamic_jni_onload_libs = sorted(rep["member"] for rep in so_reports if rep["has_jni_onload"])
    findings: list[dict[str, Any]] = []

    dyn_reg_libs: list[str] = []
    hooked_libs: list[dict[str, Any]] = []
    for rep in so_reports:
        base_low = rep["name"].lower()
        name_hook = any(tok in base_low for tok in _HOOK_TOKENS)
        has_onload = bool(rep["has_jni_onload"])
        has_reg = bool(rep["has_register_natives"])
        has_loader = bool(rep["loader_syms"])
        has_hook_sym = bool(rep["hook_syms"])

        if has_onload and has_reg:
            dyn_reg_libs.append(rep["member"])
            if has_loader or name_hook or has_hook_sym:
                hooked_libs.append({
                    "member": rep["member"],
                    "loader_syms": rep["loader_syms"],
                    "hook_syms": rep["hook_syms"],
                    "name_hook": name_hook,
                })
        elif (name_hook or has_hook_sym) and has_loader:
            hooked_libs.append({
                "member": rep["member"],
                "loader_syms": rep["loader_syms"],
                "hook_syms": rep["hook_syms"],
                "name_hook": name_hook,
            })

    if dyn_reg_libs:
        msg = f"Dynamic JNI binding (JNI_OnLoad + RegisterNatives) in {len(dyn_reg_libs)} native lib(s)"
        findings.append({
            "rule": "apk.jni.dynamic_register_natives",
            "severity": "medium",
            "title": msg,
            "message": msg,
            "mitre": ["T1027"],
            "evidence": {
                "artifact": path.name,
                "libraries": sorted(dyn_reg_libs),
            },
            "tool": TOOL_NAME,
        })

    if hooked_libs:
        msg = f"Hooked JNI native bridge detected in {len(hooked_libs)} library(ies)"
        findings.append({
            "rule": "apk.jni.hooked_native_bridge",
            "severity": "high",
            "title": msg,
            "message": msg,
            "mitre": ["T1574"],
            "evidence": {
                "artifact": path.name,
                "libraries": hooked_libs,
            },
            "tool": TOOL_NAME,
        })

    return {
        "schema": SCHEMA_VERSION,
        "artifact_name": path.name,
        "dex_native_method_count": len(native_methods),
        "so_analyzed_count": len(so_reports),
        "matched_static_bridges_count": len(matched_static_bridges),
        "matched_static_bridges": matched_static_bridges[:32],
        "dynamic_jni_onload_libs": dynamic_jni_onload_libs,
        "unmatched_native_methods_count": len(unmatched_native_methods),
        "findings": findings,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
    }


def _encode_uleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        byte = val & 0x7F
        val >>= 7
        if val != 0:
            byte |= 0x80
        out.append(byte)
        if val == 0:
            break
    return bytes(out)


def _build_synthetic_dex() -> bytes:
    """Build a minimal valid DEX with 1 ACC_NATIVE method: Lcom/example/Bridge;.nativeRun."""
    strings = [b"Lcom/example/Bridge;", b"nativeRun"]
    # Layout: 112B header | 8B string_ids | 4B type_ids | 8B method_ids | 32B class_defs | data
    string_ids_off = 112
    type_ids_off = 120
    method_ids_off = 124
    class_defs_off = 132
    data_off = 164

    data_buf = bytearray()
    str_offs: list[int] = []
    for s in strings:
        str_offs.append(data_off + len(data_buf))
        data_buf.extend(_encode_uleb128(len(s)))
        data_buf.extend(s + b"\x00")

    class_data_off = data_off + len(data_buf)
    # 0 static fields, 0 instance fields, 1 direct method (idx_diff=0, ACC_NATIVE=0x100, code_off=0), 0 virtual
    data_buf.extend(_encode_uleb128(0))
    data_buf.extend(_encode_uleb128(0))
    data_buf.extend(_encode_uleb128(1))
    data_buf.extend(_encode_uleb128(0))
    data_buf.extend(_encode_uleb128(0))
    data_buf.extend(_encode_uleb128(_ACC_NATIVE))
    data_buf.extend(_encode_uleb128(0))

    header = bytearray(112)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into("<II", header, 56, 2, string_ids_off)
    struct.pack_into("<II", header, 64, 1, type_ids_off)
    struct.pack_into("<II", header, 88, 1, method_ids_off)
    struct.pack_into("<II", header, 96, 1, class_defs_off)

    string_ids = struct.pack("<II", str_offs[0], str_offs[1])
    type_ids = struct.pack("<I", 0)
    method_ids = struct.pack("<HHI", 0, 0, 1)  # class_idx=0, proto_idx=0, name_idx=1 ("nativeRun")
    class_def = struct.pack("<IIIIIIII", 0, 1, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0, class_data_off, 0)
    return bytes(header) + string_ids + type_ids + method_ids + class_def + bytes(data_buf)


def _build_synthetic_elf64_jni() -> bytes:
    """Build minimal valid ELF64 LE with SHT_DYNSYM + SHT_STRTAB exporting JNI + hook symbols."""
    sym_names = [
        b"Java_com_example_Bridge_nativeRun",
        b"JNI_OnLoad",
        b"RegisterNatives",
        b"dlopen",
        b"mprotect",
    ]
    strtab = bytearray(b"\x00")
    name_offs: list[int] = []
    for nm in sym_names:
        name_offs.append(len(strtab))
        strtab.extend(nm + b"\x00")

    dynsym = bytearray(24)  # STN_UNDEF
    for off in name_offs:
        # st_name, st_info, st_other, st_shndx=1 (defined), st_value, st_size
        dynsym.extend(struct.pack("<IBBHQQ", off, 0x12, 0, 1, 0x1000, 16))

    ehdr_sz = 64
    dynsym_off = ehdr_sz
    strtab_off = dynsym_off + len(dynsym)
    shoff = strtab_off + len(strtab)

    ehdr = b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + struct.pack(
        "<HHIQQQIHHHHHH",
        3, 183, 1, 0, 0, shoff, 0, 64, 56, 0, 64, 3, 0,
    )
    sh_null = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    sh_dynsym = struct.pack("<IIQQQQIIQQ", 0, _SHT_DYNSYM, 0, 0, dynsym_off, len(dynsym), 2, 0, 8, 24)
    sh_strtab = struct.pack("<IIQQQQIIQQ", 0, _SHT_STRTAB, 0, 0, strtab_off, len(strtab), 0, 0, 1, 0)
    return ehdr + bytes(dynsym) + bytes(strtab) + sh_null + sh_dynsym + sh_strtab


def _self_check() -> dict[str, Any]:
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="rewb_jni_sc_") as tmp:
        apk_path = Path(tmp) / "synthetic_jni.apk"
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("classes.dex", _build_synthetic_dex())
            zf.writestr("lib/arm64-v8a/libtrampoline.so", _build_synthetic_elf64_jni())
        apk_path.write_bytes(buf.getvalue())

        rep = trace_apk_jni_bridges(apk_path)
        rules = sorted(f["rule"] for f in rep["findings"])
        expected = ["apk.jni.dynamic_register_natives", "apk.jni.hooked_native_bridge"]
        serialized = json.dumps(rep)
        pii_clean = tmp not in serialized and tmp.replace("\\", "/") not in serialized
        ok = (
            rep["schema"] == SCHEMA_VERSION
            and rep["dex_native_method_count"] == 1
            and rep["matched_static_bridges_count"] == 1
            and rules == expected
            and pii_clean
        )
        return {
            "ok": ok,
            "schema": SCHEMA_VERSION,
            "matched_static_bridges": rep["matched_static_bridges_count"],
            "dynamic_jni_onload_libs": rep["dynamic_jni_onload_libs"],
            "rules_fired": rules,
            "pii_clean": pii_clean,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Pure-Python DEX ACC_NATIVE <-> ELF .so JNI bridge tracer")
    parser.add_argument("apk", nargs="?", help="Path to APK archive")
    parser.add_argument("--compact", action="store_true", help="Emit compact JSON")
    parser.add_argument("--self-check", action="store_true", help="Run built-in self-check")
    args = parser.parse_args(argv)

    if args.self_check:
        res = _self_check()
        print(json.dumps(res, indent=None if args.compact else 2))
        return 0 if res["ok"] else 1

    if not args.apk:
        parser.error("apk path required unless --self-check is specified")

    res = trace_apk_jni_bridges(args.apk)
    print(json.dumps(res, indent=None if args.compact else 2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
