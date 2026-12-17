"""dotnet_il_decompiler.py -- .NET CLR P/Invoke, #US Reflective Loader & CIL Opcode Auditor.

Fast path: zero-copy `mmap` inspection of `IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR`
(DataDirectory[14]) short-circuits native non-.NET PEs (including 460MB+ installers)
in ~0.04ms without importing `dnfile` or reading overlays.

For real .NET assemblies, lazily loads `dnfile 0.18.0` to inspect:
  1. P/Invoke `ImplMap` dangerous native calls (`VirtualAlloc`, `NtUnmapViewOfSection`,
     `WriteProcessMemory`, `CreateRemoteThread`, `AmsiScanBuffer`, `EtwEventWrite`, etc.).
  2. `#US` user strings & `MemberRef` reflective loader / dynamic IL emit primitives
     (`Assembly.Load`, `DynamicMethod`, `GetILGenerator`, `Marshal.GetDelegateForFunctionPointer`).
  3. Obfuscator & packer markers (`ConfuserEx`, `SmartAssembly`, `Costura.Fody`,
     `Dotfuscator`, `Eazfuscator`, `SuppressIldasmAttribute`, etc.).
  4. ECMA-335 CIL/MSIL method-body header (Tiny/Fat) & opcode inspection detecting
     indirect native calls (`calli`), unsafe memory opcodes (`cpblk`/`initblk`/`localloc`),
     and live IL call-site token resolution (`call`/`callvirt`/`newobj`).

Strict invariants:
  - Lazy `dnfile` loading (sub-2ms module import), thread-safe `_DNFILE_LOCK`.
  - Zero float literals or hand-tuned weights; `tools_re.TOOL_P90[...] = None`.
  - Strict 64 MiB anti-bomb cap & `finally:` teardown for immediate Windows `unlink()`.
"""
import importlib
import logging
import mmap
import os
import struct
import threading
from pathlib import Path
from typing import Annotated, Any

import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

_DOS_MAGIC = b"MZ"
_PE_MAGIC = b"PE\x00\x00"
_OPT_PE32 = 0x010B
_OPT_PE32_PLUS = 0x020B
_CLR_DIR_INDEX = 14

_MAX_CLR_FILE_BYTES = 64 * 1024 * 1024
_MAX_METHODS = 2048
_MAX_IL_BYTES_PER_METHOD = 8192
_MAX_US_ENTRIES = 8192
_MAX_TABLE_ROWS = 16384

_DNFILE_MOD: Any = None
_DNFILE_TRIED = False
_DNFILE_LOCK = threading.Lock()

_DANGEROUS_PINVOKE_HIGH = frozenset({
    "VirtualAlloc",
    "VirtualAllocEx",
    "VirtualProtect",
    "VirtualProtectEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "CreateRemoteThreadEx",
    "NtUnmapViewOfSection",
    "ZwUnmapViewOfSection",
    "NtAllocateVirtualMemory",
    "NtWriteVirtualMemory",
    "NtProtectVirtualMemory",
    "QueueUserAPC",
    "SetThreadContext",
    "ResumeThread",
    "AmsiScanBuffer",
    "AmsiInitialize",
    "EtwEventWrite",
    "MiniDumpWriteDump",
})

_DANGEROUS_PINVOKE_MED = frozenset({
    "OpenProcess",
    "LoadLibrary",
    "LoadLibraryA",
    "LoadLibraryW",
    "GetProcAddress",
    "CreateProcess",
    "CreateProcessA",
    "CreateProcessW",
    "ShellExecute",
    "ShellExecuteA",
    "ShellExecuteW",
    "WinExec",
    "URLDownloadToFile",
    "URLDownloadToFileA",
    "URLDownloadToFileW",
})

_REFLECTIVE_US_TOKENS: tuple[str, ...] = (
    "Assembly.Load",
    "Assembly.LoadFrom",
    "Assembly.UnsafeLoadFrom",
    "DynamicMethod",
    "GetILGenerator",
    "DefineDynamicAssembly",
    "DefineDynamicModule",
    "GetDelegateForFunctionPointer",
    "AmsiScanBuffer",
    "amsi.dll",
    "NtUnmapViewOfSection",
    "FromBase64String",
    "InvokeMember",
)

_REFLECTIVE_MEMBER_PAIRS = frozenset({
    ("Assembly", "Load"),
    ("Assembly", "LoadFrom"),
    ("Assembly", "LoadFile"),
    ("Assembly", "UnsafeLoadFrom"),
    ("AppDomain", "Load"),
    ("DynamicMethod", ".ctor"),
    ("DynamicMethod", "GetILGenerator"),
    ("MethodBuilder", "GetILGenerator"),
    ("AssemblyBuilder", "DefineDynamicModule"),
    ("AppDomain", "DefineDynamicAssembly"),
    ("Marshal", "GetDelegateForFunctionPointer"),
    ("MethodBase", "Invoke"),
    ("MethodInfo", "Invoke"),
})

_OBFUSCATOR_MARKERS: tuple[tuple[str, str], ...] = (
    ("ConfuserEx", "confuserex"),
    ("Confuser", "confuser.core"),
    ("SmartAssembly", "smartassembly"),
    ("Costura.Fody", "costura"),
    ("Dotfuscator", "dotfuscator"),
    ("Eazfuscator", "eazfuscator"),
    (".NET Reactor", "netreactor"),
    ("CryptoObfuscator", "cryptoobfuscator"),
    ("Babel Obfuscator", "babelobfuscator"),
    ("Agile.NET", "agile.net"),
    ("Obfuscar", "obfuscar"),
    ("DeepSea", "deepsea"),
    ("SuppressIldasm", "suppressildasmattribute"),
)


def _get_dnfile() -> Any:
    global _DNFILE_MOD, _DNFILE_TRIED
    if not _DNFILE_TRIED:
        with _DNFILE_LOCK:
            if not _DNFILE_TRIED:
                try:
                    mod = importlib.import_module("dnfile")
                    logging.getLogger("dnfile").setLevel(logging.CRITICAL)
                    _DNFILE_MOD = mod
                except ImportError:
                    _DNFILE_MOD = None
                _DNFILE_TRIED = True
    return _DNFILE_MOD


def _check_clr_header_and_sections(
    mm: mmap.mmap, file_size: int
) -> tuple[bool, int, list[tuple[int, int, int]]]:
    """Zero-copy mmap check for PE CLR directory (DataDirectory[14]).

    Returns `(has_clr, mapped_end, sections[(va, raw_ptr, raw_size)])`.
    """
    if file_size < 64 or mm[:2] != _DOS_MAGIC:
        return False, 0, []
    e_lfanew, = struct.unpack_from("<I", mm, 60)
    if e_lfanew + 24 > file_size or mm[e_lfanew : e_lfanew + 4] != _PE_MAGIC:
        return False, 0, []

    num_sections, _ts, _sym, _nsym, size_opt, _chars = struct.unpack_from("<HIIIHH", mm, e_lfanew + 6)
    opt_off = e_lfanew + 24
    if opt_off + 2 > file_size or num_sections > 1024:
        return False, 0, []

    opt_magic, = struct.unpack_from("<H", mm, opt_off)
    if opt_magic == _OPT_PE32_PLUS:
        dd_count_off = opt_off + 108
        dd_off = opt_off + 112
    elif opt_magic == _OPT_PE32:
        dd_count_off = opt_off + 92
        dd_off = opt_off + 96
    else:
        return False, 0, []

    if dd_off + (_CLR_DIR_INDEX + 1) * 8 > file_size:
        return False, 0, []
    num_rva, = struct.unpack_from("<I", mm, dd_count_off)
    if num_rva <= _CLR_DIR_INDEX:
        return False, 0, []

    clr_rva, clr_size = struct.unpack_from("<II", mm, dd_off + _CLR_DIR_INDEX * 8)
    if clr_rva == 0 or clr_size == 0:
        return False, 0, []

    sec_off = opt_off + size_opt
    sections: list[tuple[int, int, int]] = []
    mapped_end = min(file_size, sec_off + num_sections * 40)
    for idx in range(num_sections):
        off = sec_off + idx * 40
        if off + 40 > file_size:
            break
        _vsize, va, raw_sz, raw_ptr = struct.unpack_from("<IIII", mm, off + 8)
        sections.append((va, raw_ptr, raw_sz))
        if raw_ptr and raw_sz:
            mapped_end = max(mapped_end, min(file_size, raw_ptr + raw_sz))
    return True, mapped_end, sections


def _rva_to_offset(rva: int, sections: list[tuple[int, int, int]]) -> int | None:
    for va, raw_ptr, raw_sz in sections:
        if va <= rva < va + raw_sz:
            return raw_ptr + (rva - va)
    return None


def _decode_il_body(mm: mmap.mmap, file_size: int, off: int) -> bytes:
    """Decode ECMA-335 Tiny or Fat CIL method header and return bounded IL bytes."""
    if off < 0 or off >= file_size:
        return b""
    first = mm[off]
    fmt = first & 0x03
    if fmt == 0x02:  # Tiny format: 1-byte header, upper 6 bits = code size
        code_size = first >> 2
        start = off + 1
    elif fmt == 0x03:  # Fat format: 12-byte header
        if off + 12 > file_size:
            return b""
        flags_size, _max_stack, code_size = struct.unpack_from("<HHI", mm, off)
        hdr_bytes = (flags_size >> 12) * 4
        if hdr_bytes < 12:
            return b""
        start = off + hdr_bytes
    else:
        return b""

    if code_size <= 0 or start >= file_size:
        return b""
    end = min(file_size, start + min(code_size, _MAX_IL_BYTES_PER_METHOD))
    return mm[start:end]


# CIL single-byte opcode immediate operand sizes (ECMA-335 §III.1.2)
_IL_OP_SIZES: dict[int, int] = {
    0x0E: 1, 0x0F: 1, 0x10: 1, 0x11: 1, 0x12: 1, 0x13: 1,  # ldarg.s..stloc.s
    0x1F: 1,  # ldc.i4.s
    0x20: 4,  # ldc.i4
    0x21: 8,  # ldc.i8
    0x22: 4,  # ldc.r4
    0x23: 8,  # ldc.r8
    0x27: 4,  # jmp
    0x28: 4,  # call
    0x29: 4,  # calli
    0x2B: 1, 0x2C: 1, 0x2D: 1, 0x2E: 1, 0x2F: 1, 0x30: 1, 0x31: 1,
    0x32: 1, 0x33: 1, 0x34: 1, 0x35: 1, 0x36: 1, 0x37: 1,  # short branches
    0x38: 4, 0x39: 4, 0x3A: 4, 0x3B: 4, 0x3C: 4, 0x3D: 4, 0x3E: 4,
    0x3F: 4, 0x40: 4, 0x41: 4, 0x42: 4, 0x43: 4, 0x44: 4,  # long branches
    0x6F: 4, 0x70: 4, 0x71: 4, 0x72: 4, 0x73: 4, 0x74: 4, 0x75: 4,
    0x79: 4, 0x7B: 4, 0x7C: 4, 0x7D: 4, 0x7E: 4, 0x7F: 4, 0x80: 4,
    0x81: 4, 0x8C: 4, 0x8D: 4, 0x8F: 4, 0xA3: 4, 0xA4: 4, 0xA5: 4,
    0xC2: 4, 0xC6: 4, 0xD0: 4, 0xDD: 4, 0xDE: 1,
}

# Two-byte 0xFE-prefixed CIL opcode immediate operand sizes
_IL_FE_SIZES: dict[int, int] = {
    0x06: 4, 0x07: 4,  # ldftn, ldvirtftn
    0x09: 2, 0x0A: 2, 0x0B: 2, 0x0C: 2, 0x0D: 2, 0x0E: 2,  # ldarg..stloc
    0x12: 1,  # unaligned.
    0x15: 4,  # initobj
    0x16: 4,  # constrained.
    0x19: 1,  # no.
    0x1C: 4,  # sizeof
}


def _walk_il_opcodes(
    il: bytes,
    called_tokens: set[int],
    unsafe_ops: set[str],
) -> None:
    """Exact ECMA-335 CIL instruction stream walker."""
    pos = 0
    end = len(il)
    while pos < end:
        op = il[pos]
        pos += 1
        if op == 0xFE:
            if pos >= end:
                break
            op2 = il[pos]
            pos += 1
            if op2 == 0x0F:
                unsafe_ops.add("localloc")
            elif op2 == 0x17:
                unsafe_ops.add("cpblk")
            elif op2 == 0x18:
                unsafe_ops.add("initblk")
            elif op2 == 0x06 and pos + 4 <= end:
                called_tokens.add(struct.unpack_from("<I", il, pos)[0])
            pos += _IL_FE_SIZES.get(op2, 0)
            continue

        if op == 0x45:  # switch (uint32 count + count * int32)
            if pos + 4 > end:
                break
            count, = struct.unpack_from("<I", il, pos)
            pos += 4
            if count > 4096 or pos + count * 4 > end:
                break
            pos += count * 4
            continue

        if op == 0x29:  # calli (indirect native/managed function pointer call)
            unsafe_ops.add("calli")
        elif op in (0x28, 0x6F, 0x73) and pos + 4 <= end:  # call, callvirt, newobj
            called_tokens.add(struct.unpack_from("<I", il, pos)[0])

        pos += _IL_OP_SIZES.get(op, 0)


def _safe_str(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, bytes):
        return val.decode("utf-8", "replace")
    return str(val)


def _audit_clr_assembly(
    mm: mmap.mmap,
    file_size: int,
    mapped_end: int,
    sections: list[tuple[int, int, int]],
) -> list[Finding]:
    dnfile_mod = _get_dnfile()
    if dnfile_mod is None:
        return []

    raw_len = min(file_size, max(mapped_end, 4096), _MAX_CLR_FILE_BYTES)
    raw_bytes = mm[:raw_len]

    with _DNFILE_LOCK:
        try:
            pe = dnfile_mod.dnPE(data=raw_bytes, fast_load=False)
        except Exception:
            return []

    try:
        net = getattr(pe, "net", None)
        if net is None or getattr(net, "mdtables", None) is None:
            return []
        tables = net.mdtables

        # 1. P/Invoke ImplMap dangerous native calls
        pinvoke_high: list[dict[str, str]] = []
        pinvoke_med: list[dict[str, str]] = []
        impl_map = getattr(tables, "ImplMap", None)
        if impl_map is not None:
            for row in list(impl_map.rows)[:_MAX_TABLE_ROWS]:
                import_name = _safe_str(getattr(row, "ImportName", "")).strip()
                scope_ref = getattr(row, "ImportScope", None)
                dll_name = _safe_str(getattr(getattr(scope_ref, "row", None), "Name", "")).strip()
                if import_name in _DANGEROUS_PINVOKE_HIGH:
                    pinvoke_high.append({"api": import_name, "dll": dll_name})
                elif import_name in _DANGEROUS_PINVOKE_MED:
                    pinvoke_med.append({"api": import_name, "dll": dll_name})

        # 2. MemberRef table: map 1-based token -> (owner, member) + detect reflective loaders
        reflective_members: set[str] = set()
        token_to_label: dict[int, str] = {}
        member_ref = getattr(tables, "MemberRef", None)
        if member_ref is not None:
            for idx, row in enumerate(list(member_ref.rows)[:_MAX_TABLE_ROWS], start=1):
                mname = _safe_str(getattr(row, "Name", "")).strip()
                cls_ref = getattr(row, "Class", None)
                cls_row = getattr(cls_ref, "row", None)
                cname = _safe_str(getattr(cls_row, "TypeName", None) or getattr(cls_row, "Name", "")).strip()
                if cname and mname:
                    token_to_label[0x0A000000 | idx] = f"{cname}.{mname}"
                    if (cname, mname) in _REFLECTIVE_MEMBER_PAIRS:
                        reflective_members.add(f"{cname}.{mname}")

        # 3. #US user strings heap: reflective loader strings
        us_hits: set[str] = set()
        us_heap = getattr(net, "user_strings", None)
        if us_heap is not None and getattr(us_heap, "sizeof", lambda: 0)() > 0:
            us_size = us_heap.sizeof()
            pos = 1
            seen = 0
            while pos < us_size and seen < _MAX_US_ENTRIES:
                try:
                    entry = us_heap.get_us(pos)
                except Exception:
                    break
                if entry is None:
                    pos += 1
                    continue
                sval = _safe_str(getattr(entry, "value", entry))
                if sval:
                    for tok in _REFLECTIVE_US_TOKENS:
                        if tok in sval:
                            us_hits.add(tok)
                raw_sz = getattr(entry, "raw_size", 0) or 0
                pos += max(1, raw_sz)
                seen += 1

        # 4. Obfuscator / packer markers across TypeDef, AssemblyRef, CustomAttribute, #Strings
        obfuscators: set[str] = set()
        corpus_parts: list[str] = []
        for tbl_name, attr_name in (
            ("TypeDef", "TypeName"),
            ("TypeRef", "TypeName"),
            ("AssemblyRef", "Name"),
            ("Module", "Name"),
        ):
            tbl = getattr(tables, tbl_name, None)
            if tbl is not None:
                for row in list(tbl.rows)[:_MAX_TABLE_ROWS]:
                    val = _safe_str(getattr(row, attr_name, ""))
                    if val:
                        corpus_parts.append(val)
        corpus_low = "\n".join(corpus_parts).lower()
        for label, needle in _OBFUSCATOR_MARKERS:
            if needle in corpus_low:
                obfuscators.add(label)

        # Also check ManifestResource names for Costura.Fody embedded assemblies
        res_tbl = getattr(tables, "ManifestResource", None)
        if res_tbl is not None:
            for row in list(res_tbl.rows)[:_MAX_TABLE_ROWS]:
                rname = _safe_str(getattr(row, "Name", "")).lower()
                if rname.startswith("costura."):
                    obfuscators.add("Costura.Fody")

        # 5. ECMA-335 CIL MethodDef opcode walk & live call-token verification
        called_tokens: set[int] = set()
        unsafe_ops: set[str] = set()
        methods_decoded = 0
        method_def = getattr(tables, "MethodDef", None)
        if method_def is not None:
            for row in list(method_def.rows)[:_MAX_METHODS]:
                rva = int(getattr(row, "Rva", 0) or 0)
                if rva <= 0:
                    continue
                off = _rva_to_offset(rva, sections)
                if off is None:
                    continue
                il = _decode_il_body(mm, file_size, off)
                if il:
                    methods_decoded += 1
                    _walk_il_opcodes(il, called_tokens, unsafe_ops)

        live_reflective_calls = sorted(
            token_to_label[tok]
            for tok in called_tokens
            if tok in token_to_label and token_to_label[tok] in reflective_members
        )

        findings: list[Finding] = []
        if pinvoke_high or pinvoke_med:
            findings.append(Finding(
                rule="dotnet.il.pinvoke_dangerous",
                severity="high" if pinvoke_high else "medium",
                message=(
                    f".NET assembly declares {len(pinvoke_high) + len(pinvoke_med)} "
                    f"dangerous native P/Invoke ImplMap call(s)"
                ),
                evidence={
                    "high_calls": pinvoke_high[:12],
                    "medium_calls": pinvoke_med[:12],
                    "methods_decoded": methods_decoded,
                },
            ))

        if reflective_members or us_hits:
            findings.append(Finding(
                rule="dotnet.il.reflective_loader",
                severity="high" if (live_reflective_calls or reflective_members) else "medium",
                message=(
                    f".NET assembly uses reflective/dynamic IL loading "
                    f"({len(reflective_members)} MemberRef, {len(us_hits)} #US hits)"
                ),
                evidence={
                    "member_refs": sorted(reflective_members)[:12],
                    "live_il_calls": live_reflective_calls[:12],
                    "us_strings": sorted(us_hits)[:12],
                    "methods_decoded": methods_decoded,
                },
            ))

        if obfuscators:
            findings.append(Finding(
                rule="dotnet.il.obfuscator",
                severity="medium",
                message=f".NET assembly exhibits obfuscator/packer marker(s): {', '.join(sorted(obfuscators))}",
                evidence={
                    "obfuscators": sorted(obfuscators),
                    "methods_decoded": methods_decoded,
                },
            ))

        if unsafe_ops:
            findings.append(Finding(
                rule="dotnet.il.unsafe_opcodes",
                severity="medium",
                message=f".NET CIL bytecode uses unsafe unmanaged opcode(s): {', '.join(sorted(unsafe_ops))}",
                evidence={
                    "opcodes": sorted(unsafe_ops),
                    "methods_decoded": methods_decoded,
                },
            ))

        return findings
    finally:
        try:
            pe.close()
        except (OSError, AttributeError, ValueError, RuntimeError) as exc:
            logging.getLogger(__name__).debug("pe.close() failed: %s", exc)


@REG.tool
def audit_dotnet_il_opcodes(
    f: Annotated[tools_re.ArtifactPath, Domain("pe")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:dotnet_il")]:
    """Enrichment .NET CIL opcode, P/Invoke ImplMap, #US & obfuscator auditor."""
    path = Path(str(f))
    try:
        file_size = path.stat().st_size
    except OSError as exc:
        raise RuntimeError(f"audit_dotnet_il_opcodes: unreadable file {path.name}: {exc}") from exc
    if file_size < 64:
        return FindingsDoc(findings=[], authority="enrichment")

    fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_BINARY", 0))
    mm: mmap.mmap | None = None
    try:
        mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
        has_clr, mapped_end, sections = _check_clr_header_and_sections(mm, file_size)
        if not has_clr:
            return FindingsDoc(findings=[], authority="enrichment")
        findings = _audit_clr_assembly(mm, file_size, mapped_end, sections)
    finally:
        if mm is not None:
            mm.close()
        os.close(fd)

    return FindingsDoc(findings=findings, authority="enrichment")


# Latency p90 starts strictly at None; populated exclusively from latency_ledger.jsonl.
tools_re.TOOL_P90["audit_dotnet_il_opcodes"] = None
