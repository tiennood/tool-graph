"""dotnet_clr_analyzer.py -- .NET CLR metadata, #Strings/#US, MemberRef & P/Invoke analyzer.

Uses a zero-copy mmap precheck on IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR (index 14)
so native non-.NET PEs (including 460MB+ installers) exit in ~40us without
importing dnfile or reading appended overlays. For real .NET assemblies, lazily
loads dnfile to audit CLR headers, Assembly/TypeDef/MemberRef tables, PInvokeImpl
(ImplMap), #Strings, and #US user strings.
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

_DOS_MAGIC = b"MZ"
_PE_MAGIC = b"PE\x00\x00"
_OPT_MAGIC_PE32 = 0x010B
_OPT_MAGIC_PE32_PLUS = 0x020B
_IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR = 14

_MIN_DOS_SIZE = 64
_MAX_COFF_SECTIONS = 1024
_MAX_CLR_DATA_BYTES = 64 * 1024 * 1024
_MAX_US_STRINGS = 8192
_MAX_STRINGS_HEAP_BYTES = 2 * 1024 * 1024
_MAX_TABLE_ROWS = 16384

_COFF_HDR_STRUCT = struct.Struct("<HHIIIHH")
_SEC_HDR_STRUCT = struct.Struct("<8sIIII12xI")
_U16_LE = struct.Struct("<H")
_U32_LE = struct.Struct("<I")
_DATA_DIR_STRUCT = struct.Struct("<II")

_DNFILE_LOCK = threading.Lock()
_DNFILE_MOD: Any = None

_DANGEROUS_PINVOKE_APIS = frozenset({
    "VirtualAlloc",
    "VirtualAllocEx",
    "VirtualProtect",
    "VirtualProtectEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "CreateRemoteThreadEx",
    "NtUnmapViewOfSection",
    "NtAllocateVirtualMemory",
    "NtWriteVirtualMemory",
    "NtProtectVirtualMemory",
    "QueueUserAPC",
    "ResumeThread",
    "SetThreadContext",
    "OpenProcess",
    "LoadLibrary",
    "LoadLibraryA",
    "LoadLibraryW",
    "LoadLibraryExA",
    "LoadLibraryExW",
    "GetProcAddress",
    "AmsiScanBuffer",
    "EtwEventWrite",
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
    "MiniDumpWriteDump",
})

_DYNAMIC_LOAD_MEMBERS = frozenset({
    ("Assembly", "Load"),
    ("Assembly", "LoadFrom"),
    ("Assembly", "LoadFile"),
    ("Assembly", "UnsafeLoadFrom"),
    ("AppDomain", "Load"),
    ("DynamicMethod", ".ctor"),
    ("MethodInfo", "Invoke"),
    ("MethodBase", "Invoke"),
    ("Marshal", "GetDelegateForFunctionPointer"),
    ("Marshal", "Copy"),
})

_PROCESS_EXEC_MEMBERS = frozenset({
    ("Process", "Start"),
    ("ProcessStartInfo", ".ctor"),
    ("PowerShell", "Create"),
    ("RunspaceFactory", "CreateRunspace"),
})

_NETWORK_MEMBERS = frozenset({
    ("WebClient", "DownloadData"),
    ("WebClient", "DownloadFile"),
    ("WebClient", "DownloadString"),
    ("WebClient", "OpenRead"),
    ("HttpClient", "GetByteArrayAsync"),
    ("HttpClient", "GetStringAsync"),
    ("HttpClient", "SendAsync"),
    ("Socket", "Connect"),
    ("TcpClient", "Connect"),
})

_ANTIDEBUG_MEMBERS = frozenset({
    ("Debugger", "get_IsAttached"),
    ("Debugger", "IsLogging"),
})

_OBFUSCATOR_MARKERS = (
    "ConfuserEx",
    "Confuser.Core",
    "DotfuscatorAttribute",
    "SmartAssembly",
    "BabelAttribute",
    "NineRays.Obfuscator",
    "CryptoObfuscator",
    "Xenocode",
    "Eazfuscator",
    "Costura.AssemblyLoader",
    "ObfuscatedByGoliath",
)

_URL_RE = re.compile(r"https?://[^\s'\"<>]{4,160}", re.IGNORECASE)
_US_IOC_RE = re.compile(
    r"(cmd\.exe|powershell(?:\.exe)?|mshta(?:\.exe)?|wscript(?:\.exe)?|cscript(?:\.exe)?"
    r"|rundll32(?:\.exe)?|regsvr32(?:\.exe)?|certutil(?:\.exe)?\s+-urlcache"
    r"|CurrentVersion\\Run|AmsiScanBuffer|amsi\.dll|EtwEventWrite)",
    re.IGNORECASE,
)


def _load_dnfile() -> Any:
    global _DNFILE_MOD  # noqa: PLW0603
    if _DNFILE_MOD is not None:
        return _DNFILE_MOD
    with _DNFILE_LOCK:
        if _DNFILE_MOD is None:
            logging.getLogger("dnfile").setLevel(logging.CRITICAL)
            _DNFILE_MOD = importlib.import_module("dnfile")
    return _DNFILE_MOD


def _extract_clr_pe_bytes(path: Path) -> bytes | None:
    """Zero-copy mmap check for IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR (index 14).

    Returns bounded PE bytes when a valid CLR header directory is declared,
    None for valid native non-.NET PEs, and raises RuntimeError on invalid PEs.
    """
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    fd = os.open(os.fspath(path), flags)
    mm: mmap.mmap | None = None
    try:
        file_size = os.fstat(fd).st_size
        if file_size < _MIN_DOS_SIZE:
            raise RuntimeError(f"{path.name}: file too small for PE DOS header ({file_size}B)")
        mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
        if mm[:2] != _DOS_MAGIC:
            raise RuntimeError(f"{path.name}: missing MZ signature")
        e_lfanew = _U32_LE.unpack_from(mm, 60)[0]
        if e_lfanew < 4 or e_lfanew + 24 > file_size:
            raise RuntimeError(f"{path.name}: invalid e_lfanew 0x{e_lfanew:x}")
        if mm[e_lfanew : e_lfanew + 4] != _PE_MAGIC:
            raise RuntimeError(f"{path.name}: missing PE\\0\\0 signature")

        (
            _machine,
            num_sections,
            _ts,
            _sym_ptr,
            _num_syms,
            size_of_opt,
            _chars,
        ) = _COFF_HDR_STRUCT.unpack_from(mm, e_lfanew + 4)

        if num_sections > _MAX_COFF_SECTIONS:
            raise RuntimeError(f"{path.name}: excessive COFF section count ({num_sections})")

        opt_off = e_lfanew + 24
        sec_table_off = opt_off + size_of_opt
        if size_of_opt < 2 or sec_table_off > file_size:
            raise RuntimeError(f"{path.name}: truncated OptionalHeader")
        if sec_table_off + num_sections * 40 > file_size:
            raise RuntimeError(f"{path.name}: truncated COFF section table")

        magic = _U16_LE.unpack_from(mm, opt_off)[0]
        if magic == _OPT_MAGIC_PE32:
            if size_of_opt < 96:
                raise RuntimeError(f"{path.name}: PE32 OptionalHeader too small")
            rva_cnt_off = opt_off + 92
            dd_rel = 96
        elif magic == _OPT_MAGIC_PE32_PLUS:
            if size_of_opt < 112:
                raise RuntimeError(f"{path.name}: PE32+ OptionalHeader too small")
            rva_cnt_off = opt_off + 108
            dd_rel = 112
        else:
            raise RuntimeError(f"{path.name}: unsupported OptionalHeader magic 0x{magic:x}")

        declared_dirs = _U32_LE.unpack_from(mm, rva_cnt_off)[0]
        avail_dirs = (size_of_opt - dd_rel) // 8
        num_dirs = declared_dirs if declared_dirs < avail_dirs else avail_dirs
        if num_dirs <= _IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR:
            return None

        com_off = opt_off + dd_rel + _IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR * 8
        com_rva, com_size = _DATA_DIR_STRUCT.unpack_from(mm, com_off)
        if com_rva == 0 or com_size == 0:
            return None

        # Slice only mapped COFF sections so huge appended overlays are never copied.
        mapped_end = sec_table_off + num_sections * 40
        for idx in range(num_sections):
            _name, _vsize, _va, raw_size, raw_ptr, _c = _SEC_HDR_STRUCT.unpack_from(
                mm, sec_table_off + idx * 40
            )
            if raw_size > 0 and raw_ptr < file_size:
                end = raw_ptr + raw_size
                if end > file_size:
                    end = file_size
                if end > mapped_end:
                    mapped_end = end

        slice_len = mapped_end if mapped_end < _MAX_CLR_DATA_BYTES else _MAX_CLR_DATA_BYTES
        return bytes(mm[:slice_len])
    finally:
        if mm is not None:
            mm.close()
        os.close(fd)


def _iter_user_strings(us_heap: Any) -> list[str]:
    """Walk ECMA-335 #US heap skipping trailing 0x00 alignment padding cleanly."""
    if us_heap is None or getattr(us_heap, "struct", None) is None:
        return []
    size = int(getattr(us_heap.struct, "Size", 0) or 0)
    if size <= 1:
        return []
    out: list[str] = []
    pos = 1
    while pos < size and len(out) < _MAX_US_STRINGS:
        first = us_heap.get_data_at_offset(pos, 1)
        if not first:
            break
        if first == b"\x00":
            pos += 1
            continue
        item = us_heap.get(pos)
        if item is None:
            break
        raw_sz = int(getattr(item, "raw_size", 0) or 0)
        if raw_sz <= 0:
            break
        val = getattr(item, "value", None)
        if isinstance(val, str) and val:
            out.append(val)
        pos += raw_sz
    return out


def _scan_strings_heap_markers(strings_heap: Any) -> list[str]:
    """Bounded scan of #Strings UTF-8 heap for known .NET obfuscator markers."""
    if strings_heap is None or getattr(strings_heap, "struct", None) is None:
        return []
    size = int(getattr(strings_heap.struct, "Size", 0) or 0)
    if size <= 1:
        return []
    read_len = size if size < _MAX_STRINGS_HEAP_BYTES else _MAX_STRINGS_HEAP_BYTES
    raw = strings_heap.get_data_at_offset(0, read_len)
    if not raw:
        return []
    hits: list[str] = []
    for marker in _OBFUSCATOR_MARKERS:
        if marker.encode("ascii") in raw:
            hits.append(marker)
    return hits


@REG.tool
def audit_dotnet_clr(
    f: Annotated[tools_re.ArtifactPath, Domain("pe")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:dotnet")]:
    """Enrichment analyzer: inspect .NET CLR metadata, #Strings/#US, MemberRef, and P/Invoke."""
    path = Path(str(f))
    clr_bytes = _extract_clr_pe_bytes(path)
    if clr_bytes is None:
        return FindingsDoc(findings=[], authority="enrichment")

    dnfile = _load_dnfile()
    pe = dnfile.dnPE(data=clr_bytes, fast_load=True)
    try:
        pe.parse_data_directories(
            directories=[dnfile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]]
        )
        net = getattr(pe, "net", None)
        if net is None or getattr(net, "mdtables", None) is None:
            return FindingsDoc(findings=[], authority="enrichment")

        md = net.mdtables
        flags_obj = getattr(net, "Flags", None)
        il_only = bool(getattr(flags_obj, "CLR_ILONLY", True)) if flags_obj is not None else True
        strong_signed = (
            bool(getattr(flags_obj, "CLR_STRONGNAMESIGNED", False))
            if flags_obj is not None
            else False
        )
        native_entry = (
            bool(getattr(flags_obj, "CLR_NATIVE_ENTRYPOINT", False))
            if flags_obj is not None
            else False
        )

        raw_ver = getattr(getattr(net, "metadata", None), "struct", None)
        ver_bytes = getattr(raw_ver, "Version", b"") if raw_ver is not None else b""
        if isinstance(ver_bytes, bytes):
            runtime_ver = ver_bytes.split(b"\x00", 1)[0].decode("utf-8", "replace")
        else:
            runtime_ver = str(ver_bytes or "")

        assembly_name = ""
        assembly_ver = ""
        if md.Assembly and md.Assembly.rows:
            row0 = md.Assembly.rows[0]
            assembly_name = str(getattr(row0, "Name", "") or "")
            assembly_ver = (
                f"{getattr(row0, 'MajorVersion', 0)}."
                f"{getattr(row0, 'MinorVersion', 0)}."
                f"{getattr(row0, 'BuildNumber', 0)}."
                f"{getattr(row0, 'RevisionNumber', 0)}"
            )

        asm_refs = [
            str(getattr(r, "Name", "") or "")
            for r in (md.AssemblyRef.rows[:_MAX_TABLE_ROWS] if md.AssemblyRef else ())
            if getattr(r, "Name", None)
        ]
        typedef_rows = md.TypeDef.rows[:_MAX_TABLE_ROWS] if md.TypeDef else ()
        methoddef_rows = md.MethodDef.rows[:_MAX_TABLE_ROWS] if md.MethodDef else ()
        memberref_rows = md.MemberRef.rows[:_MAX_TABLE_ROWS] if md.MemberRef else ()
        implmap_rows = md.ImplMap.rows[:_MAX_TABLE_ROWS] if md.ImplMap else ()
        resources_list = getattr(net, "resources", None) or ()

        # 1. PInvokeImpl (ImplMap) analysis
        pinvokes: list[str] = []
        dangerous_pinvokes: set[str] = set()
        dangerous_dlls: set[str] = set()
        for row in implmap_rows:
            scope = getattr(getattr(row, "ImportScope", None), "row", None)
            dll_name = str(getattr(scope, "Name", "") or "")
            imp_name = str(getattr(row, "ImportName", "") or "")
            if not imp_name:
                fwd = getattr(getattr(row, "MemberForwarded", None), "row", None)
                imp_name = str(getattr(fwd, "Name", "") or "")
            if imp_name:
                pinvokes.append(f"{dll_name}!{imp_name}" if dll_name else imp_name)
                if imp_name in _DANGEROUS_PINVOKE_APIS:
                    dangerous_pinvokes.add(imp_name)
                    if dll_name:
                        dangerous_dlls.add(dll_name)

        # 2. MemberRef capability analysis
        dyn_hits: set[str] = set()
        exec_hits: set[str] = set()
        net_hits: set[str] = set()
        antidebug_hits: set[str] = set()
        for row in memberref_rows:
            cls_row = getattr(getattr(row, "Class", None), "row", None)
            cls_name = str(getattr(cls_row, "TypeName", "") or getattr(cls_row, "Name", "") or "")
            mem_name = str(getattr(row, "Name", "") or "")
            pair = (cls_name, mem_name)
            label = f"{cls_name}.{mem_name}" if cls_name else mem_name
            if pair in _DYNAMIC_LOAD_MEMBERS:
                dyn_hits.add(label)
            if pair in _PROCESS_EXEC_MEMBERS:
                exec_hits.add(label)
            if pair in _NETWORK_MEMBERS:
                net_hits.add(label)
            if pair in _ANTIDEBUG_MEMBERS:
                antidebug_hits.add(label)

        # 3. #US user strings & #Strings obfuscator markers
        user_strings = _iter_user_strings(getattr(net, "user_strings", None))
        us_iocs: set[str] = set()
        us_urls: set[str] = set()
        for text in user_strings:
            for m in _US_IOC_RE.finditer(text):
                us_iocs.add(m.group(0))
            for m in _URL_RE.finditer(text):
                us_urls.add(m.group(0))

        obf_hits = set(_scan_strings_heap_markers(getattr(net, "strings", None)))
        for row in typedef_rows:
            tname = str(getattr(row, "TypeName", "") or "")
            tns = str(getattr(row, "TypeNamespace", "") or "")
            combined = f"{tns}.{tname}" if tns else tname
            for marker in _OBFUSCATOR_MARKERS:
                if marker in combined:
                    obf_hits.add(marker)

        findings: list[Finding] = [
            Finding(
                rule="dotnet.clr.metadata",
                severity="info",
                message=(
                    f".NET CLR assembly {assembly_name or path.name} "
                    f"({runtime_ver or 'unknown runtime'}, {len(typedef_rows)} types, "
                    f"{len(memberref_rows)} MemberRefs, {len(pinvokes)} P/Invokes)"
                ),
                evidence={
                    "assembly": assembly_name,
                    "version": assembly_ver,
                    "runtime_version": runtime_ver,
                    "il_only": il_only,
                    "strong_name_signed": strong_signed,
                    "native_entrypoint": native_entry,
                    "typedef_count": len(typedef_rows),
                    "methoddef_count": len(methoddef_rows),
                    "memberref_count": len(memberref_rows),
                    "assembly_refs": sorted(set(asm_refs))[:15],
                    "user_string_count": len(user_strings),
                    "pinvoke_count": len(pinvokes),
                    "resource_count": len(resources_list),
                },
            )
        ]

        if native_entry or not il_only:
            findings.append(
                Finding(
                    rule="dotnet.clr.mixed_mode",
                    severity="low",
                    message="mixed-mode .NET PE contains native code or native entry point",
                    evidence={"il_only": il_only, "native_entrypoint": native_entry},
                )
            )

        if dangerous_pinvokes:
            findings.append(
                Finding(
                    rule="dotnet.pinvoke.dangerous",
                    severity="high",
                    message=(
                        f".NET assembly declares {len(dangerous_pinvokes)} high-risk P/Invoke "
                        f"API(s): {', '.join(sorted(dangerous_pinvokes)[:8])}"
                    ),
                    evidence={
                        "apis": sorted(dangerous_pinvokes),
                        "dlls": sorted(dangerous_dlls),
                        "total_pinvokes": len(pinvokes),
                    },
                )
            )
        elif pinvokes:
            findings.append(
                Finding(
                    rule="dotnet.pinvoke.present",
                    severity="info",
                    message=f".NET assembly declares {len(pinvokes)} native P/Invoke import(s)",
                    evidence={"count": len(pinvokes), "sample": sorted(set(pinvokes))[:10]},
                )
            )

        if dyn_hits:
            elevated = bool(
                (dyn_hits & {"Assembly.Load", "Marshal.GetDelegateForFunctionPointer"})
                and (dangerous_pinvokes or exec_hits)
            )
            findings.append(
                Finding(
                    rule="dotnet.memberref.dynamic_load",
                    severity="high" if elevated else "medium",
                    message=f".NET reflective/dynamic execution APIs referenced: {', '.join(sorted(dyn_hits)[:6])}",
                    evidence={"members": sorted(dyn_hits)},
                )
            )

        if exec_hits:
            findings.append(
                Finding(
                    rule="dotnet.memberref.process_exec",
                    severity="medium",
                    message=f".NET process/PowerShell execution APIs referenced: {', '.join(sorted(exec_hits)[:6])}",
                    evidence={"members": sorted(exec_hits)},
                )
            )

        if net_hits:
            findings.append(
                Finding(
                    rule="dotnet.memberref.network",
                    severity="low",
                    message=f".NET network/download APIs referenced: {', '.join(sorted(net_hits)[:6])}",
                    evidence={"members": sorted(net_hits)},
                )
            )

        if antidebug_hits:
            findings.append(
                Finding(
                    rule="dotnet.memberref.antidebug",
                    severity="low",
                    message=f".NET anti-debug APIs referenced: {', '.join(sorted(antidebug_hits))}",
                    evidence={"members": sorted(antidebug_hits)},
                )
            )

        if obf_hits:
            findings.append(
                Finding(
                    rule="dotnet.obfuscator.marker",
                    severity="medium",
                    message=f".NET obfuscator/packer marker(s) present: {', '.join(sorted(obf_hits))}",
                    evidence={"markers": sorted(obf_hits)},
                )
            )

        if us_iocs:
            findings.append(
                Finding(
                    rule="dotnet.user_strings.ioc",
                    severity="medium",
                    message=f".NET #US heap contains {len(us_iocs)} shell/persistence/AMSI indicator(s)",
                    evidence={"count": len(us_iocs), "sample": sorted(us_iocs)[:10]},
                )
            )
        elif us_urls:
            findings.append(
                Finding(
                    rule="dotnet.user_strings.urls",
                    severity="info",
                    message=f".NET #US heap references {len(us_urls)} URL(s)",
                    evidence={"count": len(us_urls), "sample": sorted(us_urls)[:8]},
                )
            )

        return FindingsDoc(findings=findings, authority="enrichment")
    finally:
        pe.close()


tools_re.TOOL_P90["audit_dotnet_clr"] = None
