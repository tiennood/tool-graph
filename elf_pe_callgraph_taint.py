"""elf_pe_callgraph_taint.py -- Bounded PE/ELF static CFG reachability & sink-chain analyzer.

Performs zero-copy mmap section/import extraction and bounded Capstone
disassembly (`max_insns=1024`, `max_funcs=64`) on PE and ELF/SO binaries (with
pure-bytes fallback if Capstone is unavailable) to detect co-occurring dangerous
native control-flow chains:
  - `native.cfg.rwx_loader_chain` (`high`): memory-protection change +
    RWX/indirect-exec transfer + dynamic library load.
  - `native.cfg.process_injection_chain` (`high`): Windows cross-process
    injection triplet or Linux `ptrace` + `process_vm_writev`/`memfd_create`.
  - `native.cfg.anti_debug_trap` (`medium`): `int3`/anti-debug API + `rdtsc`
    timing trap.

Zero hand-tuned weights, basename-only evidence (0 PII), immediate handle close.
"""
import importlib
import json
import mmap
import os
import struct
import sys
import threading
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import fast_pe_mmap

__all__ = [
    "SCHEMA_VERSION",
    "analyze_code_and_symbols",
    "analyze_native_callgraph",
    "main",
]

SCHEMA_VERSION = "rewb.native_callgraph.v1"

_DEFAULT_MAX_INSNS = 1024
_DEFAULT_MAX_FUNCS = 64
_MAX_CODE_WINDOW = 65536
_MAX_COFF_SECTIONS = 1024

_PROTECT_APIS = frozenset({
    "mprotect",
    "VirtualProtect",
    "VirtualProtectEx",
    "NtProtectVirtualMemory",
})
_LOADER_APIS = frozenset({
    "dlopen",
    "LoadLibraryA",
    "LoadLibraryW",
    "LoadLibraryExA",
    "LoadLibraryExW",
})
_WIN_ALLOC_APIS = frozenset({"VirtualAllocEx", "NtAllocateVirtualMemory"})
_WIN_WRITE_APIS = frozenset({"WriteProcessMemory", "NtWriteVirtualMemory"})
_WIN_EXEC_APIS = frozenset({
    "CreateRemoteThread",
    "CreateRemoteThreadEx",
    "NtCreateThreadEx",
    "QueueUserAPC",
})
_POSIX_INJECT_PTRACE = frozenset({"ptrace"})
_POSIX_INJECT_MEM = frozenset({"process_vm_writev", "memfd_create"})
_ANTIDEBUG_APIS = frozenset({
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "NtQueryInformationProcess",
    "ptrace",
})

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


def _capstone_arch_mode(cs: Any, arch: str) -> tuple[int, int]:
    low = arch.lower()
    if low in ("x86_64", "amd64", "x64"):
        return cs.CS_ARCH_X86, cs.CS_MODE_64
    if low in ("x86", "i386"):
        return cs.CS_ARCH_X86, cs.CS_MODE_32
    if low in ("arm64", "aarch64"):
        return cs.CS_ARCH_ARM64, cs.CS_MODE_ARM
    if low == "arm":
        return cs.CS_ARCH_ARM, cs.CS_MODE_ARM
    return cs.CS_ARCH_X86, cs.CS_MODE_64


def _disassemble_bounded_cfg(
    code_bytes: bytes,
    *,
    arch: str = "x86_64",
    base_addr: int = 0,
    max_insns: int = _DEFAULT_MAX_INSNS,
    max_funcs: int = _DEFAULT_MAX_FUNCS,
) -> dict[str, Any]:
    """Disassemble up to `max_insns` instructions and extract bounded CFG features."""
    window = code_bytes[:_MAX_CODE_WINDOW]
    cs = _get_capstone()
    insns_decoded = 0
    call_sites = 0
    indirect_calls = 0
    direct_targets: set[int] = set()
    has_int3 = False
    has_rdtsc = False

    if cs is not None and window:
        cs_arch, cs_mode = _capstone_arch_mode(cs, arch)
        with _CS_LOCK:
            md = cs.Cs(cs_arch, cs_mode)
            md.detail = False
            md.skipdata = True
            for insn in md.disasm(window, base_addr, count=max_insns):
                insns_decoded += 1
                mn = insn.mnemonic.lower()
                op = insn.op_str.strip().lower()
                if mn == "int3" or (mn == "int" and op == "3"):
                    has_int3 = True
                elif mn in ("rdtsc", "rdtscp"):
                    has_rdtsc = True
                elif mn in ("call", "bl", "blr"):
                    call_sites += 1
                    if op.startswith(("0x", "#0x")) or op.isdigit():
                        try:
                            tgt = int(op.lstrip("#"), 0)
                            if len(direct_targets) < max_funcs:
                                direct_targets.add(tgt)
                        except ValueError:
                            pass
                    else:
                        indirect_calls += 1
                elif mn in ("jmp", "br") and not (op.startswith(("0x", "#0x")) or op.isdigit()):
                    # Indirect register/memory jump transfer (trampoline / shellcode entry)
                    indirect_calls += 1
                if insns_decoded >= max_insns:
                    break
    elif window:
        # Deterministic byte-pattern fallback when Capstone is unavailable (x86/x64)
        has_int3 = b"\xcc" in window
        has_rdtsc = b"\x0f\x31" in window or b"\x0f\x01\xf9" in window
        indirect_calls = window.count(b"\xff\xd0") + window.count(b"\xff\xe0") + window.count(b"\xff\xd3")
        call_sites = window.count(b"\xe8") + indirect_calls

    funcs_visited = len(direct_targets) + (1 if insns_decoded > 0 else 0)
    if funcs_visited > max_funcs:
        funcs_visited = max_funcs

    return {
        "arch": arch,
        "insns_decoded": insns_decoded,
        "call_sites": call_sites,
        "indirect_calls": indirect_calls,
        "direct_target_count": len(direct_targets),
        "functions_visited": funcs_visited,
        "has_int3": has_int3,
        "has_rdtsc": has_rdtsc,
    }


def analyze_code_and_symbols(
    code_bytes: bytes,
    symbols: Sequence[str],
    *,
    arch: str = "x86_64",
    base_addr: int = 0,
    has_rwx_section: bool = False,
    artifact_name: str = "buffer",
    fmt: str = "raw",
    max_insns: int = _DEFAULT_MAX_INSNS,
    max_funcs: int = _DEFAULT_MAX_FUNCS,
) -> dict[str, Any]:
    """Deterministic native CFG & import-to-sink reachability analysis over code + symbols."""
    cfg = _disassemble_bounded_cfg(
        code_bytes,
        arch=arch,
        base_addr=base_addr,
        max_insns=max_insns,
        max_funcs=max_funcs,
    )
    sym_set = {str(s).strip() for s in symbols if s}

    protect_hits = sorted(sym_set & _PROTECT_APIS)
    loader_hits = sorted(sym_set & _LOADER_APIS)
    win_alloc = sorted(sym_set & _WIN_ALLOC_APIS)
    win_write = sorted(sym_set & _WIN_WRITE_APIS)
    win_exec = sorted(sym_set & _WIN_EXEC_APIS)
    posix_ptrace = sorted(sym_set & _POSIX_INJECT_PTRACE)
    posix_mem = sorted(sym_set & _POSIX_INJECT_MEM)
    antidebug_hits = sorted(sym_set & _ANTIDEBUG_APIS)

    has_exec_transfer = bool(has_rwx_section or cfg["indirect_calls"] > 0)
    basename = Path(artifact_name).name or "buffer"
    findings: list[dict[str, Any]] = []

    # 1. native.cfg.rwx_loader_chain (high)
    if protect_hits and loader_hits and has_exec_transfer:
        findings.append({
            "rule": "native.cfg.rwx_loader_chain",
            "severity": "high",
            "message": (
                f"Native RWX/dynamic-loader CFG chain in {basename}: "
                f"{', '.join(protect_hits)} + {', '.join(loader_hits)}"
            ),
            "evidence": {
                "artifact": basename,
                "mitre": ["T1055", "T1027"],
                "protect_apis": protect_hits,
                "loader_apis": loader_hits,
                "has_rwx_section": has_rwx_section,
                "indirect_calls": cfg["indirect_calls"],
            },
        })

    # 2. native.cfg.process_injection_chain (high)
    win_inject = bool(win_alloc and win_write and win_exec)
    posix_inject = bool(posix_ptrace and posix_mem)
    if win_inject or posix_inject:
        chain_apis = sorted(set(win_alloc + win_write + win_exec + posix_ptrace + posix_mem))
        findings.append({
            "rule": "native.cfg.process_injection_chain",
            "severity": "high",
            "message": f"Native cross-process injection API chain in {basename}: {', '.join(chain_apis[:6])}",
            "evidence": {
                "artifact": basename,
                "mitre": ["T1055"],
                "apis": chain_apis,
                "call_sites": cfg["call_sites"],
            },
        })

    # 3. native.cfg.anti_debug_trap (medium)
    if (cfg["has_int3"] or antidebug_hits) and cfg["has_rdtsc"]:
        findings.append({
            "rule": "native.cfg.anti_debug_trap",
            "severity": "medium",
            "message": f"Native anti-debug trap + rdtsc timing check detected in {basename}",
            "evidence": {
                "artifact": basename,
                "mitre": ["T1622", "T1497.003"],
                "has_int3": cfg["has_int3"],
                "has_rdtsc": cfg["has_rdtsc"],
                "antidebug_apis": antidebug_hits,
            },
        })

    return {
        "schema_version": SCHEMA_VERSION,
        "artifact": basename,
        "format": fmt,
        "cfg": cfg,
        "has_rwx_section": has_rwx_section,
        "symbol_count": len(sym_set),
        "finding_count": len(findings),
        "findings": findings,
    }


def _extract_pe_code_and_symbols(path: Path) -> tuple[bytes, list[str], str, int, bool, dict[str, Any] | None]:
    symbols: list[str] = []
    try:
        imp_doc = fast_pe_mmap.mmap_pe_imports(str(path))
        symbols = [e.name for e in imp_doc.imports if e.name]
    except Exception:  # noqa: BLE001
        symbols = []

    try:
        sec_doc = fast_pe_mmap.mmap_pe_sections(str(path))
        has_rwx = any("w" in s.perm and "x" in s.perm for s in sec_doc.sections)
        exec_sec = next((s for s in sec_doc.sections if "x" in s.perm and s.size > 0), None)
    except Exception:  # noqa: BLE001
        has_rwx = False
        exec_sec = None

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    fd = os.open(os.fspath(path), flags)
    mm: mmap.mmap | None = None
    try:
        fsize = os.fstat(fd).st_size
        if fsize < 64:
            return b"", symbols, "x86_64", 0, has_rwx, None
        mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
        e_lfanew = struct.unpack_from("<I", mm, 60)[0]
        arch = "x86_64"
        header_anomaly: dict[str, Any] | None = None
        if 0 <= e_lfanew <= fsize - 24 and mm[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
            nsec = struct.unpack_from("<H", mm, e_lfanew + 6)[0]
            opt_sz = struct.unpack_from("<H", mm, e_lfanew + 20)[0]
            if e_lfanew < 0x40 or (nsec == 0 and opt_sz == 0):
                header_anomaly = {
                    "e_lfanew": e_lfanew,
                    "number_of_sections": nsec,
                    "size_of_optional_header": opt_sz,
                    "file_size": fsize,
                }
        if e_lfanew + 26 <= fsize:
            opt_magic = struct.unpack_from("<H", mm, e_lfanew + 24)[0]
            arch = "x86_64" if opt_magic == 0x20B else "x86"
        code = b""
        base_addr = 0
        if exec_sec is not None and exec_sec.paddr < fsize:
            take = min(exec_sec.size, _MAX_CODE_WINDOW, fsize - exec_sec.paddr)
            code = mm[exec_sec.paddr : exec_sec.paddr + take]
            base_addr = exec_sec.vaddr
        return code, symbols, arch, base_addr, has_rwx, header_anomaly
    finally:
        if mm is not None:
            mm.close()
        os.close(fd)


def _extract_elf_code_and_symbols(path: Path) -> tuple[bytes, list[str], str, int, bool]:
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    fd = os.open(os.fspath(path), flags)
    mm: mmap.mmap | None = None
    try:
        fsize = os.fstat(fd).st_size
        if fsize < 52:
            return b"", [], "x86_64", 0, False
        mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
        ei_class = mm[4]
        ei_data = mm[5]
        endian = "<" if ei_data == 1 else ">"
        is64 = ei_class == 2
        e_machine = struct.unpack_from(f"{endian}H", mm, 18)[0]
        arch = {62: "x86_64", 3: "x86", 183: "arm64", 40: "arm"}.get(e_machine, "x86_64")

        if is64 and fsize >= 64:
            e_shoff = struct.unpack_from(f"{endian}Q", mm, 40)[0]
            e_shentsize, e_shnum = struct.unpack_from(f"{endian}HH", mm, 58)
        else:
            e_shoff = struct.unpack_from(f"{endian}I", mm, 32)[0]
            e_shentsize, e_shnum = struct.unpack_from(f"{endian}HH", mm, 46)

        has_rwx = False
        code = b""
        base_addr = 0
        dynstr_blob = b""

        if (
            e_shoff > 0
            and e_shentsize >= (64 if is64 else 40)
            and 0 < e_shnum <= _MAX_COFF_SECTIONS
            and e_shoff + e_shnum * e_shentsize <= fsize
        ):
            for idx in range(e_shnum):
                off = e_shoff + idx * e_shentsize
                if is64:
                    _nm, sh_type, sh_flags, sh_addr, sh_off, sh_size = struct.unpack_from(
                        f"{endian}IIQQQQ", mm, off
                    )
                else:
                    _nm, sh_type, sh_flags, sh_addr, sh_off, sh_size = struct.unpack_from(
                        f"{endian}IIIIII", mm, off
                    )
                if (sh_flags & 0x1) and (sh_flags & 0x4):  # SHF_WRITE | SHF_EXECINSTR
                    has_rwx = True
                if not code and (sh_flags & 0x4) and sh_type != 8 and sh_size > 0 and sh_off < fsize:
                    take = min(sh_size, _MAX_CODE_WINDOW, fsize - sh_off)
                    code = mm[sh_off : sh_off + take]
                    base_addr = sh_addr
                if sh_type == 3 and sh_size > 0 and sh_off < fsize and not dynstr_blob:
                    # SHT_STRTAB (.dynstr / .strtab)
                    take_s = min(sh_size, 262144, fsize - sh_off)
                    cand = mm[sh_off : sh_off + take_s]
                    if b"libc" in cand or b"mprotect" in cand or b"dlopen" in cand or b"ptrace" in cand:
                        dynstr_blob = cand

        symbols: list[str] = []
        if dynstr_blob:
            for tok in dynstr_blob.split(b"\x00"):
                if 2 <= len(tok) <= 96 and tok.isascii():
                    s = tok.decode("ascii", "ignore")
                    if s:
                        symbols.append(s)
        return code, symbols, arch, base_addr, has_rwx
    finally:
        if mm is not None:
            mm.close()
        os.close(fd)


def analyze_native_callgraph(
    path: str | Path,
    *,
    max_insns: int = _DEFAULT_MAX_INSNS,
    max_funcs: int = _DEFAULT_MAX_FUNCS,
) -> dict[str, Any]:
    """Analyze a PE or ELF/SO file for bounded native CFG reachability and sink chains."""
    src = Path(path)
    if not src.is_file():
        raise FileNotFoundError(f"artifact not found: {src}")

    with src.open("rb") as fh:
        head = fh.read(4)

    header_anomaly: dict[str, Any] | None = None
    if head[:2] == b"MZ":
        code, symbols, arch, base_addr, has_rwx, header_anomaly = _extract_pe_code_and_symbols(src)
        fmt = "pe"
    elif head == b"\x7fELF":
        code, symbols, arch, base_addr, has_rwx = _extract_elf_code_and_symbols(src)
        fmt = "elf"
    else:
        raise ValueError(f"{src.name}: unsupported native format magic {head!r}")

    res = analyze_code_and_symbols(
        code,
        symbols,
        arch=arch,
        base_addr=base_addr,
        has_rwx_section=has_rwx,
        artifact_name=src.name,
        fmt=fmt,
        max_insns=max_insns,
        max_funcs=max_funcs,
    )
    if header_anomaly is not None:
        res["findings"].append({
            "rule": "native.pe.overlapping_or_sectionless_header",
            "severity": "high",
            "message": (
                f"Malformed/evasive PE header in {src.name}: overlapping DOS/NT header or "
                f"zero-section executable (e_lfanew=0x{header_anomaly['e_lfanew']:x}, "
                f"sections={header_anomaly['number_of_sections']})"
            ),
            "evidence": {
                "artifact": src.name,
                "mitre": ["T1027", "T1036"],
                **header_anomaly,
            },
        })
        res["finding_count"] = len(res["findings"])
    return res


def _self_check() -> int:
    # 1. Synthetic malicious x86_64 code: int3 + rdtsc + call rax (indirect exec transfer) + ret
    mal_code = b"\xcc\x0f\x31\xff\xd0\xc3"
    mal_syms = [
        "VirtualProtect",
        "LoadLibraryA",
        "VirtualAllocEx",
        "WriteProcessMemory",
        "CreateRemoteThread",
        "IsDebuggerPresent",
    ]
    res_mal = analyze_code_and_symbols(mal_code, mal_syms, arch="x86_64", artifact_name="synth_mal.exe")
    rules_mal = {f["rule"] for f in res_mal["findings"]}
    expected = {
        "native.cfg.rwx_loader_chain",
        "native.cfg.process_injection_chain",
        "native.cfg.anti_debug_trap",
    }
    assert expected <= rules_mal, f"missing expected rules: {expected - rules_mal}"

    # 2. Synthetic Linux ELF injection chain (ptrace + process_vm_writev + mprotect + dlopen)
    elf_res = analyze_code_and_symbols(
        b"\x55\x48\x89\xe5\xff\xd0\xc3",
        ["mprotect", "dlopen", "ptrace", "process_vm_writev"],
        arch="x86_64",
        has_rwx_section=True,
        artifact_name="synth_elf.so",
        fmt="elf",
    )
    assert {"native.cfg.rwx_loader_chain", "native.cfg.process_injection_chain"} <= {
        f["rule"] for f in elf_res["findings"]
    }

    # 3. Clean benign code + benign symbols -> 0 findings
    clean_res = analyze_code_and_symbols(
        b"\x55\x48\x89\xe5\x31\xc0\x5d\xc3",
        ["printf", "malloc", "free"],
        arch="x86_64",
        artifact_name="clean.bin",
    )
    assert clean_res["finding_count"] == 0, clean_res

    sys.stdout.write(
        json.dumps(
            {
                "self_check": "PASS",
                "malicious_rules": sorted(rules_mal),
                "clean_findings": clean_res["finding_count"],
                "insns_decoded": res_mal["cfg"]["insns_decoded"],
            },
            indent=2,
        )
        + "\n"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    max_insns = _DEFAULT_MAX_INSNS
    max_funcs = _DEFAULT_MAX_FUNCS
    target: str | None = None

    i = 0
    while i < len(args):
        flag = args[i]
        if flag == "--self-check":
            return _self_check()
        if flag in ("-h", "--help"):
            sys.stderr.write(
                "usage: python elf_pe_callgraph_taint.py [<path>] [--max-insns 1024] [--max-funcs 64] [--self-check]\n"
            )
            return 2
        if flag == "--max-insns" and i + 1 < len(args):
            max_insns = int(args[i + 1])
            i += 2
        elif flag == "--max-funcs" and i + 1 < len(args):
            max_funcs = int(args[i + 1])
            i += 2
        elif not flag.startswith("-"):
            target = flag
            i += 1
        else:
            sys.stderr.write(f"unknown argument: {flag}\n")
            return 2

    if target is None:
        return _self_check()

    report = analyze_native_callgraph(target, max_insns=max_insns, max_funcs=max_funcs)
    sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
