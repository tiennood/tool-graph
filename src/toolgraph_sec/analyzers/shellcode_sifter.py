"""shellcode_sifter.py -- SIMD ahocorasick_rs + Capstone raw shellcode sifter.

Detects x86/x64 PEB walks (fs:[0x30] / gs:[0x60]), GetPC stubs (call $+5; pop,
fnstenv), ROR13 API hash loops, Windows/Linux direct syscall stubs, and NOP
sleds in raw binary blobs in sub-ms with Capstone instruction validation.
"""
import importlib
import mmap
import os
import threading
from pathlib import Path
from typing import Annotated, Any

import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

_MAX_SCAN_BYTES = 16 * 1024 * 1024
_MAX_HITS_PER_PATTERN = 16
_NOP_SLED_MIN_LEN = 32
_NOP_ANCHOR = b"\x90" * _NOP_SLED_MIN_LEN

# Architectural x86 / x64 shellcode opcode anchors.
_PEB_X86_PATTERNS: tuple[bytes, ...] = (
    b"\x64\xa1\x30\x00\x00\x00",  # mov eax, fs:[0x30]
    b"\x64\x8b\x0d\x30\x00\x00\x00",  # mov ecx, fs:[0x30]
    b"\x64\x8b\x15\x30\x00\x00\x00",  # mov edx, fs:[0x30]
    b"\x64\x8b\x1d\x30\x00\x00\x00",  # mov ebx, fs:[0x30]
    b"\x64\x8b\x35\x30\x00\x00\x00",  # mov esi, fs:[0x30]
    b"\x64\x8b\x3d\x30\x00\x00\x00",  # mov edi, fs:[0x30]
    b"\x64\x8b\x40\x30",  # mov eax, fs:[eax+0x30]
    b"\x64\x8b\x50\x30",  # mov edx, fs:[eax+0x30]
    b"\x64\x8b\x58\x30",  # mov ebx, fs:[eax+0x30]
    b"\x64\x8b\x70\x30",  # mov esi, fs:[eax+0x30]
)

_PEB_X64_PATTERNS: tuple[bytes, ...] = (
    b"\x65\x48\x8b\x04\x25\x60\x00\x00\x00",  # mov rax, gs:[0x60]
    b"\x65\x48\x8b\x0c\x25\x60\x00\x00\x00",  # mov rcx, gs:[0x60]
    b"\x65\x48\x8b\x14\x25\x60\x00\x00\x00",  # mov rdx, gs:[0x60]
    b"\x65\x48\x8b\x34\x25\x60\x00\x00\x00",  # mov rsi, gs:[0x60]
    b"\x65\x48\x8b\x40\x60",  # mov rax, gs:[rax+0x60]
    b"\x65\x48\x8b\x50\x60",  # mov rdx, gs:[rax+0x60]
    b"\x65\x48\x8b\x52\x60",  # mov rdx, gs:[rdx+0x60]
    b"\x65\x48\x8b\x58\x60",  # mov rbx, gs:[rax+0x60]
    b"\x65\x48\x8b\x70\x60",  # mov rsi, gs:[rax+0x60]
    b"\x65\x4c\x8b\x40\x60",  # mov r8,  gs:[rax+0x60]
)

_GETPC_CALL_ZERO = b"\xe8\x00\x00\x00\x00"  # call $+5
_GETPC_FNSTENV = b"\xd9\x74\x24\xf4"        # fnstenv [esp-0xc]

_ROR13_PATTERNS: tuple[bytes, ...] = (
    b"\xc1\xc8\x0d",  # ror eax, 0xd
    b"\xc1\xc9\x0d",  # ror ecx, 0xd
    b"\xc1\xca\x0d",  # ror edx, 0xd
    b"\xc1\xcb\x0d",  # ror ebx, 0xd
    b"\xc1\xcd\x0d",  # ror ebp, 0xd
    b"\xc1\xce\x0d",  # ror esi, 0xd
    b"\xc1\xcf\x0d",  # ror edi, 0xd
    b"\x41\xc1\xc8\x0d",  # ror r8d, 0xd
    b"\x41\xc1\xc9\x0d",  # ror r9d, 0xd
    b"\x41\xc1\xca\x0d",  # ror r10d, 0xd
    b"\x41\xc1\xcb\x0d",  # ror r11d, 0xd
    b"\x41\xc1\xcf\x0d",  # ror r15d, 0xd
)

_WIN64_SYSCALL_PROLOGUE = b"\x4c\x8b\xd1\xb8"  # mov r10, rcx; mov eax, imm32
_LINUX_INT80 = b"\xcd\x80"

_ALL_ANCHORS: tuple[bytes, ...] = (
    _PEB_X86_PATTERNS
    + _PEB_X64_PATTERNS
    + (_GETPC_CALL_ZERO, _GETPC_FNSTENV)
    + _ROR13_PATTERNS
    + (_WIN64_SYSCALL_PROLOGUE, _LINUX_INT80, _NOP_ANCHOR)
)

_PEB_X86_SET = frozenset(_PEB_X86_PATTERNS)
_PEB_X64_SET = frozenset(_PEB_X64_PATTERNS)
_ROR13_SET = frozenset(_ROR13_PATTERNS)

_AC_LOCK = threading.Lock()
_AC_MATCHER: Any = False

_CS_LOCK = threading.Lock()
_CS_MOD: Any = False
_CS_X86: Any = None
_CS_X64: Any = None


def _get_ac() -> Any:
    global _AC_MATCHER  # noqa: PLW0603
    if _AC_MATCHER is not False:
        return _AC_MATCHER
    with _AC_LOCK:
        if _AC_MATCHER is False:
            try:
                mod = importlib.import_module("ahocorasick_rs")
                _AC_MATCHER = mod.BytesAhoCorasick(_ALL_ANCHORS)
            except Exception:  # noqa: BLE001 -- stdlib fallback
                _AC_MATCHER = None
    return _AC_MATCHER


def _get_capstone_pair() -> tuple[Any, Any]:
    global _CS_MOD, _CS_X86, _CS_X64  # noqa: PLW0603
    if _CS_MOD is not False:
        return _CS_X86, _CS_X64
    with _CS_LOCK:
        if _CS_MOD is False:
            try:
                cs = importlib.import_module("capstone")
                _CS_MOD = cs
                d32 = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32)
                d64 = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
                d32.detail = False
                d64.detail = False
                _CS_X86, _CS_X64 = d32, d64
            except Exception:  # noqa: BLE001
                _CS_MOD = None
                _CS_X86, _CS_X64 = None, None
    return _CS_X86, _CS_X64


def _disasm_window(buf: bytes, offset: int, bits: int = 64, count: int = 4) -> list[tuple[str, str]]:
    d32, d64 = _get_capstone_pair()
    decoder = d64 if bits == 64 else d32
    if decoder is None:
        return []
    with _CS_LOCK:
        return [
            (insn.mnemonic, insn.op_str)
            for insn in decoder.disasm(buf, offset, count=count)
        ]


def _scan_anchors(mm: mmap.mmap) -> dict[bytes, list[int]]:
    hits: dict[bytes, list[int]] = {}
    ac = _get_ac()
    if ac is not None:
        for pat_idx, start, _end in ac.find_matches_as_indexes(mm):
            pat = _ALL_ANCHORS[pat_idx]
            bucket = hits.setdefault(pat, [])
            if len(bucket) < _MAX_HITS_PER_PATTERN:
                bucket.append(start)
        return hits

    for pat in _ALL_ANCHORS:
        pos = 0
        bucket: list[int] = []
        while len(bucket) < _MAX_HITS_PER_PATTERN:
            idx = mm.find(pat, pos)
            if idx < 0:
                break
            bucket.append(idx)
            pos = idx + len(pat)
        if bucket:
            hits[pat] = bucket
    return hits


@REG.tool
def audit_raw_shellcode(
    f: Annotated[tools_re.ArtifactPath, Domain("blob")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:shellcode")]:
    """Enrichment analyzer: SIMD + Capstone x86/x64 raw shellcode pattern sifter."""
    path = Path(str(f))
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    fd = os.open(os.fspath(path), flags)
    mm: mmap.mmap | None = None
    try:
        file_size = os.fstat(fd).st_size
        if file_size < 4:
            return FindingsDoc(findings=[], authority="enrichment")
        scan_len = file_size if file_size < _MAX_SCAN_BYTES else _MAX_SCAN_BYTES
        mm = mmap.mmap(fd, scan_len, access=mmap.ACCESS_READ)

        anchor_hits = _scan_anchors(mm)
        findings: list[Finding] = []

        # 1. PEB Walk (x86 fs:[0x30] / x64 gs:[0x60])
        peb_matches: list[dict[str, Any]] = []
        for pat in _PEB_X86_SET:
            for off in anchor_hits.get(pat, ()):
                insns = _disasm_window(mm[off : min(scan_len, off + 24)], off, bits=32, count=2)
                if not insns or (insns[0][0] == "mov" and "fs:" in insns[0][1]):
                    peb_matches.append({
                        "arch": "x86",
                        "offset": hex(off),
                        "disasm": f"{insns[0][0]} {insns[0][1]}" if insns else "fs:[0x30]",
                    })
                    break
        for pat in _PEB_X64_SET:
            for off in anchor_hits.get(pat, ()):
                insns = _disasm_window(mm[off : min(scan_len, off + 24)], off, bits=64, count=2)
                if not insns or (insns[0][0] == "mov" and "gs:" in insns[0][1]):
                    peb_matches.append({
                        "arch": "x64",
                        "offset": hex(off),
                        "disasm": f"{insns[0][0]} {insns[0][1]}" if insns else "gs:[0x60]",
                    })
                    break
        if peb_matches:
            findings.append(
                Finding(
                    rule="shellcode.peb_walk",
                    severity="high",
                    message=f"x86/x64 PEB walk instruction sequence detected ({peb_matches[0]['disasm']})",
                    evidence={"count": len(peb_matches), "sample": peb_matches[:6]},
                )
            )

        # 2. GetPC Stubs (call $+5; pop <reg> or fnstenv [esp-0xc])
        getpc_matches: list[dict[str, Any]] = []
        for off in anchor_hits.get(_GETPC_CALL_ZERO, ()):
            if off + 6 > scan_len:
                continue
            b_next = mm[off + 5]
            is_pop = (0x58 <= b_next <= 0x5F) or (
                b_next == 0x41 and off + 7 <= scan_len and 0x58 <= mm[off + 6] <= 0x5F
            )
            if not is_pop:
                continue
            insns = _disasm_window(mm[off : min(scan_len, off + 16)], off, bits=64, count=2)
            if not insns or (len(insns) >= 2 and insns[0][0] == "call" and insns[1][0] == "pop"):
                getpc_matches.append({
                    "kind": "call_pop",
                    "offset": hex(off),
                    "disasm": "; ".join(f"{m} {o}".strip() for m, o in insns[:2]) if insns else "call $+5; pop",
                })
        for off in anchor_hits.get(_GETPC_FNSTENV, ()):
            insns = _disasm_window(mm[off : min(scan_len, off + 12)], off, bits=32, count=2)
            if not insns or insns[0][0] in ("fnstenv", "fstenv"):
                getpc_matches.append({
                    "kind": "fnstenv",
                    "offset": hex(off),
                    "disasm": f"{insns[0][0]} {insns[0][1]}".strip() if insns else "fnstenv",
                })
        if getpc_matches:
            findings.append(
                Finding(
                    rule="shellcode.getpc_stub",
                    severity="high",
                    message=f"Position-independent GetPC stub detected ({getpc_matches[0]['disasm']})",
                    evidence={"count": len(getpc_matches), "sample": getpc_matches[:6]},
                )
            )

        # 3. ROR13 API Hash Loops
        ror13_matches: list[dict[str, Any]] = []
        for pat in _ROR13_SET:
            for off in anchor_hits.get(pat, ()):
                bits = 64 if pat[0] == 0x41 else 32
                insns = _disasm_window(mm[off : min(scan_len, off + 12)], off, bits=bits, count=2)
                if not insns or (insns[0][0] == "ror" and "0xd" in insns[0][1]):
                    ror13_matches.append({
                        "offset": hex(off),
                        "disasm": f"{insns[0][0]} {insns[0][1]}" if insns else "ror reg, 0xd",
                    })
                    break
        if ror13_matches:
            findings.append(
                Finding(
                    rule="shellcode.ror13_hash",
                    severity="high",
                    message=f"ROR13 WinAPI hash-resolution instruction detected ({ror13_matches[0]['disasm']})",
                    evidence={"count": len(ror13_matches), "sample": ror13_matches[:6]},
                )
            )

        # 4. Direct Syscall Stubs (Windows x64 mov r10, rcx; mov eax, ssn; syscall)
        syscall_matches: list[dict[str, Any]] = []
        for off in anchor_hits.get(_WIN64_SYSCALL_PROLOGUE, ()):
            win = mm[off : min(scan_len, off + 24)]
            if b"\x0f\x05" not in win:
                continue
            insns = _disasm_window(win, off, bits=64, count=6)
            mnemonics = [m for m, _ in insns]
            if not insns or ("mov" in mnemonics[:2] and "syscall" in mnemonics):
                syscall_matches.append({
                    "kind": "win64_direct_syscall",
                    "offset": hex(off),
                    "disasm": "; ".join(f"{m} {o}".strip() for m, o in insns[:4]) if insns else "mov r10, rcx; mov eax, ssn; syscall",
                })
        if syscall_matches:
            findings.append(
                Finding(
                    rule="shellcode.syscall_stub",
                    severity="high",
                    message=f"Windows x64 direct syscall stub detected ({syscall_matches[0]['disasm']})",
                    evidence={"count": len(syscall_matches), "sample": syscall_matches[:6]},
                )
            )
        elif _LINUX_INT80 in anchor_hits:
            linux_hits: list[dict[str, Any]] = []
            for off in anchor_hits[_LINUX_INT80]:
                start = off - 6 if off >= 6 else 0
                insns = _disasm_window(mm[start : min(scan_len, off + 4)], start, bits=32, count=4)
                if insns and any(m == "int" and o == "0x80" for m, o in insns) and any(
                    m in ("mov", "xor", "push", "pop") for m, _ in insns[:-1]
                ):
                    linux_hits.append({
                        "kind": "linux_int80",
                        "offset": hex(off),
                        "disasm": "; ".join(f"{m} {o}".strip() for m, o in insns),
                    })
                    break
            if linux_hits:
                findings.append(
                    Finding(
                        rule="shellcode.syscall_stub",
                        severity="medium",
                        message="x86 Linux int 0x80 syscall sequence detected in raw blob",
                        evidence={"count": len(linux_hits), "sample": linux_hits[:4]},
                    )
                )

        # 5. NOP Sled (>= 32 contiguous 0x90 bytes)
        nop_offs = anchor_hits.get(_NOP_ANCHOR, [])
        if nop_offs:
            first_off = nop_offs[0]
            end_pos = first_off + _NOP_SLED_MIN_LEN
            while end_pos < scan_len and mm[end_pos] == 0x90 and (end_pos - first_off) < 65536:
                end_pos += 1
            findings.append(
                Finding(
                    rule="shellcode.nop_sled",
                    severity="medium",
                    message=f"x86 NOP sled detected ({end_pos - first_off} contiguous 0x90 bytes at {hex(first_off)})",
                    evidence={"offset": hex(first_off), "length": end_pos - first_off},
                )
            )

        return FindingsDoc(findings=findings, authority="enrichment")
    finally:
        if mm is not None:
            mm.close()
        os.close(fd)


tools_re.TOOL_P90["audit_raw_shellcode"] = None
