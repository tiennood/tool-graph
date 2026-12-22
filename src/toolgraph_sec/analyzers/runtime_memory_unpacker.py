"""runtime_memory_unpacker.py -- Layer 10 In-Memory DEX/ELF Unpacker & Feedback Carve Loop.

Embeds a read-only Frida memory-scanner JS probe (`FRIDA_MEM_UNPACK_JS`) scanning
anonymous `r-xp`/`rwxp` regions for decrypted DEX (`dex\\n035`..`040`) and ELF
(`\\x7fELF`) payloads, and provides a deterministic pure-Python memory carver
(`carve_unpacked_blobs`) that validates headers, carves in-memory payloads, and
re-feeds carved ELF payloads into `apk_native_so_analyzer._parse_elf_bytes()` and
`apk_arm64_so_disasm.disasm_arm64_bytes()`.

Zero third-party dependencies required, zero hand-tuned weights, zero PII.

    python runtime_memory_unpacker.py [<memdump.bin>] [--self-check]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any

import apk_arm64_so_disasm
import apk_native_so_analyzer

__all__ = [
    "DEX_HEADER_SIZE",
    "FRIDA_MEM_UNPACK_JS",
    "SCHEMA_VERSION",
    "carve_unpacked_blobs",
    "main",
]

SCHEMA_VERSION = "rewb.runtime_unpack.v1"
DEX_HEADER_SIZE = 0x70
_DEX_PREFIX = b"dex\n0"
_VALID_DEX_VERSIONS = frozenset({b"035", b"036", b"037", b"038", b"039", b"040"})
_ELF_MAGIC = b"\x7fELF"
_PT_LOAD = 1
_PF_X = 0x1
_SHT_NOBITS = 8
_EM_ARM = 40
_EM_AARCH64 = 183
_MAX_CARVED_ELF_BYTES = 16 * 1024 * 1024

FRIDA_MEM_UNPACK_JS = r"""
'use strict';
(function () {
  var PATTERNS = [
    {kind: "dex035", sig: "64 65 78 0a 30 33 35 00"},
    {kind: "dex038", sig: "64 65 78 0a 30 33 38 00"},
    {kind: "dex039", sig: "64 65 78 0a 30 33 39 00"},
    {kind: "elf",    sig: "7f 45 4c 46"}
  ];
  var ranges = Process.enumerateRangesSync({protection: "r-x", coalesce: false});
  for (var i = 0; i < ranges.length; i++) {
    var r = ranges[i];
    if (r.file && r.file.path && r.file.path.indexOf("/system/") === 0) continue;
    for (var j = 0; j < PATTERNS.length; j++) {
      var pat = PATTERNS[j];
      try {
        var hits = Memory.scanSync(r.base, Math.min(r.size, 8 * 1024 * 1024), pat.sig);
        for (var k = 0; k < Math.min(hits.length, 4); k++) {
          send({
            event: "mem_carve_hit",
            kind: pat.kind,
            protection: r.protection,
            range_size: r.size,
            offset: hits[k].address.sub(r.base).toInt32()
          });
        }
      } catch (_e) {}
    }
  }
})();
""".strip()


def _safe_basename(raw: str | Path | None) -> str:
    if raw is None:
        return "memdump.bin"
    norm = str(raw).replace("\\", "/")
    name = norm.rsplit("/", 1)[-1].strip()
    return name or "memdump.bin"


def _parse_dex_at(buf: bytes, offset: int) -> dict[str, Any] | None:
    rem = len(buf) - offset
    if rem < DEX_HEADER_SIZE:
        return None
    ver = buf[offset + 4 : offset + 7]
    if ver not in _VALID_DEX_VERSIONS or buf[offset + 7 : offset + 8] != b"\x00":
        return None
    file_size, header_size = struct.unpack_from("<II", buf, offset + 0x20)
    if header_size != DEX_HEADER_SIZE:
        return None
    if file_size < DEX_HEADER_SIZE or file_size > rem:
        return None
    string_ids_size = struct.unpack_from("<I", buf, offset + 0x38)[0]
    class_defs_size = struct.unpack_from("<I", buf, offset + 0x60)[0]
    blob = buf[offset : offset + file_size]
    return {
        "kind": "dex",
        "offset": offset,
        "version": ver.decode("ascii"),
        "file_size": file_size,
        "string_ids_size": string_ids_size,
        "class_defs_size": class_defs_size,
        "sha256": hashlib.sha256(blob).hexdigest(),
    }


def _estimate_elf_size_and_exec(buf: bytes, offset: int) -> tuple[int, int, tuple[int, int] | None] | None:
    """Return `(elf_size, e_machine, exec_slice_rel)` or `None` if invalid ELF header."""
    rem = len(buf) - offset
    if rem < 52:
        return None
    ei_class = buf[offset + 4]
    ei_data = buf[offset + 5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return None
    endian = "<" if ei_data == 1 else ">"

    if ei_class == 2:
        if rem < 64:
            return None
        _e_type, e_machine = struct.unpack_from(endian + "HH", buf, offset + 16)
        e_phoff, e_shoff = struct.unpack_from(endian + "QQ", buf, offset + 32)
        e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from(endian + "HHHH", buf, offset + 54)
        min_hdr = 64
    else:
        _e_type, e_machine = struct.unpack_from(endian + "HH", buf, offset + 16)
        e_phoff, e_shoff = struct.unpack_from(endian + "II", buf, offset + 28)
        e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from(endian + "HHHH", buf, offset + 42)
        min_hdr = 52

    if e_phnum > 512 or e_shnum > 4096:
        return None

    end_rel = min_hdr
    exec_slice: tuple[int, int] | None = None

    if e_phoff and e_phnum and e_phentsize >= (56 if ei_class == 2 else 32):
        ph_table_end = e_phoff + e_phnum * e_phentsize
        if ph_table_end <= rem:
            end_rel = max(end_rel, ph_table_end)
            for i in range(e_phnum):
                p_off_hdr = offset + e_phoff + i * e_phentsize
                if ei_class == 2:
                    p_type, p_flags, p_offset, _p_vaddr, _p_paddr, p_filesz = struct.unpack_from(
                        endian + "IIQQQQ", buf, p_off_hdr
                    )
                else:
                    p_type, p_offset, _p_vaddr, _p_paddr, p_filesz, _p_memsz, p_flags = struct.unpack_from(
                        endian + "IIIIIII", buf, p_off_hdr
                    )
                if p_type == _PT_LOAD and p_filesz > 0 and p_offset + p_filesz <= rem:
                    end_rel = max(end_rel, p_offset + p_filesz)
                    if (p_flags & _PF_X) != 0 and exec_slice is None:
                        exec_slice = (p_offset, p_offset + p_filesz)

    if e_shoff and e_shnum and e_shentsize >= (64 if ei_class == 2 else 40):
        sh_table_end = e_shoff + e_shnum * e_shentsize
        if sh_table_end <= rem:
            end_rel = max(end_rel, sh_table_end)
            for i in range(e_shnum):
                s_off_hdr = offset + e_shoff + i * e_shentsize
                if ei_class == 2:
                    sh_type = struct.unpack_from(endian + "I", buf, s_off_hdr + 4)[0]
                    sh_offset, sh_size = struct.unpack_from(endian + "QQ", buf, s_off_hdr + 24)
                else:
                    sh_type = struct.unpack_from(endian + "I", buf, s_off_hdr + 4)[0]
                    sh_offset, sh_size = struct.unpack_from(endian + "II", buf, s_off_hdr + 16)
                if sh_type != _SHT_NOBITS and sh_size > 0 and sh_offset + sh_size <= rem:
                    end_rel = max(end_rel, sh_offset + sh_size)

    elf_size = min(end_rel, rem, _MAX_CARVED_ELF_BYTES)
    return elf_size, e_machine, exec_slice


def carve_unpacked_blobs(
    memory_dump: bytes,
    *,
    artifact_name: str = "memdump.bin",
    max_blobs: int = 32,
    max_scan_bytes: int = 64 * 1024 * 1024,
) -> dict[str, Any]:
    """Carve decrypted DEX and ELF blobs from a memory dump and re-feed carved ELFs into static analyzers."""
    if not isinstance(memory_dump, (bytes, bytearray)):
        raise TypeError(f"expected bytes memory_dump, got {type(memory_dump).__name__}")

    buf = bytes(memory_dump[:max_scan_bytes])
    safe_name = _safe_basename(artifact_name)
    carved_dex: list[dict[str, Any]] = []
    carved_elf: list[dict[str, Any]] = []

    # 1. Carve DEX payloads
    pos = 0
    while len(carved_dex) < max_blobs:
        idx = buf.find(_DEX_PREFIX, pos)
        if idx < 0:
            break
        dex_info = _parse_dex_at(buf, idx)
        if dex_info is not None:
            carved_dex.append(dex_info)
            pos = idx + dex_info["file_size"]
        else:
            pos = idx + 4

    # 2. Carve ELF payloads + feedback into apk_native_so_analyzer & apk_arm64_so_disasm
    pos = 0
    while len(carved_elf) < max_blobs:
        idx = buf.find(_ELF_MAGIC, pos)
        if idx < 0:
            break
        est = _estimate_elf_size_and_exec(buf, idx)
        if est is None:
            pos = idx + 4
            continue
        elf_size, e_machine, exec_slice = est
        elf_bytes = buf[idx : idx + elf_size]
        elf_meta = apk_native_so_analyzer._parse_elf_bytes(elf_bytes)

        disasm_summary: dict[str, Any] | None = None
        if e_machine in (_EM_AARCH64, _EM_ARM) and exec_slice is not None:
            s_start, s_end = exec_slice
            code_win = elf_bytes[s_start:min(s_end, s_start + 16384)]
            if len(code_win) >= 4:
                arch_str = "arm64" if e_machine == _EM_AARCH64 else "arm32"
                d_res = apk_arm64_so_disasm.disasm_arm64_bytes(
                    code_win,
                    lib_name=f"carved_0x{idx:x}.so",
                    arch=arch_str,
                    max_insns=512,
                )
                disasm_summary = {
                    "arch": arch_str,
                    "insns_decoded": int(d_res.get("insns_decoded") or 0),
                    "trampolines": len(d_res.get("trampolines") or ()),
                    "raw_syscalls": len(d_res.get("raw_syscalls") or ()),
                    "backend": str(d_res.get("backend") or ""),
                }

        carved_elf.append({
            "kind": "elf",
            "offset": idx,
            "file_size": elf_size,
            "sha256": hashlib.sha256(elf_bytes).hexdigest(),
            "e_machine": e_machine,
            "elf_arch": elf_meta.get("arch") if isinstance(elf_meta, dict) else None,
            "elf_valid": bool(elf_meta.get("valid")) if isinstance(elf_meta, dict) else False,
            "needed_libs": list((elf_meta.get("needed") or ())[:8]) if isinstance(elf_meta, dict) else [],
            "disasm": disasm_summary,
        })
        pos = idx + max(elf_size, 4)

    findings: list[dict[str, Any]] = []
    if carved_dex:
        findings.append({
            "rule": "runtime.unpack.inmemory_dex_carved",
            "severity": "high",
            "message": f"Carved {len(carved_dex)} in-memory decrypted DEX payload(s) from {safe_name}.",
            "evidence": {
                "mitre": ["T1027.002"],
                "artifact": safe_name,
                "carved_count": len(carved_dex),
                "blobs": carved_dex[:5],
            },
        })

    if carved_elf:
        findings.append({
            "rule": "runtime.unpack.inmemory_elf_carved",
            "severity": "high",
            "message": f"Carved {len(carved_elf)} in-memory ELF payload(s) from {safe_name}.",
            "evidence": {
                "mitre": ["T1620"],
                "artifact": safe_name,
                "carved_count": len(carved_elf),
                "blobs": carved_elf[:5],
            },
        })

    return {
        "schema_version": SCHEMA_VERSION,
        "artifact_name": safe_name,
        "bytes_scanned": len(buf),
        "carved_dex": carved_dex,
        "carved_elf": carved_elf,
        "findings": findings,
    }


def _build_synthetic_dex(total_size: int = 128) -> bytes:
    buf = bytearray(total_size)
    buf[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", buf, 0x20, total_size)
    struct.pack_into("<I", buf, 0x24, DEX_HEADER_SIZE)
    struct.pack_into("<I", buf, 0x28, 0x12345678)
    struct.pack_into("<I", buf, 0x38, 4)
    struct.pack_into("<I", buf, 0x60, 1)
    return bytes(buf)


def _build_synthetic_arm64_elf() -> bytes:
    # Minimal ELF64 AArch64 with 1 executable PT_LOAD containing LDR X16,#8; BR X16; .quad 0xdeadbeef
    ehdr_size = 64
    phdr_size = 56
    code_off = 0x100
    code = struct.pack("<IIQ", 0x58000050, 0xD61F0200, 0xDEADBEEF)
    total = code_off + len(code)
    buf = bytearray(total)
    buf[0:4] = _ELF_MAGIC
    buf[4] = 2  # ELFCLASS64
    buf[5] = 1  # ELFDATA2LSB
    buf[6] = 1  # EV_CURRENT
    struct.pack_into("<HHI", buf, 16, 3, _EM_AARCH64, 1)  # ET_DYN, EM_AARCH64
    struct.pack_into("<QQQ", buf, 24, code_off, ehdr_size, 0)  # e_entry, e_phoff, e_shoff
    struct.pack_into("<IHHHHHH", buf, 48, 0, ehdr_size, phdr_size, 1, 0, 0, 0)
    # PT_LOAD, PF_R|PF_X (5), p_offset=code_off, p_vaddr=code_off, p_paddr=code_off, p_filesz, p_memsz, p_align
    struct.pack_into("<IIQQQQQQ", buf, ehdr_size, _PT_LOAD, 5, code_off, code_off, code_off, len(code), len(code), 0x1000)
    buf[code_off : code_off + len(code)] = code
    return bytes(buf)


def _run_self_check() -> int:
    for tok in ("64 65 78 0a 30 33 35 00", "7f 45 4c 46", "enumerateRangesSync"):
        assert tok in FRIDA_MEM_UNPACK_JS, f"missing FRIDA_MEM_UNPACK_JS token {tok}"

    dex_blob = _build_synthetic_dex(128)
    elf_blob = _build_synthetic_arm64_elf()
    ram_dump = b"\x00" * 64 + dex_blob + b"\xaa" * 32 + elf_blob + b"\x00" * 32

    res = carve_unpacked_blobs(ram_dump, artifact_name=r"C:\sandbox\ram_dump.bin")
    assert res["artifact_name"] == "ram_dump.bin"
    assert len(res["carved_dex"]) == 1 and res["carved_dex"][0]["version"] == "035"
    assert len(res["carved_elf"]) == 1 and res["carved_elf"][0]["e_machine"] == _EM_AARCH64
    assert res["carved_elf"][0]["disasm"] is not None
    assert res["carved_elf"][0]["disasm"]["insns_decoded"] >= 2
    rules = {f["rule"] for f in res["findings"]}
    assert rules == {"runtime.unpack.inmemory_dex_carved", "runtime.unpack.inmemory_elf_carved"}

    clean = carve_unpacked_blobs(b"benign_memory_buffer_without_headers" * 16)
    assert clean["findings"] == [] and clean["carved_dex"] == [] and clean["carved_elf"] == []

    print(
        json.dumps({
            "self_check": "PASS",
            "schema_version": SCHEMA_VERSION,
            "carved_dex": len(res["carved_dex"]),
            "carved_elf": len(res["carved_elf"]),
            "rules_fired": sorted(rules),
            "elf_disasm_insns": res["carved_elf"][0]["disasm"]["insns_decoded"],
        })
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Layer 10 In-Memory DEX/ELF Unpacker & Carver.")
    parser.add_argument("dump", nargs="?", default=None, help="Path to raw memory dump binary.")
    parser.add_argument("--self-check", action="store_true", help="Run built-in synthetic RAM dump carve self-check.")
    args = parser.parse_args(argv)

    if args.self_check:
        return _run_self_check()
    if not args.dump:
        parser.error("provide <memdump.bin> or --self-check")

    p = Path(args.dump)
    out = carve_unpacked_blobs(p.read_bytes(), artifact_name=p.name)
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
