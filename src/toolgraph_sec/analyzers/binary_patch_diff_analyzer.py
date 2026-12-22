"""binary_patch_diff_analyzer.py -- Zero-copy semantic binary & APK trojanization diff.

Compares an original (`orig_path`) vs modified (`modded_path`) artifact:
  - APK / ZIP: diffs `classes*.dex` SHA-256 digests and `lib/*/*.so` sets
    in-memory (zero disk extraction), scanning newly injected `.so` libraries
    with `apk_native_so_analyzer._parse_elf_bytes()` to emit
    `diff.apk.injected_native_library` (`high`) and
    `diff.apk.dex_repackaged_delta` (`medium`).
  - PE / ELF: diffs `hashing.packing_ratio` against measured minimax
    `config.settings().packing.threshold`, RWX executable sections, and
    dangerous injection/loader API imports to emit
    `diff.binary.added_rwx_or_injection_api` (`high`) and
    `diff.binary.packing_regression` (`medium`).

Zero hand-tuned weights, basename-only evidence (0 PII), bounded reads.
"""
import hashlib
import json
import logging
import struct
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any

import apk_native_so_analyzer
import config
import elf_pe_callgraph_taint
import fast_elf_macho_mmap
import fast_pe_mmap
import hashing

__all__ = [
    "SCHEMA_VERSION",
    "diff_binary_or_apk",
    "main",
]

SCHEMA_VERSION = "rewb.binary_diff.v1"

_MAX_DEX_BYTES = 24 * 1024 * 1024
_MAX_SO_BYTES = 16 * 1024 * 1024
_LOG = logging.getLogger(__name__)
_NATIVE_PARSE_ERRORS = (OSError, ValueError, struct.error, IndexError, KeyError, RuntimeError, AttributeError)

_DANGEROUS_INJECTION_APIS = frozenset({
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "CreateRemoteThreadEx",
    "NtCreateThreadEx",
    "QueueUserAPC",
    "VirtualProtect",
    "VirtualProtectEx",
    "NtProtectVirtualMemory",
    "LoadLibraryA",
    "LoadLibraryW",
    "LoadLibraryExA",
    "LoadLibraryExW",
    "AmsiScanBuffer",
    "EtwEventWrite",
    "mprotect",
    "dlopen",
    "ptrace",
    "process_vm_writev",
    "memfd_create",
})

_SUSP_SO_TOKENS = ("trampoline", "frida", "dobby", "substrate", "xposed", "andhook", "inlinehook", "hook", "inject")


def _read_zip_member_bounded(zf: zipfile.ZipFile, info: zipfile.ZipInfo, cap: int) -> bytes:
    with zf.open(info, "r") as stream:
        return stream.read(cap)


def _index_apk_members(path: Path) -> tuple[dict[str, str], dict[str, tuple[str, zipfile.ZipInfo]]]:
    """Return `(dex_hashes, so_index)` from an APK/ZIP without extracting to disk."""
    dex_hashes: dict[str, str] = {}
    so_index: dict[str, tuple[str, zipfile.ZipInfo]] = {}
    with zipfile.ZipFile(path, "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            norm = info.filename.replace("\\", "/")
            if norm.startswith("/") or ".." in norm.split("/"):
                continue
            low = norm.lower()
            if low.startswith("classes") and low.endswith(".dex") and "/" not in norm:
                raw = _read_zip_member_bounded(zf, info, _MAX_DEX_BYTES)
                dex_hashes[norm] = hashlib.sha256(raw).hexdigest()
            elif low.startswith("lib/") and low.endswith(".so"):
                raw = _read_zip_member_bounded(zf, info, _MAX_SO_BYTES)
                so_index[norm] = (hashlib.sha256(raw).hexdigest(), info)
    return dex_hashes, so_index


def _diff_apk(orig: Path, modded: Path) -> dict[str, Any]:
    orig_dex, orig_so = _index_apk_members(orig)
    mod_dex, mod_so = _index_apk_members(modded)

    added_so = sorted(set(mod_so) - set(orig_so))
    removed_so = sorted(set(orig_so) - set(mod_so))
    modified_so = sorted(k for k in (set(orig_so) & set(mod_so)) if orig_so[k][0] != mod_so[k][0])

    added_dex = sorted(set(mod_dex) - set(orig_dex))
    removed_dex = sorted(set(orig_dex) - set(mod_dex))
    modified_dex = sorted(k for k in (set(orig_dex) & set(mod_dex)) if orig_dex[k] != mod_dex[k])

    injected_details: list[dict[str, Any]] = []
    if added_so:
        with zipfile.ZipFile(modded, "r") as zf:
            for member in added_so[:16]:
                raw = _read_zip_member_bounded(zf, mod_so[member][1], _MAX_SO_BYTES)
                elf_meta = apk_native_so_analyzer._parse_elf_bytes(raw)
                low_name = Path(member).name.lower()
                susp_name = any(tok in low_name for tok in _SUSP_SO_TOKENS)
                injected_details.append({
                    "library": member,
                    "size_bytes": len(raw),
                    "is_elf": bool(elf_meta.get("is_elf")),
                    "has_rwx": bool(elf_meta.get("has_rwx")),
                    "suspicious_name": susp_name,
                    "hook_symbols": list(elf_meta.get("hook_symbols") or [])[:8],
                })

    findings: list[dict[str, Any]] = []
    if added_so:
        findings.append({
            "rule": "diff.apk.injected_native_library",
            "severity": "high",
            "message": f"Modified APK {modded.name} injects {len(added_so)} new native .so library(ies): {', '.join(added_so[:4])}",
            "evidence": {
                "orig_artifact": orig.name,
                "modded_artifact": modded.name,
                "mitre": ["T1195.002", "T1574"],
                "added_so": added_so[:16],
                "inspected": injected_details,
            },
        })

    if added_dex or modified_dex:
        findings.append({
            "rule": "diff.apk.dex_repackaged_delta",
            "severity": "medium",
            "message": (
                f"Modified APK {modded.name} alters DEX bytecode "
                f"(added={len(added_dex)}, modified={len(modified_dex)})"
            ),
            "evidence": {
                "orig_artifact": orig.name,
                "modded_artifact": modded.name,
                "mitre": ["T1195.002"],
                "added_dex": added_dex,
                "modified_dex": modified_dex,
            },
        })

    return {
        "schema_version": SCHEMA_VERSION,
        "mode": "apk",
        "orig_artifact": orig.name,
        "modded_artifact": modded.name,
        "identical": not (added_so or removed_so or modified_so or added_dex or removed_dex or modified_dex),
        "summary": {
            "added_so": added_so,
            "removed_so": removed_so,
            "modified_so": modified_so,
            "added_dex": added_dex,
            "removed_dex": removed_dex,
            "modified_dex": modified_dex,
        },
        "finding_count": len(findings),
        "findings": findings,
    }


def _extract_native_profile(path: Path, mode: str) -> dict[str, Any]:
    rwx_sections: set[str] = set()
    apis: set[str] = set()
    pack_ratio = hashing.packing_ratio(path)

    if mode == "pe":
        try:
            sec_doc = fast_pe_mmap.mmap_pe_sections(str(path))
            rwx_sections = {s.name for s in sec_doc.sections if "w" in s.perm and "x" in s.perm}
        except _NATIVE_PARSE_ERRORS as exc:
            _LOG.debug("mmap_pe_sections failed for %s: %s", path.name, exc)
        try:
            imp_doc = fast_pe_mmap.mmap_pe_imports(str(path))
            apis = {e.name for e in imp_doc.imports if e.name}
        except _NATIVE_PARSE_ERRORS as exc:
            _LOG.debug("mmap_pe_imports failed for %s: %s", path.name, exc)
    else:
        try:
            sec_doc = fast_elf_macho_mmap.mmap_elf_sections(str(path))
            rwx_sections = {s.name for s in sec_doc.sections if "w" in s.perm and "x" in s.perm}
        except _NATIVE_PARSE_ERRORS as exc:
            _LOG.debug("mmap_elf_sections failed for %s: %s", path.name, exc)
        try:
            _code, syms, _arch, _base, has_rwx = elf_pe_callgraph_taint._extract_elf_code_and_symbols(path)
            apis = set(syms)
            if has_rwx and not rwx_sections:
                rwx_sections.add("PT_LOAD_RWX")
        except _NATIVE_PARSE_ERRORS as exc:
            _LOG.debug("_extract_elf_code_and_symbols failed for %s: %s", path.name, exc)

    return {
        "packing_ratio": round(pack_ratio, 4),
        "rwx_sections": rwx_sections,
        "dangerous_apis": apis & _DANGEROUS_INJECTION_APIS,
    }


def _diff_native_binary(orig: Path, modded: Path, mode: str) -> dict[str, Any]:
    p1 = _extract_native_profile(orig, mode)
    p2 = _extract_native_profile(modded, mode)
    threshold = config.settings().packing.threshold

    added_rwx = sorted(p2["rwx_sections"] - p1["rwx_sections"])
    added_apis = sorted(p2["dangerous_apis"] - p1["dangerous_apis"])
    crossed_packing = p1["packing_ratio"] < threshold <= p2["packing_ratio"]

    findings: list[dict[str, Any]] = []
    if added_rwx or added_apis:
        findings.append({
            "rule": "diff.binary.added_rwx_or_injection_api",
            "severity": "high",
            "message": (
                f"Patched {mode.upper()} {modded.name} introduces RWX sections ({len(added_rwx)}) "
                f"or dangerous APIs ({len(added_apis)})"
            ),
            "evidence": {
                "orig_artifact": orig.name,
                "modded_artifact": modded.name,
                "mitre": ["T1554", "T1055"],
                "added_rwx_sections": added_rwx,
                "added_dangerous_apis": added_apis,
            },
        })

    if crossed_packing:
        findings.append({
            "rule": "diff.binary.packing_regression",
            "severity": "medium",
            "message": (
                f"Patched {mode.upper()} {modded.name} crossed minimax packing threshold "
                f"({p1['packing_ratio']} -> {p2['packing_ratio']}, threshold={threshold})"
            ),
            "evidence": {
                "orig_artifact": orig.name,
                "modded_artifact": modded.name,
                "mitre": ["T1027.002"],
                "orig_packing_ratio": p1["packing_ratio"],
                "modded_packing_ratio": p2["packing_ratio"],
                "threshold": threshold,
            },
        })

    return {
        "schema_version": SCHEMA_VERSION,
        "mode": mode,
        "orig_artifact": orig.name,
        "modded_artifact": modded.name,
        "identical": hashing.fingerprint(orig) == hashing.fingerprint(modded),
        "summary": {
            "orig_packing_ratio": p1["packing_ratio"],
            "modded_packing_ratio": p2["packing_ratio"],
            "added_rwx_sections": added_rwx,
            "added_dangerous_apis": added_apis,
            "crossed_packing_threshold": crossed_packing,
        },
        "finding_count": len(findings),
        "findings": findings,
    }


def diff_binary_or_apk(orig_path: str | Path, modded_path: str | Path) -> dict[str, Any]:
    """Semantically diff two APK/ZIP, PE, or ELF artifacts for trojanization indicators."""
    orig = Path(orig_path)
    modded = Path(modded_path)
    if not orig.is_file():
        raise FileNotFoundError(f"orig artifact not found: {orig}")
    if not modded.is_file():
        raise FileNotFoundError(f"modded artifact not found: {modded}")

    with orig.open("rb") as fh1, modded.open("rb") as fh2:
        h1 = fh1.read(4)
        h2 = fh2.read(4)

    if h1.startswith(b"PK\x03\x04") and h2.startswith(b"PK\x03\x04"):
        return _diff_apk(orig, modded)
    if h1[:2] == b"MZ" and h2[:2] == b"MZ":
        return _diff_native_binary(orig, modded, "pe")
    if h1 == b"\x7fELF" and h2 == b"\x7fELF":
        return _diff_native_binary(orig, modded, "elf")
    raise ValueError(f"unsupported or mismatched artifact magics: {h1!r} vs {h2!r}")


def _build_minimal_elf64(*, rwx: bool, dyn_syms: list[bytes]) -> bytes:
    """Construct a minimal valid ELF64 with .text, .dynstr, and .shstrtab for --self-check."""
    shstrtab = b"\x00.text\x00.dynstr\x00.shstrtab\x00"
    dynstr = b"\x00" + b"\x00".join(dyn_syms) + b"\x00"
    code = b"\x55\x48\x89\xe5\x31\xc0\x5d\xc3"

    ehdr_size = 64
    text_off = ehdr_size
    dynstr_off = text_off + len(code)
    shstr_off = dynstr_off + len(dynstr)
    shoff = (shstr_off + len(shstrtab) + 7) & ~7
    pad = b"\x00" * (shoff - (shstr_off + len(shstrtab)))

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        3,  # ET_DYN
        62,  # EM_X86_64
        1,
        0,
        0,
        shoff,
        0,
        64,
        0,
        0,
        64,
        4,
        3,
    )
    sh0 = b"\x00" * 64
    text_flags = 0x7 if rwx else 0x6  # SHF_ALLOC | SHF_EXECINSTR [| SHF_WRITE]
    sh1 = struct.pack("<IIQQQQIIQQ", 1, 1, text_flags, 0x1000, text_off, len(code), 0, 0, 16, 0)
    sh2 = struct.pack("<IIQQQQIIQQ", 7, 3, 0x2, 0x2000, dynstr_off, len(dynstr), 0, 0, 1, 0)
    sh3 = struct.pack("<IIQQQQIIQQ", 15, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0)
    return ehdr + code + dynstr + shstrtab + pad + sh0 + sh1 + sh2 + sh3


def _self_check() -> int:
    with tempfile.TemporaryDirectory(prefix="rewb_diff_") as td:
        root = Path(td)
        # 1. Clean vs trojanized APK (injected RWX hook .so + altered classes.dex)
        apk1 = root / "clean_app.apk"
        apk2 = root / "trojan_app.apk"
        with zipfile.ZipFile(apk1, "w") as zf:
            zf.writestr("classes.dex", b"dex\n035\x00" + b"A" * 64)
            zf.writestr("lib/arm64-v8a/libcore.so", _build_minimal_elf64(rwx=False, dyn_syms=[b"libc.so", b"printf"]))
        with zipfile.ZipFile(apk2, "w") as zf:
            zf.writestr("classes.dex", b"dex\n035\x00" + b"B" * 64)
            zf.writestr("lib/arm64-v8a/libcore.so", _build_minimal_elf64(rwx=False, dyn_syms=[b"libc.so", b"printf"]))
            zf.writestr(
                "lib/arm64-v8a/libfrida_trampoline.so",
                apk_native_so_analyzer._build_synthetic_elf64_rwx(),
            )
        r_apk = diff_binary_or_apk(apk1, apk2)
        apk_rules = {f["rule"] for f in r_apk["findings"]}
        assert {"diff.apk.injected_native_library", "diff.apk.dex_repackaged_delta"} <= apk_rules, r_apk

        # 2. Clean vs backdoored ELF (added RWX section + ptrace + process_vm_writev)
        elf1 = root / "orig.so"
        elf2 = root / "patched.so"
        elf1.write_bytes(_build_minimal_elf64(rwx=False, dyn_syms=[b"libc.so", b"printf"]))
        elf2.write_bytes(
            _build_minimal_elf64(rwx=True, dyn_syms=[b"libc.so", b"printf", b"ptrace", b"process_vm_writev"])
        )
        r_elf = diff_binary_or_apk(elf1, elf2)
        elf_rules = {f["rule"] for f in r_elf["findings"]}
        assert "diff.binary.added_rwx_or_injection_api" in elf_rules, r_elf

        # 3. Clean vs clean -> 0 findings
        r_same = diff_binary_or_apk(elf1, elf1)
        assert r_same["identical"] is True and r_same["finding_count"] == 0, r_same

        for fp in (apk1, apk2, elf1, elf2):
            fp.unlink()

    sys.stdout.write(
        json.dumps(
            {
                "self_check": "PASS",
                "apk_diff_rules": sorted(apk_rules),
                "elf_diff_rules": sorted(elf_rules),
                "identical_findings": r_same["finding_count"],
            },
            indent=2,
        )
        + "\n"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    compact = False
    pos: list[str] = []
    for arg in args:
        if arg == "--self-check":
            return _self_check()
        if arg == "--compact":
            compact = True
        elif arg in ("-h", "--help"):
            sys.stderr.write(
                "usage: python binary_patch_diff_analyzer.py [<orig> <modded>] [--compact] [--self-check]\n"
            )
            return 2
        elif not arg.startswith("-"):
            pos.append(arg)
        else:
            sys.stderr.write(f"unknown argument: {arg}\n")
            return 2

    if not pos:
        return _self_check()
    if len(pos) != 2:
        sys.stderr.write("error: provide both <orig> and <modded> paths, or --self-check\n")
        return 2

    report = diff_binary_or_apk(pos[0], pos[1])
    if compact:
        sys.stdout.write(json.dumps(report, separators=(",", ":"), ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
