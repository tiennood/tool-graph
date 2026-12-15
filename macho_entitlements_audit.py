"""macho_entitlements_audit.py -- Zero-copy mmap Mach-O code-signature, entitlements & dylib-hijack auditor.

Parses Mach-O 32/64 (LE/BE) and Universal FAT 32/64 binaries in sub-millisecond time:
  - `LC_CODE_SIGNATURE` -> `CS_SuperBlob` (`0xfade0cc0`), `CS_CodeDirectory` (`0xfade0c02`)
    ad-hoc/unsigned/hardened-runtime flags, `CS_BlobWrapper` (`0xfade0b01`) CMS presence,
    and `CS_Entitlements` (`0xfade7171`) XML plist dangerous entitlements.
  - `LC_LOAD_DYLIB` / `LC_LOAD_WEAK_DYLIB` / `LC_RPATH` dylib-hijack & writable-path checks.
  - `mach_header.flags` (`MH_PIE`, `MH_ALLOW_STACK_EXECUTION`).
"""
import mmap
import os
import struct
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Annotated

import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

_MACHO_SINGLE_MAGICS: dict[bytes, tuple[bool, str]] = {
    b"\xfe\xed\xfa\xcf": (True, ">"),   # MH_MAGIC_64
    b"\xcf\xfa\xed\xfe": (True, "<"),   # MH_CIGAM_64
    b"\xfe\xed\xfa\xce": (False, ">"),  # MH_MAGIC
    b"\xce\xfa\xed\xfe": (False, "<"),  # MH_CIGAM
}
_MACHO_FAT_MAGICS: dict[bytes, tuple[bool, str]] = {
    b"\xca\xfe\xba\xbe": (False, ">"),  # FAT_MAGIC
    b"\xbe\xba\xfe\xca": (False, "<"),  # FAT_CIGAM
    b"\xca\xfe\xba\xbf": (True, ">"),   # FAT_MAGIC_64
    b"\xbf\xba\xfe\xca": (True, "<"),   # FAT_CIGAM_64
}

_MHDR = {"<": struct.Struct("<7I"), ">": struct.Struct(">7I")}
_LC_HDR = {"<": struct.Struct("<II"), ">": struct.Struct(">II")}
_U32 = {"<": struct.Struct("<I"), ">": struct.Struct(">I")}
_U32_PAIR = {"<": struct.Struct("<II"), ">": struct.Struct(">II")}
_FAT_ARCH32 = {"<": struct.Struct("<5I"), ">": struct.Struct(">5I")}
_FAT_ARCH64 = {"<": struct.Struct("<IIQQII"), ">": struct.Struct(">IIQQII")}

# Code signature blobs are always big-endian (network byte order).
_CS_SUPERBLOB_HDR = struct.Struct(">3I")
_CS_BLOB_INDEX = struct.Struct(">2I")
_CS_GENERIC_HDR = struct.Struct(">2I")
_CS_CODEDIR_HDR = struct.Struct(">6I")

_MH_EXECUTE = 0x2
_MH_ALLOW_STACK_EXECUTION = 0x00020000
_MH_PIE = 0x00200000

_LC_LOAD_DYLIB = 0x0C
_LC_CODE_SIGNATURE = 0x1D
_LC_LOAD_WEAK_DYLIB = 0x80000018
_LC_RPATH = 0x8000001C
_LC_REEXPORT_DYLIB = 0x8000001F
_LC_LAZY_LOAD_DYLIB = 0x20
_LC_LOAD_UPWARD_DYLIB = 0x80000023

_DYLIB_CMDS = frozenset({
    _LC_LOAD_DYLIB,
    _LC_LOAD_WEAK_DYLIB,
    _LC_REEXPORT_DYLIB,
    _LC_LAZY_LOAD_DYLIB,
    _LC_LOAD_UPWARD_DYLIB,
})

_CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
_CSMAGIC_CODEDIRECTORY = 0xFADE0C02
_CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
_CSMAGIC_BLOBWRAPPER = 0xFADE0B01

_CS_ADHOC = 0x00000002
_CS_RUNTIME = 0x00010000
_CS_LINKER_SIGNED = 0x00020000

_MAX_ENTITLEMENTS_BYTES = 1024 * 1024

_HIGH_ENTITLEMENTS = frozenset({
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.cs.allow-dyld-environment-variables",
    "com.apple.security.cs.allow-unsigned-executable-memory",
    "com.apple.security.get-task-allow",
    "com.apple.security.cs.debugger",
    "task_for_pid-allow",
    "com.apple.private.security.no-sandbox",
})
_MEDIUM_ENTITLEMENTS = frozenset({
    "com.apple.security.cs.allow-jit",
    "com.apple.security.cs.disable-executable-page-protection",
    "com.apple.security.automation.apple-events",
    "com.apple.security.files.all",
    "com.apple.security.temporary-exception.files.absolute-path.read-write",
})
_WRITABLE_PREFIXES = ("/tmp/", "/var/tmp/", "/private/tmp/", "/users/shared/")


def _read_lc_cstr(mm: mmap.mmap, cmd_off: int, cmdsize: int, str_off: int) -> str:
    if str_off < 8 or str_off >= cmdsize:
        return ""
    raw = mm[cmd_off + str_off : cmd_off + cmdsize]
    nul = raw.find(b"\x00")
    if nul != -1:
        raw = raw[:nul]
    return raw.decode("utf-8", "replace")


def _parse_entitlements_xml(raw_xml: bytes) -> dict[str, bool]:
    """Parse Apple XML plist entitlements safely (rejects DTD entities)."""
    if not raw_xml or b"<!ENTITY" in raw_xml.upper():
        return {}
    text = raw_xml.decode("utf-8", "replace").strip("\x00 \t\r\n")
    if not text:
        return {}
    enabled: dict[str, bool] = {}
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return {}
    dict_el = root.find("dict") if root.tag == "plist" else (root if root.tag == "dict" else None)
    if dict_el is None:
        return {}
    children = list(dict_el)
    i = 0
    while i + 1 < len(children):
        if children[i].tag == "key":
            key = (children[i].text or "").strip()
            val_tag = children[i + 1].tag
            if key and (val_tag == "true" or val_tag == "array" and len(children[i + 1]) > 0):
                enabled[key] = True
            i += 2
        else:
            i += 1
    return enabled


def _is_hijackable_rpath(rpath: str) -> bool:
    s = rpath.strip()
    if not s or s == "." or s.startswith("./"):
        return True
    low = s.lower()
    if any(low.startswith(p) or low == p.rstrip("/") for p in _WRITABLE_PREFIXES):
        return True
    if s.startswith(("@executable_path/", "@loader_path/")):
        # Standard macOS .app bundles use @executable_path/../Frameworks; flag multi-level escapes.
        return "../../" in s or s.endswith("/..")
    return bool(not s.startswith("/") or "/../" in s or s.endswith("/.."))


def _audit_macho_slice(mm: mmap.mmap, slice_off: int, slice_len: int, name_hint: str) -> FindingsDoc:
    if slice_off < 0 or slice_len < 28 or slice_off + slice_len > len(mm):
        raise RuntimeError(f"audit_macho_codesign: slice out of bounds in {name_hint}")

    magic = mm[slice_off : slice_off + 4]
    spec = _MACHO_SINGLE_MAGICS.get(magic)
    if spec is None:
        raise RuntimeError(f"audit_macho_codesign: invalid Mach-O magic {magic.hex()} in {name_hint}")
    is_64, endian = spec
    hdr_size = 32 if is_64 else 28
    if slice_len < hdr_size:
        raise RuntimeError(f"audit_macho_codesign: truncated header in {name_hint}")

    _, _cpu, _sub, filetype, ncmds, sizeofcmds, mh_flags = _MHDR[endian].unpack_from(mm, slice_off)
    cmds_start = slice_off + hdr_size
    cmds_end = cmds_start + sizeofcmds
    if ncmds > 16384 or cmds_end > slice_off + slice_len:
        raise RuntimeError(f"audit_macho_codesign: load commands out of bounds in {name_hint}")

    unpack_lc = _LC_HDR[endian].unpack_from
    unpack_u32 = _U32[endian].unpack_from
    unpack_pair = _U32_PAIR[endian].unpack_from

    sig_off = 0
    sig_size = 0
    has_sig_cmd = False
    rpaths: list[str] = []
    weak_rpath_dylibs: list[str] = []
    suspicious_dylibs: list[str] = []

    cmd_off = cmds_start
    for _ in range(ncmds):
        if cmd_off + 8 > cmds_end:
            break
        cmd, cmdsize = unpack_lc(mm, cmd_off)
        if cmdsize < 8 or cmd_off + cmdsize > cmds_end:
            raise RuntimeError(f"audit_macho_codesign: malformed cmdsize={cmdsize} in {name_hint}")

        if cmd == _LC_CODE_SIGNATURE and cmdsize >= 16:
            has_sig_cmd = True
            sig_off, sig_size = unpack_pair(mm, cmd_off + 8)
        elif cmd == _LC_RPATH and cmdsize >= 12:
            str_off = unpack_u32(mm, cmd_off + 8)[0]
            rp = _read_lc_cstr(mm, cmd_off, cmdsize, str_off)
            if rp:
                rpaths.append(rp)
        elif cmd in _DYLIB_CMDS and cmdsize >= 24:
            str_off = unpack_u32(mm, cmd_off + 8)[0]
            dpath = _read_lc_cstr(mm, cmd_off, cmdsize, str_off)
            if dpath:
                low = dpath.lower()
                if any(low.startswith(p) for p in _WRITABLE_PREFIXES) or dpath.startswith("./"):
                    suspicious_dylibs.append(dpath)
                if cmd == _LC_LOAD_WEAK_DYLIB and (dpath.startswith(("@rpath/", "@loader_path/", "@executable_path/")) or not dpath.startswith("/")):
                    weak_rpath_dylibs.append(dpath)

        cmd_off += cmdsize

    findings: list[Finding] = []

    # 1. Header hardening flags
    if mh_flags & _MH_ALLOW_STACK_EXECUTION:
        findings.append(Finding(
            rule="macho.hardening.exec_stack",
            severity="high",
            message="Mach-O header sets MH_ALLOW_STACK_EXECUTION (executable stack enabled)",
            evidence={"flags": hex(mh_flags)},
        ))
    if filetype == _MH_EXECUTE and not (mh_flags & _MH_PIE):
        findings.append(Finding(
            rule="macho.hardening.no_pie",
            severity="medium",
            message="Mach-O executable is missing MH_PIE (ASLR disabled)",
            evidence={"filetype": filetype, "flags": hex(mh_flags)},
        ))

    # 2. LC_CODE_SIGNATURE SuperBlob inspection
    if not has_sig_cmd or sig_size < 12:
        findings.append(Finding(
            rule="macho.codesign.unsigned",
            severity="medium",
            message="Mach-O binary has no LC_CODE_SIGNATURE (unsigned)",
            evidence={"has_lc_code_signature": has_sig_cmd},
        ))
    else:
        sig_base = slice_off + sig_off
        sig_end = sig_base + sig_size
        if sig_base + 12 <= slice_off + slice_len and sig_end <= slice_off + slice_len:
            sb_magic, sb_len, sb_count = _CS_SUPERBLOB_HDR.unpack_from(mm, sig_base)
            if sb_magic == _CSMAGIC_EMBEDDED_SIGNATURE and 1 <= sb_count <= 64 and sig_base + 12 + sb_count * 8 <= sig_end:
                cd_flags = 0
                cd_ident = ""
                has_cd = False
                has_cms_cert = False
                entitlements: dict[str, bool] = {}

                for idx in range(sb_count):
                    _btype, boff = _CS_BLOB_INDEX.unpack_from(mm, sig_base + 12 + idx * 8)
                    bpos = sig_base + boff
                    if boff < 12 or bpos + 8 > sig_end:
                        continue
                    bmagic, blen = _CS_GENERIC_HDR.unpack_from(mm, bpos)
                    if blen < 8 or bpos + blen > sig_end:
                        continue
                    if bmagic == _CSMAGIC_CODEDIRECTORY and blen >= 24:
                        has_cd = True
                        _, _, _ver, cd_flags, _hash_off, ident_off = _CS_CODEDIR_HDR.unpack_from(mm, bpos)
                        if 24 <= ident_off < blen:
                            raw_id = mm[bpos + ident_off : bpos + blen]
                            nul = raw_id.find(b"\x00")
                            if nul != -1:
                                raw_id = raw_id[:nul]
                            cd_ident = raw_id.decode("utf-8", "replace")
                    elif bmagic == _CSMAGIC_BLOBWRAPPER:
                        if blen > 8:
                            has_cms_cert = True
                    elif bmagic == _CSMAGIC_EMBEDDED_ENTITLEMENTS:
                        ent_len = blen - 8
                        if 0 < ent_len <= _MAX_ENTITLEMENTS_BYTES:
                            entitlements.update(_parse_entitlements_xml(mm[bpos + 8 : bpos + blen]))

                is_adhoc = bool(cd_flags & _CS_ADHOC) or (has_cd and not has_cms_cert)
                if is_adhoc:
                    findings.append(Finding(
                        rule="macho.codesign.adhoc",
                        severity="low",
                        message="Mach-O code signature is ad-hoc / lacks CMS signing certificate",
                        evidence={
                            "identifier": cd_ident,
                            "hardened_runtime": bool(cd_flags & _CS_RUNTIME),
                            "linker_signed": bool(cd_flags & _CS_LINKER_SIGNED),
                            "has_cms_cert": has_cms_cert,
                        },
                    ))

                high_ent = sorted(_HIGH_ENTITLEMENTS & set(entitlements))
                med_ent = sorted(_MEDIUM_ENTITLEMENTS & set(entitlements))
                if high_ent:
                    findings.append(Finding(
                        rule="macho.entitlements.dangerous",
                        severity="high",
                        message="Mach-O embeds high-risk code-signing/sandbox-bypass entitlement(s)",
                        evidence={"entitlements": high_ent, "identifier": cd_ident},
                    ))
                if med_ent:
                    findings.append(Finding(
                        rule="macho.entitlements.elevated",
                        severity="medium",
                        message="Mach-O embeds elevated runtime/filesystem entitlement(s)",
                        evidence={"entitlements": med_ent, "identifier": cd_ident},
                    ))

    # 3. Dylib & RPATH hijack findings
    hijack_rpaths = [rp for rp in rpaths if _is_hijackable_rpath(rp)]
    if hijack_rpaths:
        findings.append(Finding(
            rule="macho.dylib.rpath_hijack",
            severity="high",
            message="Mach-O LC_RPATH includes relative or world-writable directory (dylib hijack risk)",
            evidence={"rpaths": hijack_rpaths[:10]},
        ))
    if suspicious_dylibs:
        findings.append(Finding(
            rule="macho.dylib.suspicious_path",
            severity="high",
            message="Mach-O loads dylib directly from relative or world-writable path",
            evidence={"dylibs": suspicious_dylibs[:10]},
        ))
    if weak_rpath_dylibs:
        findings.append(Finding(
            rule="macho.dylib.weak_load",
            severity="medium",
            message="Mach-O declares @rpath/relative LC_LOAD_WEAK_DYLIB (weak-dylib hijack candidate)",
            evidence={"dylibs": weak_rpath_dylibs[:10], "rpaths": rpaths[:5]},
        ))

    return FindingsDoc(findings=findings, authority="enrichment")


def _audit_macho_mmap(mm: mmap.mmap, file_size: int, name_hint: str) -> FindingsDoc:
    magic = mm[:4]
    if magic in _MACHO_SINGLE_MAGICS:
        return _audit_macho_slice(mm, 0, file_size, name_hint)

    fat_spec = _MACHO_FAT_MAGICS.get(magic)
    if fat_spec is None:
        raise RuntimeError(f"audit_macho_codesign: invalid Mach-O/FAT magic {magic.hex()} in {name_hint}")

    fat_is_64, fat_endian = fat_spec
    nfat_arch = _U32[fat_endian].unpack_from(mm, 4)[0]
    if nfat_arch == 0 or nfat_arch > 32:
        raise RuntimeError(f"audit_macho_codesign: invalid nfat_arch={nfat_arch} in {name_hint}")

    entry_s = _FAT_ARCH64[fat_endian] if fat_is_64 else _FAT_ARCH32[fat_endian]
    table_end = 8 + nfat_arch * entry_s.size
    if table_end > file_size:
        raise RuntimeError(f"audit_macho_codesign: FAT arch table out of bounds in {name_hint}")

    for idx in range(nfat_arch):
        fields = entry_s.unpack_from(mm, 8 + idx * entry_s.size)
        arch_off, arch_size = fields[2], fields[3]
        if arch_off < table_end or arch_size < 28 or arch_off + arch_size > file_size:
            continue
        if mm[arch_off : arch_off + 4] in _MACHO_SINGLE_MAGICS:
            return _audit_macho_slice(mm, arch_off, arch_size, f"{name_hint}[arch#{idx}]")

    raise RuntimeError(f"audit_macho_codesign: no valid Mach-O slice in FAT binary {name_hint}")


@REG.tool
def audit_macho_codesign(
    f: Annotated[tools_re.ArtifactPath, Domain("macho")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:macho_codesign")]:
    """Enrichment zero-copy Mach-O code signature, entitlements, and dylib-hijack audit."""
    path = Path(str(f))
    fd = os.open(os.fspath(path), os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        file_size = os.fstat(fd).st_size
        if file_size < 28:
            raise RuntimeError(f"audit_macho_codesign: {path.name} too small ({file_size}B < 28B)")
        mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
    except Exception:
        os.close(fd)
        raise

    try:
        return _audit_macho_mmap(mm, file_size, path.name)
    finally:
        mm.close()
        os.close(fd)


# Measured empirically in latency_ledger.jsonl (zero hardcoded p90s).
tools_re.TOOL_P90["audit_macho_codesign"] = None
