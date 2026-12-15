"""firmware_rom_audit.py -- Zero-copy mmap firmware/ROM container & embedded-secret auditor.

Single-pass bounded `mmap` + Rust SIMD `BytesAhoCorasick` (with pure-stdlib fallback)
detector with strict structural validation for:
  - UEFI Firmware Volume (`_FVH` / `EFI_FIRMWARE_VOLUME_HEADER`)
  - SquashFS (`hsqs` / `sqsh` superblock)
  - U-Boot `uImage` (`\\x27\\x05\\x19\\x56`)
  - Android Boot Image (`ANDROID!`)
  - CramFS (`Compressed ROMFS` superblock)
  - JFFS2 chained node headers
  - Embedded PEM private keys, `/etc/shadow` root hashes, and backdoor telnet shells
"""
import mmap
import os
import re
import struct
from pathlib import Path
from typing import Annotated

import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

try:
    from ahocorasick_rs import BytesAhoCorasick as _BytesAhoCorasick
except ImportError:  # pragma: no cover - clean pure-stdlib fallback
    _BytesAhoCorasick = None

_MAX_SCAN_BYTES = 64 * 1024 * 1024
_CHUNK_BYTES = 4 * 1024 * 1024
_CHUNK_OVERLAP = 128

_SQUASHFS_COMP = {1: "gzip", 2: "lzma", 3: "lzo", 4: "xz", 5: "lz4", 6: "zstd"}
_JFFS2_NODETYPES = frozenset({0xE001, 0xE002, 0x2003, 0x2004, 0xE005, 0xE008, 0xE009})

_NEEDLES: tuple[bytes, ...] = (
    b"_FVH",                                # 0: UEFI FVH (+40)
    b"hsqs",                                # 1: SquashFS LE
    b"sqsh",                                # 2: SquashFS BE
    b"\x27\x05\x19\x56",                    # 3: U-Boot uImage
    b"ANDROID!",                            # 4: Android boot image
    b"Compressed ROMFS",                    # 5: CramFS (+16)
    b"-----BEGIN RSA PRIVATE KEY-----",     # 6: PEM key
    b"-----BEGIN EC PRIVATE KEY-----",      # 7: PEM key
    b"-----BEGIN PRIVATE KEY-----",         # 8: PEM key
    b"-----BEGIN OPENSSH PRIVATE KEY-----", # 9: PEM key
    b"-----BEGIN DSA PRIVATE KEY-----",     # 10: PEM key
    b"root:$1$",                            # 11: shadow MD5
    b"root:$5$",                            # 12: shadow SHA-256
    b"root:$6$",                            # 13: shadow SHA-512
    b"root:$y$",                            # 14: shadow yescrypt
    b"root:$2a$",                           # 15: shadow bcrypt
    b"root:$2b$",                           # 16: shadow bcrypt
    b"telnetd -l",                          # 17: backdoor telnetd
    b"utelnetd",                            # 18: backdoor utelnetd
    b"busybox telnetd",                     # 19: backdoor busybox telnetd
)

_AC_MATCHER = _BytesAhoCorasick(list(_NEEDLES)) if _BytesAhoCorasick is not None else None
_JFFS2_LE_RE = re.compile(rb"\x85\x19[\x01\x02\x03\x04\x05\x08\x09][\x20\xe0]")
_JFFS2_BE_RE = re.compile(rb"\x19\x85[\x20\xe0][\x01\x02\x03\x04\x05\x08\x09]")


def _is_power_of_two(x: int) -> bool:
    return x > 0 and (x & (x - 1)) == 0


def _validate_uefi_fvh(mm: mmap.mmap, pos: int, limit: int) -> dict | None:
    base = pos - 40
    if base < 0 or base + 56 > limit:
        return None
    fv_len = struct.unpack_from("<Q", mm, base + 32)[0]
    hdr_len = struct.unpack_from("<H", mm, base + 48)[0]
    rev = mm[base + 55]
    if not (0 < fv_len <= 0x100000000 and 48 <= hdr_len <= 4096 and rev in (1, 2)):
        return None
    return {"offset": base, "fv_length": fv_len, "header_length": hdr_len, "revision": rev}


def _validate_squashfs(mm: mmap.mmap, base: int, limit: int, endian: str) -> dict | None:
    if base + 96 > limit:
        return None
    inodes, _mtime, block_size = struct.unpack_from(f"{endian}III", mm, base + 4)
    comp_id, _bl_log = struct.unpack_from(f"{endian}HH", mm, base + 20)
    s_major, s_minor = struct.unpack_from(f"{endian}HH", mm, base + 28)
    if inodes == 0 or not _is_power_of_two(block_size) or not (4096 <= block_size <= 1048576):
        return None
    if s_major not in (1, 2, 3, 4) or s_minor > 16:
        return None
    return {
        "offset": base,
        "endian": "little" if endian == "<" else "big",
        "version": f"{s_major}.{s_minor}",
        "inodes": inodes,
        "block_size": block_size,
        "compression": _SQUASHFS_COMP.get(comp_id, str(comp_id)),
    }


def _validate_uboot(mm: mmap.mmap, base: int, limit: int) -> dict | None:
    if base + 64 > limit:
        return None
    _magic, _hcrc, _ts, ih_size, _load, _ep, _dcrc, ih_os, ih_arch, ih_type, ih_comp = struct.unpack_from(
        ">IIIIIIIBBBB", mm, base
    )
    if not (0 < ih_size <= 256 * 1024 * 1024):
        return None
    if ih_os > 30 or ih_arch > 30 or not (1 <= ih_type <= 40) or ih_comp > 6:
        return None
    raw_name = mm[base + 32 : base + 64]
    nul = raw_name.find(b"\x00")
    if nul != -1:
        raw_name = raw_name[:nul]
    if any(b < 0x20 or b > 0x7E for b in raw_name):
        return None
    return {
        "offset": base,
        "name": raw_name.decode("ascii", "replace"),
        "data_size": ih_size,
        "os": ih_os,
        "arch": ih_arch,
        "type": ih_type,
    }


def _validate_android_boot(mm: mmap.mmap, base: int, limit: int) -> dict | None:
    if base + 48 > limit:
        return None
    kernel_size = struct.unpack_from("<I", mm, base + 8)[0]
    page_size = struct.unpack_from("<I", mm, base + 36)[0]
    hdr_ver = struct.unpack_from("<I", mm, base + 40)[0]
    if kernel_size == 0 or kernel_size > 256 * 1024 * 1024:
        return None
    if page_size in (2048, 4096, 8192, 16384):
        return {"offset": base, "kernel_size": kernel_size, "page_size": page_size, "header_version": hdr_ver}
    if hdr_ver in (3, 4):
        return {"offset": base, "kernel_size": kernel_size, "page_size": 4096, "header_version": hdr_ver}
    return None


def _validate_cramfs(mm: mmap.mmap, sig_pos: int, limit: int) -> dict | None:
    base = sig_pos - 16
    if base < 0 or base + 64 > limit:
        return None
    m = mm[base : base + 4]
    if m == b"\x45\x3d\xcd\x28":
        endian = "<"
    elif m == b"\x28\xcd\x3d\x45":
        endian = ">"
    else:
        return None
    size = struct.unpack_from(f"{endian}I", mm, base + 4)[0]
    if not (64 <= size <= 256 * 1024 * 1024):
        return None
    raw_name = mm[base + 48 : base + 64]
    nul = raw_name.find(b"\x00")
    if nul != -1:
        raw_name = raw_name[:nul]
    return {"offset": base, "size": size, "name": raw_name.decode("ascii", "replace")}


def _probe_jffs2(mm: mmap.mmap, limit: int) -> dict | None:
    """Validate >= 3 chained JFFS2 nodes in the first 64 KiB eraseblock window."""
    probe_end = min(limit, 65536)
    sample = mm[:probe_end]
    for regex, endian, expected_magic in (
        (_JFFS2_LE_RE, "<", 0x1985),
        (_JFFS2_BE_RE, ">", 0x1985),
    ):
        for m in regex.finditer(sample):
            start = m.start()
            pos = start
            chained = 0
            while pos + 12 <= limit and chained < 4:
                nmagic, ntype, totlen, hcrc = struct.unpack_from(f"{endian}HHII", mm, pos)
                if nmagic != expected_magic or ntype not in _JFFS2_NODETYPES or not (12 <= totlen <= 65536) or hcrc == 0:
                    break
                chained += 1
                # JFFS2 nodes are 4-byte aligned.
                pos += (totlen + 3) & ~3
            if chained >= 3:
                return {"offset": start, "endian": "little" if endian == "<" else "big", "nodes_validated": chained}
    return None


def _iter_needle_hits(mm: mmap.mmap, scan_len: int) -> list[tuple[int, int]]:
    """Return list of (needle_idx, absolute_offset) across chunked mmap."""
    hits: list[tuple[int, int]] = []
    seen: set[tuple[int, int]] = set()
    off = 0
    while off < scan_len:
        end = min(scan_len, off + _CHUNK_BYTES)
        chunk = mm[off:end]
        if _AC_MATCHER is not None:
            for pat_idx, rel_start, _rel_end in _AC_MATCHER.find_matches_as_indexes(chunk, overlapping=False):
                abs_pos = off + rel_start
                key = (pat_idx, abs_pos)
                if key not in seen:
                    seen.add(key)
                    hits.append(key)
        else:
            for pat_idx, pat in enumerate(_NEEDLES):
                pos = chunk.find(pat)
                while pos != -1:
                    abs_pos = off + pos
                    key = (pat_idx, abs_pos)
                    if key not in seen:
                        seen.add(key)
                        hits.append(key)
                    pos = chunk.find(pat, pos + len(pat))
        if end >= scan_len:
            break
        off = end - _CHUNK_OVERLAP
    return hits


@REG.tool
def audit_firmware_image(
    f: Annotated[tools_re.ArtifactPath, Domain("blob")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:firmware")]:
    """Enrichment zero-copy mmap firmware/ROM container & embedded-secret audit."""
    path = Path(str(f))
    fd = os.open(os.fspath(path), os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        file_size = os.fstat(fd).st_size
        if file_size == 0:
            return FindingsDoc(findings=[], authority="enrichment")
        scan_len = min(file_size, _MAX_SCAN_BYTES)
        mm = mmap.mmap(fd, scan_len, access=mmap.ACCESS_READ)
    except Exception:
        os.close(fd)
        raise

    try:
        uefi_hits: list[dict] = []
        squashfs_hits: list[dict] = []
        uboot_hits: list[dict] = []
        android_hits: list[dict] = []
        cramfs_hits: list[dict] = []
        pem_keys: set[str] = set()
        shadow_hashes: set[str] = set()
        telnet_hits: set[str] = set()

        for pat_idx, pos in _iter_needle_hits(mm, scan_len):
            if pat_idx == 0 and len(uefi_hits) < 8:
                info = _validate_uefi_fvh(mm, pos, scan_len)
                if info is not None:
                    uefi_hits.append(info)
            elif pat_idx in (1, 2) and len(squashfs_hits) < 8:
                info = _validate_squashfs(mm, pos, scan_len, "<" if pat_idx == 1 else ">")
                if info is not None:
                    squashfs_hits.append(info)
            elif pat_idx == 3 and len(uboot_hits) < 8:
                info = _validate_uboot(mm, pos, scan_len)
                if info is not None:
                    uboot_hits.append(info)
            elif pat_idx == 4 and len(android_hits) < 4:
                info = _validate_android_boot(mm, pos, scan_len)
                if info is not None:
                    android_hits.append(info)
            elif pat_idx == 5 and len(cramfs_hits) < 4:
                info = _validate_cramfs(mm, pos, scan_len)
                if info is not None:
                    cramfs_hits.append(info)
            elif 6 <= pat_idx <= 10:
                pem_keys.add(_NEEDLES[pat_idx].decode("ascii"))
            elif 11 <= pat_idx <= 16:
                shadow_hashes.add(_NEEDLES[pat_idx].decode("ascii"))
            elif 17 <= pat_idx <= 19:
                telnet_hits.add(_NEEDLES[pat_idx].decode("ascii"))

        jffs2_hit = _probe_jffs2(mm, scan_len)
    finally:
        mm.close()
        os.close(fd)

    findings: list[Finding] = []
    if pem_keys:
        findings.append(Finding(
            rule="firmware.secret.private_key",
            severity="high",
            message="embedded PEM private key header detected in firmware image",
            evidence={"headers": sorted(pem_keys)[:5]},
        ))
    if shadow_hashes:
        findings.append(Finding(
            rule="firmware.secret.shadow_hash",
            severity="high",
            message="hardcoded root /etc/shadow password hash detected in firmware image",
            evidence={"prefixes": sorted(shadow_hashes)[:5]},
        ))
    if telnet_hits:
        findings.append(Finding(
            rule="firmware.backdoor.telnet_shell",
            severity="high",
            message="embedded telnetd/backdoor shell launch command detected in firmware image",
            evidence={"markers": sorted(telnet_hits)[:5]},
        ))
    if uefi_hits:
        findings.append(Finding(
            rule="firmware.container.uefi_fvh",
            severity="info",
            message=f"detected {len(uefi_hits)} UEFI Firmware Volume (_FVH) header(s)",
            evidence={"volumes": uefi_hits[:5]},
        ))
    if squashfs_hits:
        findings.append(Finding(
            rule="firmware.container.squashfs",
            severity="info",
            message=f"detected {len(squashfs_hits)} SquashFS filesystem image(s)",
            evidence={"filesystems": squashfs_hits[:5]},
        ))
    if uboot_hits:
        findings.append(Finding(
            rule="firmware.container.uboot_uimage",
            severity="info",
            message=f"detected {len(uboot_hits)} U-Boot uImage header(s)",
            evidence={"images": uboot_hits[:5]},
        ))
    if android_hits:
        findings.append(Finding(
            rule="firmware.container.android_boot",
            severity="info",
            message=f"detected {len(android_hits)} Android boot image header(s)",
            evidence={"images": android_hits[:4]},
        ))
    if cramfs_hits:
        findings.append(Finding(
            rule="firmware.container.cramfs",
            severity="info",
            message=f"detected {len(cramfs_hits)} CramFS filesystem image(s)",
            evidence={"filesystems": cramfs_hits[:4]},
        ))
    if jffs2_hit is not None:
        findings.append(Finding(
            rule="firmware.container.jffs2",
            severity="info",
            message="detected chained JFFS2 flash filesystem nodes",
            evidence=jffs2_hit,
        ))

    return FindingsDoc(findings=findings, authority="enrichment")


# Measured empirically in latency_ledger.jsonl (zero hardcoded p90s).
tools_re.TOOL_P90["audit_firmware_image"] = None
