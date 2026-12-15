"""malduck_config_extractor.py -- lazy malduck 4.4.1 aPLib/LZNT1/XOR/RC4 config & payload extractor.

Combines single-pass Rust SIMD ahocorasick_rs over all 255 non-zero single-byte
XORed known-plaintext anchors with lazy malduck 4.4.1 (`aplib`, `lznt1`, `xor`,
`rc4`) over bounded 16 MiB mmap blobs. Zero hardcoded TOOL_P90 floats, zero
magic weights, thread-safe, and guaranteed mmap/handle cleanup in finally.
"""
import importlib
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

MAX_SCAN_BYTES = 16 * 1024 * 1024
MAX_DECOMP_BYTES = 16 * 1024 * 1024
_MAX_XOR_HITS = 16

_XOR_PLAIN_ANCHORS: tuple[tuple[bytes, str], ...] = (
    (b"https://", "url"),
    (b"http://", "url"),
    (b"This program cannot be run", "pe_stub"),
    (b"powershell", "shell"),
    (b"VirtualAllocEx", "api"),
    (b"cmd.exe /c", "shell"),
)

_DECODED_URL_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%\-]{4,160}", re.IGNORECASE)
_DECODED_IOC_RE = re.compile(
    rb"(?:https?://[^\x00\r\n\s\"'<>]{4,160}|powershell(?:\.exe)?|cmd\.exe\s+/c|"
    rb"VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|This program cannot be run)",
    re.IGNORECASE,
)

_LOCK = threading.Lock()
_MALDUCK_MOD: Any = None
_MALDUCK_TRIED = False
_XOR_AC: Any = None
_XOR_META: list[tuple[int, str]] = []
_AC_TRIED = False


def _ensure_malduck() -> Any:
    global _MALDUCK_MOD, _MALDUCK_TRIED
    if _MALDUCK_TRIED:
        return _MALDUCK_MOD
    with _LOCK:
        if _MALDUCK_TRIED:
            return _MALDUCK_MOD
        try:
            _MALDUCK_MOD = importlib.import_module("malduck")
        except ImportError:
            _MALDUCK_MOD = None
        _MALDUCK_TRIED = True
    return _MALDUCK_MOD


def _ensure_xor_matcher() -> tuple[Any, list[tuple[int, str]]]:
    global _XOR_AC, _XOR_META, _AC_TRIED
    if _AC_TRIED:
        return _XOR_AC, _XOR_META
    with _LOCK:
        if _AC_TRIED:
            return _XOR_AC, _XOR_META
        patterns: list[bytes] = []
        meta: list[tuple[int, str]] = []
        for plain, kind in _XOR_PLAIN_ANCHORS:
            for key in range(1, 256):
                patterns.append(bytes(b ^ key for b in plain))
                meta.append((key, kind))
        _XOR_META = meta
        try:
            ac_mod = importlib.import_module("ahocorasick_rs")
            _XOR_AC = ac_mod.BytesAhoCorasick(patterns)
        except Exception:
            _XOR_AC = None
        _AC_TRIED = True
    return _XOR_AC, _XOR_META


def _has_pe_or_elf(buf: bytes) -> str | None:
    if len(buf) >= 4 and buf[:4] == b"\x7fELF":
        return "elf"
    if len(buf) >= 0x40 and buf[:2] == b"MZ":
        e_lfanew = struct.unpack_from("<I", buf, 0x3C)[0]
        if e_lfanew + 4 <= len(buf) and buf[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
            return "pe"
    return None


def _xor_bytes(key_byte: int, buf: bytes) -> bytes:
    md = _ensure_malduck()
    if md is not None:
        return bytes(md.xor(bytes((key_byte,)), buf))
    return bytes(b ^ key_byte for b in buf)


def decrypt_rc4_config(key: bytes, ciphertext: bytes) -> dict[str, Any]:
    """Decrypt a candidate RC4 config buffer via malduck.rc4 and extract IOCs/headers."""
    md = _ensure_malduck()
    if md is None or not key or not ciphertext:
        return {"ok": False, "iocs": [], "embedded_exec": None}
    plain = bytes(md.rc4(key, ciphertext[:MAX_DECOMP_BYTES]))
    exec_kind = _has_pe_or_elf(plain)
    iocs = sorted({m.group(0).decode("ascii", "ignore") for m in _DECODED_IOC_RE.finditer(plain)})[:8]
    return {"ok": bool(exec_kind or iocs), "iocs": iocs, "embedded_exec": exec_kind}


def _scan_xor_all_keys(data: bytes) -> list[dict[str, Any]]:
    ac, meta = _ensure_xor_matcher()
    if ac is None:
        return []
    n = len(data)
    hits: list[dict[str, Any]] = []
    seen_keys: set[tuple[int, str]] = set()
    for pat_idx, start, _end in ac.find_matches_as_indexes(data):
        key, kind = meta[pat_idx]
        if (key, kind) in seen_keys:
            continue
        win = data[max(0, start - 16) : min(n, start + 192)]
        dec = _xor_bytes(key, win)
        # Verify decoded window actually contains a clean printable IOC/stub (0 FP on random hits).
        m = _DECODED_IOC_RE.search(dec)
        if not m:
            continue
        matched_str = m.group(0).decode("ascii", "ignore")
        if kind == "url" and not _DECODED_URL_RE.match(m.group(0)):
            continue
        seen_keys.add((key, kind))
        hits.append({"key": hex(key), "offset": start, "kind": kind, "sample": matched_str[:120]})
        if len(hits) >= _MAX_XOR_HITS:
            break
    return hits


def _scan_aplib(data: bytes) -> list[dict[str, Any]]:
    md = _ensure_malduck()
    if md is None:
        return []
    out: list[dict[str, Any]] = []
    pos = 0
    n = len(data)
    while len(out) < 4:
        idx = data.find(b"AP32", pos)
        if idx < 0 or idx + 24 > n:
            break
        pos = idx + 4
        hdr_size, packed_size, _packed_crc, orig_size, _orig_crc = struct.unpack_from("<IIIII", data, idx + 4)
        if hdr_size != 24 or packed_size == 0 or packed_size > 4 * 1024 * 1024 or orig_size == 0 or orig_size > MAX_DECOMP_BYTES:
            continue
        if idx + 24 + packed_size > n:
            continue
        try:
            decomp = bytes(md.aplib(data[idx : idx + 24 + packed_size]))
        except Exception:
            continue
        if not decomp or len(decomp) > MAX_DECOMP_BYTES:
            continue
        exec_kind = _has_pe_or_elf(decomp)
        iocs = sorted({m.group(0).decode("ascii", "ignore") for m in _DECODED_IOC_RE.finditer(decomp[:65536])})[:6]
        out.append({
            "offset": idx,
            "packed_size": packed_size,
            "orig_size": len(decomp),
            "embedded_exec": exec_kind,
            "iocs": iocs,
        })
    return out


def _scan_lznt1(data: bytes) -> dict[str, Any] | None:
    md = _ensure_malduck()
    if md is None or len(data) < 16 or len(data) > 256 * 1024:
        return None
    # Try LZNT1 at offset 0 or after a 4-byte length prefix when valid LZNT1 chunk header (0xBxxx) is present.
    for off in (0, 4):
        if off + 4 > len(data):
            continue
        hdr = struct.unpack_from("<H", data, off)[0]
        if (hdr & 0xF000) != 0xB000:
            continue
        chunk_len = (hdr & 0x0FFF) + 1
        if chunk_len < 8 or off + 2 + chunk_len > len(data):
            continue
        try:
            decomp = bytes(md.lznt1(data[off:]))
        except Exception:
            continue
        if not decomp or len(decomp) > MAX_DECOMP_BYTES:
            continue
        exec_kind = _has_pe_or_elf(decomp)
        iocs = sorted({m.group(0).decode("ascii", "ignore") for m in _DECODED_IOC_RE.finditer(decomp[:65536])})[:6]
        if exec_kind or iocs:
            return {"offset": off, "orig_size": len(decomp), "embedded_exec": exec_kind, "iocs": iocs}
    return None


def _scan_rc4_framed(data: bytes) -> dict[str, Any] | None:
    if len(data) < 24 or len(data) > 65536:
        return None
    # Probe classic framed config headers: [16B key | ciphertext] and [4B len | 16B key | ciphertext]
    for key_off, key_len in ((0, 16), (4, 16), (0, 8)):
        if key_off + key_len + 8 > len(data):
            continue
        key = data[key_off : key_off + key_len]
        if len(set(key)) < 4:
            continue
        res = decrypt_rc4_config(key, data[key_off + key_len : key_off + key_len + 4096])
        if res["ok"]:
            return {
                "key_offset": key_off,
                "key_len": key_len,
                "embedded_exec": res["embedded_exec"],
                "iocs": res["iocs"],
            }
    return None


def _analyze_blob(data: bytes) -> list[Finding]:
    findings: list[Finding] = []

    xor_hits = _scan_xor_all_keys(data)
    if xor_hits:
        findings.append(
            Finding(
                rule="malduck.xor_decoded_payload",
                severity="high",
                message=f"recovered {len(xor_hits)} single-byte XOR-obfuscated C2/shell/PE indicator(s)",
                evidence={"count": len(xor_hits), "hits": xor_hits[:6]},
            )
        )

    aplib_hits = _scan_aplib(data)
    if aplib_hits:
        has_high = any(h["embedded_exec"] or h["iocs"] for h in aplib_hits)
        findings.append(
            Finding(
                rule="malduck.aplib_payload",
                severity="high" if has_high else "medium",
                message=f"decompressed {len(aplib_hits)} embedded aPLib (AP32) compressed stream(s)",
                evidence={"count": len(aplib_hits), "streams": aplib_hits[:4]},
            )
        )

    lznt1_hit = _scan_lznt1(data)
    if lznt1_hit is not None:
        findings.append(
            Finding(
                rule="malduck.lznt1_payload",
                severity="high",
                message=f"decompressed LZNT1 payload ({lznt1_hit['orig_size']} bytes) containing executable/C2 markers",
                evidence=lznt1_hit,
            )
        )

    rc4_hit = _scan_rc4_framed(data)
    if rc4_hit is not None:
        findings.append(
            Finding(
                rule="malduck.rc4_decoded_config",
                severity="high",
                message="decrypted framed RC4 malware config/payload containing C2 or executable markers",
                evidence=rc4_hit,
            )
        )

    return findings


@REG.tool
def extract_malware_configs(
    f: Annotated[tools_re.ArtifactPath, Domain("blob")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:malduck_config")]:
    """Lazy malduck 4.4.1 aPLib/LZNT1/XOR/RC4 deobfuscator & embedded C2/payload detector."""
    path = Path(str(f))
    if not path.is_file():
        raise RuntimeError(f"extract_malware_configs: expected regular file, got {path}")
    file_size = path.stat().st_size
    if file_size <= 0:
        return FindingsDoc(findings=[], authority="enrichment")

    scan_len = min(file_size, MAX_SCAN_BYTES)
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        mm = mmap.mmap(fd, scan_len, access=mmap.ACCESS_READ)
        try:
            data = bytes(mm[:scan_len])
        finally:
            mm.close()
    finally:
        os.close(fd)

    return FindingsDoc(findings=_analyze_blob(data), authority="enrichment")


tools_re.TOOL_P90["extract_malware_configs"] = None
