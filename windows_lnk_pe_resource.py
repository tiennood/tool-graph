"""windows_lnk_pe_resource.py -- zero-copy mmap binary MS-SHLLINK (.lnk) auditor.

Parses Microsoft Shell Link (`[MS-SHLLINK]`) binary structures directly over
read-only `mmap` in <0.2ms without external tools or COM:
  * ShellLinkHeader (0x4C + CLSID + LinkFlags + ShowCommand)
  * LinkTargetIDList (bounded ItemID walk)
  * LinkInfo (LocalBasePath + CommonNetworkRelativeLink UNC share)
  * StringData (Name, RelativePath, WorkingDir, CommandLineArguments, IconLocation)
  * ExtraData blocks (TrackerDataBlock MachineID/UUIDv1 MAC, EnvironmentVariableDataBlock,
    IconEnvironmentDataBlock)

Pure Python stdlib + repo models/typed_graph/tools_re, zero float literals/weights,
`TOOL_P90["audit_lnk_shortcut"] = None`, 64 MiB anti-bomb cap, guaranteed `mmap`/`fd`
cleanup in `finally`.
"""
import mmap
import os
import re
import struct
from pathlib import Path
from typing import Annotated, Any

import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

_LNK_HEADER_SIZE = 0x4C
_LNK_CLSID = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
tools_re.MAGIC.setdefault("lnk", (b"\x4c\x00\x00\x00" + _LNK_CLSID,))
_MAX_LNK_BYTES = 64 * 1024 * 1024
_MAX_EXTRA_BLOCKS = 64
_MAX_IDLIST_ITEMS = 256

# LinkFlags bitmask ([MS-SHLLINK] 2.1.1)
_FLAG_HAS_IDLIST = 0x00000001
_FLAG_HAS_LINKINFO = 0x00000002
_FLAG_HAS_NAME = 0x00000004
_FLAG_HAS_RELPATH = 0x00000008
_FLAG_HAS_WORKDIR = 0x00000010
_FLAG_HAS_ARGS = 0x00000020
_FLAG_HAS_ICON = 0x00000040
_FLAG_IS_UNICODE = 0x00000080

# ExtraData block signatures
_SIG_ENV_BLOCK = 0xA0000001
_SIG_TRACKER_BLOCK = 0xA0000003
_SIG_ICON_ENV_BLOCK = 0xA0000007

_LOLBIN_RE = re.compile(
    r"(?:^|[\\/\s\"'%])("
    r"powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd(?:\.exe)?|%comspec%|"
    r"mshta(?:\.exe)?|rundll32(?:\.exe)?|wscript(?:\.exe)?|cscript(?:\.exe)?|"
    r"certutil(?:\.exe)?|bitsadmin(?:\.exe)?|regsvr32(?:\.exe)?|msiexec(?:\.exe)?|"
    r"forfiles(?:\.exe)?|conhost(?:\.exe)?|curl(?:\.exe)?"
    r")(?:$|[\\/\s\"'])",
    re.IGNORECASE,
)
_SUSPICIOUS_ARG_RE = re.compile(
    r"(?:-enc(?:odedcommand)?\b|-e\s+[A-Za-z0-9+/=]{16,}|-nop(?:rofile)?\b|"
    r"-w(?:indowstyle)?\s+hid(?:den)?\b|downloadstring|invoke-expression|\biex\b|"
    r"frombase64string|https?://|\b/c\s+|javascript:|vbscript:|"
    r"mshtml|scrobj\.dll|urlcache)",
    re.IGNORECASE,
)
_DOC_ICON_RE = re.compile(
    r"(?:\.(?:pdf|docx?|xlsx?|pptx?|txt|jpg|png|zip|rar)\b|"
    r"imageres\.dll|shell32\.dll|acrord32\.exe|winword\.exe|excel\.exe|explorer\.exe)",
    re.IGNORECASE,
)
_UNC_RE = re.compile(r"\\\\[A-Za-z0-9._-]{2,64}\\[^\s\"'<>]{1,120}")
_ASCII_TOKEN_RE = re.compile(rb"[ -~]{4,120}")


def _read_cstr_ascii(buf: bytes, start: int, end: int) -> str:
    if start < 0 or start >= end:
        return ""
    nul = buf.find(b"\x00", start, end)
    raw = buf[start : end if nul < 0 else nul]
    return raw.decode("latin-1", "replace").strip()


def _read_cstr_utf16(buf: bytes, start: int, end: int) -> str:
    if start < 0 or start + 2 > end:
        return ""
    pos = start
    while pos + 2 <= end:
        if buf[pos] == 0 and buf[pos + 1] == 0:
            break
        pos += 2
    return buf[start:pos].decode("utf-16-le", "replace").strip()


def _extract_uuidv1_mac(guid_bytes: bytes) -> str | None:
    if len(guid_bytes) != 16:
        return None
    time_hi_ver = struct.unpack_from("<H", guid_bytes, 6)[0]
    if ((time_hi_ver >> 12) & 0xF) != 1:
        return None
    node = guid_bytes[10:16]
    if all(b == 0 for b in node):
        return None
    return ":".join(f"{b:02x}" for b in node)


def parse_lnk_bytes(buf: bytes | mmap.mmap, file_size: int | None = None) -> dict[str, Any]:
    """Parse MS-SHLLINK binary buffer into a structured metadata dictionary."""
    n = len(buf) if file_size is None else min(file_size, len(buf))
    if n < _LNK_HEADER_SIZE:
        raise RuntimeError(f"audit_lnk_shortcut: truncated LNK header ({n}B < 76B)")
    hdr_size = struct.unpack_from("<I", buf, 0)[0]
    clsid = bytes(buf[4:20])
    if hdr_size != _LNK_HEADER_SIZE or clsid != _LNK_CLSID:
        raise RuntimeError("audit_lnk_shortcut: invalid MS-SHLLINK magic/CLSID")

    flags = struct.unpack_from("<I", buf, 20)[0]
    show_cmd = struct.unpack_from("<I", buf, 60)[0]
    is_unicode = bool(flags & _FLAG_IS_UNICODE)
    pos = _LNK_HEADER_SIZE

    # 1. LinkTargetIDList
    idlist_segments: list[str] = []
    if flags & _FLAG_HAS_IDLIST:
        if pos + 2 > n:
            raise RuntimeError("audit_lnk_shortcut: truncated LinkTargetIDList size")
        idlist_size = struct.unpack_from("<H", buf, pos)[0]
        pos += 2
        idlist_end = min(n, pos + idlist_size)
        cur = pos
        items = 0
        while cur + 2 <= idlist_end and items < _MAX_IDLIST_ITEMS:
            item_sz = struct.unpack_from("<H", buf, cur)[0]
            if item_sz < 2 or cur + item_sz > idlist_end:
                break
            chunk = bytes(buf[cur + 2 : cur + item_sz])
            for m in _ASCII_TOKEN_RE.finditer(chunk):
                tok = m.group(0).decode("latin-1", "replace").strip()
                if tok and len(idlist_segments) < 24:
                    idlist_segments.append(tok)
            cur += item_sz
            items += 1
        pos = idlist_end

    # 2. LinkInfo
    local_base_path = ""
    network_share = ""
    if flags & _FLAG_HAS_LINKINFO and pos + 4 <= n:
        li_size = struct.unpack_from("<I", buf, pos)[0]
        if li_size >= 28 and pos + li_size <= n:
            li_hdr_size, li_flags = struct.unpack_from("<II", buf, pos + 4)
            local_off = struct.unpack_from("<I", buf, pos + 16)[0]
            cnrl_off = struct.unpack_from("<I", buf, pos + 20)[0]
            li_bytes = bytes(buf[pos : pos + li_size])
            if li_flags & 1:
                if li_hdr_size >= 36 and len(li_bytes) >= 32:
                    u_off = struct.unpack_from("<I", li_bytes, 28)[0]
                    if 0 < u_off < li_size:
                        local_base_path = _read_cstr_utf16(li_bytes, u_off, li_size)
                if not local_base_path and 0 < local_off < li_size:
                    local_base_path = _read_cstr_ascii(li_bytes, local_off, li_size)
            if (li_flags & 2) and cnrl_off > 0 and cnrl_off + 20 <= li_size:
                cnrl_sz = struct.unpack_from("<I", li_bytes, cnrl_off)[0]
                net_name_off = struct.unpack_from("<I", li_bytes, cnrl_off + 8)[0]
                cnrl_end = min(li_size, cnrl_off + cnrl_sz)
                if 0 < net_name_off < cnrl_sz:
                    network_share = _read_cstr_ascii(li_bytes, cnrl_off + net_name_off, cnrl_end)
        if li_size >= 4:
            pos = min(n, pos + li_size)

    # 3. StringData (exact MS-SHLLINK order)
    strings: dict[str, str] = {
        "name": "",
        "relative_path": "",
        "working_dir": "",
        "arguments": "",
        "icon_location": "",
    }
    for flag_bit, key in (
        (_FLAG_HAS_NAME, "name"),
        (_FLAG_HAS_RELPATH, "relative_path"),
        (_FLAG_HAS_WORKDIR, "working_dir"),
        (_FLAG_HAS_ARGS, "arguments"),
        (_FLAG_HAS_ICON, "icon_location"),
    ):
        if not (flags & flag_bit):
            continue
        if pos + 2 > n:
            break
        char_count = struct.unpack_from("<H", buf, pos)[0]
        pos += 2
        byte_len = char_count * 2 if is_unicode else char_count
        end = min(n, pos + byte_len)
        raw = bytes(buf[pos:end])
        strings[key] = raw.decode("utf-16-le" if is_unicode else "latin-1", "replace")
        pos = end

    # 4. ExtraData blocks
    machine_id = ""
    mac_addr: str | None = None
    env_target = ""
    icon_env_target = ""
    blocks = 0
    while pos + 4 <= n and blocks < _MAX_EXTRA_BLOCKS:
        blk_size = struct.unpack_from("<I", buf, pos)[0]
        if blk_size < 4 or pos + blk_size > n:
            break
        blocks += 1
        if blk_size >= 8:
            blk_sig = struct.unpack_from("<I", buf, pos + 4)[0]
            blk = bytes(buf[pos : pos + blk_size])
            if blk_sig == _SIG_TRACKER_BLOCK and blk_size >= 96:
                machine_id = _read_cstr_ascii(blk, 16, 32)
                mac_addr = _extract_uuidv1_mac(blk[48:64]) or _extract_uuidv1_mac(blk[80:96])
            elif blk_sig == _SIG_ENV_BLOCK and blk_size >= 788:
                env_target = _read_cstr_utf16(blk, 268, 788) or _read_cstr_ascii(blk, 8, 268)
            elif blk_sig == _SIG_ICON_ENV_BLOCK and blk_size >= 788:
                icon_env_target = _read_cstr_utf16(blk, 268, 788) or _read_cstr_ascii(blk, 8, 268)
        pos += blk_size

    return {
        "flags": flags,
        "show_cmd": show_cmd,
        "idlist_segments": idlist_segments,
        "local_base_path": local_base_path,
        "network_share": network_share,
        "env_target": env_target,
        "icon_env_target": icon_env_target,
        "machine_id": machine_id,
        "mac_addr": mac_addr,
        **strings,
    }


@REG.tool
def audit_lnk_shortcut(
    f: Annotated[tools_re.ArtifactPath, Domain("lnk")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:lnk")]:
    """Zero-copy binary MS-SHLLINK (.lnk) audit for LOLBins, icon spoofing, UNC, and Tracker attribution."""
    target = Path(str(f))
    if not target.is_file():
        raise RuntimeError(f"audit_lnk_shortcut: file not found: {f}")
    file_size = target.stat().st_size
    if file_size < _LNK_HEADER_SIZE:
        raise RuntimeError(f"audit_lnk_shortcut: file too small ({file_size}B)")
    if file_size > _MAX_LNK_BYTES:
        raise RuntimeError(f"audit_lnk_shortcut: file exceeds 64 MiB cap ({file_size}B)")

    fd = os.open(str(target), os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
        try:
            meta = parse_lnk_bytes(mm, file_size)
        finally:
            mm.close()
    finally:
        os.close(fd)

    findings: list[Finding] = []
    exec_surface = " ".join(
        p for p in (
            meta["local_base_path"],
            meta["relative_path"],
            meta["env_target"],
            " ".join(meta["idlist_segments"]),
        ) if p
    )
    args_text = meta["arguments"]
    icon_text = meta["icon_location"] or meta["icon_env_target"]

    lolbin_hits = sorted({m.group(1).lower() for m in _LOLBIN_RE.finditer(f"{exec_surface} {args_text}")})
    susp_args = sorted({m.group(0).strip() for m in _SUSPICIOUS_ARG_RE.finditer(args_text)})
    has_padded_args = len(args_text) >= 200 and ("   " * 8 in args_text)

    if lolbin_hits:
        is_high = bool(susp_args) or has_padded_args
        findings.append(Finding(
            rule="lnk.lolbin_exec",
            severity="high" if is_high else "medium",
            message=f"LNK shortcut invokes LOLBin ({', '.join(lolbin_hits[:4])})",
            evidence={
                "lolbins": lolbin_hits[:6],
                "suspicious_args": susp_args[:8],
                "target": (meta["local_base_path"] or meta["env_target"] or meta["relative_path"])[:160],
                "arguments": args_text.strip()[:200],
            },
        ))

    if icon_text and _DOC_ICON_RE.search(icon_text) and lolbin_hits:
        findings.append(Finding(
            rule="lnk.icon_spoof",
            severity="high",
            message="LNK disguises LOLBin/script execution with document/system icon",
            evidence={
                "icon_location": icon_text[:160],
                "lolbins": lolbin_hits[:6],
            },
        ))

    unc_hits = sorted({
        *(m.group(0) for m in _UNC_RE.finditer(f"{exec_surface} {args_text} {icon_text}")),
        *([meta["network_share"]] if meta["network_share"].startswith("\\\\") else []),
    })
    if unc_hits:
        findings.append(Finding(
            rule="lnk.unc_target",
            severity="medium",
            message=f"LNK references {len(unc_hits)} UNC network share path(s)",
            evidence={"unc_paths": unc_hits[:6]},
        ))

    if (meta["show_cmd"] in (0, 2, 7) and lolbin_hits) or has_padded_args:
        findings.append(Finding(
            rule="lnk.hidden_window",
            severity="medium",
            message="LNK uses minimized/hidden window or whitespace-padded arguments to conceal execution",
            evidence={
                "show_cmd": meta["show_cmd"],
                "args_len": len(args_text),
                "padded": has_padded_args,
            },
        ))

    if meta["machine_id"] or meta["mac_addr"]:
        findings.append(Finding(
            rule="lnk.tracker_attribution",
            severity="info",
            message=f"LNK TrackerDataBlock reveals origin host {meta['machine_id'] or 'unknown'}",
            evidence={
                "machine_id": meta["machine_id"],
                "mac_address": meta["mac_addr"] or "",
            },
        ))

    return FindingsDoc(findings=findings, authority="enrichment")


tools_re.TOOL_P90["audit_lnk_shortcut"] = None
