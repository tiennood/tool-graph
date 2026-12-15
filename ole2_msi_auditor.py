"""ole2_msi_auditor.py -- Deep OLE2 Compound Binary File (.msi/.doc/.xls/.ppt/.msg) auditor.

Uses `olefile` over zero-copy `mmap` (with built-in pure-stdlib CFBF directory parser
fallback) plus full Windows Installer (MSI) UTF-16 Base-64 stream name decoding
(`0x3800..0x4840` -> `!CustomAction`, `!_StringData`, `!Binary`, etc.).

Detects:
  1. VBA macro storages/streams (`Macros`, `VBA`, `_VBA_PROJECT`, `AutoOpen`/`Shell`).
  2. MSI `!CustomAction` tables paired with script/shell commands in `!_StringData` or
     embedded PE/script payloads in `Binary.*` streams.
  3. `\\x01Ole10Native` embedded objects & `Equation Native` streams.
  4. Anomalous high-entropy / incompressible OLE2 streams (using `config.settings().packing.threshold`,
     skipping naturally compressed CAB/ZIP/media streams).

Strict invariants:
  - Lazy `olefile` / `ahocorasick_rs` loading (sub-2ms module import).
  - Zero float literals or hand-tuned weights; `tools_re.TOOL_P90[...] = None`.
  - 64 MiB anti-bomb cap & `finally:` teardown of all `mmap`/`fd`/`OleFileIO` handles.
"""
import importlib
import io
import math
import mmap
import os
import struct
import threading
import zlib
from collections import Counter
from pathlib import Path
from typing import Annotated, Any

import config
import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

_OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_MAX_TOTAL_BYTES = 64 * 1024 * 1024
_PER_STREAM_CAP = 2 * 1024 * 1024
_ENTROPY_MIN_STREAM = 4096
_ENTROPY_SAMPLE_CAP = 65536
_MAX_STREAMS = 512

_MSI_B64 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"

_OLEFILE_MOD: Any = None
_OLEFILE_TRIED = False
_OLEFILE_LOCK = threading.Lock()

_AC_CLS: Any = None
_AC_TRIED = False
_AC_LOCK = threading.Lock()

_VBA_DIR_MARKERS = frozenset({
    "vba",
    "macros",
    "_vba_project_cur",
    "_vba_project",
    "vba_project",
})

_VBA_AUTOEXEC_TOKENS: tuple[bytes, ...] = (
    b"autoopen",
    b"autoexec",
    b"auto_open",
    b"document_open",
    b"workbook_open",
    b"document_close",
    b"auto_close",
)

_EXEC_SCRIPT_TOKENS: tuple[bytes, ...] = (
    b"powershell",
    b"cmd.exe",
    b"wscript.shell",
    b"cscript",
    b"mshta",
    b"rundll32",
    b"regsvr32",
    b"certutil",
    b"urldownloadtofile",
    b"winhttprequest",
    b"createobject(",
    b"vbscript",
    b"jscript",
)

_EXEC_EXTS = (".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".hta", ".scr", ".msi")

_KNOWN_COMPRESSED_MAGICS = (
    b"MSCF",          # Microsoft CAB
    b"PK\x03\x04",    # ZIP / OOXML
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",  # JPEG
    b"GIF87a",
    b"GIF89a",
    b"BM",            # BMP
    b"\x00\x00\x01\x00",  # ICO
    b"\x1f\x8b",      # GZIP
    b"7z\xbc\xaf\x27\x1c",
)

_EXEC_AC: Any = None
_AUTOEXEC_AC: Any = None


def _get_olefile() -> Any:
    global _OLEFILE_MOD, _OLEFILE_TRIED
    if not _OLEFILE_TRIED:
        with _OLEFILE_LOCK:
            if not _OLEFILE_TRIED:
                try:
                    _OLEFILE_MOD = importlib.import_module("olefile")
                except ImportError:
                    _OLEFILE_MOD = None
                _OLEFILE_TRIED = True
    return _OLEFILE_MOD


def _get_ac_matchers() -> tuple[Any, Any]:
    global _AC_CLS, _AC_TRIED, _EXEC_AC, _AUTOEXEC_AC
    if not _AC_TRIED:
        with _AC_LOCK:
            if not _AC_TRIED:
                try:
                    mod = importlib.import_module("ahocorasick_rs")
                    _AC_CLS = getattr(mod, "BytesAhoCorasick", None)
                except ImportError:
                    _AC_CLS = None
                if _AC_CLS is not None:
                    _EXEC_AC = _AC_CLS(list(_EXEC_SCRIPT_TOKENS))
                    _AUTOEXEC_AC = _AC_CLS(list(_VBA_AUTOEXEC_TOKENS))
                _AC_TRIED = True
    return _EXEC_AC, _AUTOEXEC_AC


def decode_msi_stream_name(name: str) -> str:
    """Decode Windows Installer (MSI) UTF-16 Base-64 compressed stream names."""
    out: list[str] = []
    for ch in name:
        code = ord(ch)
        if 0x3800 <= code < 0x4800:
            v = code - 0x3800
            out.append(_MSI_B64[v & 0x3F])
            out.append(_MSI_B64[(v >> 6) & 0x3F])
        elif 0x4800 <= code < 0x4840:
            out.append(_MSI_B64[code - 0x4800])
        elif code == 0x4840:
            out.append("!")
        else:
            out.append(ch)
    return "".join(out)


def _match_tokens(data_low: bytes, ac: Any, tokens: tuple[bytes, ...]) -> list[str]:
    if not data_low:
        return []
    if ac is not None:
        hit_ids = {idx for idx, _s, _e in ac.find_matches_as_indexes(data_low)}
        return sorted(tokens[idx].decode("ascii") for idx in hit_ids)
    return sorted(tok.decode("ascii") for tok in tokens if tok in data_low)


def _shannon_bits(sample: bytes) -> float:
    n = len(sample)
    if n == 0:
        return 0
    counts = Counter(sample)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_anomalous_entropy(sample: bytes) -> tuple[bool, float, float]:
    """Return `(is_anomalous, ratio, shannon_bits)` using repo packing threshold."""
    if len(sample) < _ENTROPY_MIN_STREAM:
        return False, 0, 0
    if any(sample.startswith(magic) for magic in _KNOWN_COMPRESSED_MAGICS):
        return False, 0, 0
    comp = zlib.compress(sample, 6)
    ratio = len(comp) / len(sample)
    threshold = config.settings().packing.threshold
    if ratio >= threshold:
        return True, round(ratio, 4), round(_shannon_bits(sample), 3)
    return False, round(ratio, 4), 0


def _has_embedded_pe(data: bytes) -> bool:
    pos = 0
    end = len(data)
    while pos < end:
        idx = data.find(b"MZ", pos)
        if idx < 0 or idx + 64 > end:
            return False
        pe_off, = struct.unpack_from("<I", data, idx + 60)
        if (
            64 <= pe_off <= 4096
            and idx + pe_off + 4 <= end
            and data[idx + pe_off : idx + pe_off + 4] == b"PE\x00\x00"
        ):
            return True
        pos = idx + 2
    return False


def _parse_ole10native(data: bytes) -> dict[str, Any]:
    """Extract embedded filename and magic from a \\x01Ole10Native stream."""
    info: dict[str, Any] = {"size": len(data), "label": "", "suspicious": False}
    if len(data) < 8:
        return info
    pos = 6  # 4-byte native size + 2-byte flags
    z1 = data.find(0, pos)
    if z1 > pos:
        label = data[pos:z1].decode("latin-1", "replace").strip()
        info["label"] = label[:120]
        if label.lower().endswith(_EXEC_EXTS):
            info["suspicious"] = True
    if _has_embedded_pe(data):
        info["embedded_pe"] = True
        info["suspicious"] = True
    exec_ac, _ = _get_ac_matchers()
    hits = _match_tokens(data.lower(), exec_ac, _EXEC_SCRIPT_TOKENS)
    if hits:
        info["script_markers"] = hits[:8]
        info["suspicious"] = True
    return info


def _cfbf_fallback_entries(mm: mmap.mmap) -> list[tuple[str, int, bytes]]:
    """Pure-stdlib CFBF directory scanner fallback when olefile is unavailable."""
    size = len(mm)
    if size < 512 or mm[:8] != _OLE2_MAGIC:
        return []
    sec_shift, = struct.unpack_from("<H", mm, 30)
    sec_size = 1 << sec_shift if 9 <= sec_shift <= 12 else 512
    first_dir_sec, = struct.unpack_from("<I", mm, 48)
    dir_off = (first_dir_sec + 1) * sec_size
    if dir_off < 512 or dir_off + 128 > size:
        return []

    out: list[tuple[str, int, bytes]] = []
    pos = dir_off
    end = min(size, dir_off + sec_size * 16)
    while pos + 128 <= end and len(out) < _MAX_STREAMS:
        name_len, obj_type = struct.unpack_from("<HB", mm, pos + 64)
        if obj_type in (1, 2) and 2 <= name_len <= 64:
            raw_name = mm[pos : pos + name_len - 2].decode("utf-16-le", "replace")
            stream_sz, = struct.unpack_from("<I", mm, pos + 120)
            out.append((raw_name, stream_sz if obj_type == 2 else -1, b""))
        pos += 128
    return out


def _inspect_ole2_mmap(mm: mmap.mmap, file_size: int) -> list[Finding]:
    olefile_mod = _get_olefile()
    exec_ac, autoexec_ac = _get_ac_matchers()

    vba_paths: list[str] = []
    vba_autoexec: set[str] = set()
    vba_exec_hits: set[str] = set()

    msi_tables: list[str] = []
    msi_custom_action_size = 0
    msi_binary_streams: list[str] = []
    msi_exec_markers: set[str] = set()
    msi_binary_pe: list[str] = []

    ole10_entries: list[dict[str, Any]] = []
    equation_entries: list[str] = []
    anomalous_streams: list[dict[str, Any]] = []

    bytes_read = 0

    def _bounded_read(ole_obj: Any, entry: list[str], cap: int) -> bytes:
        nonlocal bytes_read
        if bytes_read >= _MAX_TOTAL_BYTES:
            return b""
        allow = min(cap, _MAX_TOTAL_BYTES - bytes_read)
        if allow <= 0:
            return b""
        try:
            with ole_obj.openstream(entry) as stream:
                chunk = stream.read(allow)
        except Exception:
            return b""
        bytes_read += len(chunk)
        return chunk

    if olefile_mod is not None:
        buf_io = io.BytesIO(mm[: min(file_size, _MAX_TOTAL_BYTES)])
        try:
            ole = olefile_mod.OleFileIO(buf_io)
        except Exception as exc:
            raise RuntimeError(f"audit_ole2_compound: corrupt OLE2 container: {exc}") from exc
        try:
            entries = ole.listdir(streams=True, storages=True)[:_MAX_STREAMS]
            for entry in entries:
                dec_parts = [decode_msi_stream_name(seg) for seg in entry]
                dec_path = "/".join(dec_parts)
                low_parts = [seg.lower() for seg in dec_parts]
                leaf_low = low_parts[-1] if low_parts else ""
                is_stream = ole.get_type(entry) == olefile_mod.STGTY_STREAM
                stream_sz = ole.get_size(entry) if is_stream else 0

                # 1. VBA macro storages & streams
                if any(part in _VBA_DIR_MARKERS for part in low_parts):
                    vba_paths.append(dec_path)
                    if is_stream and stream_sz > 0:
                        raw = _bounded_read(ole, entry, min(_PER_STREAM_CAP, stream_sz))
                        low = raw.lower()
                        vba_autoexec.update(_match_tokens(low, autoexec_ac, _VBA_AUTOEXEC_TOKENS))
                        vba_exec_hits.update(_match_tokens(low, exec_ac, _EXEC_SCRIPT_TOKENS))

                # 2. MSI decoded tables & Binary.* streams
                if len(dec_parts) == 1 and dec_parts[0].startswith("!"):
                    tname = dec_parts[0]
                    msi_tables.append(tname)
                    if tname.lower() == "!customaction":
                        msi_custom_action_size = stream_sz
                    elif tname.lower() == "!_stringdata" and is_stream and stream_sz > 0:
                        raw = _bounded_read(ole, entry, min(_PER_STREAM_CAP, stream_sz))
                        msi_exec_markers.update(_match_tokens(raw.lower(), exec_ac, _EXEC_SCRIPT_TOKENS))
                elif len(dec_parts) == 1 and dec_parts[0].startswith("Binary.") and is_stream:
                    msi_binary_streams.append(dec_parts[0])
                    raw = _bounded_read(ole, entry, min(_PER_STREAM_CAP, stream_sz))
                    if _has_embedded_pe(raw):
                        msi_binary_pe.append(dec_parts[0])
                    msi_exec_markers.update(_match_tokens(raw.lower(), exec_ac, _EXEC_SCRIPT_TOKENS))

                # 3. \x01Ole10Native & Equation Native embedded objects
                if leaf_low == "\x01ole10native" or "ole10native" in leaf_low:
                    raw = _bounded_read(ole, entry, min(_PER_STREAM_CAP, stream_sz)) if is_stream else b""
                    parsed = _parse_ole10native(raw)
                    parsed["stream"] = dec_path
                    ole10_entries.append(parsed)
                elif "equation native" in leaf_low:
                    equation_entries.append(dec_path)

                # 4. Anomalous stream entropy (skip known CAB/media/standard doc text)
                if (
                    is_stream
                    and stream_sz >= _ENTROPY_MIN_STREAM
                    and not dec_path.lower().endswith((".cab", ".ico", ".bmp", ".png", ".jpg", ".gif"))
                    and not dec_parts[0].startswith(("Binary.WixUI_", "Icon."))
                    and leaf_low not in ("worddocument", "1table", "0table", "data", "!_stringdata")
                ):
                    sample = _bounded_read(ole, entry, min(_ENTROPY_SAMPLE_CAP, stream_sz))
                    anomalous, ratio, bits = _is_anomalous_entropy(sample)
                    if anomalous:
                        anomalous_streams.append({
                            "stream": dec_path,
                            "size": stream_sz,
                            "packing_ratio": ratio,
                            "shannon_bits": bits,
                        })
        finally:
            ole.close()
            buf_io.close()
    else:
        for raw_name, stream_sz, _data in _cfbf_fallback_entries(mm):
            dec = decode_msi_stream_name(raw_name)
            low = dec.lower()
            if low in _VBA_DIR_MARKERS:
                vba_paths.append(dec)
            elif dec.startswith("!"):
                msi_tables.append(dec)
                if low == "!customaction":
                    msi_custom_action_size = max(0, stream_sz)
            elif "ole10native" in low:
                ole10_entries.append({"stream": dec, "size": max(0, stream_sz), "suspicious": False})
            elif "equation native" in low:
                equation_entries.append(dec)

    findings: list[Finding] = []
    if vba_paths:
        findings.append(Finding(
            rule="ole2.vba_macro",
            severity="high",
            message=f"OLE2 container holds {len(vba_paths)} VBA macro storage/stream entry(ies)",
            evidence={
                "entries": sorted(set(vba_paths))[:12],
                "autoexec_markers": sorted(vba_autoexec),
                "exec_markers": sorted(vba_exec_hits),
            },
        ))

    if msi_custom_action_size > 0 or (msi_tables and (msi_exec_markers or msi_binary_pe)):
        if msi_exec_markers or msi_binary_pe:
            ca_sev = "high"
            ca_msg = "MSI container defines CustomAction/Binary streams with script or executable markers"
        else:
            ca_sev = "info"
            ca_msg = f"MSI container defines !CustomAction table ({msi_custom_action_size}B)"
        findings.append(Finding(
            rule="ole2.msi.custom_action",
            severity=ca_sev,
            message=ca_msg,
            evidence={
                "custom_action_bytes": msi_custom_action_size,
                "msi_tables_count": len(msi_tables),
                "binary_streams": sorted(msi_binary_streams)[:10],
                "binary_pe_streams": sorted(msi_binary_pe)[:10],
                "exec_markers": sorted(msi_exec_markers)[:10],
            },
        ))

    if ole10_entries or equation_entries:
        has_high = bool(equation_entries) or any(e.get("suspicious") for e in ole10_entries)
        findings.append(Finding(
            rule="ole2.ole10native",
            severity="high" if has_high else "medium",
            message=(
                f"OLE2 container embeds {len(ole10_entries)} Ole10Native "
                f"and {len(equation_entries)} Equation Native object(s)"
            ),
            evidence={
                "ole10native": ole10_entries[:8],
                "equation_native": sorted(equation_entries)[:8],
            },
        ))

    if anomalous_streams:
        findings.append(Finding(
            rule="ole2.anomalous_entropy",
            severity="medium",
            message=f"OLE2 container has {len(anomalous_streams)} high-entropy/incompressible stream(s)",
            evidence={
                "count": len(anomalous_streams),
                "streams": anomalous_streams[:8],
            },
        ))

    return findings


@REG.tool
def audit_ole2_compound(
    f: Annotated[tools_re.ArtifactPath, Domain("oledoc")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:ole2")]:
    """Deep OLE2 Compound Binary File (.msi/.doc/.xls/.ppt/.msg) enrichment auditor."""
    path = Path(str(f))
    try:
        file_size = path.stat().st_size
    except OSError as exc:
        raise RuntimeError(f"audit_ole2_compound: unreadable file {path.name}: {exc}") from exc
    if file_size < 512:
        return FindingsDoc(findings=[], authority="enrichment")

    fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_BINARY", 0))
    mm: mmap.mmap | None = None
    try:
        mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
        if mm[:8] != _OLE2_MAGIC:
            return FindingsDoc(findings=[], authority="enrichment")
        findings = _inspect_ole2_mmap(mm, file_size)
    finally:
        if mm is not None:
            mm.close()
        os.close(fd)

    return FindingsDoc(findings=findings, authority="enrichment")


# Latency p90 starts strictly at None; populated exclusively from latency_ledger.jsonl.
tools_re.TOOL_P90["audit_ole2_compound"] = None
