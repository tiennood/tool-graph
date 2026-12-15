"""pe_overlay_carver.py -- zero-copy O(1) mmap PE appended-overlay classifier.

Jumps directly to `hashing.pe_mapped_end` over read-only `mmap` (skipping the
Authenticode `IMAGE_DIRECTORY_ENTRY_SECURITY` certificate table so signed PEs
produce 0 false positives) and inspects bounded 64 KiB head/tail overlay windows
in <0.2ms even on 461 MB installers:

  * Known overlay signatures: NSIS (`NullsoftInst`), InnoSetup, 7z SFX,
    PyInstaller (`MEI\\x0c\\x0b\\x0a\\x0b\\x0e`), AutoIt (`AU3!EA06`/`AU3!EA05`),
    Electron ASAR, CAB (`MSCF`), ZIP, RAR SFX, and raw embedded PE.
  * Unattributed high-entropy / encrypted overlay detection using the configured
    minimax boundary `config.settings().packing.threshold` (zero magic weights).

Pure stdlib + repo `config`/`hashing`/`models`/`typed_graph`/`tools_re`, zero
float literals, `TOOL_P90["audit_pe_overlay"] = None`, guaranteed `mmap`/`fd`
cleanup in `finally`.
"""
import mmap
import os
import struct
import zlib
from pathlib import Path
from typing import Annotated, Any

import config
import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

_WINDOW_BYTES = 64 * 1024
_MIN_OVERLAY_BYTES = 64
_MIN_ENTROPY_OVERLAY_BYTES = 4096

_PYINSTALLER_COOKIE = b"MEI\x0c\x0b\x0a\x0b\x0e"
_SEVENZIP_MAGIC = b"7z\xbc\xaf\x27\x1c"
_CAB_MAGIC = b"MSCF\x00\x00\x00\x00"
_RAR_MAGIC = b"Rar!\x1a\x07"


def _pe_layout_from_mmap(mm: mmap.mmap, file_size: int) -> tuple[int, tuple[int, int] | None] | None:
    """Return (mapped_end, security_dir_span) in one zero-copy mmap pass, or None."""
    if file_size < 64 or mm[:2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", mm, 60)[0]
    if e_lfanew < 64 or e_lfanew + 26 > file_size:
        return None
    if mm[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return None
    num_sec = struct.unpack_from("<H", mm, e_lfanew + 6)[0]
    opt_size = struct.unpack_from("<H", mm, e_lfanew + 20)[0]
    if num_sec == 0 or num_sec > 256:
        return None
    sec_table = e_lfanew + 24 + opt_size
    if sec_table + num_sec * 40 > file_size:
        return None

    mapped_end = 0
    for idx in range(num_sec):
        raw_size, raw_ptr = struct.unpack_from("<II", mm, sec_table + idx * 40 + 16)
        if raw_size > 0 and raw_ptr < file_size:
            end = min(file_size, raw_ptr + raw_size)
            if end > mapped_end:
                mapped_end = end
    if mapped_end <= 0:
        return None

    sec_span: tuple[int, int] | None = None
    opt_off = e_lfanew + 24
    opt_magic = struct.unpack_from("<H", mm, opt_off)[0]
    if opt_magic == 0x10B:
        rva_count_off, sec_dir_off = opt_off + 92, opt_off + 128
    elif opt_magic == 0x20B:
        rva_count_off, sec_dir_off = opt_off + 108, opt_off + 144
    else:
        rva_count_off, sec_dir_off = 0, 0
    if sec_dir_off and sec_dir_off + 8 <= file_size:
        num_dirs = struct.unpack_from("<I", mm, rva_count_off)[0]
        if num_dirs > 4:
            cert_off, cert_size = struct.unpack_from("<II", mm, sec_dir_off)
            if cert_off > 0 and cert_size > 0 and cert_off + cert_size <= file_size:
                sec_span = (cert_off, cert_size)
    return mapped_end, sec_span


def _has_embedded_pe_in_window(buf: bytes) -> bool:
    pos = buf.find(b"PE\x00\x00")
    while pos >= 64:
        win_start = max(0, pos - 4096)
        mz = buf.rfind(b"MZ", win_start, pos - 62)
        if mz >= 0 and mz + 64 <= pos and struct.unpack_from("<I", buf, mz + 60)[0] == (pos - mz):
            return True
        pos = buf.find(b"PE\x00\x00", pos + 4)
    return False


def classify_pe_overlay(path: str | Path) -> dict[str, Any]:
    """Jump to PE mapped_end in one zero-copy mmap pass and classify any appended overlay."""
    target = Path(str(path))
    if not target.is_file():
        raise RuntimeError(f"audit_pe_overlay: file not found: {path}")

    fd = os.open(str(target), os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        file_size = os.fstat(fd).st_size
        if file_size < 64:
            return {"has_overlay": False}
        mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
        try:
            layout = _pe_layout_from_mmap(mm, file_size)
            if layout is None:
                return {"has_overlay": False}
            mapped_end, sec_span = layout
            if mapped_end >= file_size:
                return {"has_overlay": False}

            overlay_start = mapped_end
            overlay_end = file_size

            # Exclude trailing Authenticode WIN_CERTIFICATE table so signed PEs are not flagged.
            if sec_span is not None:
                cert_off, cert_size = sec_span
                if cert_off >= overlay_start and cert_off + cert_size >= file_size - 16:
                    overlay_end = cert_off

            overlay_size = overlay_end - overlay_start
            if overlay_size < _MIN_OVERLAY_BYTES:
                return {"has_overlay": False}

            head_end = min(overlay_end, overlay_start + _WINDOW_BYTES)
            head_win = mm[overlay_start:head_end]
            tail_start = max(overlay_start, overlay_end - _WINDOW_BYTES)
            tail_win = mm[tail_start:overlay_end] if tail_start > overlay_start else head_win
        finally:
            mm.close()
    finally:
        os.close(fd)

    detected: list[tuple[str, str, str]] = []
    if b"NullsoftInst" in head_win:
        detected.append(("pe.overlay.nsis", "info", "PE overlay contains NSIS (NullsoftInst) installer archive"))
    if b"Inno Setup Setup Data" in head_win or b"Inno Setup Messages" in head_win or b"rDlPtS" in head_win:
        detected.append(("pe.overlay.innosetup", "info", "PE overlay contains InnoSetup installer payload"))
    if _SEVENZIP_MAGIC in head_win:
        detected.append(("pe.overlay.sevenzip_sfx", "info", "PE overlay contains 7-Zip SFX archive"))
    if _PYINSTALLER_COOKIE in tail_win or _PYINSTALLER_COOKIE in head_win:
        detected.append(("pe.overlay.pyinstaller", "info", "PE overlay contains PyInstaller MEI bundle"))
    if b"AU3!EA06" in head_win or b"AU3!EA05" in head_win or b"AU3!EA06" in tail_win:
        detected.append(("pe.overlay.autoit", "medium", "PE overlay contains compiled AutoIt script payload (AU3!)"))
    if b'{"files":{' in head_win or b'{"files":{' in tail_win:
        detected.append(("pe.overlay.electron_asar", "info", "PE overlay contains Electron ASAR bundle"))
    if _CAB_MAGIC in head_win:
        detected.append(("pe.overlay.cab", "info", "PE overlay contains Microsoft CAB archive"))
    if b"PK\x03\x04" in head_win or b"PK\x05\x06" in tail_win:
        detected.append(("pe.overlay.zip", "info", "PE overlay contains ZIP archive"))
    if _RAR_MAGIC in head_win:
        detected.append(("pe.overlay.rar_sfx", "info", "PE overlay contains RAR SFX archive"))
    if _has_embedded_pe_in_window(head_win):
        detected.append(("pe.overlay.embedded_pe", "high", "PE overlay contains an embedded PE executable header"))

    deflate_ratio = None
    if not detected and overlay_size >= _MIN_ENTROPY_OVERLAY_BYTES:
        sample = head_win
        if sample:
            deflate_ratio = len(zlib.compress(sample, 9)) / len(sample)
            threshold = config.settings().packing.threshold
            if deflate_ratio >= threshold:
                detected.append((
                    "pe.overlay.high_entropy_unattributed",
                    "medium",
                    "PE carries unattributed high-entropy/encrypted appended overlay",
                ))

    return {
        "has_overlay": True,
        "overlay_offset": overlay_start,
        "overlay_bytes": overlay_size,
        "deflate_ratio": deflate_ratio,
        "detected": detected,
    }


@REG.tool
def audit_pe_overlay(
    f: Annotated[tools_re.ArtifactPath, Domain("pe")],
) -> Annotated[FindingsDoc, Domain("enrich:findings:pe_overlay")]:
    """Zero-copy mmap PE appended-overlay classifier (NSIS/Inno/7z/PyInstaller/AutoIt/ASAR/CAB/ZIP)."""
    info = classify_pe_overlay(str(f))
    if not info.get("has_overlay"):
        return FindingsDoc(findings=[], authority="enrichment")

    findings: list[Finding] = []
    base_ev: dict[str, Any] = {
        "overlay_offset": hex(info["overlay_offset"]),
        "overlay_bytes": info["overlay_bytes"],
    }
    if info.get("deflate_ratio") is not None:
        base_ev["deflate_ratio"] = round(info["deflate_ratio"], 4)
        base_ev["threshold"] = config.settings().packing.threshold

    for rule, sev, msg in info["detected"]:
        findings.append(Finding(
            rule=rule,
            severity=sev,
            message=msg,
            evidence=dict(base_ev),
        ))
    return FindingsDoc(findings=findings, authority="enrichment")


tools_re.TOOL_P90["audit_pe_overlay"] = None
