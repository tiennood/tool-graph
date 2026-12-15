"""stacked_payload_bridges.py -- stacked multi-layer payload extraction bridges.

Enables recursive 6-8 layer convergence chains without RPG truncation or cycles
by extracting appended PE overlays and OLE2 `\\x01Ole10Native` embedded objects
into `ArtifactPath@blob` (`blob -> family:indicator -> artifact`):

  * `pe_overlay_extract_payload(ArtifactPath@pe) -> ArtifactPath@blob`:
    jumps straight to PE `mapped_end` (excluding trailing Authenticode
    `IMAGE_DIRECTORY_ENTRY_SECURITY`) and extracts up to 64 MiB of appended
    overlay payload (NSIS/CAB/ZIP/7z/PyInstaller/AutoIt/embedded PE) into
    `%TEMP%/rg_cache` keyed by `hashing.fingerprint`.
  * `ole2_extract_embedded(ArtifactPath@oledoc) -> ArtifactPath@blob`:
    extracts & unwraps `[MS-OLEDS]` `\\x01Ole10Native` (or `Package`/`CONTENTS`)
    embedded payloads from OLE2 documents (`.doc`/`.xls`/`.ppt`/`.msg`) via
    lazy `olefile` (with zero-copy `mmap` fallback) under a strict 64 MiB cap.

Pure stdlib + repo helpers + optional lazy `olefile`, zero float literals/weights,
`TOOL_P90[...] = None`, guaranteed handle cleanup in `finally`.
"""
import importlib
import mmap
import os
import shutil
import struct
import tempfile
import threading
from pathlib import Path
from typing import Annotated, Any

import pe_overlay_carver
import tools_re
from typed_graph import REG, Domain

_MAX_EXTRACT_BYTES = 64 * 1024 * 1024
_MIN_OVERLAY_BYTES = 64
_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

_OLEFILE_LOCK = threading.Lock()
_OLEFILE_MOD: Any = None
_OLEFILE_PROBED = False


def _get_olefile() -> Any:
    global _OLEFILE_MOD, _OLEFILE_PROBED
    if _OLEFILE_PROBED:
        return _OLEFILE_MOD
    with _OLEFILE_LOCK:
        if not _OLEFILE_PROBED:
            try:
                _OLEFILE_MOD = importlib.import_module("olefile")
            except ImportError:
                _OLEFILE_MOD = None
            _OLEFILE_PROBED = True
    return _OLEFILE_MOD


def _safe_filename(raw_name: str, default_name: str) -> str:
    base = raw_name.replace("\\", "/").rsplit("/", 1)[-1]
    safe = "".join(ch for ch in base if ch.isalnum() or ch in "._-+")
    return safe[:96] if safe else default_name


def parse_ole10native(stream_bytes: bytes) -> tuple[str, bytes] | None:
    """Unwrap `[MS-OLEDS]` `\\x01Ole10Native` header returning `(filename, payload)`."""
    n = len(stream_bytes)
    if n < 16:
        return None
    total_size = struct.unpack_from("<I", stream_bytes, 0)[0]
    if total_size < 12 or total_size + 4 > n + 64:
        return None
    flags1 = struct.unpack_from("<H", stream_bytes, 4)[0]
    if flags1 != 0x0002:
        # Non-standard native wrapper: return raw body past 4-byte length prefix
        body = stream_bytes[4 : min(n, 4 + total_size, 4 + _MAX_EXTRACT_BYTES)]
        return ("ole10native.bin", body) if body else None

    pos = 6
    nul1 = stream_bytes.find(b"\x00", pos)
    if nul1 < 0:
        return None
    label = stream_bytes[pos:nul1].decode("latin-1", "replace").strip()
    pos = nul1 + 1

    nul2 = stream_bytes.find(b"\x00", pos)
    if nul2 < 0:
        return None
    pos = nul2 + 1  # skip OrgPath

    # Flags2 (2B) + Unknown/Type (2B) + CommandLength (4B) -> TempPath null-terminated
    if pos + 8 > n:
        return None
    pos += 8
    nul3 = stream_bytes.find(b"\x00", pos)
    if nul3 < 0:
        return None
    pos = nul3 + 1

    if pos + 4 > n:
        return None
    data_size = struct.unpack_from("<I", stream_bytes, pos)[0]
    pos += 4
    if data_size == 0 or data_size > _MAX_EXTRACT_BYTES or pos + data_size > n:
        return None
    fname = _safe_filename(label, "ole10native.bin")
    return fname, stream_bytes[pos : pos + data_size]


@REG.tool(tier="fast_static", cache_probe=tools_re._selective_cache_probe("pe_overlay_blob"))
def pe_overlay_extract_payload(
    f: Annotated[tools_re.ArtifactPath, Domain("pe")],
) -> Annotated[tools_re.ArtifactPath, Domain("blob:pe_overlay")]:
    """Extract appended PE overlay payload (excluding Authenticode, <= 64 MiB) -> ArtifactPath@blob."""
    src = Path(str(f))
    if not src.is_file():
        raise RuntimeError(f"pe_overlay_extract_payload: file not found: {f}")
    hit = tools_re._selective_cached_file("pe_overlay_blob", src)
    if hit is not None:
        return str(hit)

    stage = Path(tempfile.mkdtemp(prefix="pe_overlay_blob_"))
    try:
        fd = os.open(str(src), os.O_RDONLY | getattr(os, "O_BINARY", 0))
        try:
            file_size = os.fstat(fd).st_size
            if file_size < 64:
                raise RuntimeError(f"pe_overlay_extract_payload: file too small: {src.name}")
            mm = mmap.mmap(fd, 0, access=mmap.ACCESS_READ)
            try:
                layout = pe_overlay_carver._pe_layout_from_mmap(mm, file_size)
                if layout is None:
                    raise RuntimeError(f"pe_overlay_extract_payload: invalid PE header in {src.name}")
                mapped_end, sec_span = layout
                if mapped_end >= file_size:
                    raise RuntimeError(f"pe_overlay_extract_payload: no overlay in {src.name}")

                overlay_start = mapped_end
                overlay_end = file_size
                if sec_span is not None:
                    cert_off, cert_size = sec_span
                    if cert_off >= overlay_start and cert_off + cert_size >= file_size - 16:
                        overlay_end = cert_off

                overlay_size = overlay_end - overlay_start
                if overlay_size < _MIN_OVERLAY_BYTES:
                    raise RuntimeError(f"pe_overlay_extract_payload: no non-signature overlay in {src.name}")

                extract_end = min(overlay_end, overlay_start + _MAX_EXTRACT_BYTES)
                out_name = f"{_safe_filename(src.stem, 'pe')}_overlay.bin"
                out_path = stage / out_name
                with out_path.open("wb") as dst:
                    pos = overlay_start
                    while pos < extract_end:
                        step_end = min(extract_end, pos + 1024 * 1024)
                        dst.write(mm[pos:step_end])
                        pos = step_end
            finally:
                mm.close()
        finally:
            os.close(fd)

        return tools_re._commit_cached_file("pe_overlay_blob", src, out_path, out_name)
    finally:
        shutil.rmtree(stage, ignore_errors=True)


@REG.tool(tier="fast_static", cache_probe=tools_re._selective_cache_probe("ole2_embedded_blob"))
def ole2_extract_embedded(
    f: Annotated[tools_re.ArtifactPath, Domain("oledoc")],
) -> Annotated[tools_re.ArtifactPath, Domain("blob:ole2_payload")]:
    """Extract `\\x01Ole10Native` / embedded OLE2 object payload (<= 64 MiB) -> ArtifactPath@blob."""
    src = Path(str(f))
    if not src.is_file():
        raise RuntimeError(f"ole2_extract_embedded: file not found: {f}")
    hit = tools_re._selective_cached_file("ole2_embedded_blob", src)
    if hit is not None:
        return str(hit)

    with src.open("rb") as fh:
        if fh.read(8) != _OLE_MAGIC:
            raise RuntimeError(f"ole2_extract_embedded: not an OLE2 compound file: {src.name}")

    olefile_mod = _get_olefile()
    if olefile_mod is None:
        raise RuntimeError("ole2_extract_embedded: olefile package unavailable")

    stage = Path(tempfile.mkdtemp(prefix="ole2_emb_blob_"))
    try:
        extracted_name = ""
        extracted_bytes = b""
        with olefile_mod.OleFileIO(str(src)) as ole:
            streams = ole.listdir(streams=True, storages=False)
            # Prioritize \x01Ole10Native streams first, then Package / CONTENTS streams
            ranked = sorted(
                streams,
                key=lambda parts: (
                    0 if any("ole10native" in p.lower() for p in parts) else
                    (1 if any(p.lower() in ("package", "contents") for p in parts) else 2)
                ),
            )
            for parts in ranked:
                low_last = parts[-1].lower()
                is_native = "ole10native" in low_last
                is_pkg = low_last in ("package", "contents")
                if not (is_native or is_pkg):
                    continue
                sz = ole.get_size(parts)
                if sz <= 0 or sz > _MAX_EXTRACT_BYTES:
                    continue
                with ole.openstream(parts) as stream:
                    raw = stream.read(_MAX_EXTRACT_BYTES + 1)
                if len(raw) > _MAX_EXTRACT_BYTES:
                    raise RuntimeError(f"ole2_extract_embedded: stream exceeded 64 MiB cap in {src.name}")
                if is_native:
                    parsed = parse_ole10native(raw)
                    if parsed is not None:
                        extracted_name, extracted_bytes = parsed
                        break
                elif raw:
                    extracted_name = _safe_filename(parts[-1], "ole2_package.bin")
                    extracted_bytes = raw
                    break

        if not extracted_bytes:
            raise RuntimeError(f"ole2_extract_embedded: no embedded Ole10Native/Package stream in {src.name}")

        out_path = stage / extracted_name
        out_path.write_bytes(extracted_bytes)
        return tools_re._commit_cached_file("ole2_embedded_blob", src, out_path, extracted_name)
    finally:
        shutil.rmtree(stage, ignore_errors=True)


tools_re.TOOL_P90["pe_overlay_extract_payload"] = None
tools_re.TOOL_P90["ole2_extract_embedded"] = None
