"""recursive_bridges.py -- bounded recursive container extraction bridges.

Provides two selective `@REG.tool` extraction bridges with strict 64 MiB
anti-decompression-bomb caps, zip-slip / path-traversal guards, `%TEMP%/rg_cache`
content-hash caching, and guaranteed handle cleanup on Windows:

  * `unix_archive_extract_elf`: streams `.deb` (`data.tar.{xz,zst,gz,bz2}`) and
    `.tar.{xz,zst,bz2,gz}` archives and extracts the first valid `\\x7fELF` binary.
  * `carve_embedded_pe`: delegates to `stream_carver.carve_first_embedded_pe_or_elf`
    (strictly `offset > 0`, 64 MiB cap) to extract embedded PE payloads from
    polyglots and binary blobs.

Pure stdlib + already-installed native libs (`zstandard`, `isal_stream`),
zero float literals/weights, `TOOL_P90[...] = None`.
"""
import bz2
import gzip
import importlib
import logging
import lzma
import shutil
import struct
import tarfile
import tempfile
import threading
from pathlib import Path
from typing import Annotated, Any

import stream_carver
import tools_re
from typed_graph import REG, Domain

try:
    import isal_stream as _isal_stream
except ImportError:  # pragma: no cover
    _isal_stream = None

tools_re.SEMANTIC_DOMAINS.setdefault("unix_archive", "family:archive")
tools_re.SEMANTIC_DOMAINS.setdefault("pe:carved", "pe")

_AR_MAGIC = b"!<arch>\n"
_XZ_MAGIC = b"\xfd7zXZ\x00"
_ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
_BZ2_MAGIC = b"BZh"
_GZIP_MAGIC = b"\x1f\x8b"
_ELF_MAGIC = b"\x7fELF"

_MAX_STREAM_BYTES = 64 * 1024 * 1024
_MAX_TAR_MEMBERS = 4096
_COPY_CHUNK = 256 * 1024

_ZSTD_LOCK = threading.Lock()
_ZSTD_MOD: Any = None
_ZSTD_PROBED = False


def _get_zstd() -> Any:
    global _ZSTD_MOD, _ZSTD_PROBED
    if _ZSTD_PROBED:
        return _ZSTD_MOD
    with _ZSTD_LOCK:
        if not _ZSTD_PROBED:
            try:
                _ZSTD_MOD = importlib.import_module("zstandard")
            except ImportError:
                _ZSTD_MOD = None
            _ZSTD_PROBED = True
    return _ZSTD_MOD


class _StreamCapExceeded(RuntimeError):
    pass


class _BoundedStream:
    """Wraps a binary stream with a hard cumulative byte cap (anti-bomb guard)."""

    __slots__ = ("_raw", "_cap", "_read_total")

    def __init__(self, raw: Any, cap: int = _MAX_STREAM_BYTES) -> None:
        self._raw = raw
        self._cap = cap
        self._read_total = 0

    def read(self, size: int = -1) -> bytes:
        rem = self._cap - self._read_total
        if rem <= 0:
            extra = self._raw.read(1)
            if extra:
                raise _StreamCapExceeded(f"decompressed stream exceeded {self._cap} bytes")
            return b""
        want = rem + 1 if (size is None or size < 0) else min(size, rem + 1)
        chunk = self._raw.read(want)
        if not chunk:
            return b""
        self._read_total += len(chunk)
        if self._read_total > self._cap:
            raise _StreamCapExceeded(f"decompressed stream exceeded {self._cap} bytes")
        return chunk


def _safe_tar_member(member_name: str) -> str | None:
    """Validate tar member path (no traversal/absolute/NUL/drive) and return safe basename."""
    if not member_name or "\x00" in member_name:
        return None
    norm = member_name.replace("\\", "/")
    if norm.startswith("/"):
        return None
    parts = [p for p in norm.split("/") if p and p != "."]
    if not parts or ".." in parts or ":" in parts[0]:
        return None
    base = parts[-1]
    safe = "".join(ch for ch in base if ch.isalnum() or ch in "._-+")
    return safe[:120] if safe else "extracted.elf"


def _iter_ar_members(fh: Any) -> list[tuple[str, int, int]]:
    """Parse Unix AR archive (`.deb`) returning [(name, data_offset, size), ...]."""
    magic = fh.read(8)
    if magic != _AR_MAGIC:
        return []
    members: list[tuple[str, int, int]] = []
    while len(members) < 64:
        hdr = fh.read(60)
        if len(hdr) < 60:
            break
        if hdr[58:60] != b"`\n":
            break
        raw_name = hdr[:16].decode("ascii", "replace").strip()
        if raw_name.endswith("/"):
            raw_name = raw_name[:-1]
        try:
            size = int(hdr[48:58].decode("ascii", "replace").strip())
        except ValueError:
            break
        if size < 0:
            break
        data_off = fh.tell()
        members.append((raw_name, data_off, size))
        next_off = data_off + size + (size & 1)
        fh.seek(next_off)
    return members


class _SliceStream:
    """Read-only bounded view over [offset, offset + size) of an open binary file."""

    __slots__ = ("_fh", "_remaining")

    def __init__(self, fh: Any, offset: int, size: int) -> None:
        self._fh = fh
        self._fh.seek(offset)
        self._remaining = size

    def read(self, size: int = -1) -> bytes:
        if self._remaining <= 0:
            return b""
        want = self._remaining if (size is None or size < 0) else min(size, self._remaining)
        data = self._fh.read(want)
        self._remaining -= len(data)
        return data


def _open_decompressed_stream(raw_stream: Any, head: bytes, name_hint: str) -> tuple[Any, list[Any]]:
    """Wrap `raw_stream` with the matching streaming decompressor; returns (stream, closables)."""
    closables: list[Any] = []
    if head.startswith(_XZ_MAGIC) or name_hint.endswith(".xz"):
        dec = lzma.LZMAFile(raw_stream, mode="rb")  # noqa: SIM115 -- closed by caller via closables
        closables.append(dec)
        return dec, closables
    if head.startswith(_BZ2_MAGIC) or name_hint.endswith(".bz2"):
        dec = bz2.BZ2File(raw_stream, mode="rb")
        closables.append(dec)
        return dec, closables
    if head.startswith(_GZIP_MAGIC) or name_hint.endswith(".gz"):
        if _isal_stream is not None:
            dec = _isal_stream.fast_gzip_open(raw_stream, mode="rb")
        else:
            dec = gzip.GzipFile(fileobj=raw_stream, mode="rb")
        closables.append(dec)
        return dec, closables
    if head.startswith(_ZSTD_MAGIC) or name_hint.endswith(".zst"):
        zstd = _get_zstd()
        if zstd is None:
            raise RuntimeError("unix_archive_extract_elf: zstandard package required for .zst archives")
        dctx = zstd.ZstdDecompressor()
        reader = dctx.stream_reader(raw_stream)
        closables.append(reader)
        return reader, closables
    return raw_stream, closables


def _extract_first_elf_from_tar_stream(raw_stream: Any, stage: Path) -> Path | None:
    bounded = _BoundedStream(raw_stream, _MAX_STREAM_BYTES)
    scanned = 0
    with tarfile.open(fileobj=bounded, mode="r|") as tf:
        for member in tf:
            if scanned >= _MAX_TAR_MEMBERS:
                break
            scanned += 1
            if not member.isfile() or member.issym() or member.islnk():
                continue
            if member.size < 52 or member.size > _MAX_STREAM_BYTES:
                continue
            safe_name = _safe_tar_member(member.name or "")
            if safe_name is None:
                continue
            extracted = tf.extractfile(member)
            if extracted is None:
                continue
            head = extracted.read(6)
            if len(head) < 6 or head[:4] != _ELF_MAGIC or head[4] not in (1, 2) or head[5] not in (1, 2):
                continue
            out_path = stage / safe_name
            written = len(head)
            with out_path.open("wb") as dst:
                dst.write(head)
                while True:
                    chunk = extracted.read(_COPY_CHUNK)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > _MAX_STREAM_BYTES:
                        raise _StreamCapExceeded(f"extracted ELF exceeded {_MAX_STREAM_BYTES} bytes")
                    dst.write(chunk)
            return out_path
    return None


@REG.tool(tier="fast_static", cache_probe=tools_re._selective_cache_probe("unix_archive_elf"))
def unix_archive_extract_elf(
    f: Annotated[tools_re.ArtifactPath, Domain("unix_archive")],
) -> Annotated[tools_re.ArtifactPath, Domain("elf")]:
    """Stream .deb / .tar.{xz,zst,bz2,gz} (64 MiB cap) and extract first valid ELF binary."""
    src = Path(str(f))
    if not src.is_file():
        raise RuntimeError(f"unix_archive_extract_elf: file not found: {f}")
    hit = tools_re._selective_cached_file("unix_archive_elf", src)
    if hit is not None:
        return str(hit)

    stage = Path(tempfile.mkdtemp(prefix="unix_arch_elf_"))
    try:
        with src.open("rb") as fh:
            head = fh.read(8)
            fh.seek(0)
            extracted_path: Path | None = None
            if head == _AR_MAGIC:
                members = _iter_ar_members(fh)
                data_members = [m for m in members if m[0].startswith("data.tar")]
                for m_name, m_off, m_size in data_members:
                    if m_size <= 0 or m_size > _MAX_STREAM_BYTES:
                        continue
                    fh.seek(m_off)
                    m_head = fh.read(8)
                    slice_stream = _SliceStream(fh, m_off, m_size)
                    dec_stream, closables = _open_decompressed_stream(slice_stream, m_head, m_name.lower())
                    try:
                        extracted_path = _extract_first_elf_from_tar_stream(dec_stream, stage)
                    finally:
                        for obj in reversed(closables):
                            try:
                                obj.close()
                            except Exception as exc:  # noqa: BLE001
                                logging.getLogger(__name__).debug("decompressed stream close failed: %s", exc)
                    if extracted_path is not None:
                        break
            else:
                dec_stream, closables = _open_decompressed_stream(fh, head, src.name.lower())
                try:
                    extracted_path = _extract_first_elf_from_tar_stream(dec_stream, stage)
                finally:
                    for obj in reversed(closables):
                        try:
                            obj.close()
                        except Exception as exc:  # noqa: BLE001
                            logging.getLogger(__name__).debug("decompressed stream close failed: %s", exc)

            if extracted_path is None:
                raise RuntimeError(f"unix_archive_extract_elf: no valid ELF binary found in {src.name}")
            return tools_re._commit_cached_file("unix_archive_elf", src, extracted_path, extracted_path.name)
    finally:
        shutil.rmtree(stage, ignore_errors=True)


@REG.tool(tier="fast_static", cache_probe=tools_re._selective_cache_probe("carve_pe"))
def carve_embedded_pe(
    f: Annotated[tools_re.ArtifactPath, Domain("blob")],
) -> Annotated[tools_re.ArtifactPath, Domain("pe:carved")]:
    """Carve first embedded PE payload (offset > 0, 64 MiB cap) from polyglots/blobs."""
    src = Path(str(f))
    if not src.is_file():
        raise RuntimeError(f"carve_embedded_pe: file not found: {f}")
    hit = tools_re._selective_cached_file("carve_pe", src)
    if hit is not None:
        return str(hit)

    stage = Path(tempfile.mkdtemp(prefix="carve_pe_"))
    try:
        carved = stream_carver.carve_first_embedded_pe_or_elf(src, out_dir=stage)
        if carved is None or carved[0] != "pe":
            raise RuntimeError(f"carve_embedded_pe: no embedded PE payload found in {src.name}")
        carved_path = Path(carved[1])
        if not carved_path.is_file():
            raise RuntimeError(f"carve_embedded_pe: carved output missing for {src.name}")
        sz = carved_path.stat().st_size
        if sz < 64 or sz > _MAX_STREAM_BYTES:
            raise RuntimeError(f"carve_embedded_pe: carved PE size {sz} out of bounds")
        with carved_path.open("rb") as fh:
            dos = fh.read(64)
            if len(dos) < 64 or dos[:2] != b"MZ":
                raise RuntimeError(f"carve_embedded_pe: invalid MZ header in {src.name}")
            e_lfanew = struct.unpack_from("<I", dos, 60)[0]
            if e_lfanew < 64 or e_lfanew + 4 > sz:
                raise RuntimeError(f"carve_embedded_pe: invalid e_lfanew in {src.name}")
            fh.seek(e_lfanew)
            if fh.read(4) != b"PE\x00\x00":
                raise RuntimeError(f"carve_embedded_pe: invalid PE signature in {src.name}")
        return tools_re._commit_cached_file("carve_pe", src, carved_path, carved_path.name)
    finally:
        shutil.rmtree(stage, ignore_errors=True)


tools_re.TOOL_P90["unix_archive_extract_elf"] = None
tools_re.TOOL_P90["carve_embedded_pe"] = None
