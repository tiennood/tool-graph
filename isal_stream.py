"""isal_stream.py -- Intel ISA-L / zlib-ng AVX2 DEFLATE & gzip stream accelerators.

Provides drop-in accelerated helpers (`fast_gzip_open`, `fast_decompress`,
`fast_compress`, `backend_name`) prioritizing:
  1. `isal` (Intel ISA-L assembly DEFLATE / `isal.igzip` / `isal.isal_zlib`)
  2. `zlib_ng` (AVX2 `zlib_ng.gzip_ng` / `zlib_ng.zlib_ng`)
  3. Python stdlib `gzip` / `zlib` fallback

Pure helper module (no `@REG.tool` nodes, zero weights, thread-safe, GIL-releasing).
"""
import gzip
import importlib
import os
import threading
import zlib
from typing import Any

_INIT_LOCK = threading.Lock()
_LOADED = False
_BACKEND = "stdlib"
_ISAL_IGZIP: Any = None
_ISAL_ZLIB: Any = None
_GZIP_NG: Any = None
_ZLIB_NG: Any = None


def _ensure_loaded() -> None:
    global _LOADED, _BACKEND, _ISAL_IGZIP, _ISAL_ZLIB, _GZIP_NG, _ZLIB_NG
    if _LOADED:
        return
    with _INIT_LOCK:
        if _LOADED:
            return
        try:
            _ISAL_IGZIP = importlib.import_module("isal.igzip")
            _ISAL_ZLIB = importlib.import_module("isal.isal_zlib")
        except ImportError:
            _ISAL_IGZIP = None
            _ISAL_ZLIB = None
        try:
            _GZIP_NG = importlib.import_module("zlib_ng.gzip_ng")
            _ZLIB_NG = importlib.import_module("zlib_ng.zlib_ng")
        except ImportError:
            _GZIP_NG = None
            _ZLIB_NG = None

        if _ISAL_IGZIP is not None and _ISAL_ZLIB is not None:
            _BACKEND = "isal"
        elif _GZIP_NG is not None and _ZLIB_NG is not None:
            _BACKEND = "zlib_ng"
        else:
            _BACKEND = "stdlib"
        _LOADED = True


def backend_name() -> str:
    """Return active DEFLATE backend: 'isal', 'zlib_ng', or 'stdlib'."""
    _ensure_loaded()
    return _BACKEND


def fast_gzip_open(
    path: str | os.PathLike[str],
    mode: str = "rb",
    *,
    compresslevel: int | None = None,
    **kwargs: Any,
):
    """Open a gzip file using Intel ISA-L (`isal.igzip`), `zlib_ng`, or stdlib `gzip`."""
    _ensure_loaded()
    if _ISAL_IGZIP is not None and (compresslevel is None or 0 <= compresslevel <= 3):
        if compresslevel is None:
            return _ISAL_IGZIP.open(path, mode=mode, **kwargs)
        return _ISAL_IGZIP.open(path, mode=mode, compresslevel=compresslevel, **kwargs)
    if _GZIP_NG is not None:
        if compresslevel is None:
            return _GZIP_NG.open(path, mode=mode, **kwargs)
        return _GZIP_NG.open(path, mode=mode, compresslevel=compresslevel, **kwargs)
    if compresslevel is None:
        return gzip.open(path, mode=mode, **kwargs)
    return gzip.open(path, mode=mode, compresslevel=compresslevel, **kwargs)


def fast_decompress(
    data: bytes | bytearray | memoryview,
    wbits: int = zlib.MAX_WBITS,
    bufsize: int = zlib.DEF_BUF_SIZE,
) -> bytes:
    """Decompress zlib/raw-deflate/gzip bytes via ISA-L -> zlib-ng -> stdlib zlib."""
    _ensure_loaded()
    if _ISAL_ZLIB is not None:
        return _ISAL_ZLIB.decompress(data, wbits, bufsize)
    if _ZLIB_NG is not None:
        return _ZLIB_NG.decompress(data, wbits, bufsize)
    return zlib.decompress(data, wbits, bufsize)


def fast_compress(
    data: bytes | bytearray | memoryview,
    level: int = -1,
    wbits: int = zlib.MAX_WBITS,
) -> bytes:
    """Compress bytes via ISA-L (levels -1..3), zlib-ng (all levels 0..9), or stdlib zlib."""
    _ensure_loaded()
    if _ISAL_ZLIB is not None and -1 <= level <= 3:
        eff_level = _ISAL_ZLIB.ISAL_DEFAULT_COMPRESSION if level == -1 else level
        return _ISAL_ZLIB.compress(data, level=eff_level, wbits=wbits)
    if _ZLIB_NG is not None:
        return _ZLIB_NG.compress(data, level=level, wbits=wbits)
    return zlib.compress(data, level=level, wbits=wbits)
