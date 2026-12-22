"""content_cas.py -- thread-safe O(1) content-addressed in-memory result store.

Strelka/Bazel-style sub-0.2ms memoization for warm daemon and multi-file batch
scans:
  * `fast_artifact_digest(path)` computes an O(1) content identity for regular
    files using `(norm_path, size, mtime_ns)` -> cached SIMD `xxh3_128` /
    `blake3` (with `hashlib.blake2b` fallback) over
    `(size_8B + head_64KB + mid_64KB + tail_64KB)`.
  * `ContentResultCAS` is a thread-safe (`threading.Lock`) bounded `OrderedDict`
    LRU mapping `(tool_name, arg_signature_tuple)` -> immutable/deep-cloned
    result (`model_copy(deep=True)` for Pydantic `BaseModel`, identity for
    immutable `str`/primitives), skipping mutating and directory-producing tools
    by default unless the caller explicitly opts in.
  * `enabled()` honors `REWB_CAS_ENABLED` (default `"1"`, `"0"` disables for
    cold benchmarks such as `bench_tools.py`).
"""
import hashlib
import importlib
import json
import os
import threading
import zlib
from collections import OrderedDict
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

try:
    import xxhash as _xxhash  # type: ignore[import-not-found]
except ImportError:
    _xxhash = None

try:
    import blake3 as _blake3  # type: ignore[import-not-found]
except ImportError:
    _blake3 = None

try:
    import lz4.frame as _lz4_frame  # type: ignore[import-not-found]
except ImportError:
    _lz4_frame = None

try:
    import zstandard as _zstd  # type: ignore[import-not-found]
except ImportError:
    _zstd = None

try:
    import msgspec as _msgspec  # type: ignore[import-not-found]
except ImportError:
    _msgspec = None

try:
    import orjson as _orjson  # type: ignore[import-not-found]
except ImportError:
    _orjson = None

__all__ = [
    "ContentResultCAS",
    "DEFAULT_SKIP_TOOLS",
    "DEFAULT_STATE_DIR",
    "DISK_CODECS",
    "DISK_FILENAME",
    "FILE_RETURNING_EXTRACTORS",
    "GLOBAL_CAS",
    "HASH_BACKEND",
    "build_arg_signature",
    "cas_clear",
    "cas_get",
    "cas_put",
    "cas_stats",
    "enabled",
    "fast_artifact_digest",
    "is_cacheable_fn",
    "load_disk",
    "save_disk",
]

_WINDOW = 64 * 1024  # 64 KB head / mid / tail windows
_S_IFMT = 0o170000
_S_IFREG = 0o100000
_S_IFDIR = 0o040000
_MAX_PATH_PROBE_LEN = 1024
_INLINE_STR_LEN = 128
_MAX_DIGEST_CACHE = 4096

from ._paths import TOOLGRAPH_ROOT

DEFAULT_STATE_DIR = TOOLGRAPH_ROOT / ".rewb_state"
DISK_FILENAME = "content_cas.bin"
_DISK_MAGIC = b"RCAS"
_DISK_VERSION = 1
_HEADER_LEN = 24  # 4B magic + 1B ver + 1B comp + 1B ser + 1B rsv + 16B blake2b checksum
_COMP_ZLIB = 0
_COMP_LZ4 = 1
_COMP_ZSTD = 2
_SER_JSON = 0
_SER_MSGPACK = 1
_SER_ORJSON = 2
_ALLOWED_MODEL_MODULES: frozenset[str] = frozenset({"models", "verdict"})

if _lz4_frame is not None:
    _ACTIVE_COMP = _COMP_LZ4
    _ACTIVE_COMP_NAME = "lz4"
elif _zstd is not None:
    _ACTIVE_COMP = _COMP_ZSTD
    _ACTIVE_COMP_NAME = "zstd"
else:
    _ACTIVE_COMP = _COMP_ZLIB
    _ACTIVE_COMP_NAME = "zlib"

if _msgspec is not None and hasattr(_msgspec, "msgpack"):
    _ACTIVE_SER = _SER_MSGPACK
    _ACTIVE_SER_NAME = "msgpack"
elif _orjson is not None:
    _ACTIVE_SER = _SER_ORJSON
    _ACTIVE_SER_NAME = "orjson"
else:
    _ACTIVE_SER = _SER_JSON
    _ACTIVE_SER_NAME = "json"

DISK_CODECS: tuple[str, str] = (_ACTIVE_COMP_NAME, _ACTIVE_SER_NAME)

# File-returning container extractors: eligible for CAS iff the cached output
# file still exists on disk (`os.path.isfile(cached_val)`); evicted on miss.
FILE_RETURNING_EXTRACTORS: frozenset[str] = frozenset({
    "carve_embedded_pe",
    "extract_doc_embedded_payload",
    "extract_eml_attachment",
    "msi_extract_pe",
    "ole2_extract_embedded",
    "pe_overlay_extract_payload",
    "sevenzip_pe_unpack",
    "targz_extract_macho",
    "unix_archive_extract_elf",
    "xapk_extract_base_apk",
    "xapk_extract_native_elf",
})
FILE_EXTRACTOR_TOOLS: frozenset[str] = FILE_RETURNING_EXTRACTORS

# Directory-producing and in-place mutating tools skipped by default so dangling
# temp directories or mutable trees are never served stale.
DEFAULT_SKIP_TOOLS: frozenset[str] = frozenset({
    "apktool_decode",
    "binwalk_extract",
    "extract_elf_from_archive",
    "extract_pe_from_archive",
    "sevenzip_unpack",
    "upx_unpack",
})


def _blake2b_hex(data: bytes | bytearray | memoryview) -> str:
    return hashlib.blake2b(data, digest_size=16).hexdigest()


if _xxhash is not None and hasattr(_xxhash, "xxh3_128_hexdigest"):
    HASH_BACKEND = "xxh3_128"

    def _fast_hex_digest(data: bytes | bytearray | memoryview) -> str:
        return str(_xxhash.xxh3_128_hexdigest(data))

elif _blake3 is not None and hasattr(_blake3, "blake3"):
    HASH_BACKEND = "blake3"

    def _fast_hex_digest(data: bytes | bytearray | memoryview) -> str:
        return str(_blake3.blake3(data).hexdigest())

else:
    HASH_BACKEND = "blake2b"
    _fast_hex_digest = _blake2b_hex


_DIGEST_LOCK = threading.Lock()
_DIGEST_CACHE: OrderedDict[tuple[str, int, int], str] = OrderedDict()
_DIGEST_HITS = 0
_DIGEST_MISSES = 0


def enabled() -> bool:
    """Return True when CAS memoization is enabled (`REWB_CAS_ENABLED`, default `'1'`)."""
    raw = os.environ.get("REWB_CAS_ENABLED", "1").strip().lower()
    return raw not in ("0", "false", "no", "off", "")


def is_cacheable_fn(tool: str, fn: Any) -> bool:
    """Return False when a tool callable is missing or monkeypatched in-process."""
    if fn is None or not callable(fn):
        return False
    mod = getattr(fn, "__module__", "") or ""
    fname = getattr(fn, "__name__", "") or ""
    if mod == "__main__" or fname == "<lambda>":
        return False
    return not (fname and fname not in (tool, f"{tool}_inproc", "_runner", "runner"))


def _read_into(handle: Any, target: memoryview) -> int:
    total = 0
    want = len(target)
    while total < want:
        got = handle.readinto(target[total:])
        if not got:
            break
        total += got
    return total


def _compute_file_digest(raw_path: str, size: int) -> str | None:
    """Hash `(size_8B + head_64KB + mid_64KB + tail_64KB)` (or full file when `<= 192KB`)."""
    try:
        with open(raw_path, "rb", buffering=0) as handle:
            if size == 0:
                return _fast_hex_digest((0).to_bytes(8, "little", signed=False))
            if size <= 3 * _WINDOW:
                buf = bytearray(8 + size)
                buf[0:8] = size.to_bytes(8, "little", signed=False)
                mv = memoryview(buf)
                got = _read_into(handle, mv[8 : 8 + size])
                return _fast_hex_digest(mv[: 8 + got])

            buf = bytearray(8 + 3 * _WINDOW)
            buf[0:8] = size.to_bytes(8, "little", signed=False)
            mv = memoryview(buf)
            n1 = _read_into(handle, mv[8 : 8 + _WINDOW])
            handle.seek((size - _WINDOW) // 2, os.SEEK_SET)
            n2 = _read_into(handle, mv[8 + n1 : 8 + n1 + _WINDOW])
            handle.seek(size - _WINDOW, os.SEEK_SET)
            n3 = _read_into(handle, mv[8 + n1 + n2 : 8 + n1 + n2 + _WINDOW])
            return _fast_hex_digest(mv[: 8 + n1 + n2 + n3])
    except OSError:
        return None


def _stat_and_digest(raw_path: str) -> tuple[str, str | None]:
    """Single-`stat` classifier returning `('file'|'dir'|'special'|'missing', digest)`."""
    global _DIGEST_HITS, _DIGEST_MISSES
    try:
        st = os.stat(raw_path)
    except (OSError, ValueError):
        return "missing", None

    fmt = st.st_mode & _S_IFMT
    if fmt == _S_IFDIR:
        return "dir", None
    if fmt != _S_IFREG:
        return "special", None

    size = st.st_size
    if size < 0:
        return "special", None

    norm = os.path.normcase(os.path.abspath(raw_path))
    cache_key = (norm, size, st.st_mtime_ns)
    with _DIGEST_LOCK:
        cached = _DIGEST_CACHE.get(cache_key)
        if cached is not None:
            _DIGEST_CACHE.move_to_end(cache_key)
            _DIGEST_HITS += 1
            return "file", cached

    digest = _compute_file_digest(raw_path, size)
    if digest is None:
        return "file", None

    with _DIGEST_LOCK:
        _DIGEST_MISSES += 1
        _DIGEST_CACHE[cache_key] = digest
        _DIGEST_CACHE.move_to_end(cache_key)
        while len(_DIGEST_CACHE) > _MAX_DIGEST_CACHE:
            _DIGEST_CACHE.popitem(last=False)
    return "file", digest


def fast_artifact_digest(path: str | Path) -> str | None:
    """Fast O(1) content identity for regular files; returns `None` for dirs or missing paths."""
    if not isinstance(path, (str, os.PathLike)):
        return None
    try:
        raw = os.fspath(path)
    except TypeError:
        return None
    if not isinstance(raw, str) or not raw or "\x00" in raw or "\n" in raw or "\r" in raw:
        return None
    kind, digest = _stat_and_digest(raw)
    return digest if kind == "file" else None


def _is_existing_dir_value(value: Any) -> bool:
    if not isinstance(value, (str, os.PathLike)):
        return False
    try:
        raw = os.fspath(value)
    except TypeError:
        return False
    if not isinstance(raw, str) or not raw or len(raw) > _MAX_PATH_PROBE_LEN:
        return False
    if "\x00" in raw or "\n" in raw or "\r" in raw:
        return False
    try:
        return (os.stat(raw).st_mode & _S_IFMT) == _S_IFDIR
    except (OSError, ValueError):
        return False


def _orjson_model_default(obj: Any) -> Any:
    if not isinstance(obj, type) and callable(getattr(obj, "model_dump", None)):
        ex = getattr(obj, "__pydantic_extra__", None)
        d = getattr(obj, "__dict__", None)
        if isinstance(d, dict):
            return {**d, **ex} if ex else d
    if isinstance(obj, os.PathLike):
        return os.fspath(obj)
    raise TypeError(f"unsupported type for orjson CAS key: {type(obj).__name__}")


def _hash_model_arg(arg: Any) -> str:
    if _orjson is not None:
        try:
            raw = _orjson.dumps(arg, default=_orjson_model_default, option=_orjson.OPT_SORT_KEYS)
            return _fast_hex_digest(raw)
        except TypeError:
            pass
    raw = arg.model_dump_json().encode("utf-8", "surrogatepass")
    return _fast_hex_digest(raw)


def _one_arg_signature(arg: Any) -> tuple[Any, ...] | None:
    if arg is None:
        return ("none",)
    if isinstance(arg, bool):
        return ("bool", arg)
    if isinstance(arg, int):
        return ("int", arg)
    if isinstance(arg, float):
        return ("float", arg)
    if isinstance(arg, (bytes, bytearray, memoryview)):
        return ("bytes", len(arg), _fast_hex_digest(arg))
    if isinstance(arg, os.PathLike):
        digest = fast_artifact_digest(arg)
        return ("file", digest) if digest is not None else None
    if isinstance(arg, str):
        if (
            0 < len(arg) <= _MAX_PATH_PROBE_LEN
            and "\n" not in arg
            and "\r" not in arg
            and "\x00" not in arg
        ):
            kind, digest = _stat_and_digest(arg)
            if kind == "file":
                return ("file", digest) if digest is not None else None
            if kind in ("dir", "special"):
                return None
        if len(arg) <= _INLINE_STR_LEN:
            return ("str", arg)
        encoded = arg.encode("utf-8", "surrogatepass")
        return ("str_h", len(arg), _fast_hex_digest(encoded))

    if not isinstance(arg, type) and callable(getattr(arg, "model_dump_json", None)):
        qual = f"{type(arg).__module__}.{type(arg).__qualname__}"
        return ("model", qual, _hash_model_arg(arg))

    if isinstance(arg, tuple):
        items: list[tuple[Any, ...]] = []
        for elem in arg:
            sig = _one_arg_signature(elem)
            if sig is None:
                return None
            items.append(sig)
        return ("tuple", tuple(items))

    if isinstance(arg, list):
        items = []
        for elem in arg:
            sig = _one_arg_signature(elem)
            if sig is None:
                return None
            items.append(sig)
        return ("list", tuple(items))

    if isinstance(arg, (set, frozenset)):
        items = []
        for elem in arg:
            sig = _one_arg_signature(elem)
            if sig is None:
                return None
            items.append(sig)
        items.sort(key=repr)
        return ("set", tuple(items))

    if isinstance(arg, dict):
        pairs: list[tuple[tuple[Any, ...], tuple[Any, ...]]] = []
        for k, v in arg.items():
            k_sig = _one_arg_signature(k)
            v_sig = _one_arg_signature(v)
            if k_sig is None or v_sig is None:
                return None
            pairs.append((k_sig, v_sig))
        pairs.sort(key=lambda kv: repr(kv[0]))
        return ("dict", tuple(pairs))

    return None


def build_arg_signature(args: Sequence[Any]) -> tuple[Any, ...] | None:
    """Build a hashable content-addressed tuple for `args`, or `None` if uncacheable."""
    if isinstance(args, (str, bytes, bytearray, os.PathLike)):
        seq: Sequence[Any] = (args,)
    else:
        seq = args
    out: list[tuple[Any, ...]] = []
    for arg in seq:
        sig = _one_arg_signature(arg)
        if sig is None:
            return None
        out.append(sig)
    return tuple(out)


def _clone_model_shallow(val: Any) -> Any:
    """Shallow-copy a Pydantic BaseModel + its top-level mutable container fields.

    Isolates caller mutations like `doc.findings.append(...)` without O(N)
    deep-copying nested `ImportEntry`/`SectionEntry`/`StringEntry` rows.
    """
    cloned = val.model_copy(deep=False)
    fields = getattr(cloned, "__dict__", None)
    if isinstance(fields, dict):
        for k, v in fields.items():
            if isinstance(v, list):
                fields[k] = list(v)
            elif isinstance(v, dict):
                fields[k] = dict(v)
            elif isinstance(v, set):
                fields[k] = set(v)
            elif isinstance(v, bytearray):
                fields[k] = bytearray(v)
    extra = getattr(cloned, "__pydantic_extra__", None)
    if isinstance(extra, dict) and extra:
        cloned_extra: dict[str, Any] = {}
        for k, v in extra.items():
            if isinstance(v, list):
                cloned_extra[k] = list(v)
            elif isinstance(v, dict):
                cloned_extra[k] = dict(v)
            elif isinstance(v, set):
                cloned_extra[k] = set(v)
            elif isinstance(v, bytearray):
                cloned_extra[k] = bytearray(v)
            else:
                cloned_extra[k] = v
        object.__setattr__(cloned, "__pydantic_extra__", cloned_extra)
    return cloned


def _clone_value(val: Any) -> Any:
    """Return an isolated copy for mutable / Pydantic values, or identity for immutables."""
    if val is None or isinstance(val, (str, bytes, int, float, bool)):
        return val
    if not isinstance(val, type) and callable(getattr(val, "model_copy", None)):
        return _clone_model_shallow(val)
    if isinstance(val, tuple):
        if all(x is None or isinstance(x, (str, bytes, int, float, bool)) for x in val):
            return val
        return tuple(_clone_value(x) for x in val)
    if isinstance(val, list):
        return [_clone_value(x) for x in val]
    if isinstance(val, dict):
        return {_clone_value(k): _clone_value(v) for k, v in val.items()}
    if isinstance(val, set):
        return {_clone_value(x) for x in val}
    if isinstance(val, frozenset):
        return frozenset(_clone_value(x) for x in val)
    if isinstance(val, bytearray):
        return bytearray(val)
    if not isinstance(val, type) and callable(getattr(val, "copy", None)):
        return val.copy()
    return val


def _resolve_disk_path(state_dir: str | Path | None = None) -> Path:
    if state_dir is not None:
        target = Path(state_dir)
        return target if target.suffix else (target / DISK_FILENAME)
    override = os.environ.get("REWB_STATE_DIR")
    base = Path(override) if override else DEFAULT_STATE_DIR
    return base / DISK_FILENAME


def _compress_bytes(raw: bytes, codec: int) -> bytes:
    if codec == _COMP_LZ4 and _lz4_frame is not None:
        return bytes(_lz4_frame.compress(raw))
    if codec == _COMP_ZSTD and _zstd is not None:
        return bytes(_zstd.ZstdCompressor().compress(raw))
    return zlib.compress(raw, level=1)


def _decompress_bytes(blob: bytes, codec: int) -> bytes | None:
    try:
        if codec == _COMP_LZ4:
            return bytes(_lz4_frame.decompress(blob)) if _lz4_frame is not None else None
        if codec == _COMP_ZSTD:
            return bytes(_zstd.ZstdDecompressor().decompress(blob)) if _zstd is not None else None
        if codec == _COMP_ZLIB:
            return zlib.decompress(blob)
    except Exception:
        return None
    return None


def _encode_payload(obj: Any, codec: int) -> bytes:
    if codec == _SER_MSGPACK and _msgspec is not None:
        return bytes(_msgspec.msgpack.encode(obj))
    if codec == _SER_ORJSON and _orjson is not None:
        return bytes(_orjson.dumps(obj))
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _decode_payload(raw: bytes, codec: int) -> Any:
    try:
        if codec == _SER_MSGPACK:
            return _msgspec.msgpack.decode(raw) if _msgspec is not None else None
        if codec == _SER_ORJSON:
            return _orjson.loads(raw) if _orjson is not None else None
        if codec == _SER_JSON:
            return json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    return None


def _pack_value(val: Any) -> tuple[bool, Any]:
    if val is None or isinstance(val, (bool, int, float, str)):
        return True, ["p", val]
    if isinstance(val, bytes):
        return True, ["b", val.hex()]
    if isinstance(val, bytearray):
        return True, ["ba", bytes(val).hex()]
    if not isinstance(val, type) and callable(getattr(val, "model_dump", None)):
        mod = getattr(type(val), "__module__", "")
        qual = getattr(type(val), "__qualname__", "")
        if mod in _ALLOWED_MODEL_MODULES and "." not in qual:
            try:
                return True, ["m", mod, qual, val.model_dump(mode="json", by_alias=True)]
            except Exception:
                return False, None
        return False, None
    if isinstance(val, list):
        out_l = []
        for elem in val:
            ok, packed = _pack_value(elem)
            if not ok:
                return False, None
            out_l.append(packed)
        return True, ["l", out_l]
    if isinstance(val, tuple):
        out_t = []
        for elem in val:
            ok, packed = _pack_value(elem)
            if not ok:
                return False, None
            out_t.append(packed)
        return True, ["t", out_t]
    if isinstance(val, dict):
        out_d = []
        for k, v in val.items():
            ok_k, pk = _pack_value(k)
            ok_v, pv = _pack_value(v)
            if not ok_k or not ok_v:
                return False, None
            out_d.append([pk, pv])
        return True, ["d", out_d]
    if isinstance(val, (set, frozenset)):
        out_s = []
        for elem in val:
            ok, packed = _pack_value(elem)
            if not ok:
                return False, None
            out_s.append(packed)
        return True, ["fs" if isinstance(val, frozenset) else "s", out_s]
    return False, None


def _unpack_value(node: Any) -> tuple[bool, Any]:
    if not isinstance(node, list) or len(node) < 2:
        return False, None
    tag = node[0]
    if tag == "p":
        return True, node[1]
    if tag == "b" and isinstance(node[1], str):
        try:
            return True, bytes.fromhex(node[1])
        except ValueError:
            return False, None
    if tag == "ba" and isinstance(node[1], str):
        try:
            return True, bytearray.fromhex(node[1])
        except ValueError:
            return False, None
    if tag == "m" and len(node) == 4:
        mod_name, qual, data = node[1], node[2], node[3]
        if mod_name not in _ALLOWED_MODEL_MODULES or not isinstance(qual, str) or "." in qual:
            return False, None
        try:
            mod = importlib.import_module(mod_name)
            cls = getattr(mod, qual, None)
            if cls is None or not callable(getattr(cls, "model_validate", None)):
                return False, None
            return True, cls.model_validate(data)
        except Exception:
            return False, None
    if tag in ("l", "t", "s", "fs") and isinstance(node[1], list):
        items = []
        for elem in node[1]:
            ok, unpacked = _unpack_value(elem)
            if not ok:
                return False, None
            items.append(unpacked)
        if tag == "l":
            return True, items
        if tag == "t":
            return True, tuple(items)
        if tag == "s":
            return True, set(items)
        return True, frozenset(items)
    if tag == "d" and isinstance(node[1], list):
        out_dict: dict[Any, Any] = {}
        for pair in node[1]:
            if not isinstance(pair, list) or len(pair) != 2:
                return False, None
            ok_k, k = _unpack_value(pair[0])
            ok_v, v = _unpack_value(pair[1])
            if not ok_k or not ok_v:
                return False, None
            out_dict[k] = v
        return True, out_dict
    return False, None


def _to_hashable_sig(obj: Any) -> Any:
    if isinstance(obj, list):
        return tuple(_to_hashable_sig(x) for x in obj)
    return obj


class ContentResultCAS:
    """Thread-safe bounded `OrderedDict` LRU mapping `(tool_name, arg_signature_tuple)` -> result."""

    def __init__(
        self,
        max_entries: int = 512,
        *,
        skip_tools: Iterable[str] | None = None,
        allow_mutating: bool = False,
    ) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 0:
            raise ValueError(f"max_entries must be an int >= 0, got {max_entries!r}")
        self.max_entries = max_entries
        self._allow_mutating_default = bool(allow_mutating)
        if skip_tools is not None:
            self._default_skip = frozenset(skip_tools)
        elif self._allow_mutating_default:
            self._default_skip = frozenset()
        else:
            self._default_skip = DEFAULT_SKIP_TOOLS
        self._lock = threading.Lock()
        self._store: OrderedDict[tuple[str, tuple[Any, ...]], Any] = OrderedDict()
        self._hits = 0
        self._misses = 0
        self._puts = 0
        self._evictions = 0
        self._skipped = 0

    def __len__(self) -> int:
        with self._lock:
            return len(self._store)

    def get(
        self,
        tool: str,
        args: Sequence[Any],
        *,
        skip_tools: Iterable[str] = (),
        allow_mutating: bool = False,
        fn: Any = None,
    ) -> tuple[bool, Any]:
        if not enabled() or self.max_entries <= 0:
            return False, None
        if fn is not None and not is_cacheable_fn(tool, fn):
            with self._lock:
                self._skipped += 1
            return False, None
        effective_allow = allow_mutating or self._allow_mutating_default
        if tool in skip_tools or (not effective_allow and tool in self._default_skip):
            with self._lock:
                self._skipped += 1
            return False, None

        sig = build_arg_signature(args)
        if sig is None:
            with self._lock:
                self._skipped += 1
            return False, None

        key = (tool, sig)
        if tool in FILE_RETURNING_EXTRACTORS:
            with self._lock:
                if key not in self._store:
                    self._misses += 1
                    return False, None
                stored = self._store[key]
            valid_file = False
            if isinstance(stored, (str, os.PathLike)):
                try:
                    valid_file = os.path.isfile(stored)
                except (OSError, ValueError):
                    valid_file = False
            if not valid_file:
                with self._lock:
                    if self._store.get(key) is stored:
                        self._store.pop(key, None)
                        self._evictions += 1
                    self._misses += 1
                return False, None
            with self._lock:
                if key in self._store:
                    self._store.move_to_end(key)
                self._hits += 1
            return True, stored

        with self._lock:
            if key not in self._store:
                self._misses += 1
                return False, None
            self._store.move_to_end(key)
            stored = self._store[key]
            self._hits += 1
        return True, _clone_value(stored)

    def put(
        self,
        tool: str,
        args: Sequence[Any],
        value: Any,
        *,
        skip_tools: Iterable[str] = (),
        allow_mutating: bool = False,
        fn: Any = None,
    ) -> None:
        if not enabled() or self.max_entries <= 0:
            return
        if fn is not None and not is_cacheable_fn(tool, fn):
            with self._lock:
                self._skipped += 1
            return
        effective_allow = allow_mutating or self._allow_mutating_default
        if tool in skip_tools or (
            not effective_allow and (tool in self._default_skip or _is_existing_dir_value(value))
        ):
            with self._lock:
                self._skipped += 1
            return

        if tool in FILE_RETURNING_EXTRACTORS:
            try:
                if not (isinstance(value, (str, os.PathLike)) and os.path.isfile(value)):
                    with self._lock:
                        self._skipped += 1
                    return
            except (OSError, ValueError):
                with self._lock:
                    self._skipped += 1
                return

        sig = build_arg_signature(args)
        if sig is None:
            with self._lock:
                self._skipped += 1
            return

        cloned = _clone_value(value)
        key = (tool, sig)
        with self._lock:
            self._store[key] = cloned
            self._store.move_to_end(key)
            self._puts += 1
            while len(self._store) > self.max_entries:
                self._store.popitem(last=False)
                self._evictions += 1

    def clear(self) -> None:
        with self._lock:
            self._store.clear()
            self._hits = 0
            self._misses = 0
            self._puts = 0
            self._evictions = 0
            self._skipped = 0

    def stats(self) -> dict[str, int]:
        with self._lock:
            entries = len(self._store)
            hits = self._hits
            misses = self._misses
            puts = self._puts
            evictions = self._evictions
            skipped = self._skipped
        with _DIGEST_LOCK:
            d_entries = len(_DIGEST_CACHE)
            d_hits = _DIGEST_HITS
            d_misses = _DIGEST_MISSES
        return {
            "entries": entries,
            "max_entries": self.max_entries,
            "hits": hits,
            "misses": misses,
            "puts": puts,
            "evictions": evictions,
            "skipped": skipped,
            "digest_entries": d_entries,
            "digest_hits": d_hits,
            "digest_misses": d_misses,
            "enabled": 1 if enabled() else 0,
        }

    def save_disk(self, state_dir: str | Path | None = None) -> int:
        """Persist cached entries atomically to `state_dir/content_cas.bin` (LZ4/Zstd + msgspec/orjson)."""
        if not enabled() or self.max_entries <= 0:
            return 0
        with self._lock:
            snapshot = list(self._store.items())
        if not snapshot:
            return 0

        packed_entries: list[list[Any]] = []
        for (tool, sig), val in snapshot:
            ok, packed_val = _pack_value(val)
            if ok:
                packed_entries.append([tool, sig, packed_val])
        if not packed_entries:
            return 0

        payload = _encode_payload(
            {"v": _DISK_VERSION, "hash_backend": HASH_BACKEND, "entries": packed_entries},
            _ACTIVE_SER,
        )
        compressed = _compress_bytes(payload, _ACTIVE_COMP)
        checksum = hashlib.blake2b(compressed, digest_size=16).digest()
        header = (
            _DISK_MAGIC
            + bytes((_DISK_VERSION, _ACTIVE_COMP, _ACTIVE_SER, 0))
            + checksum
        )
        dest = _resolve_disk_path(state_dir)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_name(f"{dest.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        try:
            with open(tmp, "wb") as handle:
                handle.write(header)
                handle.write(compressed)
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            os.replace(tmp, dest)
        except OSError:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            return 0
        return len(packed_entries)

    def load_disk(self, state_dir: str | Path | None = None) -> int:
        """Load persisted entries from `state_dir/content_cas.bin` into this CAS."""
        if not enabled() or self.max_entries <= 0:
            return 0
        src = _resolve_disk_path(state_dir)
        if not src.is_file():
            return 0
        try:
            blob = src.read_bytes()
        except OSError:
            return 0
        if len(blob) < _HEADER_LEN or blob[:4] != _DISK_MAGIC or blob[4] != _DISK_VERSION:
            return 0
        comp_codec = blob[5]
        ser_codec = blob[6]
        expected_cksum = blob[8:_HEADER_LEN]
        compressed = blob[_HEADER_LEN:]
        if hashlib.blake2b(compressed, digest_size=16).digest() != expected_cksum:
            return 0
        payload = _decompress_bytes(compressed, comp_codec)
        if payload is None:
            return 0
        decoded = _decode_payload(payload, ser_codec)
        if not isinstance(decoded, dict) or decoded.get("v") != _DISK_VERSION:
            return 0
        if decoded.get("hash_backend") != HASH_BACKEND:
            return 0
        raw_entries = decoded.get("entries")
        if not isinstance(raw_entries, list):
            return 0

        restored: list[tuple[tuple[str, tuple[Any, ...]], Any]] = []
        for row in raw_entries:
            if not isinstance(row, list) or len(row) != 3:
                continue
            tool, raw_sig, packed_val = row
            if not isinstance(tool, str) or not isinstance(raw_sig, list):
                continue
            ok, val = _unpack_value(packed_val)
            if not ok:
                continue
            sig = _to_hashable_sig(raw_sig)
            if not isinstance(sig, tuple):
                continue
            restored.append(((tool, sig), val))

        if not restored:
            return 0
        loaded = 0
        with self._lock:
            for key, val in restored:
                self._store[key] = val
                self._store.move_to_end(key)
                loaded += 1
                while len(self._store) > self.max_entries:
                    self._store.popitem(last=False)
                    self._evictions += 1
        return loaded


GLOBAL_CAS = ContentResultCAS(
    max_entries=max(1, int(os.environ.get("REWB_CAS_MAX_ENTRIES", "512")))
)


def cas_get(
    tool: str,
    args: Sequence[Any],
    *,
    skip_tools: Iterable[str] = (),
    allow_mutating: bool = False,
    fn: Any = None,
) -> tuple[bool, Any]:
    """Look up `(tool, args)` in `GLOBAL_CAS` and return `(hit, cloned_value)`."""
    return GLOBAL_CAS.get(
        tool,
        args,
        skip_tools=skip_tools,
        allow_mutating=allow_mutating,
        fn=fn,
    )


def cas_put(
    tool: str,
    args: Sequence[Any],
    value: Any,
    *,
    skip_tools: Iterable[str] = (),
    allow_mutating: bool = False,
    fn: Any = None,
) -> None:
    """Store `value` under `(tool, args)` in `GLOBAL_CAS`."""
    GLOBAL_CAS.put(
        tool,
        args,
        value,
        skip_tools=skip_tools,
        allow_mutating=allow_mutating,
        fn=fn,
    )


def cas_clear() -> None:
    """Clear `GLOBAL_CAS` entries/counters and the file-stat digest cache."""
    global _DIGEST_HITS, _DIGEST_MISSES
    GLOBAL_CAS.clear()
    with _DIGEST_LOCK:
        _DIGEST_CACHE.clear()
        _DIGEST_HITS = 0
        _DIGEST_MISSES = 0


def cas_stats() -> dict[str, int]:
    """Return integer hit/miss/entry telemetry for `GLOBAL_CAS`."""
    return GLOBAL_CAS.stats()


def save_disk(state_dir: str | Path | None = None) -> int:
    """Persist `GLOBAL_CAS` to `state_dir/content_cas.bin` (honors `REWB_CAS_ENABLED` & `REWB_STATE_DIR`)."""
    return GLOBAL_CAS.save_disk(state_dir)


def load_disk(state_dir: str | Path | None = None) -> int:
    """Load persisted entries from `state_dir/content_cas.bin` into `GLOBAL_CAS`."""
    return GLOBAL_CAS.load_disk(state_dir)


if __name__ == "__main__":
    class _MockDoc:
        def __init__(self, items: list[str]) -> None:
            self.items = items

        def model_copy(self, *, deep: bool = False) -> "_MockDoc":
            return _MockDoc(list(self.items) if deep else self.items)

        def model_dump_json(self) -> str:
            return "[" + ",".join(repr(x) for x in self.items) + "]"

    tmp_base = Path(os.environ.get("TEMP") or os.environ.get("TMP") or ".")
    work = tmp_base / f"rg_cas_verify_{os.getpid()}"
    work.mkdir(parents=True, exist_ok=True)
    f_small = work / "small.bin"
    f_copy = work / "small_copy.bin"
    f_large = work / "large.bin"
    sub_dir = work / "extracted_dir"
    sub_dir.mkdir(exist_ok=True)
    saved_env = os.environ.get("REWB_CAS_ENABLED")
    try:
        os.environ["REWB_CAS_ENABLED"] = "1"
        cas_clear()
        f_small.write_bytes(b"MZ" + b"A" * 4096)
        f_copy.write_bytes(b"MZ" + b"A" * 4096)
        f_large.write_bytes(b"MZ" + (b"B" * 100_000) + (b"C" * 100_000) + (b"D" * 100_000))

        d1 = fast_artifact_digest(f_small)
        d2 = fast_artifact_digest(f_copy)
        d_large = fast_artifact_digest(f_large)
        d_dir = fast_artifact_digest(sub_dir)
        d_miss = fast_artifact_digest(work / "missing_12345.bin")

        doc = _MockDoc(["CreateRemoteThread", "VirtualAllocEx"])
        cas_put("demo_tool", [str(f_small)], doc)
        hit1, out1 = cas_get("demo_tool", [str(f_small)])
        hit_copy, out_copy = cas_get("demo_tool", [str(f_copy)])
        out1.items.append("MUTATED_BY_CALLER")
        hit2, out2 = cas_get("demo_tool", [str(f_small)])

        # Mutating and directory-producing tools skipped unless opted in
        cas_put("upx_unpack", [str(f_small)], str(f_copy))
        mut_skipped = not cas_get("upx_unpack", [str(f_small)])[0]
        cas_put("upx_unpack", [str(f_small)], str(f_copy), allow_mutating=True)
        mut_opted = cas_get("upx_unpack", [str(f_small)], allow_mutating=True)[0]

        cas_put("dir_producer", [str(f_small)], str(sub_dir))
        dir_skipped = not cas_get("dir_producer", [str(f_small)])[0]

        # Bounded LRU check
        small_cas = ContentResultCAS(max_entries=2)
        small_cas.put("t", ["a"], "1")
        small_cas.put("t", ["b"], "2")
        _ = small_cas.get("t", ["a"])  # touch 'a', so 'b' is oldest
        small_cas.put("t", ["c"], "3")
        lru_ok = small_cas.get("t", ["a"]) == (True, "1") and not small_cas.get("t", ["b"])[0]

        # Multi-thread check
        errs: list[str] = []

        def _worker(tid: int) -> None:
            for idx in range(25):
                cas_put("mt_tool", [str(f_large), tid, idx], _MockDoc([f"{tid}:{idx}"]))
                ok_hit, val = cas_get("mt_tool", [str(f_large), tid, idx])
                if not ok_hit or val.items != [f"{tid}:{idx}"]:
                    errs.append(f"mismatch:{tid}:{idx}")

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # Disk-backed persistence round-trip + corruption guard + REWB_CAS_ENABLED=0 check
        disk_dir = work / "state"
        disk_cas = ContentResultCAS(max_entries=16)
        disk_cas.put("str_tool", [str(f_small)], "cached-text-value")
        disk_cas.put("dict_tool", [str(f_large), 7], {"k": [1, 2, 3], "raw": b"\x00\xff"})
        saved_n = disk_cas.save_disk(disk_dir)
        disk_cas2 = ContentResultCAS(max_entries=16)
        loaded_n = disk_cas2.load_disk(disk_dir)
        disk_hit1 = disk_cas2.get("str_tool", [str(f_copy)]) == (True, "cached-text-value")
        disk_hit2 = disk_cas2.get("dict_tool", [str(f_large), 7]) == (
            True,
            {"k": [1, 2, 3], "raw": b"\x00\xff"},
        )
        # Corrupt checksum must return 0 cleanly without raising
        bin_path = disk_dir / DISK_FILENAME
        raw_bin = bytearray(bin_path.read_bytes())
        raw_bin[-1] ^= 0xFF
        bin_path.write_bytes(bytes(raw_bin))
        corrupt_loaded = ContentResultCAS(max_entries=16).load_disk(disk_dir) == 0

        # Env disable switch check
        os.environ["REWB_CAS_ENABLED"] = "0"
        disabled_ok = (
            not enabled()
            and cas_get("demo_tool", [str(f_small)]) == (False, None)
            and disk_cas.save_disk(disk_dir) == 0
            and disk_cas2.load_disk(disk_dir) == 0
        )

        st = cas_stats()
        stats_ints = all(isinstance(v, int) and not isinstance(v, bool) for v in st.values())
        ok = (
            bool(d1)
            and d1 == d2
            and bool(d_large)
            and d_large != d1
            and d_dir is None
            and d_miss is None
            and hit1
            and hit_copy
            and out_copy.items == ["CreateRemoteThread", "VirtualAllocEx"]
            and hit2
            and out2.items == ["CreateRemoteThread", "VirtualAllocEx"]
            and mut_skipped
            and mut_opted
            and dir_skipped
            and lru_ok
            and not errs
            and saved_n == 2
            and loaded_n == 2
            and disk_hit1
            and disk_hit2
            and corrupt_loaded
            and disabled_ok
            and stats_ints
        )
        print(f"HASH_BACKEND={HASH_BACKEND} DISK_CODECS={DISK_CODECS} PASS={ok}")
        if not ok:
            raise SystemExit(1)
    finally:
        if saved_env is None:
            os.environ.pop("REWB_CAS_ENABLED", None)
        else:
            os.environ["REWB_CAS_ENABLED"] = saved_env
        cas_clear()
        for child in (f_small, f_copy, f_large, work / "state" / DISK_FILENAME):
            try:
                child.unlink(missing_ok=True)
            except OSError:
                pass
        for d in (work / "state", sub_dir, work):
            try:
                d.rmdir()
            except OSError:
                pass
