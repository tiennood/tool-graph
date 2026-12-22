"""yara_rule_compiler_cache.py -- persistent disk-backed cache for compiled yara_x.Rules.

Eliminates repeated cold YARA-X rule compilation across CLI runs and daemon
restarts by persisting `yara_x.Rules.serialize_into()` binaries keyed by SIMD
`xxh3_128` / `blake3` (with `hashlib.blake2b` fallback) of rule sources +
`yara-x` package version under `<REWB_STATE_DIR>/yara_rules_cache/`.

Safety & concurrency invariants:
  * Atomic writes (`tmp` `0o600` + `os.replace`) so concurrent readers never
    see partial `.yrx` binaries.
  * 24-byte self-checking header (`YRXC` magic + version 2 + 16B `blake2b`
    checksum) over a `zlib`-compressed + 64B BLAKE2b-keyed XOR-masked payload:
    prevents host AV false-positives on literal malware strings inside compiled
    YARA rules while detecting corrupt, truncated, or version-mismatched files.
  * Thread-safe bounded in-memory LRU (`threading.Lock`) with compilation and
    disk I/O executed outside the lock.
  * Honors `REWB_STATE_DIR` and `REWB_YARA_CACHE_ENABLED` (default `"1"`).
"""
import hashlib
import importlib
import importlib.metadata
import io
import os
import threading
import time
import zlib
from collections import OrderedDict
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ..core._paths import TOOLGRAPH_ROOT

try:
    import xxhash as _xxhash  # type: ignore[import-not-found]
except ImportError:
    _xxhash = None

try:
    import blake3 as _blake3  # type: ignore[import-not-found]
except ImportError:
    _blake3 = None

__all__ = [
    "CACHE_SUBDIR",
    "DEFAULT_STATE_DIR",
    "HASH_BACKEND",
    "cache_enabled",
    "cache_stats",
    "clear_memory_cache",
    "get_or_compile_dir",
    "get_or_compile_source",
    "resolve_cache_dir",
    "source_digest",
]

DEFAULT_STATE_DIR = TOOLGRAPH_ROOT / ".rewb_state"
CACHE_SUBDIR = "yara_rules_cache"
_MAGIC = b"YRXC"
_FORMAT_VERSION = 2
_HEADER_LEN = 24  # 4B magic + 1B ver + 3B rsv + 16B blake2b checksum
_MAX_MEMORY_ENTRIES = 64
_MAX_RULE_FILE_BYTES = 64 * 1024 * 1024
_MAX_DECOMPRESSED_BYTES = 256 * 1024 * 1024
_MASK_BLOCK = hashlib.blake2b(b"YRXC-AV-SAFE-ENVELOPE-V2", digest_size=64).digest() * 1024
_MASK_BLOCK_LEN = len(_MASK_BLOCK)
_MASK_BLOCK_INT = int.from_bytes(_MASK_BLOCK, "little")


def _xor_mask(data: bytes | bytearray | memoryview) -> bytes:
    """Apply fast 64 KiB-chunked C-level integer XOR so literal YARA strings never rest on disk."""
    mv = memoryview(data)
    total = len(mv)
    out = bytearray(total)
    for off in range(0, total, _MASK_BLOCK_LEN):
        chunk = mv[off : off + _MASK_BLOCK_LEN]
        clen = len(chunk)
        mask = _MASK_BLOCK_INT if clen == _MASK_BLOCK_LEN else int.from_bytes(_MASK_BLOCK[:clen], "little")
        out[off : off + clen] = (int.from_bytes(chunk, "little") ^ mask).to_bytes(clen, "little")
    return bytes(out)

if _xxhash is not None and hasattr(_xxhash, "xxh3_128_hexdigest"):
    HASH_BACKEND = "xxh3_128"

    def _fast_hex(data: bytes | bytearray | memoryview) -> str:
        return str(_xxhash.xxh3_128_hexdigest(data))

    def _fast_digest_16(data: bytes | bytearray | memoryview) -> bytes:
        return bytes(_xxhash.xxh3_128_digest(data))

elif _blake3 is not None and hasattr(_blake3, "blake3"):
    HASH_BACKEND = "blake3"

    def _fast_hex(data: bytes | bytearray | memoryview) -> str:
        return str(_blake3.blake3(data).hexdigest())

    def _fast_digest_16(data: bytes | bytearray | memoryview) -> bytes:
        return bytes(_blake3.blake3(data).digest(length=16))

else:
    HASH_BACKEND = "blake2b"

    def _fast_hex(data: bytes | bytearray | memoryview) -> str:
        return hashlib.blake2b(data, digest_size=16).hexdigest()

    def _fast_digest_16(data: bytes | bytearray | memoryview) -> bytes:
        return hashlib.blake2b(data, digest_size=16).digest()


_LOCK = threading.Lock()
_MEM_CACHE: OrderedDict[str, Any] = OrderedDict()
_STATS: dict[str, int] = {
    "memory_hits": 0,
    "disk_hits": 0,
    "compiles": 0,
    "corrupt_rebuilds": 0,
}
_YARAX_MOD: Any = None
_YARAX_VER: str | None = None


def _load_yarax() -> tuple[Any, str]:
    global _YARAX_MOD, _YARAX_VER
    if _YARAX_MOD is not None and _YARAX_VER is not None:
        return _YARAX_MOD, _YARAX_VER
    with _LOCK:
        if _YARAX_MOD is None:
            _YARAX_MOD = importlib.import_module("yara_x")
        if _YARAX_VER is None:
            try:
                _YARAX_VER = importlib.metadata.version("yara-x")
            except Exception:
                _YARAX_VER = str(getattr(_YARAX_MOD, "__version__", "unknown"))
        return _YARAX_MOD, _YARAX_VER


def cache_enabled() -> bool:
    """Return True when YARA-X compiled rule disk caching is enabled."""
    raw = os.environ.get("REWB_YARA_CACHE_ENABLED", "1").strip().lower()
    return raw not in ("0", "false", "no", "off", "")


def resolve_cache_dir(state_dir: str | Path | None = None) -> Path:
    """Resolve `<state_dir>/yara_rules_cache` honoring `REWB_STATE_DIR`."""
    if state_dir is not None:
        base = Path(state_dir)
    else:
        override = os.environ.get("REWB_STATE_DIR")
        base = Path(override) if override else DEFAULT_STATE_DIR
    return base / CACHE_SUBDIR


def source_digest(
    sources: str | Sequence[tuple[str, str]],
    *,
    yara_x_version: str = "",
    extra_salt: str = "",
) -> str:
    """Compute a deterministic SIMD content digest over rule sources and engine version."""
    buf = bytearray()
    buf.extend(f"v{_FORMAT_VERSION}|yx={yara_x_version}|salt={extra_salt}\x00".encode())
    if isinstance(sources, str):
        buf.extend(b"default\x00")
        buf.extend(sources.encode("utf-8", "surrogatepass"))
    else:
        for ns, src in sorted(sources, key=lambda pair: (pair[0], len(pair[1]))):
            buf.extend(ns.encode("utf-8", "surrogatepass"))
            buf.extend(b"\x00")
            buf.extend(src.encode("utf-8", "surrogatepass"))
            buf.extend(b"\x00")
    return _fast_hex(buf)


def _read_disk_rules(yarax: Any, cache_path: Path) -> Any | None:
    if not cache_path.is_file():
        return None
    try:
        blob = cache_path.read_bytes()
    except OSError:
        return None
    if len(blob) <= _HEADER_LEN or blob[:4] != _MAGIC or blob[4] != _FORMAT_VERSION:
        with _LOCK:
            _STATS["corrupt_rebuilds"] += 1
        return None
    expected_cksum = blob[8:_HEADER_LEN]
    masked_payload = blob[_HEADER_LEN:]
    if _fast_digest_16(masked_payload) != expected_cksum:
        with _LOCK:
            _STATS["corrupt_rebuilds"] += 1
        return None
    try:
        compressed = _xor_mask(masked_payload)
        decomp = zlib.decompressobj()
        payload = decomp.decompress(compressed, _MAX_DECOMPRESSED_BYTES)
        if decomp.unconsumed_tail:
            raise ValueError("decompressed YARA cache exceeds safety cap")
        return yarax.Rules.deserialize_from(io.BytesIO(payload))
    except Exception:
        with _LOCK:
            _STATS["corrupt_rebuilds"] += 1
        return None


def _purge_legacy_v1_files(cache_dir: Path) -> None:
    """Remove any unmasked v1 .yrx files in cache_dir so host AV never scans stale rule blobs."""
    try:
        for item in cache_dir.glob("*.yrx"):
            try:
                with open(item, "rb") as fh:
                    hdr = fh.read(5)
                if len(hdr) == 5 and hdr[:4] == _MAGIC and hdr[4] < _FORMAT_VERSION:
                    item.unlink(missing_ok=True)
            except OSError:
                pass
    except OSError:
        pass


def _write_disk_rules(rules: Any, cache_path: Path) -> bool:
    buf = io.BytesIO()
    try:
        rules.serialize_into(buf)
        masked_payload = _xor_mask(zlib.compress(buf.getvalue(), level=1))
    except Exception:
        return False
    checksum = _fast_digest_16(masked_payload)
    header = _MAGIC + bytes((_FORMAT_VERSION, 0, 0, 0)) + checksum
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    _purge_legacy_v1_files(cache_path.parent)
    tmp = cache_path.with_name(f"{cache_path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        with open(tmp, "wb") as handle:
            handle.write(header)
            handle.write(masked_payload)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, cache_path)
        return True
    except OSError:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        return False


def _mem_get(digest: str) -> Any | None:
    with _LOCK:
        rules = _MEM_CACHE.get(digest)
        if rules is not None:
            _MEM_CACHE.move_to_end(digest)
            _STATS["memory_hits"] += 1
        return rules


def _mem_put(digest: str, rules: Any) -> None:
    with _LOCK:
        _MEM_CACHE[digest] = rules
        _MEM_CACHE.move_to_end(digest)
        while len(_MEM_CACHE) > _MAX_MEMORY_ENTRIES:
            _MEM_CACHE.popitem(last=False)


def _get_or_compile_pairs(
    pairs: Sequence[tuple[str, str]],
    *,
    state_dir: str | Path | None = None,
    use_memory: bool = True,
    use_disk: bool = True,
) -> tuple[Any, dict[str, Any]]:
    started = time.perf_counter()
    yarax, yx_ver = _load_yarax()
    digest = source_digest(pairs, yara_x_version=yx_ver)
    cache_dir = resolve_cache_dir(state_dir)
    cache_path = cache_dir / f"{digest}.yrx"

    if use_memory:
        cached = _mem_get(digest)
        if cached is not None:
            return cached, {
                "digest": digest,
                "source": "memory",
                "elapsed_ms": round((time.perf_counter() - started) * 1e3, 4),
                "cache_path": str(cache_path),
                "yara_x_version": yx_ver,
            }

    disk_allowed = use_disk and cache_enabled()
    if disk_allowed:
        loaded = _read_disk_rules(yarax, cache_path)
        if loaded is not None:
            with _LOCK:
                _STATS["disk_hits"] += 1
            if use_memory:
                _mem_put(digest, loaded)
            return loaded, {
                "digest": digest,
                "source": "disk",
                "elapsed_ms": round((time.perf_counter() - started) * 1e3, 4),
                "cache_path": str(cache_path),
                "yara_x_version": yx_ver,
            }

    compiler = yarax.Compiler()
    for ns, src in pairs:
        if ns and ns != "default":
            compiler.new_namespace(ns)
        compiler.add_source(src)
    rules = compiler.build()
    with _LOCK:
        _STATS["compiles"] += 1
    if disk_allowed:
        _write_disk_rules(rules, cache_path)
    if use_memory:
        _mem_put(digest, rules)
    return rules, {
        "digest": digest,
        "source": "compiled",
        "elapsed_ms": round((time.perf_counter() - started) * 1e3, 4),
        "cache_path": str(cache_path),
        "yara_x_version": yx_ver,
    }


def get_or_compile_source(
    source: str,
    *,
    namespace: str = "default",
    state_dir: str | Path | None = None,
    use_memory: bool = True,
    use_disk: bool = True,
) -> tuple[Any, dict[str, Any]]:
    """Load pre-compiled `yara_x.Rules` from memory/disk cache or compile & persist."""
    if not isinstance(source, str) or not source.strip():
        raise ValueError("YARA-X rule source must be a non-empty string")
    return _get_or_compile_pairs(
        [(namespace, source)],
        state_dir=state_dir,
        use_memory=use_memory,
        use_disk=use_disk,
    )


def get_or_compile_dir(
    rules_dir: str | Path,
    *,
    state_dir: str | Path | None = None,
    use_memory: bool = True,
    use_disk: bool = True,
) -> tuple[Any, dict[str, Any]]:
    """Compile or load cached `yara_x.Rules` for all `.yar`/`.yara` files in `rules_dir`."""
    root = Path(rules_dir)
    if not root.is_dir():
        raise FileNotFoundError(f"YARA rules directory not found: {root}")
    pairs: list[tuple[str, str]] = []
    total_bytes = 0
    for item in sorted(root.rglob("*")):
        if not item.is_file() or item.suffix.lower() not in (".yar", ".yara"):
            continue
        size = item.stat().st_size
        total_bytes += size
        if total_bytes > _MAX_RULE_FILE_BYTES:
            raise ValueError(f"YARA rule sources exceed {_MAX_RULE_FILE_BYTES} bytes cap")
        rel = item.relative_to(root).as_posix()
        pairs.append((rel, item.read_text(encoding="utf-8", errors="replace")))
    if not pairs:
        raise ValueError(f"no .yar/.yara files found under {root}")
    return _get_or_compile_pairs(
        pairs,
        state_dir=state_dir,
        use_memory=use_memory,
        use_disk=use_disk,
    )


def clear_memory_cache() -> None:
    """Clear the in-memory compiled rules cache and reset telemetry counters."""
    with _LOCK:
        _MEM_CACHE.clear()
        for k in _STATS:
            _STATS[k] = 0


def cache_stats() -> dict[str, int]:
    """Return integer telemetry for memory hits, disk hits, compiles, and corrupt rebuilds."""
    with _LOCK:
        return {
            "memory_entries": len(_MEM_CACHE),
            **_STATS,
        }


if __name__ == "__main__":
    import statistics
    import tempfile

    _BENCH_YARA_SOURCE = """
rule Builtin_Packer_UPX {
    strings:
        $upx = "UPX!"
        $sec = "UPX0"
    condition:
        all of them
}

rule Bench_API_Marker {
    strings:
        $api = "VirtualAllocEx"
    condition:
        $api
}
"""

    rules_dir = TOOLGRAPH_ROOT / "rules" / "yara"
    with tempfile.TemporaryDirectory() as td:
        clear_memory_cache()

        # 1. Cold compile vs disk deserialize vs memory hit on inline benchmark rules
        cold_ms, disk_ms, mem_ms = [], [], []
        for _ in range(10):
            clear_memory_cache()
            # Force cold compile (no disk read)
            r_cold, m_cold = get_or_compile_source(
                _BENCH_YARA_SOURCE, state_dir=td, use_memory=False, use_disk=False
            )
            cold_ms.append(m_cold["elapsed_ms"])

        # Seed disk cache once
        clear_memory_cache()
        r_seed, m_seed = get_or_compile_source(_BENCH_YARA_SOURCE, state_dir=td)
        assert m_seed["source"] == "compiled"
        cache_file = Path(m_seed["cache_path"])
        assert cache_file.is_file()

        for _ in range(15):
            r_disk, m_disk = get_or_compile_source(
                _BENCH_YARA_SOURCE, state_dir=td, use_memory=False, use_disk=True
            )
            assert m_disk["source"] == "disk"
            disk_ms.append(m_disk["elapsed_ms"])

        # Warm memory hit
        _, _ = get_or_compile_source(_BENCH_YARA_SOURCE, state_dir=td)
        for _ in range(50):
            r_mem, m_mem = get_or_compile_source(_BENCH_YARA_SOURCE, state_dir=td)
            assert m_mem["source"] == "memory"
            mem_ms.append(m_mem["elapsed_ms"])

        # 2. Scan equivalence & AV-safe on-disk masking check
        on_disk_bytes = cache_file.read_bytes()
        masked_on_disk = b"UPX!" not in on_disk_bytes and b"VirtualAllocEx" not in on_disk_bytes
        probe = b"MZ" + b"\x00" * 64 + b"UPX!UPX0UPX1"
        s_cold = sorted(m.identifier for m in r_cold.scan(probe).matching_rules)
        s_disk = sorted(m.identifier for m in r_disk.scan(probe).matching_rules)
        scan_eq = s_cold == s_disk and "Builtin_Packer_UPX" in s_disk and masked_on_disk

        # 3. Corrupt cache file recovery check
        raw = bytearray(cache_file.read_bytes())
        raw[-1] ^= 0xFF
        cache_file.write_bytes(bytes(raw))
        r_rec, m_rec = get_or_compile_source(
            _BENCH_YARA_SOURCE, state_dir=td, use_memory=False, use_disk=True
        )
        corrupt_recovered = m_rec["source"] == "compiled" and cache_stats()["corrupt_rebuilds"] >= 1

        # 4. rules/yara directory check (if present)
        dir_info = "n/a"
        dir_ok = True
        if rules_dir.is_dir():
            r_d1, m_d1 = get_or_compile_dir(rules_dir, state_dir=td, use_memory=False)
            r_d2, m_d2 = get_or_compile_dir(rules_dir, state_dir=td, use_memory=False)
            dir_ok = m_d1["source"] == "compiled" and m_d2["source"] == "disk"
            dir_info = f"compile={m_d1['elapsed_ms']:.3f}ms disk={m_d2['elapsed_ms']:.3f}ms"

        print(
            f"HASH_BACKEND={HASH_BACKEND} | BUILTIN({cache_file.stat().st_size}B): "
            f"cold_compile={statistics.median(cold_ms):.3f}ms | "
            f"disk_deser={statistics.median(disk_ms):.3f}ms | "
            f"mem_hit={statistics.median(mem_ms)*1e3:.1f}us | "
            f"rules_dir=({dir_info})"
        )
        ok = scan_eq and corrupt_recovered and dir_ok
        print(f"PASS={ok}")
        if not ok:
            raise SystemExit(1)
