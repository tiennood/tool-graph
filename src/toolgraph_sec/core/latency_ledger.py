"""latency_ledger.py -- append-only empirical latency ledger and exact p90.

Pure Python standard library only. Zero magic constants, zero fallback guesses:
an unmeasured tool (n == 0 valid cold samples) has empirical_p90 == None.

Record schema (one JSON object per line):
    {
        "tool": str,
        "duration_s": float,       # positive finite seconds
        "cached": bool,            # disk-cache hits are excluded from cold p90
        "ok": bool,                # failed executions are excluded from cold p90
        "input_bytes": int | None,
        "source": str,             # "bench_tools", "runtime", ...
        "ts": str,                 # ISO-8601 UTC timestamp
    }
"""
import json
import math
import os
import threading
import tomllib
from collections import defaultdict
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

try:
    import orjson as _orjson
except ImportError:
    _orjson = None

from ._paths import TOOLGRAPH_ROOT

HERE = TOOLGRAPH_ROOT
DEFAULT_LEDGER_NAME = "latency_ledger.jsonl"

_CACHE_LOCK = threading.Lock()
_RECORDS_CACHE: dict[str, tuple[int, int, list[dict[str, Any]]]] = {}
_CACHE_MAX_PATHS = 64


def clear_records_cache() -> None:
    """Clear the stat-keyed in-memory ledger cache."""
    with _CACHE_LOCK:
        _RECORDS_CACHE.clear()


def _cache_key(target: Path) -> str:
    return os.path.normcase(os.path.abspath(os.fspath(target)))


def _valid_duration(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        dur = float(value)
    except (TypeError, ValueError):
        return None
    return dur if math.isfinite(dur) and dur > 0.0 else None


def _configured_ledger_path() -> Path:
    cfg_path = Path(os.environ.get("REWB_CONFIG") or (HERE / "rewb_config.toml"))
    if cfg_path.is_file():
        try:
            with cfg_path.open("rb") as handle:
                data = tomllib.load(handle)
            raw = (data.get("cost") or {}).get("ledger_path")
            if isinstance(raw, str) and raw.strip():
                configured = Path(raw.strip())
                return configured if configured.is_absolute() else (cfg_path.parent / configured)
        except (OSError, tomllib.TOMLDecodeError):
            pass
    return HERE / DEFAULT_LEDGER_NAME


def resolve_ledger_path(path: str | os.PathLike[str] | None = None) -> Path:
    """Resolve ledger path dynamically: explicit arg > env > rewb_config.toml > default."""
    if path is not None:
        return Path(path)
    env = os.environ.get("REWB_LATENCY_LEDGER") or os.environ.get("REWB_COST__LEDGER_PATH")
    if env:
        candidate = Path(env)
        return candidate if candidate.is_absolute() else (HERE / candidate)
    return _configured_ledger_path()


def empirical_p90(samples: Iterable[float | dict[str, Any]]) -> float | None:
    """Exact empirical 90th percentile via the ceil(0.9 * n) order statistic.

    Accepts either raw duration floats or ledger record dicts. When given dicts,
    only successful, non-cached samples with finite duration_s > 0 are included.
    Returns None when no valid cold samples exist (n == 0).
    """
    xs: list[float] = []
    for item in samples:
        if isinstance(item, dict):
            if item.get("ok") is not True or item.get("cached") is not False:
                continue
            dur = _valid_duration(item.get("duration_s"))
        else:
            dur = _valid_duration(item)
        if dur is not None:
            xs.append(dur)
    if not xs:
        return None
    xs.sort()
    n = len(xs)
    # Exact integer form of ceil(0.9 * n) with zero floating-point rounding drift.
    k = (9 * n + 9) // 10
    return xs[k - 1]


def record(
    tool: str,
    duration_s: float,
    *,
    cached: bool = False,
    ok: bool = True,
    input_bytes: int | None = None,
    source: str = "runtime",
    path: str | os.PathLike[str] | None = None,
) -> dict[str, Any]:
    """Append one latency measurement to the JSONL ledger and return the record."""
    if not isinstance(tool, str) or not tool.strip():
        raise ValueError(f"invalid tool name: {tool!r}")
    dur = _valid_duration(duration_s)
    if dur is None:
        raise ValueError(f"invalid duration_s: {duration_s!r}")
    if not isinstance(cached, bool) or not isinstance(ok, bool):
        raise TypeError("cached and ok must be bool")
    if input_bytes is not None and (isinstance(input_bytes, bool) or not isinstance(input_bytes, int) or input_bytes < 0):
        raise ValueError(f"invalid input_bytes: {input_bytes!r}")

    entry = {
        "tool": tool,
        "duration_s": dur,
        "cached": cached,
        "ok": ok,
        "input_bytes": input_bytes,
        "source": str(source),
        "ts": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
    }
    target = resolve_ledger_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if _orjson is not None:
        line_bytes = _orjson.dumps(entry) + b"\n"
    else:
        line_bytes = (json.dumps(entry, ensure_ascii=False) + "\n").encode("utf-8")
    key = _cache_key(target)
    with _CACHE_LOCK:
        with target.open("ab") as handle:
            handle.write(line_bytes)
        cached_entry = _RECORDS_CACHE.get(key)
        if cached_entry is not None:
            try:
                st = os.stat(target)
                prev_size, _prev_mtime, rows = cached_entry
                if prev_size + len(line_bytes) == st.st_size:
                    rows.append(dict(entry))
                    _RECORDS_CACHE[key] = (st.st_size, st.st_mtime_ns, rows)
                else:
                    _RECORDS_CACHE.pop(key, None)
            except OSError:
                _RECORDS_CACHE.pop(key, None)
    return entry


def load_records(
    path: str | os.PathLike[str] | None = None,
    *,
    tool: str | None = None,
) -> list[dict[str, Any]]:
    """Read ledger records from disk (stat-cached), skipping blank or malformed lines."""
    target = resolve_ledger_path(path)
    try:
        st = os.stat(target)
    except OSError:
        return []
    key = _cache_key(target)
    with _CACHE_LOCK:
        cached = _RECORDS_CACHE.get(key)
        if cached is not None and cached[0] == st.st_size and cached[1] == st.st_mtime_ns:
            rows_cached = cached[2]
            if tool is not None:
                return [dict(r) for r in rows_cached if r.get("tool") == tool]
            return [dict(r) for r in rows_cached]

    rows: list[dict[str, Any]] = []
    try:
        if _orjson is not None:
            with target.open("rb") as handle:
                for raw in handle:
                    line = raw.strip()
                    if not line:
                        continue
                    try:
                        row = _orjson.loads(line)
                    except ValueError:
                        continue
                    if isinstance(row, dict):
                        rows.append(row)
        else:
            with target.open("r", encoding="utf-8") as handle:
                for line in handle:
                    text = line.strip()
                    if not text:
                        continue
                    try:
                        row = json.loads(text)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(row, dict):
                        rows.append(row)
    except OSError:
        return []

    with _CACHE_LOCK:
        if len(_RECORDS_CACHE) >= _CACHE_MAX_PATHS and key not in _RECORDS_CACHE:
            _RECORDS_CACHE.pop(next(iter(_RECORDS_CACHE)))
        _RECORDS_CACHE[key] = (st.st_size, st.st_mtime_ns, rows)

    if tool is not None:
        return [dict(r) for r in rows if r.get("tool") == tool]
    return [dict(r) for r in rows]


def load_samples(
    path: str | os.PathLike[str] | None = None,
    *,
    include_cached: bool = False,
    include_failed: bool = False,
) -> dict[str, list[float]]:
    """Group valid duration samples per tool name."""
    grouped: dict[str, list[float]] = defaultdict(list)
    for row in load_records(path):
        name = row.get("tool")
        if not isinstance(name, str) or not name:
            continue
        if not include_failed and row.get("ok") is not True:
            continue
        if not include_cached and row.get("cached") is not False:
            continue
        dur = _valid_duration(row.get("duration_s"))
        if dur is not None:
            grouped[name].append(dur)
    return dict(grouped)


def load_p90s(path: str | os.PathLike[str] | None = None) -> dict[str, float]:
    """Compute exact empirical cold p90 per tool present in the ledger."""
    out: dict[str, float] = {}
    for name, samples in load_samples(path).items():
        p90 = empirical_p90(samples)
        if p90 is not None:
            out[name] = p90
    return out


def tool_p90(
    tool: str,
    path: str | os.PathLike[str] | None = None,
) -> float | None:
    """Compute exact empirical cold p90 for one tool, or None if unmeasured."""
    return empirical_p90(load_records(path, tool=tool))
