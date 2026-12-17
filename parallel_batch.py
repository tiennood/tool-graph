"""parallel_batch.py -- multi-core cross-file work-stealing batch scanner engine.

Pure Python stdlib only (atexit, concurrent.futures, os, pathlib, threading,
time, typing). Dispatches per-file analysis across a lazy warm ThreadPoolExecutor
(with LPT largest-file-first queue ordering when batch size exceeds worker count),
isolates per-file exceptions into structured inconclusive error envelopes, and
preserves exact input ordering in `results`.
"""
import atexit
import logging
import os
import threading
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

__all__ = ["run_parallel_batch"]

_POOL_LOCK = threading.Lock()
_WARM_POOLS: dict[int, ThreadPoolExecutor] = {}
_MAX_CACHED_WORKERS = 8
_TLS = threading.local()


def _shutdown_warm_pools() -> None:
    with _POOL_LOCK:
        pools = list(_WARM_POOLS.values())
        _WARM_POOLS.clear()
    for pool in pools:
        try:
            pool.shutdown(wait=False, cancel_futures=True)
        except (RuntimeError, OSError, AttributeError) as exc:
            logging.getLogger(__name__).debug("warm pool shutdown skipped: %s", exc)


atexit.register(_shutdown_warm_pools)


def _get_warm_pool(workers: int) -> ThreadPoolExecutor | None:
    if workers > _MAX_CACHED_WORKERS:
        return None
    pool = _WARM_POOLS.get(workers)
    if pool is not None:
        return pool
    with _POOL_LOCK:
        pool = _WARM_POOLS.get(workers)
        if pool is None:
            pool = ThreadPoolExecutor(
                max_workers=workers,
                thread_name_prefix=f"rewb-batch-{workers}",
            )
            _WARM_POOLS[workers] = pool
        return pool


def _safe_path_str(raw_path: Any) -> str:
    if isinstance(raw_path, str):
        return raw_path
    try:
        return str(os.fspath(raw_path))
    except Exception:  # noqa: BLE001
        return str(raw_path)


def _safe_file_size(raw_path: Any) -> int:
    if isinstance(raw_path, (bytes, bytearray)) or not isinstance(raw_path, (str, os.PathLike)):
        return 0
    try:
        return os.stat(raw_path).st_size
    except Exception:  # noqa: BLE001
        return 0


def _build_error_envelope(
    raw_path: Any,
    exc: BaseException,
    elapsed_s: float,
) -> dict[str, Any]:
    err_type = type(exc).__name__
    err_msg = str(exc)
    return {
        "path": _safe_path_str(raw_path),
        "error": {
            "type": err_type,
            "message": err_msg,
        },
        "verdict": {
            "decision": "inconclusive",
            "reasons": [f"batch.error:{err_type}"],
            "severity_counts": {"high": 0, "medium": 0, "low": 0, "info": 0},
            "budget_ok": True,
            "total_p90_s": 0.0,
        },
        "execution": {
            "plan_status": f"error:{err_type}",
            "steps": [],
            "elapsed_s": round(elapsed_s, 4),
            "budget_s": None,
            "predicted_p90_s": 0.0,
            "dag_depth": 0,
            "dag_layers": [],
        },
        "findings": [],
        "route": {
            "domain": "unknown",
            "goals": [],
            "rationale": f"{err_type}: {err_msg}",
        },
    }


def _invoke_one(
    raw_path: str | Path,
    analyze_one_fn: Callable[[Path], dict[str, Any]],
) -> dict[str, Any]:
    prev_in_batch = getattr(_TLS, "in_batch", False)
    _TLS.in_batch = True
    started = time.perf_counter()
    try:
        if isinstance(raw_path, (bytes, bytearray)) or not isinstance(raw_path, (str, os.PathLike)):
            raise TypeError(f"path must be str or PathLike, got {type(raw_path).__name__}")
        raw_str = os.fspath(raw_path)
        if not isinstance(raw_str, str):
            raise TypeError(f"path __fspath__ must return str, got {type(raw_str).__name__}")
        if not raw_str.strip() or "\x00" in raw_str:
            raise ValueError(f"invalid path: {raw_str!r}")
        target = raw_path if isinstance(raw_path, Path) else Path(raw_str)
        outcome = analyze_one_fn(target)
        if not isinstance(outcome, dict):
            raise TypeError(
                f"analyze_one_fn must return dict[str, Any], got {type(outcome).__name__}"
            )
        if "path" in outcome:
            return dict(outcome)
        return {"path": raw_str, **outcome}
    except Exception as exc:  # noqa: BLE001
        elapsed = max(0.0, time.perf_counter() - started)
        return _build_error_envelope(raw_path, exc, elapsed)
    finally:
        _TLS.in_batch = prev_in_batch


def _run_on_pool(
    pool: ThreadPoolExecutor,
    items: list[str | Path],
    dispatch_order: list[int],
    analyze_one_fn: Callable[[Path], dict[str, Any]],
) -> list[dict[str, Any] | None]:
    ordered_results: list[dict[str, Any] | None] = [None] * len(items)
    submitted = [
        (idx, pool.submit(_invoke_one, items[idx], analyze_one_fn))
        for idx in dispatch_order
    ]
    for idx, fut in submitted:
        try:
            ordered_results[idx] = fut.result()
        except Exception as exc:  # noqa: BLE001
            ordered_results[idx] = _build_error_envelope(items[idx], exc, 0.0)
    return ordered_results


def run_parallel_batch(
    paths: Sequence[str | Path],
    analyze_one_fn: Callable[[Path], dict[str, Any]],
    *,
    max_workers: int | None = None,
) -> dict[str, Any]:
    """Execute `analyze_one_fn(Path(p))` across `paths` with exact order & error isolation.

    - `len(paths) == 0`: immediate zero-overhead empty batch envelope (`workers=0`).
    - `len(paths) == 1`: inline execution on the calling thread (`workers=1`, 0 pool overhead).
    - `len(paths) >= 2`: concurrent work-stealing `ThreadPoolExecutor` (reusing a lazy
      warm pool for `workers <= 8`, with nested-batch deadlock guard) using
      `workers = min(len(paths), max_workers or max(2, min(4, os.cpu_count() or 4)))`.
    """
    if paths is None or isinstance(paths, (str, bytes, bytearray)):
        raise TypeError("paths must be a sequence of str | Path, not None, str, or bytes")
    if not callable(analyze_one_fn):
        raise TypeError("analyze_one_fn must be callable")
    if max_workers is not None and (isinstance(max_workers, bool) or not isinstance(max_workers, int) or max_workers < 1):
        raise ValueError(f"max_workers must be an int >= 1, got {max_workers!r}")

    items = list(paths)
    count = len(items)
    if count == 0:
        return {
            "count": 0,
            "elapsed_s": 0.0,
            "per_file_ms": 0.0,
            "workers": 0,
            "results": [],
        }

    started = time.perf_counter()
    if count == 1 or getattr(_TLS, "in_batch", False):
        results = [_invoke_one(item, analyze_one_fn) for item in items]
        elapsed = max(0.0, time.perf_counter() - started)
        return {
            "count": count,
            "elapsed_s": round(elapsed, 4),
            "per_file_ms": round(elapsed * 1000.0 / max(1, count), 2),
            "workers": 1,
            "results": results,
        }

    default_cap = max(2, min(4, os.cpu_count() or 4))
    used_workers = min(count, max_workers or default_cap)

    if count > used_workers:
        dispatch_order = sorted(
            range(count),
            key=lambda idx: (-_safe_file_size(items[idx]), idx),
        )
    else:
        dispatch_order = list(range(count))

    warm_pool = _get_warm_pool(used_workers)
    if warm_pool is not None:
        ordered_results = _run_on_pool(warm_pool, items, dispatch_order, analyze_one_fn)
    else:
        with ThreadPoolExecutor(
            max_workers=used_workers,
            thread_name_prefix="rewb-batch",
        ) as pool:
            ordered_results = _run_on_pool(pool, items, dispatch_order, analyze_one_fn)

    results = [
        res if res is not None else _build_error_envelope(items[i], RuntimeError("missing result"), 0.0)
        for i, res in enumerate(ordered_results)
    ]
    elapsed = max(0.0, time.perf_counter() - started)
    return {
        "count": count,
        "elapsed_s": round(elapsed, 4),
        "per_file_ms": round(elapsed * 1000.0 / max(1, count), 2),
        "workers": used_workers,
        "results": results,
    }
