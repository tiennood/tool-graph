"""wave_executor.py -- topological DAG wave partitioning and concurrent wave runner.

Inspired by LLMCompiler's Task Fetching Unit: independent tool calls whose input
bindings are already satisfied execute concurrently in waves, while state
commits, post-conditions, metrics, and ledger updates remain deterministic on
the calling thread in original plan order.

Pure Python stdlib only.
"""
from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable, Sequence
from collections.abc import Set as AbstractSet
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

Step = tuple[str, tuple[str, ...], str]

__all__ = [
    "Step",
    "WaveCall",
    "WaveResult",
    "build_execution_waves",
    "run_wave_functions",
]


@dataclass(frozen=True)
class WaveCall:
    index: int
    tool: str
    fn: Callable[..., Any]
    args: tuple[Any, ...] = ()


@dataclass(frozen=True)
class WaveResult:
    index: int
    tool: str
    latency_s: float
    value: Any = None
    error: BaseException | None = None


def build_execution_waves(
    steps: Sequence[Step],
    *,
    serial_tools: AbstractSet[str] = frozenset(),
) -> list[list[tuple[int, Step]]]:
    """Partition `steps` into topological waves `W_1, W_2, ...`.

    Every step's input `binds` are satisfied by initial seeds (wave 0) or
    strictly earlier waves. At most one tool in `serial_tools` may occupy any
    given wave so disk-mutating tools never race. Steps within each wave retain
    ascending original plan `index` order.
    """
    if not steps:
        return []

    serial_set = frozenset(serial_tools)
    produced_wave: dict[str, int] = {}
    last_read_wave: dict[str, int] = {}
    serial_waves: set[int] = set()
    waves_by_num: dict[int, list[tuple[int, Step]]] = {}

    for index, step in enumerate(steps):
        name, binds, out_key = step
        wave = 1 + max((produced_wave.get(k, 0) for k in binds), default=0)
        if out_key in produced_wave or out_key in last_read_wave:
            wave = max(
                wave,
                produced_wave.get(out_key, 0) + 1,
                last_read_wave.get(out_key, 0) + 1,
            )
        if name in serial_set:
            while wave in serial_waves:
                wave += 1
            serial_waves.add(wave)

        for k in binds:
            prev_read = last_read_wave.get(k, 0)
            if wave > prev_read:
                last_read_wave[k] = wave
        produced_wave[out_key] = wave
        waves_by_num.setdefault(wave, []).append((index, step))

    return [waves_by_num[w] for w in sorted(waves_by_num)]


_POOL_LOCK = threading.Lock()
_SHARED_POOL: ThreadPoolExecutor | None = None
_TLS = threading.local()


def _shared_pool() -> ThreadPoolExecutor:
    global _SHARED_POOL
    pool = _SHARED_POOL
    if pool is not None:
        return pool
    with _POOL_LOCK:
        if _SHARED_POOL is None:
            _SHARED_POOL = ThreadPoolExecutor(
                max_workers=max(2, os.cpu_count() or 2),
                thread_name_prefix="rewb-wave",
            )
        return _SHARED_POOL


def _invoke_one(call: WaveCall) -> WaveResult:
    started = time.perf_counter()
    try:
        val = call.fn(*call.args)
    except Exception as exc:  # noqa: BLE001
        return WaveResult(
            index=call.index,
            tool=call.tool,
            latency_s=max(0.0, time.perf_counter() - started),
            value=None,
            error=exc,
        )
    return WaveResult(
        index=call.index,
        tool=call.tool,
        latency_s=max(0.0, time.perf_counter() - started),
        value=val,
        error=None,
    )


def _invoke_worker(call: WaveCall) -> WaveResult:
    prev = getattr(_TLS, "in_wave", False)
    _TLS.in_wave = True
    try:
        return _invoke_one(call)
    finally:
        _TLS.in_wave = prev


def run_wave_functions(
    calls: Sequence[WaveCall],
    *,
    max_workers: int | None = None,
) -> list[WaveResult]:
    """Execute a wave of independent `WaveCall`s and return results sorted by `index`.

    - `len(calls) == 0`: returns `[]`.
    - `len(calls) == 1`: runs inline on the calling thread (zero pool overhead).
    - `len(calls) >= 2`: runs concurrently on the warm shared `ThreadPoolExecutor`
      (or a dedicated capped pool when `max_workers` is explicit or nested),
      timing each call individually with `time.perf_counter()`.
    """
    if max_workers is not None and (isinstance(max_workers, bool) or not isinstance(max_workers, int) or max_workers < 1):
        raise ValueError(f"max_workers must be an int >= 1, got {max_workers!r}")

    count = len(calls)
    if count == 0:
        return []
    if count == 1:
        return [_invoke_one(calls[0])]

    if max_workers is None and not getattr(_TLS, "in_wave", False):
        pool = _shared_pool()
        futures = [pool.submit(_invoke_worker, call) for call in calls]
        results = [fut.result() for fut in futures]
    else:
        default_cap = max(2, os.cpu_count() or 2)
        workers = min(count, max_workers if max_workers is not None else default_cap)
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="rewb-wave-sub") as sub_pool:
            futures = [sub_pool.submit(_invoke_worker, call) for call in calls]
            results = [fut.result() for fut in futures]
    results.sort(key=lambda r: r.index)
    return results
