"""streaming_pipeline.py -- Zero-buffering NDJSON streaming triage engine.

Streams arbitrarily large iterables of file paths (10,000+ files) in O(workers)
memory using a bounded in-flight window (`2 * workers`), yielding each completed
`rewb.stream_event.v1` event immediately as work finishes, with optional rolling
campaign correlation (`correlate_window`) and counterfactual proof attachment.

Strict invariants:
  - Zero magic weights / EMA constants, zero hardcoded TOOL_P90 floats.
  - Emits file basenames (`Path(p).name`) in stream events (no host path PII).
  - Isolates per-file exceptions into structured inconclusive events so one
    corrupt path never aborts a streaming pipeline.
  - Clean resource teardown (`ThreadPoolExecutor` & optional `WarmDaemonClient`)
    in `finally:` even when the consumer breaks early from the iterator.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from pathlib import Path
from typing import Any

__all__ = [
    "STREAM_SCHEMA",
    "format_stream_event",
    "stream_triage",
    "stream_triage_ndjson",
]

STREAM_SCHEMA = "rewb.stream_event.v1"


def _default_workers() -> int:
    return max(2, min(4, os.cpu_count() or 4))


def _safe_basename(raw_path: Any) -> str:
    if isinstance(raw_path, Path):
        return raw_path.name or str(raw_path)
    try:
        s = os.fspath(raw_path)
        if isinstance(s, str):
            name = Path(s).name
            return name or s
    except Exception:  # noqa: BLE001
        pass
    return str(raw_path)


def _error_envelope(exc: BaseException, elapsed_s: float) -> dict[str, Any]:
    err_type = type(exc).__name__
    err_msg = str(exc)
    return {
        "error": {"type": err_type, "message": err_msg},
        "verdict": {
            "decision": "inconclusive",
            "reasons": [f"stream.error:{err_type}"],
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
    scan_fn: Callable[[Path], dict[str, Any]],
) -> tuple[dict[str, Any], float]:
    started = time.perf_counter()
    try:
        if isinstance(raw_path, (bytes, bytearray)) or not isinstance(raw_path, (str, os.PathLike)):
            raise TypeError(f"path must be str or PathLike, got {type(raw_path).__name__}")
        raw_str = os.fspath(raw_path)
        if not isinstance(raw_str, str) or not raw_str.strip() or "\x00" in raw_str:
            raise ValueError(f"invalid path: {raw_str!r}")
        target = raw_path if isinstance(raw_path, Path) else Path(raw_str)
        outcome = scan_fn(target)
        if not isinstance(outcome, dict):
            raise TypeError(f"scan_fn must return dict, got {type(outcome).__name__}")
        return outcome, max(0.0, time.perf_counter() - started)
    except Exception as exc:  # noqa: BLE001 -- isolate per-file failure
        elapsed = max(0.0, time.perf_counter() - started)
        return _error_envelope(exc, elapsed), elapsed


def format_stream_event(event: dict[str, Any]) -> str:
    """Serialize one stream event as a single compact JSON line via fast_serializer."""
    try:
        import fast_serializer  # noqa: PLC0415

        return fast_serializer.fast_dumps_str(event)
    except Exception:  # noqa: BLE001
        return json.dumps(event, ensure_ascii=False, separators=(",", ":"), default=str)


def _rolling_campaign_id(
    window: deque[dict[str, Any]],
    item_key: str,
) -> str | None:
    if len(window) < 2:
        return None
    try:
        import campaign_correlator  # noqa: PLC0415

        corr = campaign_correlator.correlate_batch_results(list(window))
        for camp in corr.get("campaigns") or []:
            if item_key in (camp.get("files") or []):
                return str(camp.get("campaign_id"))
    except Exception:  # noqa: BLE001
        return None
    return None


def _attach_counterfactual(envelope: dict[str, Any]) -> dict[str, Any] | None:
    try:
        import counterfactual_explainer  # noqa: PLC0415

        return counterfactual_explainer.explain_verdict_counterfactual(envelope)
    except Exception as exc:  # noqa: BLE001
        return {"error": f"{type(exc).__name__}: {exc}"}


def _build_event(
    *,
    seq: int,
    input_index: int,
    raw_path: Any,
    envelope: dict[str, Any],
    elapsed_s: float,
    window: deque[dict[str, Any]] | None,
    include_counterfactual: bool,
) -> dict[str, Any]:
    basename = _safe_basename(raw_path)
    item_key = f"{input_index}:{basename}"
    campaign_id: str | None = None

    findings = envelope.get("findings")
    if not isinstance(findings, list):
        findings = []

    if window is not None:
        entry: dict[str, Any] = {
            "path": item_key,
            "verdict": envelope.get("verdict") or {"decision": "inconclusive"},
            "findings": findings,
        }
        if isinstance(envelope.get("ctph"), str):
            entry["ctph"] = envelope["ctph"]
        window.append(entry)
        if findings or "ctph" in entry:
            campaign_id = _rolling_campaign_id(window, item_key)

    event: dict[str, Any] = {
        "schema": STREAM_SCHEMA,
        "schema_version": STREAM_SCHEMA,
        "seq": seq,
        "input_index": input_index,
        "path": basename,
        "verdict": envelope.get("verdict") or {"decision": "inconclusive"},
        "execution": envelope.get("execution") or {},
        "findings": findings,
        "route": envelope.get("route") or {},
        "campaign_id": campaign_id,
        "campaign_cluster_id": campaign_id,
        "elapsed_ms": round(elapsed_s * 1000.0, 3),
    }
    if "error" in envelope:
        event["error"] = envelope["error"]
    if include_counterfactual:
        event["counterfactual"] = _attach_counterfactual(envelope)
    return event


def stream_triage(
    paths_iter: Iterable[str | Path],
    *,
    workers: int | None = None,
    autonomous: bool = True,
    correlate_window: int = 64,
    include_counterfactual: bool = False,
    use_daemon: bool = False,
    scan_fn: Callable[[Path], dict[str, Any]] | None = None,
) -> Iterator[dict[str, Any]]:
    """Stream triage events in O(workers) memory with bounded in-flight semaphore (`2 * workers`).

    Yields each `rewb.stream_event.v1` dict immediately upon completion without
    buffering the input iterable or output list.
    """
    if paths_iter is None or isinstance(paths_iter, (str, bytes, bytearray)):
        raise TypeError("paths_iter must be an iterable of str | Path, not None, str, or bytes")
    if workers is not None and (isinstance(workers, bool) or not isinstance(workers, int) or workers < 1):
        raise ValueError(f"workers must be an int >= 1, got {workers!r}")
    if isinstance(correlate_window, bool) or not isinstance(correlate_window, int) or correlate_window < 0:
        raise ValueError(f"correlate_window must be an int >= 0, got {correlate_window!r}")

    used_workers = workers if workers is not None else _default_workers()
    max_in_flight = 2 * used_workers
    window: deque[dict[str, Any]] | None = deque(maxlen=correlate_window) if correlate_window >= 2 else None

    daemon_client: Any = None
    active_scan_fn = scan_fn
    if active_scan_fn is None:
        if use_daemon:
            import async_daemon_client  # noqa: PLC0415

            daemon_client = async_daemon_client.WarmDaemonClient()

            def _daemon_scan(target: Path) -> dict[str, Any]:
                return daemon_client.scan(str(target.resolve()), autonomous=autonomous)

            active_scan_fn = _daemon_scan
        else:
            import entrypoint  # noqa: PLC0415

            def _local_scan(target: Path) -> dict[str, Any]:
                return entrypoint.analyze(target, autonomous=autonomous)

            active_scan_fn = _local_scan

    seq = 0
    try:
        if used_workers == 1:
            for input_idx, raw_path in enumerate(paths_iter):
                envelope, elapsed_s = _invoke_one(raw_path, active_scan_fn)
                seq += 1
                yield _build_event(
                    seq=seq,
                    input_index=input_idx,
                    raw_path=raw_path,
                    envelope=envelope,
                    elapsed_s=elapsed_s,
                    window=window,
                    include_counterfactual=include_counterfactual,
                )
            return

        it = iter(paths_iter)
        exhausted = False
        next_idx = 0
        in_flight: dict[Future[tuple[dict[str, Any], float]], tuple[int, Any]] = {}

        with ThreadPoolExecutor(max_workers=used_workers, thread_name_prefix="rewb-stream") as pool:
            try:
                while not exhausted or in_flight:
                    while not exhausted and len(in_flight) < max_in_flight:
                        try:
                            raw_path = next(it)
                        except StopIteration:
                            exhausted = True
                            break
                        fut = pool.submit(_invoke_one, raw_path, active_scan_fn)
                        in_flight[fut] = (next_idx, raw_path)
                        next_idx += 1

                    if not in_flight:
                        break

                    done, _ = wait(in_flight, return_when=FIRST_COMPLETED)
                    for fut in done:
                        input_idx, raw_path = in_flight.pop(fut)
                        try:
                            envelope, elapsed_s = fut.result()
                        except Exception as exc:  # noqa: BLE001
                            envelope, elapsed_s = _error_envelope(exc, 0.0), 0.0
                        seq += 1
                        yield _build_event(
                            seq=seq,
                            input_index=input_idx,
                            raw_path=raw_path,
                            envelope=envelope,
                            elapsed_s=elapsed_s,
                            window=window,
                            include_counterfactual=include_counterfactual,
                        )
            finally:
                for pending in in_flight:
                    pending.cancel()
    finally:
        if daemon_client is not None:
            try:
                daemon_client.close()
            except Exception:  # noqa: BLE001
                pass


def stream_triage_ndjson(
    paths_iter: Iterable[str | Path],
    *,
    workers: int | None = None,
    autonomous: bool = True,
    correlate_window: int = 64,
    include_counterfactual: bool = False,
    use_daemon: bool = False,
    scan_fn: Callable[[Path], dict[str, Any]] | None = None,
) -> Iterator[str]:
    """Yield newline-terminated NDJSON strings for each completed triage event."""
    for event in stream_triage(
        paths_iter,
        workers=workers,
        autonomous=autonomous,
        correlate_window=correlate_window,
        include_counterfactual=include_counterfactual,
        use_daemon=use_daemon,
        scan_fn=scan_fn,
    ):
        yield format_stream_event(event) + "\n"


def _iter_stdin_paths() -> Iterator[str]:
    for line in sys.stdin:
        cleaned = line.strip()
        if cleaned:
            yield cleaned


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Zero-buffering NDJSON streaming triage pipeline for tool-graph.",
    )
    parser.add_argument("paths", nargs="*", help="File paths to stream (reads newline-delimited paths from stdin if omitted).")
    parser.add_argument("--workers", type=int, default=None, help="Worker thread count (default: min(4, cpu_count)).")
    parser.add_argument("--no-autonomous", action="store_true", help="Disable autonomous hypergraph/bandit mode.")
    parser.add_argument("--correlate-window", type=int, default=64, help="Rolling campaign correlation window size (0 disables).")
    parser.add_argument("--counterfactual", action="store_true", help="Attach counterfactual verdict proof to each event.")
    parser.add_argument("--daemon", action="store_true", help="Dispatch scans through local WarmDaemonClient.")
    opts = parser.parse_args(argv)

    source: Iterable[str] = opts.paths if opts.paths else _iter_stdin_paths()
    out = sys.stdout
    for ndjson_line in stream_triage_ndjson(
        source,
        workers=opts.workers,
        autonomous=not opts.no_autonomous,
        correlate_window=opts.correlate_window,
        include_counterfactual=opts.counterfactual,
        use_daemon=opts.daemon,
    ):
        out.write(ndjson_line)
        out.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
