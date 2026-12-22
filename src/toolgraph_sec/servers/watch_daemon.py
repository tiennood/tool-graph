"""watch_daemon.py -- Real-time Strelka-style directory watcher & streaming triage daemon.

Monitors one or more directories using native `watchdog` (when installed) with a
pure-stdlib `os.scandir` fallback, debounces rapid writes until `(size, mtime_ns)`
stabilizes, streams arrived files into live `warm_daemon /scan_batch` (or in-process
`entrypoint.analyze_batch`), correlates indicators across a rolling window via
`campaign_correlator`, and appends structured JSONL triage records to
`<state_dir>/watch_alerts.jsonl`.

Zero hand-tuned weights, zero hardcoded TOOL_P90 floats, Windows-unlink clean.

    python watch_daemon.py --dir <path> [--once] [--recursive] [--debounce 250]
"""
from __future__ import annotations

import argparse
import importlib
import json
import logging
import os
import threading
import time
from collections import Counter, deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

try:
    import orjson as _orjson
except ImportError:
    _orjson = None

__all__ = [
    "WatchConfig",
    "WatchDaemon",
    "available_backend",
    "main",
]

from ..core._paths import TOOLGRAPH_ROOT

HERE = TOOLGRAPH_ROOT
DEFAULT_ALERT_LOG_NAME = "watch_alerts.jsonl"
_IGNORE_SUFFIXES = frozenset({
    ".tmp",
    ".part",
    ".crdownload",
    ".partial",
    ".swp",
    ".swo",
    ".lock",
})


def _dumps_line(payload: dict[str, Any]) -> bytes:
    if _orjson is not None:
        return _orjson.dumps(payload, default=str) + b"\n"
    return (json.dumps(payload, ensure_ascii=False, default=str) + "\n").encode("utf-8")


def _resolve_state_dir(explicit: str | Path | None) -> Path:
    if explicit is not None:
        return Path(explicit)
    env = os.environ.get("REWB_STATE_DIR")
    if env:
        return Path(env)
    return HERE / ".rewb_state"


def _has_watchdog() -> bool:
    try:
        importlib.import_module("watchdog.observers")
        importlib.import_module("watchdog.events")
        return True
    except Exception:  # noqa: BLE001
        return False


def available_backend() -> str:
    """Return the preferred watching backend available in this Python environment."""
    return "watchdog" if _has_watchdog() else "scandir"


def _normalize_dirs(watch_dirs: Sequence[str | Path] | str | Path) -> tuple[Path, ...]:
    if isinstance(watch_dirs, (str, os.PathLike)):
        return (Path(watch_dirs),)
    return tuple(Path(p) for p in watch_dirs)


def _is_ignored_path(path: Path, alert_log_resolved: Path) -> bool:
    name = path.name
    if not name or name.startswith("."):
        return True
    if path.suffix.lower() in _IGNORE_SUFFIXES:
        return True
    try:
        if path.resolve() == alert_log_resolved:
            return True
    except OSError:
        pass
    return False


def _stat_file(path: Path) -> tuple[int, int] | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    if not os.path.isfile(path) or st.st_size <= 0:
        return None
    return int(st.st_size), int(st.st_mtime_ns)


def _scan_dir_files(root: Path, *, recursive: bool, alert_log_resolved: Path) -> dict[str, tuple[int, int]]:
    found: dict[str, tuple[int, int]] = {}
    if not root.is_dir():
        return found
    stack: list[Path] = [root]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    p = Path(entry.path)
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            if recursive and not entry.name.startswith("."):
                                stack.append(p)
                            continue
                        if not entry.is_file(follow_symlinks=False):
                            continue
                        if _is_ignored_path(p, alert_log_resolved):
                            continue
                        st = entry.stat(follow_symlinks=False)
                        if st.st_size <= 0:
                            continue
                        found[str(p.resolve())] = (int(st.st_size), int(st.st_mtime_ns))
                    except OSError:
                        continue
        except OSError:
            continue
    return found


@dataclass(frozen=True)
class WatchConfig:
    watch_dirs: tuple[Path, ...]
    debounce_ms: int = 250
    recursive: bool = False
    autonomous: bool = True
    correlate: bool = True
    use_daemon: bool = True
    alert_log: Path | None = None
    state_dir: Path | None = None
    ask: str | None = None
    budget_s: float | None = None
    approve: bool = False
    solver: str | None = None
    max_workers: int | None = None
    poll_interval_ms: int = 100
    backend: str = "auto"
    correlate_window: int = 64
    compute_ctph: bool = True
    max_file_bytes: int | None = None

    def __init__(
        self,
        watch_dirs: Sequence[str | Path] | str | Path,
        *,
        debounce_ms: int = 250,
        recursive: bool = False,
        autonomous: bool = True,
        correlate: bool = True,
        use_daemon: bool = True,
        alert_log: str | Path | None = None,
        state_dir: str | Path | None = None,
        ask: str | None = None,
        budget_s: float | None = None,
        approve: bool = False,
        solver: str | None = None,
        max_workers: int | None = None,
        poll_interval_ms: int = 100,
        backend: str = "auto",
        correlate_window: int = 64,
        compute_ctph: bool = True,
        max_file_bytes: int | None = None,
    ) -> None:
        dirs = _normalize_dirs(watch_dirs)
        if not dirs:
            raise ValueError("watch_dirs must contain at least one directory")
        if isinstance(debounce_ms, bool) or debounce_ms < 0:
            raise ValueError(f"debounce_ms must be >= 0, got {debounce_ms!r}")
        if isinstance(poll_interval_ms, bool) or poll_interval_ms < 10:
            raise ValueError(f"poll_interval_ms must be >= 10, got {poll_interval_ms!r}")
        if backend not in ("auto", "watchdog", "scandir"):
            raise ValueError(f"unsupported backend: {backend!r}")
        if isinstance(correlate_window, bool) or correlate_window < 0:
            raise ValueError(f"correlate_window must be >= 0, got {correlate_window!r}")
        if max_file_bytes is not None and (isinstance(max_file_bytes, bool) or max_file_bytes < 1):
            raise ValueError(f"max_file_bytes must be >= 1, got {max_file_bytes!r}")

        object.__setattr__(self, "watch_dirs", dirs)
        object.__setattr__(self, "debounce_ms", int(debounce_ms))
        object.__setattr__(self, "recursive", bool(recursive))
        object.__setattr__(self, "autonomous", bool(autonomous))
        object.__setattr__(self, "correlate", bool(correlate))
        object.__setattr__(self, "use_daemon", bool(use_daemon))
        object.__setattr__(self, "alert_log", Path(alert_log) if alert_log is not None else None)
        object.__setattr__(self, "state_dir", Path(state_dir) if state_dir is not None else None)
        object.__setattr__(self, "ask", ask)
        object.__setattr__(self, "budget_s", budget_s)
        object.__setattr__(self, "approve", bool(approve))
        object.__setattr__(self, "solver", solver)
        object.__setattr__(self, "max_workers", max_workers)
        object.__setattr__(self, "poll_interval_ms", int(poll_interval_ms))
        object.__setattr__(self, "backend", backend)
        object.__setattr__(self, "correlate_window", int(correlate_window))
        object.__setattr__(self, "compute_ctph", bool(compute_ctph))
        object.__setattr__(self, "max_file_bytes", max_file_bytes)


class WatchDaemon:
    """Real-time directory watcher streaming arrived files into batch analysis + alerts."""

    def __init__(
        self,
        config: WatchConfig,
        *,
        scan_fn: Callable[[list[Path]], dict[str, Any]] | None = None,
    ) -> None:
        self.config = config
        self._scan_fn = scan_fn
        self.state_dir = _resolve_state_dir(config.state_dir)
        self.alert_log = (
            config.alert_log
            if config.alert_log is not None
            else (self.state_dir / DEFAULT_ALERT_LOG_NAME)
        )
        self._alert_log_resolved = self.alert_log.resolve()

        if config.backend == "auto":
            self.backend_name = available_backend()
        elif config.backend == "watchdog" and not _has_watchdog():
            self.backend_name = "scandir"
        else:
            self.backend_name = config.backend

        self._lock = threading.Lock()
        self._log_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._observer: Any = None
        self._worker: threading.Thread | None = None
        self._running = False

        # norm_path -> (last_event_monotonic, size, mtime_ns)
        self._pending: dict[str, tuple[float, int, int]] = {}
        # norm_path -> (size, mtime_ns) already processed or present at start
        self._known: dict[str, tuple[int, int]] = {}
        # Rolling window of recent result items for cross-batch campaign correlation
        self._window: deque[dict[str, Any]] = deque(
            maxlen=max(1, config.correlate_window) if config.correlate_window > 0 else 1
        )
        self._batch_seq = 0
        self._stats: dict[str, Any] = {
            "batches_processed": 0,
            "files_scanned": 0,
            "alerts_written": 0,
            "campaigns_detected": 0,
            "errors": 0,
            "backend": self.backend_name,
        }

    @property
    def stats(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._stats)

    def _enqueue_path(self, raw_path: str | Path) -> None:
        p = Path(raw_path)
        if _is_ignored_path(p, self._alert_log_resolved):
            return
        st = _stat_file(p)
        if st is None:
            return
        size, mtime_ns = st
        if self.config.max_file_bytes is not None and size > self.config.max_file_bytes:
            return
        try:
            norm = str(p.resolve())
        except OSError:
            return
        now = time.monotonic()
        with self._lock:
            if self._known.get(norm) == (size, mtime_ns):
                return
            self._pending[norm] = (now, size, mtime_ns)

    def _poll_scandir(self) -> None:
        now = time.monotonic()
        snapshot: dict[str, tuple[int, int]] = {}
        for d in self.config.watch_dirs:
            snapshot.update(
                _scan_dir_files(
                    d,
                    recursive=self.config.recursive,
                    alert_log_resolved=self._alert_log_resolved,
                )
            )
        with self._lock:
            for norm, sig in snapshot.items():
                if self.config.max_file_bytes is not None and sig[0] > self.config.max_file_bytes:
                    continue
                if self._known.get(norm) == sig:
                    continue
                prev = self._pending.get(norm)
                if prev is None or (prev[1], prev[2]) != sig:
                    self._pending[norm] = (now, sig[0], sig[1])

    def _collect_stable_ready(self) -> list[Path]:
        debounce_s = self.config.debounce_ms / 1000.0
        now = time.monotonic()
        ready: list[Path] = []
        with self._lock:
            candidates = list(self._pending.items())
        for norm, (last_ts, prev_size, prev_mtime) in candidates:
            if (now - last_ts) < debounce_s:
                continue
            p = Path(norm)
            cur = _stat_file(p)
            with self._lock:
                # Re-check in case a newer event arrived while we stat'd
                cur_entry = self._pending.get(norm)
                if cur_entry is None or cur_entry[0] != last_ts:
                    continue
                if cur is None:
                    self._pending.pop(norm, None)
                    continue
                if cur != (prev_size, prev_mtime):
                    self._pending[norm] = (now, cur[0], cur[1])
                    continue
                self._pending.pop(norm, None)
                self._known[norm] = cur
                ready.append(p)
        return ready

    def _dispatch_batch(self, paths: list[Path]) -> tuple[dict[str, Any], str]:
        if self._scan_fn is not None:
            return self._scan_fn(paths), "custom"

        str_paths = [str(p) for p in paths]
        if self.config.use_daemon:
            payload: dict[str, Any] = {
                "paths": str_paths,
                "ask": self.config.ask,
                "budget_s": self.config.budget_s,
                "approve": self.config.approve,
                "solver": self.config.solver,
                "autonomous": self.config.autonomous,
                "parallel_waves": True,
            }
            if self.config.max_workers is not None:
                payload["max_workers"] = self.config.max_workers
            try:
                import async_daemon_client  # noqa: PLC0415

                client = async_daemon_client.get_client(state_dir=self.state_dir)
                resp = client.request("/scan_batch", payload)
                if isinstance(resp, dict) and isinstance(resp.get("results"), list):
                    return resp, "warm_daemon"
            except Exception:  # noqa: BLE001 -- fall back to warm_daemon / inproc analyze_batch
                try:
                    import warm_daemon  # noqa: PLC0415

                    status = warm_daemon.daemon_status(self.state_dir)
                    if status.get("running"):
                        resp = warm_daemon.daemon_request(
                            "/scan_batch",
                            payload,
                            state_dir_path=self.state_dir,
                        )
                        if isinstance(resp, dict) and isinstance(resp.get("results"), list):
                            return resp, "warm_daemon"
                except (ImportError, OSError, ValueError, RuntimeError, TimeoutError, KeyError, TypeError) as exc:
                    logging.getLogger(__name__).debug("warm_daemon fallback failed: %s", exc)

        import scan_driver  # noqa: PLC0415

        batch = scan_driver.analyze_batch(
            str_paths,
            ask=self.config.ask,
            budget_s=self.config.budget_s,
            approve=self.config.approve,
            solver=self.config.solver,
            autonomous=self.config.autonomous,
            parallel_waves=True,
            max_workers=self.config.max_workers,
            correlate=self.config.correlate,
        )
        return batch, "inproc"

    def _append_jsonl(self, record: dict[str, Any]) -> None:
        raw = _dumps_line(record)
        with self._log_lock:
            self.alert_log.parent.mkdir(parents=True, exist_ok=True)
            with self.alert_log.open("ab") as fh:
                fh.write(raw)
                fh.flush()

    def process_once(self, paths: Sequence[str | Path]) -> dict[str, Any]:
        """Deterministically scan `paths`, correlate campaigns, and append 1 JSONL triage record."""
        ready: list[Path] = []
        seen: set[str] = set()
        for item in paths:
            p = Path(item)
            if _is_ignored_path(p, self._alert_log_resolved):
                continue
            st = _stat_file(p)
            if st is None:
                continue
            if self.config.max_file_bytes is not None and st[0] > self.config.max_file_bytes:
                continue
            norm = str(p.resolve())
            if norm in seen:
                continue
            seen.add(norm)
            ready.append(Path(norm))
            with self._lock:
                self._known[norm] = st

        started = time.perf_counter()
        if not ready:
            return {
                "schema": "rewb.watch_alert.v1",
                "ts": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
                "batch_id": self._batch_seq,
                "transport": "none",
                "backend": self.backend_name,
                "elapsed_s": 0.0,
                "files": [],
                "verdict_counts": {},
                "alerts": [],
                "campaigns": [],
            }

        batch, transport = self._dispatch_batch(ready)
        results = list(batch.get("results") or [])

        # Update rolling cross-batch window & run campaign_correlator
        correlation: dict[str, Any] | None = None
        campaigns: list[dict[str, Any]] = []
        if self.config.correlate:
            with self._lock:
                if self.config.correlate_window > 0:
                    for item in results:
                        if isinstance(item, dict):
                            self._window.append(item)
                    corr_input = list(self._window)
                else:
                    corr_input = [item for item in results if isinstance(item, dict)]
            if len(corr_input) >= 2:
                import campaign_correlator  # noqa: PLC0415

                correlation = campaign_correlator.correlate_batch_results(
                    {"results": corr_input},
                    compute_ctph=self.config.compute_ctph,
                )
                campaigns = list(correlation.get("campaigns") or [])
            elif isinstance(batch.get("correlation"), dict):
                correlation = batch["correlation"]
                campaigns = list(correlation.get("campaigns") or [])

        verdict_counts: Counter[str] = Counter()
        alerts: list[dict[str, Any]] = []
        for idx, item in enumerate(results):
            if not isinstance(item, dict):
                continue
            verdict = item.get("verdict") if isinstance(item.get("verdict"), dict) else {}
            decision = str(verdict.get("decision") or "inconclusive")
            verdict_counts[decision] += 1
            if decision in ("warn", "block"):
                route = item.get("route") if isinstance(item.get("route"), dict) else {}
                findings = item.get("findings") if isinstance(item.get("findings"), list) else []
                alerts.append({
                    "path": str(item.get("path") or (ready[idx] if idx < len(ready) else "")),
                    "decision": decision,
                    "domain": str(route.get("domain") or "unknown"),
                    "reasons": list(verdict.get("reasons") or []),
                    "severity_counts": dict(verdict.get("severity_counts") or {}),
                    "findings_count": len(findings),
                    "findings": findings,
                })

        elapsed_s = round(time.perf_counter() - started, 4)
        with self._lock:
            self._batch_seq += 1
            batch_id = self._batch_seq
            self._stats["batches_processed"] += 1
            self._stats["files_scanned"] += len(ready)
            self._stats["alerts_written"] += len(alerts)
            self._stats["campaigns_detected"] += len(campaigns)

        record: dict[str, Any] = {
            "schema": "rewb.watch_alert.v1",
            "ts": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "batch_id": batch_id,
            "transport": transport,
            "backend": self.backend_name,
            "elapsed_s": elapsed_s,
            "files": [str(p) for p in ready],
            "verdict_counts": dict(sorted(verdict_counts.items())),
            "alerts": alerts,
            "campaigns": campaigns,
        }
        if correlation is not None:
            record["correlation"] = correlation

        self._append_jsonl(record)
        return record

    def _run_loop(self) -> None:
        poll_s = self.config.poll_interval_ms / 1000.0
        while not self._stop_event.is_set():
            try:
                if self.backend_name == "scandir":
                    self._poll_scandir()
                ready = self._collect_stable_ready()
                if ready:
                    self.process_once(ready)
            except Exception:  # noqa: BLE001 -- watcher loop must stay alive
                with self._lock:
                    self._stats["errors"] += 1
            self._stop_event.wait(poll_s)

    def start(self, *, scan_existing: bool = False) -> None:
        """Start watching configured directories in the background."""
        with self._lock:
            if self._running:
                return
            self._stop_event.clear()
            self._known.clear()
            self._pending.clear()
            if not scan_existing:
                for d in self.config.watch_dirs:
                    self._known.update(
                        _scan_dir_files(
                            d,
                            recursive=self.config.recursive,
                            alert_log_resolved=self._alert_log_resolved,
                        )
                    )

        observer: Any = None
        if self.backend_name == "watchdog":
            try:
                obs_mod = importlib.import_module("watchdog.observers")
                evt_mod = importlib.import_module("watchdog.events")
                daemon_ref = self

                class _Handler(evt_mod.FileSystemEventHandler):
                    def on_created(self, event: Any) -> None:
                        if not getattr(event, "is_directory", False):
                            daemon_ref._enqueue_path(event.src_path)

                    def on_modified(self, event: Any) -> None:
                        if not getattr(event, "is_directory", False):
                            daemon_ref._enqueue_path(event.src_path)

                    def on_moved(self, event: Any) -> None:
                        if not getattr(event, "is_directory", False):
                            dest = getattr(event, "dest_path", None)
                            if dest:
                                daemon_ref._enqueue_path(dest)

                observer = obs_mod.Observer()
                handler = _Handler()
                for d in self.config.watch_dirs:
                    d.mkdir(parents=True, exist_ok=True)
                    observer.schedule(handler, str(d), recursive=self.config.recursive)
                observer.start()
            except Exception:  # noqa: BLE001 -- clean fallback to scandir
                if observer is not None:
                    try:
                        observer.stop()
                        observer.join(timeout=2.0)
                    except (RuntimeError, OSError, AttributeError) as exc:
                        logging.getLogger(__name__).debug("watchdog observer cleanup failed: %s", exc)
                observer = None
                self.backend_name = "scandir"
                with self._lock:
                    self._stats["backend"] = "scandir"

        if scan_existing:
            self._poll_scandir()

        self._observer = observer
        self._worker = threading.Thread(
            target=self._run_loop,
            name="rewb-watch-daemon",
            daemon=True,
        )
        self._running = True
        self._worker.start()

    def stop(self, *, timeout_s: float = 5.0) -> None:
        """Stop observer and debounce worker cleanly, releasing all directory handles."""
        self._stop_event.set()
        observer = self._observer
        worker = self._worker
        self._observer = None
        self._worker = None
        self._running = False
        try:
            if observer is not None:
                try:
                    observer.stop()
                finally:
                    observer.join(timeout=timeout_s)
        finally:
            if worker is not None and worker.is_alive():
                worker.join(timeout=timeout_s)

    def __enter__(self) -> WatchDaemon:
        self.start()
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.stop()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Strelka-style streaming triage watcher.")
    parser.add_argument(
        "--dir",
        dest="dirs",
        action="append",
        required=True,
        help="Directory to watch (repeatable).",
    )
    parser.add_argument("--once", action="store_true", help="Scan existing files once and exit.")
    parser.add_argument("--recursive", action="store_true", help="Watch subdirectories recursively.")
    parser.add_argument("--debounce", type=int, default=250, help="Debounce window in ms (default 250).")
    parser.add_argument("--alert-log", default=None, help="JSONL output path (default <state_dir>/watch_alerts.jsonl).")
    parser.add_argument("--state-dir", default=None, help="Override state directory.")
    parser.add_argument("--backend", choices=("auto", "watchdog", "scandir"), default="auto")
    parser.add_argument("--no-daemon", action="store_true", help="Run in-process instead of warm_daemon.")
    parser.add_argument("--no-autonomous", action="store_true", help="Disable autonomous mode.")
    parser.add_argument("--no-correlate", action="store_true", help="Disable campaign correlation.")
    parser.add_argument("--ask", default=None, help="Custom triage question.")
    parser.add_argument("--budget", type=float, default=None, help="Per-file p90 budget in seconds.")
    parser.add_argument("--approve", action="store_true", help="Approve heavy_static tools.")
    args = parser.parse_args(argv)

    cfg = WatchConfig(
        args.dirs,
        debounce_ms=args.debounce,
        recursive=args.recursive,
        autonomous=not args.no_autonomous,
        correlate=not args.no_correlate,
        use_daemon=not args.no_daemon,
        alert_log=args.alert_log,
        state_dir=args.state_dir,
        ask=args.ask,
        budget_s=args.budget,
        approve=args.approve,
        backend=args.backend,
    )
    daemon = WatchDaemon(cfg)
    if args.once:
        files: list[Path] = []
        for d in cfg.watch_dirs:
            found = _scan_dir_files(
                d,
                recursive=cfg.recursive,
                alert_log_resolved=daemon._alert_log_resolved,
            )
            files.extend(Path(k) for k in sorted(found))
        record = daemon.process_once(files)
        print(json.dumps(record, indent=2, ensure_ascii=False))
        return 0

    try:
        daemon.start()
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        return 0
    finally:
        daemon.stop()


if __name__ == "__main__":
    raise SystemExit(main())
