"""warm_daemon.py -- authenticated localhost-only warm daemon for tool-graph.

Pure Python standard library + repo modules only. Eliminates repeated cold
Python + plugin + ML-model startup across consecutive scans by keeping a single
warm process alive on 127.0.0.1 with per-launch 256-bit Bearer token auth.

Security invariants:
  * Binds strictly to 127.0.0.1 (non-loopback hosts are refused).
  * Per-launch random secrets.token_hex(32) written atomically to
    <state_dir>/daemon.json (0o600 where supported, honors REWB_STATE_DIR).
  * Every route requires `Authorization: Bearer <token>` verified via
    secrets.compare_digest (HTTP 401 otherwise).
  * Client uses urllib with an empty ProxyHandler({}) so system HTTP proxies
    never intercept loopback traffic.

    python warm_daemon.py start [--port 0]
    python warm_daemon.py status
    python warm_daemon.py stop
    python warm_daemon.py serve [--port 0] [--state-dir DIR]
"""
from __future__ import annotations

import argparse
import http.client
import inspect
import json
import logging
import math
import os
import secrets
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

try:
    import fast_serializer as _fast_serializer
except ImportError:
    _fast_serializer = None

try:
    import orjson as _orjson
except ImportError:
    _orjson = None


def _dumps_bytes(payload: Any) -> bytes:
    if _fast_serializer is not None:
        return _fast_serializer.fast_dumps_bytes(payload)
    if _orjson is not None:
        return _orjson.dumps(payload, default=str)
    return json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")


def _loads_bytes(raw: bytes | str) -> Any:
    if _fast_serializer is not None:
        return _fast_serializer.fast_loads(raw)
    if _orjson is not None:
        return _orjson.loads(raw)
    return json.loads(raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else raw)

from ..core._paths import TOOLGRAPH_ROOT

HERE = TOOLGRAPH_ROOT
LOOPBACK_HOST = "127.0.0.1"
MAX_BODY_BYTES = 16 * 1024 * 1024
DAEMON_META_NAME = "daemon.json"
_LOG = logging.getLogger(__name__)


def _daemon_live_network_allowed() -> bool:
    return os.environ.get("REWB_ALLOW_LIVE_NETWORK", "0").strip().lower() in {"1", "true", "yes", "on"}


_REMOTE_REF_PREFIXES: tuple[str, ...] = (
    "http://",
    "https://",
    "hf://",
    "oci://",
    "docker://",
    "pkg:",
    "git+",
    "git://",
)


def _enforce_allowed_root(raw_target: str) -> None:
    """When `REWB_ALLOWED_ROOT` is set, confine local file scan targets strictly inside that root."""
    allowed = os.environ.get("REWB_ALLOWED_ROOT", "").strip()
    if not allowed:
        return
    clean = (raw_target or "").strip()
    if not clean or clean.lower().startswith(_REMOTE_REF_PREFIXES):
        return
    try:
        root_resolved = Path(allowed).resolve(strict=False)
        target_resolved = Path(clean).resolve(strict=False)
    except OSError as exc:
        raise PermissionError("target_outside_allowed_root") from exc
    if not target_resolved.is_relative_to(root_resolved):
        raise PermissionError("target_outside_allowed_root")


def resolve_state_dir(state_dir_path: str | os.PathLike[str] | None = None) -> Path:
    """Resolve persistent state dir: explicit arg > REWB_STATE_DIR > .rewb_state/."""
    if state_dir_path is not None:
        return Path(state_dir_path)
    env = os.environ.get("REWB_STATE_DIR")
    if env:
        return Path(env)
    return HERE / ".rewb_state"


def daemon_meta_path(state_dir_path: str | os.PathLike[str] | None = None) -> Path:
    return resolve_state_dir(state_dir_path) / DAEMON_META_NAME


def _write_meta_atomic(meta_path: Path, payload: dict[str, Any]) -> None:
    meta_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = meta_path.with_suffix(".json.tmp")
    raw = json.dumps(payload, indent=2, ensure_ascii=False)
    tmp.write_text(raw, encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, meta_path)
    try:
        os.chmod(meta_path, 0o600)
    except OSError:
        pass


def _read_meta(state_dir_path: str | os.PathLike[str] | None = None) -> dict[str, Any] | None:
    meta_path = daemon_meta_path(state_dir_path)
    if not meta_path.is_file():
        return None
    try:
        data = json.loads(meta_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and data.get("host") == LOOPBACK_HOST and isinstance(data.get("port"), int) and isinstance(data.get("token"), str):
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return None


def _remove_meta_if_owned(meta_path: Path, token: str) -> None:
    try:
        if not meta_path.is_file():
            return
        data = json.loads(meta_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and secrets.compare_digest(str(data.get("token", "")), token):
            meta_path.unlink(missing_ok=True)
    except (OSError, json.JSONDecodeError):
        pass


_CLIENT_POOL = threading.local()


def _close_pooled_conn() -> None:
    entry = getattr(_CLIENT_POOL, "conn", None)
    _CLIENT_POOL.conn = None
    if entry is not None:
        _, _, conn = entry
        try:
            conn.close()
        except (OSError, http.client.HTTPException) as exc:
            _LOG.debug("pooled connection close failed: %s", exc)


def _get_pooled_conn(host: str, port: int, timeout_s: float) -> http.client.HTTPConnection:
    entry = getattr(_CLIENT_POOL, "conn", None)
    if entry is not None:
        c_host, c_port, conn = entry
        if c_host == host and c_port == port:
            conn.timeout = timeout_s
            if conn.sock is not None:
                try:
                    conn.sock.settimeout(timeout_s)
                except OSError:
                    pass
            return conn
        _close_pooled_conn()
    conn = http.client.HTTPConnection(host, port, timeout=timeout_s)
    _CLIENT_POOL.conn = (host, port, conn)
    return conn


def _http_call(
    host: str,
    port: int,
    token: str,
    endpoint: str,
    *,
    payload: dict[str, Any] | None = None,
    method: str = "POST",
    timeout_s: float = 300.0,
) -> dict[str, Any]:
    if host != LOOPBACK_HOST:
        raise ValueError(f"warm_daemon refuses non-loopback host: {host!r}")
    path = endpoint if endpoint.startswith("/") else f"/{endpoint}"
    verb = method.upper()
    closing_route = (path == "/shutdown")
    headers = {
        "Authorization": f"Bearer {token}",
        "Connection": "close" if closing_route else "keep-alive",
    }
    body: bytes | None = None
    if payload is not None:
        body = _dumps_bytes(payload)
        headers["Content-Type"] = "application/json"

    for attempt in range(2):
        conn = _get_pooled_conn(host, port, timeout_s)
        try:
            if conn.sock is None:
                conn.connect()
                try:
                    conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
            conn.request(verb, path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            status = resp.status
            will_close = resp.will_close or closing_route
            if will_close:
                _close_pooled_conn()
            if status >= 400:
                detail = raw.decode("utf-8", "replace")
                raise RuntimeError(f"warm_daemon HTTP {status} on {path}: {detail[:240]}")
            return _loads_bytes(raw) if raw.strip() else {}
        except (
            http.client.RemoteDisconnected,
            http.client.CannotSendRequest,
            http.client.BadStatusLine,
            http.client.ResponseNotReady,
            BrokenPipeError,
            ConnectionResetError,
            OSError,
        ):
            _close_pooled_conn()
            if attempt == 1:
                raise
    raise RuntimeError(f"warm_daemon request failed on {path}")


class WarmDaemonServer(ThreadingHTTPServer):
    """Loopback-only authenticated ThreadingHTTPServer holding warm tool-graph state."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        port: int = 0,
        *,
        host: str = LOOPBACK_HOST,
        state_dir_path: str | os.PathLike[str] | None = None,
        token: str | None = None,
        prewarmed: dict[str, bool] | None = None,
        rate_limiter: Any | None = None,
    ) -> None:
        if host != LOOPBACK_HOST:
            raise ValueError(f"warm_daemon only binds to {LOOPBACK_HOST}, got {host!r}")
        self.auth_token = token or secrets.token_hex(32)
        self.started_monotonic = time.monotonic()
        self.started_at = datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
        self.prewarmed: dict[str, bool] = dict(prewarmed or {})
        self.meta_path = daemon_meta_path(state_dir_path)
        self.scan_lock = threading.Lock()
        if rate_limiter is not None:
            self.rate_limiter = rate_limiter
        else:
            import daemon_rate_limiter  # noqa: PLC0415

            self.rate_limiter = daemon_rate_limiter.TokenBucketLimiter.from_env()
        super().__init__((LOOPBACK_HOST, int(port)), _WarmDaemonHandler)

    @property
    def bound_port(self) -> int:
        return int(self.server_address[1])

    def write_meta(self) -> dict[str, Any]:
        meta = {
            "host": LOOPBACK_HOST,
            "port": self.bound_port,
            "pid": os.getpid(),
            "token": self.auth_token,
            "started_at": self.started_at,
        }
        _write_meta_atomic(self.meta_path, meta)
        return meta

    def cleanup_meta(self) -> None:
        _remove_meta_if_owned(self.meta_path, self.auth_token)


def _dispatch_scan(payload: dict[str, Any]) -> dict[str, Any]:
    path = payload.get("path")
    if not isinstance(path, str) or not path.strip():
        raise ValueError("missing required string field 'path'")
    _enforce_allowed_root(path.strip())
    budget = payload.get("budget_s", payload.get("budget"))
    if bool(payload.get("deep", False)):
        import deep_budget_orchestrator  # noqa: PLC0415

        return deep_budget_orchestrator.run_deep_scan(
            path,
            budget_s=float(budget) if budget is not None else 10.0,
            approve=bool(payload.get("approve", False)),
        )
    import scan_driver  # noqa: PLC0415

    kwargs: dict[str, Any] = {
        "ask": payload.get("ask"),
        "budget_s": float(budget) if budget is not None else None,
        "approve": bool(payload.get("approve", False)),
        "solver": payload.get("solver"),
        "retrieval_mode": payload.get("retrieval_mode"),
        "auto_adapt": payload.get("auto_adapt"),
        "autonomous": bool(payload.get("autonomous", False)),
    }
    params = inspect.signature(scan_driver.analyze).parameters
    if "parallel_waves" in params:
        kwargs["parallel_waves"] = bool(payload.get("parallel_waves", True))
    if "defer_persist" in params:
        kwargs["defer_persist"] = bool(payload.get("defer_persist", True))
    return scan_driver.analyze(path, **kwargs)


def _dispatch_scan_batch(payload: dict[str, Any]) -> dict[str, Any]:
    import scan_driver  # noqa: PLC0415

    paths = payload.get("paths")
    if not isinstance(paths, list) or not all(isinstance(p, str) and p.strip() for p in paths):
        raise ValueError("missing required list[str] field 'paths'")
    budget = payload.get("budget_s", payload.get("budget"))
    budget_val = float(budget) if budget is not None else None
    if hasattr(scan_driver, "analyze_batch"):
        kwargs: dict[str, Any] = {
            "ask": payload.get("ask"),
            "budget_s": budget_val,
            "approve": bool(payload.get("approve", False)),
            "solver": payload.get("solver"),
            "retrieval_mode": payload.get("retrieval_mode"),
            "auto_adapt": payload.get("auto_adapt"),
            "autonomous": bool(payload.get("autonomous", False)),
        }
        params = inspect.signature(scan_driver.analyze_batch).parameters
        if "parallel_waves" in params:
            kwargs["parallel_waves"] = bool(payload.get("parallel_waves", True))
        if "max_workers" in params and payload.get("max_workers") is not None:
            kwargs["max_workers"] = int(payload["max_workers"])
        return scan_driver.analyze_batch(paths, **kwargs)
    started = time.perf_counter()
    results = [_dispatch_scan({**payload, "path": p}) for p in paths]
    return {
        "count": len(results),
        "elapsed_s": round(time.perf_counter() - started, 4),
        "results": results,
    }


def _dispatch_reason_poc(payload: dict[str, Any]) -> dict[str, Any]:
    import datalog_poc_reasoner as dpr  # noqa: PLC0415

    raw_report = payload.get("report")
    if not isinstance(raw_report, dict):
        for alt in ("envelope", "result"):
            if isinstance(payload.get(alt), dict):
                raw_report = payload[alt]
                break
    raw_target = payload.get("target") if payload.get("target") is not None else payload.get("path")
    if isinstance(raw_report, dict):
        target_or_report: str | dict[str, Any] = raw_report
    elif isinstance(raw_target, str) and raw_target.strip():
        _enforce_allowed_root(raw_target.strip())
        target_or_report = raw_target.strip()
    else:
        raise ValueError("missing required non-empty 'target' string or 'report' object")

    raw_budget = payload.get("budget_s", 15.0)
    budget_s = float(15.0 if raw_budget is None else raw_budget)
    if not math.isfinite(budget_s) or budget_s <= 0.0:
        raise ValueError("budget_s must be a positive finite number")
    raw_profile = payload.get("profile", "balanced")
    if raw_profile is not None and not isinstance(raw_profile, str):
        raise ValueError("profile must be a string")
    profile = (raw_profile or "balanced").strip() or "balanced"
    try:
        return dpr.reason_and_generate_poc(
            target_or_report,
            budget_s=budget_s,
            profile=profile,
        )
    except FileNotFoundError as exc:
        raise FileNotFoundError(dpr._scrub_text_pii(str(exc))) from exc


class _WarmDaemonHandler(BaseHTTPRequestHandler):
    server: WarmDaemonServer
    protocol_version = "HTTP/1.1"

    def setup(self) -> None:
        super().setup()
        try:
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return  # quiet daemon: never corrupt parent stdout/stderr

    def _record_http_metric(self, status: int) -> None:
        try:
            import metrics_exporter  # noqa: PLC0415

            metrics_exporter.GLOBAL_METRICS.record_http(self.path, status)
        except (ImportError, AttributeError, RuntimeError, TypeError, ValueError) as exc:
            _LOG.debug("metrics_exporter.record_http skipped: %s", exc)

    def _send_json(self, status: int, payload: dict[str, Any], *, close: bool = False) -> None:
        self._record_http_metric(status)
        raw = _dumps_bytes(payload)
        if close:
            self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close" if close else "keep-alive")
        self.end_headers()
        self.wfile.write(raw)

    def _send_bytes(
        self,
        status: int,
        raw: bytes,
        headers: dict[str, str],
        *,
        close: bool = False,
    ) -> None:
        self._record_http_metric(status)
        if close:
            self.close_connection = True
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close" if close else "keep-alive")
        self.end_headers()
        self.wfile.write(raw)

    def _send_429(self, retry_after_s: float, reason: str) -> None:
        retry_hdr = str(max(1, math.ceil(retry_after_s))) if retry_after_s > 0 else "1"
        raw = _dumps_bytes({
            "error": "too many requests",
            "reason": reason,
            "retry_after_s": round(max(0.0, retry_after_s), 3),
        })
        self._send_bytes(
            429,
            raw,
            {
                "Content-Type": "application/json; charset=utf-8",
                "Retry-After": retry_hdr,
            },
        )

    def _authorized(self) -> bool:
        header = self.headers.get("Authorization") or ""
        if not header.startswith("Bearer "):
            return False
        supplied = header[7:].strip()
        return bool(supplied) and secrets.compare_digest(supplied, self.server.auth_token)

    def _read_json_body(self) -> dict[str, Any] | None:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return {}
        try:
            length = int(raw_len)
        except ValueError:
            self._send_json(400, {"error": "invalid Content-Length"})
            return None
        if length < 0 or length > MAX_BODY_BYTES:
            self._send_json(413, {"error": f"body too large ({length} bytes)"})
            return None
        if length == 0:
            return {}
        try:
            data = _loads_bytes(self.rfile.read(length))
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            self._send_json(400, {"error": f"invalid JSON: {exc}"})
            return None
        if not isinstance(data, dict):
            self._send_json(400, {"error": "JSON body must be an object"})
            return None
        return data

    def do_GET(self) -> None:  # noqa: N802
        route_path, _, query_str = self.path.partition("?")
        if route_path in ("/ui", "/ui/"):
            import live_explorer_ui  # noqa: PLC0415

            html_bytes = live_explorer_ui.render_explorer_bytes()
            self._send_bytes(200, html_bytes, live_explorer_ui.explorer_security_headers())
            return
        if route_path == "/openapi.json":
            import openapi_spec  # noqa: PLC0415

            spec_bytes = openapi_spec.export_openapi_bytes()
            self._send_bytes(
                200,
                spec_bytes,
                {
                    "Content-Type": "application/json; charset=utf-8",
                    "X-Content-Type-Options": "nosniff",
                    "Cache-Control": "no-store",
                },
            )
            return
        if not self._authorized():
            self._send_json(401, {"error": "unauthorized"})
            return
        if route_path == "/health":
            from typed_graph import REG  # noqa: PLC0415

            self._send_json(200, {
                "ok": True,
                "pid": os.getpid(),
                "tools": len(REG.nodes),
                "prewarmed": dict(self.server.prewarmed),
                "uptime_s": round(time.monotonic() - self.server.started_monotonic, 3),
            })
            return
        with self.server.rate_limiter.guard() as (allowed, retry_after_s, reason):
            if not allowed:
                self._send_429(retry_after_s, reason)
                return
            self._handle_authenticated_get(route_path, query_str)

    def _handle_authenticated_get(self, route_path: str, query_str: str) -> None:
        if route_path == "/topology":
            import urllib.parse  # noqa: PLC0415

            import live_explorer_ui  # noqa: PLC0415

            qs = urllib.parse.parse_qs(query_str)
            dom_vals = qs.get("domain")
            dom = dom_vals[0].strip() if dom_vals and dom_vals[0].strip() else None
            try:
                topo = live_explorer_ui.build_topology_payload(domain=dom)
                self._send_json(200, topo)
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if route_path == "/formal":
            try:
                import convergence_formal_verifier  # noqa: PLC0415

                cert = convergence_formal_verifier.verify_all_theorems()
                self._send_json(200, cert)
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if route_path == "/index/stats":
            try:
                import behavioral_index  # noqa: PLC0415

                stats = behavioral_index.index_stats(state_dir=self.server.meta_path.parent)
                self._send_json(200, stats)
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if route_path == "/metrics":
            try:
                import urllib.parse  # noqa: PLC0415

                import metrics_exporter  # noqa: PLC0415

                qs = urllib.parse.parse_qs(query_str)
                fmt = (qs.get("format", [""])[0] or "").strip().lower()
                live = metrics_exporter.collect_live_gauges()
                if fmt == "json":
                    self._send_json(200, metrics_exporter.render_metrics_json(extra_gauges=live))
                else:
                    body_bytes = metrics_exporter.render_prometheus(extra_gauges=live).encode("utf-8")
                    self._send_bytes(
                        200,
                        body_bytes,
                        {
                            "Content-Type": metrics_exporter.PROMETHEUS_CONTENT_TYPE,
                            "Cache-Control": "no-store",
                        },
                    )
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if route_path == "/threat-graph":
            try:
                import corpus_threat_graph  # noqa: PLC0415

                graph = corpus_threat_graph.build_threat_graph(
                    state_dir=self.server.meta_path.parent
                )
                self._send_json(200, graph)
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if route_path == "/drift":
            try:
                import conformal_monitor  # noqa: PLC0415

                report = conformal_monitor.analyze_ledger_drift()
                self._send_json(200, report)
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if route_path == "/coverage/navigator":
            try:
                import urllib.parse  # noqa: PLC0415

                import rule_coverage_analyzer  # noqa: PLC0415

                qs = urllib.parse.parse_qs(query_str)
                inc_z3 = (qs.get("include_z3", ["0"])[0] or "").strip().lower() in ("1", "true", "yes")
                layer = rule_coverage_analyzer.build_attack_navigator_layer(include_z3=inc_z3)
                self._send_json(200, layer)
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if route_path == "/dag":
            try:
                import urllib.parse  # noqa: PLC0415

                import dag_dot_exporter  # noqa: PLC0415

                qs = urllib.parse.parse_qs(query_str)
                fmt = (qs.get("format", ["json"])[0] or "json").strip().lower()
                dom_vals = qs.get("domain")
                dom = dom_vals[0].strip() if dom_vals and dom_vals[0].strip() else None
                if fmt not in ("json", "mermaid", "dot"):
                    raise ValueError(f"unsupported dag format {fmt!r}: expected json, mermaid, or dot")
                snap = dag_dot_exporter.build_dag_snapshot(domain_filter=dom)
                if fmt == "json":
                    self._send_json(200, snap)
                elif fmt == "mermaid":
                    self._send_bytes(
                        200,
                        dag_dot_exporter.export_dag_mermaid(snap).encode("utf-8"),
                        {"Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store"},
                    )
                else:
                    self._send_bytes(
                        200,
                        dag_dot_exporter.export_dag_dot(snap).encode("utf-8"),
                        {"Content-Type": "text/vnd.graphviz; charset=utf-8", "Cache-Control": "no-store"},
                    )
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        self._send_json(404, {"error": f"unknown route: {self.path}"})

    def _drain_small_request_body(self) -> None:
        """Drain small unread POST bodies (<=64 KiB) before closing so Winsock sends FIN instead of TCP RST (WinError 10053)."""
        try:
            clen = int(self.headers.get("Content-Length") or 0)
            if 0 < clen <= 65536:
                _ = self.rfile.read(clen)
        except (ValueError, OSError):
            pass

    def do_POST(self) -> None:  # noqa: N802
        if not self._authorized():
            self._drain_small_request_body()
            self._send_json(401, {"error": "unauthorized"}, close=True)
            return
        if self.path == "/shutdown":
            self._drain_small_request_body()
            self._send_json(200, {"ok": True, "shutting_down": True}, close=True)
            threading.Thread(target=self.server.shutdown, daemon=True).start()
            return
        with self.server.rate_limiter.guard() as (allowed, retry_after_s, reason):
            if not allowed:
                self._drain_small_request_body()
                self._send_429(retry_after_s, reason)
                return
            self._handle_authenticated_post()

    def _handle_authenticated_post(self) -> None:
        body = self._read_json_body()
        if body is None:
            return
        if self.path == "/scan":
            try:
                t0 = time.perf_counter()
                with self.server.scan_lock:
                    envelope = _dispatch_scan(body)
                elapsed_s = time.perf_counter() - t0
                try:
                    import metrics_exporter  # noqa: PLC0415

                    dec = str((envelope.get("verdict") or {}).get("decision") or "inconclusive")
                    metrics_exporter.GLOBAL_METRICS.record_scan(dec, elapsed_s)
                except (ImportError, AttributeError, RuntimeError, TypeError, ValueError) as exc:
                    _LOG.debug("metrics_exporter.record_scan skipped: %s", exc)
                self._send_json(200, envelope)
            except PermissionError as exc:
                self._send_json(403, {"error": str(exc)})
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if self.path == "/scan_batch":
            try:
                with self.server.scan_lock:
                    batch = _dispatch_scan_batch(body)
                try:
                    import metrics_exporter  # noqa: PLC0415

                    for item in batch.get("results") or ():
                        if isinstance(item, dict):
                            dec = str((item.get("verdict") or {}).get("decision") or "inconclusive")
                            dur = float((item.get("execution") or {}).get("elapsed_s") or 0.0)
                            metrics_exporter.GLOBAL_METRICS.record_scan(dec, dur)
                except (ImportError, AttributeError, RuntimeError, TypeError, ValueError) as exc:
                    _LOG.debug("metrics_exporter.record_scan batch skipped: %s", exc)
                self._send_json(200, batch)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if self.path == "/scan_stream":
            try:
                import streaming_pipeline  # noqa: PLC0415

                paths = body.get("paths")
                if not isinstance(paths, list) or not all(isinstance(p, str) and p.strip() for p in paths):
                    raise ValueError("missing required list[str] field 'paths'")
                workers_raw = body.get("workers")
                eff_workers = int(workers_raw) if workers_raw is not None else None
                autonomous = bool(body.get("autonomous", True))
                corr_win = int(body.get("correlate_window", 64))
                inc_cf = bool(body.get("include_counterfactual", False))
                self.close_connection = True
                self.send_response(200)
                self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.end_headers()
                for ndjson_line in streaming_pipeline.stream_triage_ndjson(
                    paths,
                    workers=eff_workers,
                    autonomous=autonomous,
                    correlate_window=corr_win,
                    include_counterfactual=inc_cf,
                    use_daemon=False,
                ):
                    self.wfile.write(ndjson_line.encode("utf-8"))
                    self.wfile.flush()
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if self.path == "/explain":
            try:
                import counterfactual_explainer  # noqa: PLC0415

                result = body.get("result")
                if not isinstance(result, dict):
                    with self.server.scan_lock:
                        result = _dispatch_scan(body)
                proof = counterfactual_explainer.explain_verdict_counterfactual(result)
                self._send_json(200, proof)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if self.path == "/diff":
            try:
                import supply_chain_diff  # noqa: PLC0415

                v1 = body.get("v1") or body.get("v1_path")
                v2 = body.get("v2") or body.get("v2_path")
                if not isinstance(v1, str) or not v1.strip() or not isinstance(v2, str) or not v2.strip():
                    raise ValueError("missing required string fields 'v1' and 'v2'")
                with self.server.scan_lock:
                    diff_out = supply_chain_diff.diff_artifacts(
                        v1,
                        v2,
                        autonomous=bool(body.get("autonomous", True)),
                        verify_x509=bool(body.get("verify_x509", True)),
                    )
                self._send_json(200, diff_out)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if self.path == "/bundle":
            try:
                import evidence_bundle  # noqa: PLC0415

                result = body.get("result")
                target_path = body.get("target_path") or body.get("path")
                if not isinstance(result, dict):
                    with self.server.scan_lock:
                        result = _dispatch_scan(body)
                bundle = evidence_bundle.export_evidence_bundle(
                    result,
                    target_path=str(target_path) if isinstance(target_path, str) and target_path.strip() else None,
                )
                self._send_json(200, bundle)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if self.path == "/index/query":
            try:
                import behavioral_index  # noqa: PLC0415

                tokens = body.get("tokens")
                result = body.get("result")
                if isinstance(tokens, list):
                    query_obj: Any = tokens
                elif isinstance(result, dict):
                    query_obj = result
                else:
                    with self.server.scan_lock:
                        query_obj = _dispatch_scan(body)
                top_k = int(body.get("top_k", 10))
                min_jaccard = float(body.get("min_jaccard", 0.0))
                excl = body.get("exclude_sha256")
                matches = behavioral_index.query_similar(
                    query_obj,
                    top_k=top_k,
                    min_jaccard=min_jaccard,
                    exclude_sha256=str(excl) if isinstance(excl, str) and excl.strip() else None,
                    state_dir=self.server.meta_path.parent,
                )
                self._send_json(200, {"count": len(matches), "matches": matches})
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if self.path == "/pareto":
            try:
                import pareto_frontier  # noqa: PLC0415

                raw_path = body.get("path")
                raw_dom = body.get("domain")
                p_arg = str(raw_path).strip() if isinstance(raw_path, str) and raw_path.strip() else None
                d_arg = str(raw_dom).strip() if isinstance(raw_dom, str) and raw_dom.strip() else None
                if p_arg is None and d_arg is None:
                    raise ValueError("missing required string field 'path' or 'domain'")
                report = pareto_frontier.compute_pareto_frontier(
                    p_arg, domain=d_arg, approve=bool(body.get("approve", False))
                )
                self._send_json(200, report)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if self.path == "/k8s/admission":
            try:
                import k8s_admission_webhook  # noqa: PLC0415

                review = body.get("review") if isinstance(body.get("review"), dict) else body
                policy = body.get("policy")
                pub_key = body.get("public_key_pem")
                out = k8s_admission_webhook.evaluate_admission_review(
                    review,
                    policy=policy,
                    public_key_pem=pub_key,
                )
                self._send_json(200, out)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if self.path == "/shapley":
            try:
                import shapley_rule_attribution  # noqa: PLC0415

                env = body.get("envelope") or body.get("result")
                if not isinstance(env, dict):
                    if isinstance(body.get("verdict"), dict) and isinstance(body.get("findings"), list):
                        env = body
                    else:
                        with self.server.scan_lock:
                            env = _dispatch_scan(body)
                bh = body.get("block_high")
                wm = body.get("warn_medium")
                out = shapley_rule_attribution.attribute_verdict_shapley(
                    env,
                    block_high=int(bh) if bh is not None else None,
                    warn_medium=int(wm) if wm is not None else None,
                )
                self._send_json(200, out)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if self.path == "/explain-deep":
            try:
                import deep_verdict_explainer  # noqa: PLC0415

                report = body.get("report") or body.get("envelope") or body.get("result")
                if not isinstance(report, dict):
                    if isinstance(body.get("findings"), list) or isinstance(body.get("results"), list):
                        report = body
                    elif isinstance(body.get("path"), str) and body["path"].strip():
                        with self.server.scan_lock:
                            report = _dispatch_scan(body)
                    else:
                        report = body
                bh = body.get("block_high")
                wm = body.get("warn_medium")
                out = deep_verdict_explainer.explain_deep_verdict(
                    report,
                    block_high=int(bh) if bh is not None else None,
                    warn_medium=int(wm) if wm is not None else None,
                )
                self._send_json(200, out)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if self.path == "/deep-pack":
            try:
                import signed_deep_verdict_pack  # noqa: PLC0415

                report = body.get("report") or body.get("envelope") or body.get("result")
                if not isinstance(report, dict):
                    if isinstance(body.get("findings"), list) or isinstance(body.get("verdict"), dict):
                        report = body
                    elif isinstance(body.get("path"), str) and body["path"].strip():
                        with self.server.scan_lock:
                            report = _dispatch_scan(body)
                    else:
                        raise ValueError("missing required object field 'report' (or 'findings'/'path')")
                priv_pem = body.get("private_key_pem")
                created_at = body.get("created_at")
                out = signed_deep_verdict_pack.build_signed_deep_pack(
                    report,
                    private_key_pem=str(priv_pem) if isinstance(priv_pem, str) and priv_pem.strip() else None,
                    created_at=str(created_at) if isinstance(created_at, str) and created_at.strip() else None,
                )
                self._send_json(200, out)
            except (TypeError, ValueError) as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if self.path == "/deep-pack/verify":
            try:
                import signed_deep_verdict_pack  # noqa: PLC0415

                pack = body.get("pack") if isinstance(body.get("pack"), dict) else body
                pub_pem = body.get("public_key_pem")
                out = signed_deep_verdict_pack.verify_signed_deep_pack(
                    pack,
                    public_key_pem=str(pub_pem) if isinstance(pub_pem, str) and pub_pem.strip() else None,
                )
                self._send_json(200, out)
            except (TypeError, ValueError) as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if self.path == "/pcv-prove":
            try:
                import policy_proof_carrying_verdict  # noqa: PLC0415

                report = body.get("report") or body.get("envelope") or body.get("result")
                if not isinstance(report, dict):
                    if isinstance(body.get("findings"), list) or isinstance(body.get("verdict"), dict):
                        report = body
                    elif isinstance(body.get("path"), str) and body["path"].strip():
                        with self.server.scan_lock:
                            report = _dispatch_scan(body)
                    else:
                        report = body
                art_path = body.get("artifact_path")
                priv_pem = body.get("private_key_pem")
                out = policy_proof_carrying_verdict.build_pcv(
                    report,
                    artifact_path=str(art_path) if isinstance(art_path, str) and art_path.strip() else None,
                    private_key_pem=str(priv_pem) if isinstance(priv_pem, str) and priv_pem.strip() else None,
                )
                self._send_json(200, out)
            except (TypeError, ValueError) as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if self.path == "/pcv-verify":
            try:
                import policy_proof_carrying_verdict  # noqa: PLC0415

                pcv = body.get("pcv") if isinstance(body.get("pcv"), dict) else body
                pub_pem = body.get("public_key_pem")
                out = policy_proof_carrying_verdict.verify_pcv(
                    pcv,
                    public_key_pem=str(pub_pem) if isinstance(pub_pem, str) and pub_pem.strip() else None,
                )
                self._send_json(200, out)
            except (TypeError, ValueError) as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if self.path == "/evasion-audit":
            try:
                import adversarial_evasion_audit  # noqa: PLC0415

                report = body.get("report") or body.get("envelope") or body.get("result")
                if not isinstance(report, dict):
                    if isinstance(body.get("findings"), list) or isinstance(body.get("results"), list):
                        report = body
                    elif isinstance(body.get("path"), str) and body["path"].strip():
                        with self.server.scan_lock:
                            report = _dispatch_scan(body)
                    else:
                        report = body
                bh = body.get("block_high")
                wm = body.get("warn_medium")
                out = adversarial_evasion_audit.audit_adversarial_evasion(
                    report,
                    block_high=int(bh) if bh is not None else None,
                    warn_medium=int(wm) if wm is not None else None,
                )
                self._send_json(200, out)
            except (TypeError, ValueError) as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if self.path == "/web-scan":
            try:
                import web_url_surface_analyzer  # noqa: PLC0415

                raw_url = body.get("url") or body.get("target")
                if not isinstance(raw_url, str) or not raw_url.strip():
                    self._send_json(400, {"error": "missing required non-empty 'url' field"})
                    return
                out = web_url_surface_analyzer.inspect_url(
                    raw_url.strip(),
                    live_fetch=bool(body.get("live_fetch", False)),
                    timeout_s=float(body.get("timeout_s", 5.0)),
                    max_bytes=int(body.get("max_bytes", 262144)),
                )
                self._send_json(200, out)
            except (TypeError, ValueError) as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if self.path == "/net-recon":
            try:
                import ip_domain_recon_analyzer  # noqa: PLC0415

                raw_target = body.get("target") or body.get("domain") or body.get("ip")
                if not isinstance(raw_target, str) or not raw_target.strip():
                    self._send_json(400, {"error": "missing required non-empty 'target' field"})
                    return
                raw_records = body.get("records")
                out = ip_domain_recon_analyzer.analyze_network_target(
                    raw_target.strip(),
                    records=raw_records if isinstance(raw_records, dict) else None,
                    live_probe=bool(body.get("live_probe", False)),
                    timeout_s=float(body.get("timeout_s", 3.0)),
                )
                self._send_json(200, out)
            except (TypeError, ValueError) as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if self.path == "/iac-scan":
            try:
                import iac_cicd_supplychain_analyzer  # noqa: PLC0415

                raw_path = body.get("path") or body.get("target")
                if not isinstance(raw_path, str) or not raw_path.strip():
                    self._send_json(400, {"error": "missing required non-empty 'path' field"})
                    return
                out = iac_cicd_supplychain_analyzer.analyze_iac_artifact(
                    raw_path.strip(),
                    use_trivy=bool(body.get("use_trivy", False)),
                    timeout_s=float(body.get("timeout_s", 15.0)),
                )
                self._send_json(200, out)
            except (TypeError, ValueError, FileNotFoundError) as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if self.path == "/ml-scan":
            try:
                import ml_model_supplychain_analyzer  # noqa: PLC0415

                raw_path = body.get("path") or body.get("target")
                if not isinstance(raw_path, str) or not raw_path.strip():
                    self._send_json(400, {"error": "missing required non-empty 'path' field"})
                    return
                out = ml_model_supplychain_analyzer.analyze_ml_model_artifact(raw_path.strip())
                self._send_json(200, out)
            except (TypeError, ValueError, FileNotFoundError) as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if self.path == "/evm-scan":
            try:
                import smart_contract_evm_analyzer  # noqa: PLC0415

                raw_path = body.get("path") or body.get("target")
                if not isinstance(raw_path, str) or not raw_path.strip():
                    self._send_json(400, {"error": "missing required non-empty 'path' field"})
                    return
                out = smart_contract_evm_analyzer.analyze_evm_artifact(raw_path.strip())
                self._send_json(200, out)
            except (TypeError, ValueError, FileNotFoundError) as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if self.path == "/email-scan":
            try:
                import email_phishing_forensics  # noqa: PLC0415

                raw_path = body.get("path") or body.get("target")
                if not isinstance(raw_path, str) or not raw_path.strip():
                    self._send_json(400, {"error": "missing required non-empty 'path' field"})
                    return
                out = email_phishing_forensics.analyze_email_artifact(raw_path.strip())
                self._send_json(200, out)
            except (TypeError, ValueError, FileNotFoundError) as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if self.path == "/auto-deep":
            try:
                import universal_artifact_router  # noqa: PLC0415

                raw_target = body.get("target") or body.get("path") or body.get("url")
                if not isinstance(raw_target, str) or not raw_target.strip():
                    self._send_json(400, {"error": "missing required non-empty 'target' field"})
                    return
                _enforce_allowed_root(raw_target.strip())
                out = universal_artifact_router.auto_deep_scan(
                    raw_target.strip(),
                    budget_s=float(body.get("budget_s", 15.0)),
                    sign_pack=bool(body.get("sign_pack", False)),
                    live_network=bool(body.get("live_network", False)) and _daemon_live_network_allowed(),
                )
                self._send_json(200, out)
            except PermissionError as exc:
                self._send_json(403, {"error": str(exc)})
            except (TypeError, ValueError, FileNotFoundError) as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if self.path == "/v1/k8s/validate":
            try:
                import enforcement_adapters  # noqa: PLC0415

                out = enforcement_adapters.evaluate_k8s_admission_review(
                    body,
                    budget_s=float(body.get("budget_s", 10.0)),
                    fail_closed=bool(body.get("fail_closed", False)),
                    block_on_warn=bool(body.get("block_on_warn", False)),
                )
                self._send_json(200, out)
            except (TypeError, ValueError) as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if self.path == "/v1/proxy/scan":
            try:
                import base64 as _b64  # noqa: PLC0415

                import enforcement_adapters  # noqa: PLC0415

                raw_b64 = body.get("content_b64")
                if not isinstance(raw_b64, str):
                    self._send_json(400, {"error": "missing required 'content_b64' string"})
                    return
                payload = _b64.b64decode(raw_b64, validate=True)
                out = enforcement_adapters.evaluate_inline_payload(
                    payload,
                    filename=str(body.get("filename") or "payload.bin"),
                    budget_s=float(body.get("budget_s", 10.0)),
                    fail_closed=bool(body.get("fail_closed", False)),
                    block_on_warn=bool(body.get("block_on_warn", False)),
                )
                self._send_json(200, out)
            except (TypeError, ValueError) as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if self.path == "/v1/capture/triage":
            try:
                import enforcement_adapters  # noqa: PLC0415

                cdir = body.get("capture_dir") or body.get("path")
                if not isinstance(cdir, str) or not cdir.strip():
                    self._send_json(400, {"error": "missing required 'capture_dir' string"})
                    return
                out = enforcement_adapters.evaluate_capture_dir(
                    cdir.strip(),
                    budget_s=float(body.get("budget_s", 15.0)),
                    max_files=int(body.get("max_files", 32)),
                )
                self._send_json(200, out)
            except (TypeError, ValueError, FileNotFoundError) as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if self.path == "/v1/edr/event":
            try:
                import enforcement_adapters  # noqa: PLC0415

                out = enforcement_adapters.evaluate_edr_event(
                    body,
                    budget_s=float(body.get("budget_s", 10.0)),
                    fail_closed=bool(body.get("fail_closed", False)),
                    block_on_warn=bool(body.get("block_on_warn", False)),
                )
                self._send_json(200, out)
            except (TypeError, ValueError) as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        if self.path.partition("?")[0] == "/v1/reason/poc":
            try:
                self._send_json(200, _dispatch_reason_poc(body))
            except PermissionError as exc:
                self._send_json(403, {"error": str(exc)})
            except (TypeError, ValueError, FileNotFoundError) as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
            return
        self._send_json(404, {"error": f"unknown route: {self.path}"})


def _prewarm_runtime() -> dict[str, bool]:
    """Pre-import core planner/router/scan_driver and in-process native/ML singletons."""
    import consumers  # noqa: F401, PLC0415
    import planner_runtime  # noqa: F401, PLC0415
    import router  # noqa: F401, PLC0415
    import scan_driver  # noqa: F401, PLC0415

    status: dict[str, bool] = {}
    for mod_name in ("inproc_tools", "native_accelerators"):
        try:
            mod = __import__(mod_name)
            if hasattr(mod, "prewarm"):
                status.update(mod.prewarm())
        except ImportError:
            pass
    try:
        import yara_builtin_rules  # noqa: PLC0415

        if hasattr(yara_builtin_rules, "prewarm"):
            status["yara_builtin_rules"] = bool(yara_builtin_rules.prewarm())
    except ImportError:
        pass
    return status


def serve(
    *,
    port: int = 0,
    host: str = LOOPBACK_HOST,
    state_dir_path: str | os.PathLike[str] | None = None,
) -> None:
    """Pre-warm tool-graph in this process, write daemon.json, and serve until /shutdown."""
    if host != LOOPBACK_HOST:
        raise ValueError(f"warm_daemon only binds to {LOOPBACK_HOST}, got {host!r}")
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    prewarmed = _prewarm_runtime()
    resolved_sdir = resolve_state_dir(state_dir_path)
    try:
        import content_cas  # noqa: PLC0415

        if hasattr(content_cas, "load_disk"):
            content_cas.load_disk(resolved_sdir)
    except (ImportError, OSError, ValueError, RuntimeError) as exc:
        _LOG.debug("content_cas.load_disk skipped: %s", exc)
    server = WarmDaemonServer(
        port=port,
        host=host,
        state_dir_path=state_dir_path,
        prewarmed=prewarmed,
    )
    server.write_meta()
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            import scan_driver  # noqa: PLC0415

            if hasattr(scan_driver, "flush_autonomous_state"):
                scan_driver.flush_autonomous_state(resolved_sdir)
        except (ImportError, OSError, ValueError, RuntimeError) as exc:
            _LOG.debug("scan_driver.flush_autonomous_state skipped: %s", exc)
        try:
            import content_cas  # noqa: PLC0415

            if hasattr(content_cas, "save_disk"):
                content_cas.save_disk(resolved_sdir)
        except (ImportError, OSError, ValueError, RuntimeError) as exc:
            _LOG.debug("content_cas.save_disk skipped: %s", exc)
        server.cleanup_meta()
        server.server_close()


def daemon_status(state_dir_path: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    """Check whether the warm daemon for `state_dir_path` is alive and authenticated."""
    meta = _read_meta(state_dir_path)
    if meta is None:
        return {"running": False, "state_dir": str(resolve_state_dir(state_dir_path))}
    try:
        health = _http_call(
            meta["host"],
            meta["port"],
            meta["token"],
            "/health",
            method="GET",
            timeout_s=2.0,
        )
        if health.get("ok") is True:
            return {
                "running": True,
                "host": meta["host"],
                "port": meta["port"],
                "pid": health.get("pid", meta.get("pid")),
                "started_at": meta.get("started_at"),
                "tools": health.get("tools"),
                "prewarmed": health.get("prewarmed", {}),
                "uptime_s": health.get("uptime_s"),
                "state_dir": str(resolve_state_dir(state_dir_path)),
            }
    except (OSError, RuntimeError, http.client.HTTPException, urllib.error.URLError, json.JSONDecodeError):
        pass
    return {
        "running": False,
        "stale": True,
        "pid": meta.get("pid"),
        "port": meta.get("port"),
        "state_dir": str(resolve_state_dir(state_dir_path)),
    }


def daemon_request(
    endpoint: str,
    payload: dict[str, Any] | None = None,
    *,
    method: str = "POST",
    timeout_s: float = 300.0,
    state_dir_path: str | os.PathLike[str] | None = None,
) -> dict[str, Any]:
    """Send an authenticated JSON request to the running local warm daemon."""
    meta = _read_meta(state_dir_path)
    if meta is None:
        raise RuntimeError(f"warm_daemon is not running (no {daemon_meta_path(state_dir_path)})")
    return _http_call(
        meta["host"],
        meta["port"],
        meta["token"],
        endpoint,
        payload=payload,
        method=method,
        timeout_s=timeout_s,
    )


def daemon_start(
    state_dir_path: str | os.PathLike[str] | None = None,
    *,
    port: int = 0,
    wait_s: float = 30.0,
) -> dict[str, Any]:
    """Start a detached warm daemon if not already running and wait until /health is ready."""
    existing = daemon_status(state_dir_path)
    if existing.get("running"):
        return existing
    sdir = resolve_state_dir(state_dir_path)
    sdir.mkdir(parents=True, exist_ok=True)
    meta_file = daemon_meta_path(sdir)
    meta_file.unlink(missing_ok=True)

    cmd = [
        sys.executable,
        "-m",
        "toolgraph_sec.servers.warm_daemon",
        "serve",
        "--port",
        str(int(port)),
        "--state-dir",
        str(sdir),
    ]
    env = dict(os.environ, REWB_STATE_DIR=str(sdir))
    src_dir = HERE / "src"
    if src_dir.is_dir():
        prev_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{prev_pp}" if prev_pp else str(src_dir)
    kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "cwd": str(HERE),
        "env": env,
        "close_fds": True,
    }
    if os.name == "nt":
        flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
        kwargs["creationflags"] = flags
    else:
        kwargs["start_new_session"] = True

    proc = subprocess.Popen(cmd, **kwargs)
    deadline = time.monotonic() + float(wait_s)
    while time.monotonic() < deadline:
        st = daemon_status(sdir)
        if st.get("running"):
            return st
        rc = proc.poll()
        if rc is not None:
            raise RuntimeError(f"warm_daemon exited prematurely with rc={rc}")
        time.sleep(0.1)
    raise RuntimeError(f"warm_daemon failed to become healthy within {wait_s}s")


def daemon_stop(
    state_dir_path: str | os.PathLike[str] | None = None,
    *,
    wait_s: float = 10.0,
) -> dict[str, Any]:
    """Request clean /shutdown on the running warm daemon and clean daemon.json."""
    meta = _read_meta(state_dir_path)
    meta_file = daemon_meta_path(state_dir_path)
    if meta is None:
        meta_file.unlink(missing_ok=True)
        return {"stopped": True, "was_running": False}
    was_running = False
    try:
        res = _http_call(
            meta["host"],
            meta["port"],
            meta["token"],
            "/shutdown",
            method="POST",
            timeout_s=3.0,
        )
        was_running = bool(res.get("ok"))
    except (OSError, RuntimeError, urllib.error.URLError, json.JSONDecodeError):
        was_running = False

    deadline = time.monotonic() + float(wait_s)
    while time.monotonic() < deadline:
        if not daemon_status(state_dir_path).get("running"):
            break
        time.sleep(0.1)
    _remove_meta_if_owned(meta_file, meta["token"])
    return {"stopped": True, "was_running": was_running, "pid": meta.get("pid")}


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Authenticated localhost warm daemon for tool-graph.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("start", "serve"):
        p = sub.add_parser(name)
        p.add_argument("--port", type=int, default=0)
        p.add_argument("--state-dir", type=Path, default=None)
    for name in ("status", "stop"):
        p = sub.add_parser(name)
        p.add_argument("--state-dir", type=Path, default=None)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    opts = _parse_args(sys.argv[1:] if argv is None else argv)
    if opts.cmd == "serve":
        serve(port=opts.port, state_dir_path=opts.state_dir)
        return 0
    if opts.cmd == "start":
        print(json.dumps(daemon_start(opts.state_dir, port=opts.port), indent=2, ensure_ascii=False))
        return 0
    if opts.cmd == "status":
        print(json.dumps(daemon_status(opts.state_dir), indent=2, ensure_ascii=False))
        return 0
    if opts.cmd == "stop":
        print(json.dumps(daemon_stop(opts.state_dir), indent=2, ensure_ascii=False))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
