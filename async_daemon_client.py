"""async_daemon_client.py -- thread-safe HTTP/1.1 Keep-Alive client pool for warm_daemon.

Maintains a bounded persistent `127.0.0.1` TCP (`TCP_NODELAY`) Keep-Alive
connection pool with automatic stale-socket reconnect, Bearer token auth,
`daemon.json` discovery (honoring `REWB_STATE_DIR`), sync + `asyncio` methods
(`/health`, `/scan`, `/scan_batch`, `/stats`, `/shutdown`), and zero-copy JSON
encoding via `fast_serializer`.

Security invariants:
  * Strictly refuses non-loopback hosts (`127.0.0.1` only).
  * Always sends `Authorization: Bearer <token>` loaded from explicit args or
    `<state_dir>/daemon.json`.
  * Zero proxy interference (direct `http.client.HTTPConnection` to `127.0.0.1`).
"""
import asyncio
import http.client
import json
import os
import socket
import threading
from collections import deque
from collections.abc import Sequence
from pathlib import Path
from typing import Any

try:
    import fast_serializer as _fast_ser
except ImportError:
    _fast_ser = None

try:
    import orjson as _orjson  # type: ignore[import-not-found]
except ImportError:
    _orjson = None

__all__ = [
    "LOOPBACK_HOST",
    "WarmDaemonClient",
    "close_all_clients",
    "get_client",
]

LOOPBACK_HOST = "127.0.0.1"
DAEMON_META_NAME = "daemon.json"
DEFAULT_STATE_DIR = Path(__file__).with_name(".rewb_state")

_RETRYABLE_ERRORS = (
    http.client.RemoteDisconnected,
    http.client.CannotSendRequest,
    http.client.BadStatusLine,
    http.client.ResponseNotReady,
    BrokenPipeError,
    ConnectionResetError,
    ConnectionAbortedError,
    OSError,
)


def _encode_json(payload: dict[str, Any]) -> bytes:
    if _fast_ser is not None:
        return _fast_ser.fast_dumps_bytes(payload)
    if _orjson is not None:
        return bytes(_orjson.dumps(payload, default=str))
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")


def _decode_json(raw: bytes) -> dict[str, Any]:
    if not raw or not raw.strip():
        return {}
    if _fast_ser is not None:
        data = _fast_ser.fast_loads(raw)
    elif _orjson is not None:
        data = _orjson.loads(raw)
    else:
        data = json.loads(raw.decode("utf-8", "replace"))
    return data if isinstance(data, dict) else {"value": data}


def _resolve_meta_path(state_dir: str | os.PathLike[str] | None = None) -> Path:
    if state_dir is not None:
        return Path(state_dir) / DAEMON_META_NAME
    override = os.environ.get("REWB_STATE_DIR")
    base = Path(override) if override else DEFAULT_STATE_DIR
    return base / DAEMON_META_NAME


def _load_daemon_meta(state_dir: str | os.PathLike[str] | None = None) -> tuple[str, int, str]:
    meta_path = _resolve_meta_path(state_dir)
    if not meta_path.is_file():
        raise RuntimeError(f"warm_daemon metadata not found: {meta_path}")
    try:
        data = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"unreadable warm_daemon metadata {meta_path}: {exc}") from exc
    host = data.get("host")
    port = data.get("port")
    token = data.get("token")
    if host != LOOPBACK_HOST:
        raise ValueError(f"warm_daemon client refuses non-loopback host: {host!r}")
    if not isinstance(port, int) or isinstance(port, bool) or port <= 0 or port > 65535:
        raise ValueError(f"invalid warm_daemon port in {meta_path}: {port!r}")
    if not isinstance(token, str) or not token:
        raise ValueError(f"missing auth token in {meta_path}")
    return host, port, token


class WarmDaemonClient:
    """Thread-safe persistent HTTP/1.1 Keep-Alive connection pool for `warm_daemon`."""

    def __init__(
        self,
        state_dir: str | os.PathLike[str] | None = None,
        *,
        host: str | None = None,
        port: int | None = None,
        token: str | None = None,
        max_conns: int = 4,
        max_connections: int | None = None,
        timeout_s: float = 300.0,
    ) -> None:
        if host is not None and host != LOOPBACK_HOST:
            raise ValueError(f"WarmDaemonClient only connects to {LOOPBACK_HOST}, got {host!r}")
        eff_max = max_conns if max_connections is None else max_connections
        if isinstance(eff_max, bool) or not isinstance(eff_max, int) or eff_max < 1:
            raise ValueError(f"max_conns must be an int >= 1, got {eff_max!r}")
        self._state_dir = state_dir
        self._explicit_endpoint = port is not None and token is not None
        self._host = LOOPBACK_HOST
        self._port: int | None = int(port) if port is not None else None
        self._token: str | None = str(token) if token is not None else None
        self.max_conns = eff_max
        self.max_connections = eff_max
        self.timeout_s = float(timeout_s)

        self._lock = threading.Lock()
        self._pool: deque[tuple[int, http.client.HTTPConnection]] = deque()
        self._requests = 0
        self._pool_hits = 0
        self._pool_misses = 0
        self._reconnects = 0
        self._errors = 0

    def __enter__(self) -> "WarmDaemonClient":
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.close()

    async def __aenter__(self) -> "WarmDaemonClient":
        return self

    async def __aexit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.close()

    def _resolve_target(self, *, refresh: bool = False) -> tuple[str, int, str]:
        with self._lock:
            if not refresh and self._port is not None and self._token is not None:
                return self._host, self._port, self._token
        if self._explicit_endpoint and self._port is not None and self._token is not None:
            return self._host, self._port, self._token
        host, port, token = _load_daemon_meta(self._state_dir)
        with self._lock:
            if self._port is not None and self._port != port:
                self._drain_pool_locked()
            self._host = host
            self._port = port
            self._token = token
        return host, port, token

    def _drain_pool_locked(self) -> None:
        while self._pool:
            _, conn = self._pool.popleft()
            try:
                conn.close()
            except Exception:
                pass

    def _checkout(self, port: int, timeout_s: float) -> tuple[http.client.HTTPConnection, bool]:
        with self._lock:
            while self._pool:
                c_port, conn = self._pool.pop()
                if c_port != port:
                    try:
                        conn.close()
                    except Exception:
                        pass
                    continue
                self._pool_hits += 1
                conn.timeout = timeout_s
                if conn.sock is not None:
                    try:
                        conn.sock.settimeout(timeout_s)
                    except OSError:
                        try:
                            conn.close()
                        except Exception:
                            pass
                        continue
                return conn, True
            self._pool_misses += 1
        return http.client.HTTPConnection(LOOPBACK_HOST, port, timeout=timeout_s), False

    def _checkin(self, port: int, conn: http.client.HTTPConnection) -> None:
        with self._lock:
            if len(self._pool) < self.max_connections and self._port == port:
                self._pool.append((port, conn))
                return
        try:
            conn.close()
        except Exception:
            pass

    @staticmethod
    def _close_conn(conn: http.client.HTTPConnection) -> None:
        try:
            conn.close()
        except Exception:
            pass

    def close(self) -> None:
        """Close all idle Keep-Alive sockets in the pool."""
        with self._lock:
            self._drain_pool_locked()

    def pool_stats(self) -> dict[str, int]:
        """Return integer Keep-Alive pool telemetry counters."""
        with self._lock:
            return {
                "requests": self._requests,
                "pool_hits": self._pool_hits,
                "pool_misses": self._pool_misses,
                "reconnects": self._reconnects,
                "errors": self._errors,
                "idle_connections": len(self._pool),
                "max_connections": self.max_connections,
            }

    def request(
        self,
        endpoint: str,
        payload: dict[str, Any] | None = None,
        *,
        method: str = "POST",
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        """Execute an authenticated HTTP/1.1 Keep-Alive request with auto-reconnect."""
        path = endpoint if endpoint.startswith("/") else f"/{endpoint}"
        verb = method.upper()
        closing_route = path == "/shutdown"
        eff_timeout = self.timeout_s if timeout_s is None else float(timeout_s)
        body = _encode_json(payload) if payload is not None else None

        with self._lock:
            self._requests += 1

        last_exc: BaseException | None = None
        for attempt in range(2):
            host, port, token = self._resolve_target(refresh=(attempt > 0 and not self._explicit_endpoint))
            if host != LOOPBACK_HOST:
                raise ValueError(f"WarmDaemonClient refuses non-loopback host: {host!r}")
            headers = {
                "Authorization": f"Bearer {token}",
                "Connection": "close" if closing_route else "keep-alive",
            }
            if body is not None:
                headers["Content-Type"] = "application/json"

            conn, reused = self._checkout(port, eff_timeout)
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
                    self._close_conn(conn)
                    if closing_route:
                        self.close()
                else:
                    self._checkin(port, conn)
                if status >= 400:
                    with self._lock:
                        self._errors += 1
                    detail = raw.decode("utf-8", "replace")
                    raise RuntimeError(f"warm_daemon HTTP {status} on {path}: {detail[:240]}")
                return _decode_json(raw)
            except _RETRYABLE_ERRORS as exc:
                self._close_conn(conn)
                last_exc = exc
                if attempt == 0:
                    with self._lock:
                        self._reconnects += 1
                    continue
                with self._lock:
                    self._errors += 1
                raise
            except Exception:
                self._close_conn(conn)
                raise

        with self._lock:
            self._errors += 1
        raise RuntimeError(f"warm_daemon request failed on {path}: {last_exc}")

    def health(self, *, timeout_s: float = 5.0) -> dict[str, Any]:
        """Query `GET /health`."""
        return self.request("/health", method="GET", timeout_s=timeout_s)

    def stats(self, *, timeout_s: float = 5.0) -> dict[str, Any]:
        """Query `GET /stats` (falls back cleanly to `GET /health` + `client_pool` on 404)."""
        try:
            data = self.request("/stats", method="GET", timeout_s=timeout_s)
            data.setdefault("client_pool", self.pool_stats())
            return data
        except RuntimeError as exc:
            if "HTTP 404" not in str(exc):
                raise
            data = self.health(timeout_s=timeout_s)
            data["client_pool"] = self.pool_stats()
            return data

    def scan(
        self,
        path: str | os.PathLike[str],
        *,
        ask: str | None = None,
        budget_s: float | None = None,
        approve: bool = False,
        solver: str | None = None,
        retrieval_mode: str | None = None,
        auto_adapt: bool | None = None,
        autonomous: bool = False,
        parallel_waves: bool = True,
        defer_persist: bool = True,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        """Submit a single file to `POST /scan`."""
        payload: dict[str, Any] = {
            "path": os.fspath(path),
            "approve": approve,
            "autonomous": autonomous,
            "parallel_waves": parallel_waves,
            "defer_persist": defer_persist,
        }
        if ask is not None:
            payload["ask"] = ask
        if budget_s is not None:
            payload["budget_s"] = float(budget_s)
        if solver is not None:
            payload["solver"] = solver
        if retrieval_mode is not None:
            payload["retrieval_mode"] = retrieval_mode
        if auto_adapt is not None:
            payload["auto_adapt"] = auto_adapt
        return self.request("/scan", payload=payload, method="POST", timeout_s=timeout_s)

    def scan_batch(
        self,
        paths: Sequence[str | os.PathLike[str]],
        *,
        ask: str | None = None,
        budget_s: float | None = None,
        approve: bool = False,
        solver: str | None = None,
        retrieval_mode: str | None = None,
        auto_adapt: bool | None = None,
        autonomous: bool = False,
        parallel_waves: bool = True,
        max_workers: int | None = None,
        correlate: bool = False,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        """Submit a batch of files to `POST /scan_batch`."""
        payload: dict[str, Any] = {
            "paths": [os.fspath(p) for p in paths],
            "approve": approve,
            "autonomous": autonomous,
            "parallel_waves": parallel_waves,
            "correlate": correlate,
        }
        if ask is not None:
            payload["ask"] = ask
        if budget_s is not None:
            payload["budget_s"] = float(budget_s)
        if solver is not None:
            payload["solver"] = solver
        if retrieval_mode is not None:
            payload["retrieval_mode"] = retrieval_mode
        if auto_adapt is not None:
            payload["auto_adapt"] = auto_adapt
        if max_workers is not None:
            payload["max_workers"] = int(max_workers)
        return self.request("/scan_batch", payload=payload, method="POST", timeout_s=timeout_s)

    def shutdown(self, *, timeout_s: float = 10.0) -> dict[str, Any]:
        """Request graceful daemon shutdown via `POST /shutdown`."""
        return self.request("/shutdown", method="POST", timeout_s=timeout_s)

    # Async wrappers over the same thread-safe Keep-Alive connection pool.
    async def arequest(
        self,
        endpoint: str,
        payload: dict[str, Any] | None = None,
        *,
        method: str = "POST",
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        return await asyncio.to_thread(
            self.request, endpoint, payload, method=method, timeout_s=timeout_s
        )

    async def ahealth(self, *, timeout_s: float = 5.0) -> dict[str, Any]:
        return await asyncio.to_thread(self.health, timeout_s=timeout_s)

    async def astats(self, *, timeout_s: float = 5.0) -> dict[str, Any]:
        return await asyncio.to_thread(self.stats, timeout_s=timeout_s)

    async def ascan(self, path: str | os.PathLike[str], **kwargs: Any) -> dict[str, Any]:
        return await asyncio.to_thread(self.scan, path, **kwargs)

    async def ascan_batch(self, paths: Sequence[str | os.PathLike[str]], **kwargs: Any) -> dict[str, Any]:
        return await asyncio.to_thread(self.scan_batch, paths, **kwargs)


_CLIENTS_LOCK = threading.Lock()
_CLIENTS: dict[str, WarmDaemonClient] = {}


def get_client(
    state_dir: str | os.PathLike[str] | None = None,
    *,
    max_connections: int = 8,
    timeout_s: float = 300.0,
) -> WarmDaemonClient:
    """Return a shared thread-safe `WarmDaemonClient` keyed by resolved `state_dir`."""
    key = str(_resolve_meta_path(state_dir).parent.resolve())
    with _CLIENTS_LOCK:
        client = _CLIENTS.get(key)
        if client is None:
            client = WarmDaemonClient(
                state_dir=state_dir,
                max_connections=max_connections,
                timeout_s=timeout_s,
            )
            _CLIENTS[key] = client
        return client


def close_all_clients() -> None:
    """Close and clear all shared `WarmDaemonClient` instances."""
    with _CLIENTS_LOCK:
        items = list(_CLIENTS.values())
        _CLIENTS.clear()
    for client in items:
        client.close()


if __name__ == "__main__":
    import secrets
    import statistics
    import tempfile
    import time
    from concurrent.futures import ThreadPoolExecutor
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    token = secrets.token_hex(32)
    drop_next = {"armed": False}

    class _MockDaemonHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self) -> None:
            super().setup()
            try:
                self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, status: int, body_obj: dict[str, Any], *, close: bool = False) -> None:
            raw = _encode_json(body_obj)
            if close or (self.headers.get("Connection", "").lower() == "close"):
                self.close_connection = True
                conn_hdr = "close"
            else:
                conn_hdr = "keep-alive"
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", conn_hdr)
            self.end_headers()
            self.wfile.write(raw)

        def _auth_ok(self) -> bool:
            hdr = self.headers.get("Authorization") or ""
            return hdr.startswith("Bearer ") and secrets.compare_digest(hdr[7:].strip(), token)

        def do_GET(self) -> None:  # noqa: N802
            if not self._auth_ok():
                self._send(401, {"error": "unauthorized"}, close=True)
                return
            if drop_next["armed"]:
                drop_next["armed"] = False
                self.close_connection = True
                return  # drop without response -> triggers client auto-reconnect
            if self.path == "/health":
                self._send(200, {"ok": True, "pid": os.getpid(), "tools": 94, "uptime_s": 0.1})
                return
            if self.path == "/stats":
                self._send(200, {"ok": True, "cas": {"hits": 12, "misses": 3}})
                return
            self._send(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._auth_ok():
                self._send(401, {"error": "unauthorized"}, close=True)
                return
            length = int(self.headers.get("Content-Length", "0"))
            data = _decode_json(self.rfile.read(length)) if length else {}
            if self.path == "/scan":
                self._send(200, {
                    "verdict": {"decision": "allow", "reasons": [], "severity_counts": {"high": 0, "medium": 0, "low": 0, "info": 0}, "budget_ok": True, "total_p90_s": 0.01},
                    "execution": {"plan_status": "ok", "steps": ["mmap_pe_imports"]},
                    "findings": [],
                    "route": {"domain": "pe", "goals": ["(VerdictDoc, artifact)"], "rationale": "ok"},
                    "echo_path": data.get("path"),
                })
                return
            if self.path == "/scan_batch":
                paths = data.get("paths", [])
                self._send(200, {"count": len(paths), "elapsed_s": 0.001, "results": [{"path": p} for p in paths]})
                return
            self._send(404, {"error": "not found"})

    server = ThreadingHTTPServer((LOOPBACK_HOST, 0), _MockDaemonHandler)
    server.daemon_threads = True
    port = int(server.server_address[1])
    srv_thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    srv_thread.start()

    try:
        # 1. Non-loopback host rejection
        non_loopback_rejected = False
        try:
            WarmDaemonClient(host="0.0.0.0", port=port, token=token)
        except ValueError:
            non_loopback_rejected = True

        # 2. Bad Bearer token rejection (401)
        bad_auth_rejected = False
        with WarmDaemonClient(host=LOOPBACK_HOST, port=port, token="wrong-token") as bad_cli:
            try:
                bad_cli.health()
            except RuntimeError as exc:
                bad_auth_rejected = "HTTP 401" in str(exc)

        # 3. daemon.json discovery + /health + /scan + /scan_batch + /stats + auto-reconnect + async + 8-thread concurrency
        with tempfile.TemporaryDirectory() as td:
            meta = Path(td) / DAEMON_META_NAME
            meta.write_text(json.dumps({"host": LOOPBACK_HOST, "port": port, "pid": os.getpid(), "token": token}), encoding="utf-8")
            with WarmDaemonClient(state_dir=td, max_connections=8) as cli:
                h = cli.health()
                sc = cli.scan("sample.exe")
                sb = cli.scan_batch(["a.exe", "b.exe"])
                st = cli.stats()

                # Auto-reconnect check on dropped Keep-Alive socket
                drop_next["armed"] = True
                h_reconn = cli.health()
                reconn_ok = h_reconn.get("ok") is True and cli.pool_stats()["reconnects"] >= 1

                # Async wrapper check
                h_async = asyncio.run(cli.ahealth())
                async_ok = h_async.get("ok") is True

                # 8-thread concurrent burst (80 requests)
                with ThreadPoolExecutor(max_workers=8) as pool:
                    futs = [pool.submit(cli.health) for _ in range(80)]
                    mt_ok = all(f.result().get("ok") is True for f in futs)
                pstats = cli.pool_stats()

                # Micro-benchmark: 200 Keep-Alive /health vs 200 fresh-connect /health
                reps = 200
                ka_ms: list[float] = []
                for _ in range(reps):
                    t0 = time.perf_counter()
                    cli.health()
                    ka_ms.append((time.perf_counter() - t0) * 1e3)

                fresh_ms: list[float] = []
                for _ in range(reps):
                    t0 = time.perf_counter()
                    c = http.client.HTTPConnection(LOOPBACK_HOST, port, timeout=5.0)
                    c.request("GET", "/health", headers={"Authorization": f"Bearer {token}", "Connection": "close"})
                    r = c.getresponse()
                    _ = r.read()
                    c.close()
                    fresh_ms.append((time.perf_counter() - t0) * 1e3)

                ka_med, ka_min = statistics.median(ka_ms), min(ka_ms)
                fr_med, fr_min = statistics.median(fresh_ms), min(fresh_ms)
                print(
                    f"KEEP_ALIVE_HEALTH: med={ka_med:.3f}ms min={ka_min:.3f}ms | "
                    f"PER_REQ_RECONNECT: med={fr_med:.3f}ms min={fr_min:.3f}ms | "
                    f"SPEEDUP={fr_med / max(ka_med, 1e-6):.2f}x | POOL={pstats}"
                )

        ok = (
            non_loopback_rejected
            and bad_auth_rejected
            and h.get("ok") is True
            and sc.get("verdict", {}).get("decision") == "allow"
            and sb.get("count") == 2
            and st.get("ok") is True
            and "client_pool" in st
            and reconn_ok
            and async_ok
            and mt_ok
            and pstats["pool_hits"] > 0
            and pstats["errors"] == 0
        )
        print(f"PASS={ok}")
        if not ok:
            raise SystemExit(1)
    finally:
        close_all_clients()
        server.shutdown()
        server.server_close()
