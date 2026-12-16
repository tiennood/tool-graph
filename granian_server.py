"""granian_server.py -- Rust-backed ASGI server (Granian) for tool-graph high-throughput routes.

Mirrors the key high-throughput routes of ``warm_daemon.py`` with identical
256-bit Bearer token auth (``secrets.compare_digest`` via ``REWB_DAEMON_TOKEN``)
and graceful fallback to ``warm_daemon.serve()`` if ``granian`` is absent.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import json
import os
import secrets
import sys
import time
from collections.abc import Awaitable, Callable, Iterable
from pathlib import Path
from typing import Any

import warm_daemon

HERE = Path(__file__).resolve().parent
LOOPBACK_HOST = warm_daemon.LOOPBACK_HOST
MAX_BODY_BYTES = warm_daemon.MAX_BODY_BYTES
TOKEN_ENV = "REWB_DAEMON_TOKEN"
_STARTED_MONOTONIC = time.monotonic()
_TOOL_COUNT: int | None = None
_JSON_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"content-type", b"application/json; charset=utf-8"),
    (b"cache-control", b"no-store"),
    (b"x-content-type-options", b"nosniff"),
)


def _tool_count() -> int:
    global _TOOL_COUNT
    if _TOOL_COUNT is None:
        from typed_graph import REG  # noqa: PLC0415

        _TOOL_COUNT = len(REG.nodes)
    return _TOOL_COUNT


def _authorized(headers: Iterable[tuple[bytes, bytes]]) -> bool:
    expected = os.environ.get(TOKEN_ENV, "")
    if not expected:
        return False
    for k, v in headers:
        if k.lower() == b"authorization":
            auth = v.decode("latin-1", "replace").strip()
            return auth.startswith("Bearer ") and secrets.compare_digest(auth[7:].strip(), expected)
    return False


async def _send_json(send: Callable[[dict[str, Any]], Awaitable[None]], status: int, payload: Any) -> None:
    body = warm_daemon._dumps_bytes(payload)
    headers = (*_JSON_HEADERS, (b"content-length", str(len(body)).encode("ascii")))
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})


async def _read_body(receive: Callable[[], Awaitable[dict[str, Any]]]) -> bytes | None:
    chunks: list[bytes] = []
    total = 0
    while True:
        msg = await receive()
        chunk = msg.get("body") or b""
        if chunk:
            total += len(chunk)
            if total > MAX_BODY_BYTES:
                return None
            chunks.append(chunk)
        if not msg.get("more_body", False):
            break
    return b"".join(chunks)


def _dispatch_post(path: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    try:
        if path == "/auto-deep":
            import universal_artifact_router as uar  # noqa: PLC0415

            target = body.get("target") or body.get("path") or body.get("url")
            if not isinstance(target, str) or not target.strip():
                return 400, {"error": "missing required non-empty 'target' field"}
            return 200, uar.auto_deep_scan(
                target.strip(),
                budget_s=float(body.get("budget_s", 15.0)),
                sign_pack=bool(body.get("sign_pack", False)),
                live_network=bool(body.get("live_network", False)),
            )
        if path in ("/v1/k8s/validate", "/v1/proxy/scan", "/v1/capture/triage", "/v1/edr/event"):
            import enforcement_adapters as ea  # noqa: PLC0415

            fc, bw = bool(body.get("fail_closed", False)), bool(body.get("block_on_warn", False))
            if path == "/v1/k8s/validate":
                return 200, ea.evaluate_k8s_admission_review(
                    body, budget_s=float(body.get("budget_s", 10.0)), fail_closed=fc, block_on_warn=bw
                )
            if path == "/v1/proxy/scan":
                raw_b64 = body.get("content_b64")
                if not isinstance(raw_b64, str):
                    return 400, {"error": "missing required 'content_b64' string"}
                return 200, ea.evaluate_inline_payload(
                    base64.b64decode(raw_b64, validate=True),
                    filename=str(body.get("filename") or "payload.bin"),
                    budget_s=float(body.get("budget_s", 10.0)),
                    fail_closed=fc,
                    block_on_warn=bw,
                )
            if path == "/v1/capture/triage":
                cdir = body.get("capture_dir") or body.get("path")
                if not isinstance(cdir, str) or not cdir.strip():
                    return 400, {"error": "missing required 'capture_dir' string"}
                return 200, ea.evaluate_capture_dir(
                    cdir.strip(),
                    budget_s=float(body.get("budget_s", 15.0)),
                    max_files=int(body.get("max_files", 32)),
                )
            return 200, ea.evaluate_edr_event(
                body, budget_s=float(body.get("budget_s", 10.0)), fail_closed=fc, block_on_warn=bw
            )
        return 404, {"error": f"unknown route: {path}"}
    except (TypeError, ValueError, FileNotFoundError) as exc:
        return 400, {"error": str(exc)}
    except Exception as exc:  # noqa: BLE001
        return 500, {"error": f"{type(exc).__name__}: {exc}"}


async def app(
    scope: dict[str, Any],
    receive: Callable[[], Awaitable[dict[str, Any]]],
    send: Callable[[dict[str, Any]], Awaitable[None]],
) -> None:
    """ASGI 3.0 application mirroring warm_daemon high-throughput routes."""
    stype = scope.get("type")
    if stype == "lifespan":
        while True:
            msg = await receive()
            if msg.get("type") == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            elif msg.get("type") == "lifespan.shutdown":
                await send({"type": "lifespan.shutdown.complete"})
                return
    if stype != "http":
        return
    if not _authorized(scope.get("headers") or ()):
        await _send_json(send, 401, {"error": "unauthorized"})
        return
    method, path = str(scope.get("method") or "GET").upper(), str(scope.get("path") or "/")
    if method == "GET" and path == "/health":
        await _send_json(send, 200, {
            "ok": True,
            "pid": os.getpid(),
            "server": "granian",
            "tools": _tool_count(),
            "uptime_s": round(time.monotonic() - _STARTED_MONOTONIC, 3),
        })
        return
    if method == "POST":
        raw = await _read_body(receive)
        if raw is None:
            await _send_json(send, 413, {"error": "request body too large"})
            return
        try:
            body = warm_daemon._loads_bytes(raw) if raw else {}
        except Exception as exc:  # noqa: BLE001
            await _send_json(send, 400, {"error": f"invalid JSON: {exc}"})
            return
        if not isinstance(body, dict):
            await _send_json(send, 400, {"error": "JSON body must be an object"})
            return
        status, out = await asyncio.to_thread(_dispatch_post, path, body)
        await _send_json(send, status, out)
        return
    await _send_json(send, 404, {"error": f"unknown route: {path}"})


def serve_granian(host: str = LOOPBACK_HOST, port: int = 8765, workers: int = 2, token: str | None = None) -> None:
    """Launch Rust Granian ASGI server, falling back to warm_daemon.serve() if absent."""
    if host != LOOPBACK_HOST:
        raise ValueError(f"granian_server refuses non-loopback host: {host!r}")
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    os.environ[TOKEN_ENV] = token or os.environ.get(TOKEN_ENV) or secrets.token_hex(32)
    try:
        from granian import Granian  # noqa: PLC0415
        from granian.constants import Interfaces  # noqa: PLC0415
    except ImportError:
        warm_daemon.serve(port=port, host=host)
        return
    Granian("granian_server:app", address=host, port=int(port), interface=Interfaces.ASGI, workers=max(1, int(workers)), log_access=False).serve()


async def _call_asgi(method: str, path: str, *, body: dict[str, Any] | None = None, token: str | None = None) -> tuple[int, dict[str, Any]]:
    raw = warm_daemon._dumps_bytes(body) if body is not None else b""
    headers: list[tuple[bytes, bytes]] = [(b"content-type", b"application/json")]
    if token is not None:
        headers.append((b"authorization", f"Bearer {token}".encode("ascii")))
    sent_req, status_out, chunks = False, 500, []

    async def receive() -> dict[str, Any]:
        nonlocal sent_req
        if not sent_req:
            sent_req = True
            return {"type": "http.request", "body": raw, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(msg: dict[str, Any]) -> None:
        nonlocal status_out
        if msg["type"] == "http.response.start":
            status_out = int(msg["status"])
        elif msg["type"] == "http.response.body":
            chunks.append(msg.get("body") or b"")

    await app({"type": "http", "method": method, "path": path, "headers": headers}, receive, send)
    return status_out, warm_daemon._loads_bytes(b"".join(chunks))


def _self_check() -> int:
    prev, tok = os.environ.get(TOKEN_ENV), secrets.token_hex(32)
    os.environ[TOKEN_ENV] = tok

    def _pod(uid: str, name: str, spec: dict[str, Any]) -> dict[str, Any]:
        return {
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {"uid": uid, "object": {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name}, "spec": spec}},
        }

    try:
        async def _run() -> dict[str, Any]:
            s401, _ = await _call_asgi("GET", "/health")
            s401_bad, _ = await _call_asgi("GET", "/health", token="wrong-token")
            s200, health = await _call_asgi("GET", "/health", token=tok)
            s404, _ = await _call_asgi("GET", "/nope", token=tok)
            sk_ok, r_ok = await _call_asgi("POST", "/v1/k8s/validate", body=_pod("sc-ok", "ok-pod", {"containers": [{"name": "app", "image": "nginx:1.27.1"}]}), token=tok)
            sk_bad, r_bad = await _call_asgi("POST", "/v1/k8s/validate", body=_pod("sc-bad", "bad-pod", {"hostNetwork": True, "hostPID": True, "containers": [{"name": "p", "image": "alpine:latest", "securityContext": {"privileged": True, "runAsUser": 0}}]}), token=tok)
            a_ok, a_bad = (r_ok.get("response") or {}).get("allowed"), (r_bad.get("response") or {}).get("allowed")
            ok = (s401, s401_bad, s200, s404, sk_ok, sk_bad) == (401, 401, 200, 404, 200, 200) and health.get("ok") is True and a_ok is True and a_bad is False
            return {"ok": ok, "auth_401": [s401, s401_bad], "health_200": s200, "not_found_404": s404, "k8s_benign_allowed": a_ok, "k8s_priv_allowed": a_bad, "k8s_priv_code": ((r_bad.get("response") or {}).get("status") or {}).get("code")}

        report = asyncio.run(_run())
        print(json.dumps(report, indent=2))
        return 0 if report["ok"] else 1
    finally:
        if prev is None:
            os.environ.pop(TOKEN_ENV, None)
        else:
            os.environ[TOKEN_ENV] = prev


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Granian ASGI server for tool-graph.")
    parser.add_argument("--self-check", action="store_true")
    parser.add_argument("--host", default=LOOPBACK_HOST)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--workers", type=int, default=2)
    opts = parser.parse_args(argv)
    if opts.self_check:
        return _self_check()
    serve_granian(host=opts.host, port=opts.port, workers=opts.workers)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
