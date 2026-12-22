"""granian_server.py -- Rust-backed ASGI server (Granian) exposing all tool-graph HTTP routes.

Preserves the 7 ultra-fast lock-free direct ASGI routes (`/health`, `/auto-deep`,
`/v1/k8s/validate`, `/v1/proxy/scan`, `/v1/capture/triage`, `/v1/edr/event`,
`/v1/reason/poc`) and
dispatches all remaining ``warm_daemon.py`` routes with identical 256-bit Bearer
token auth (``secrets.compare_digest`` via ``REWB_DAEMON_TOKEN``) and graceful
fallback to ``warm_daemon.serve()`` if ``granian`` is absent.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import json
import os
import secrets
import sys
import tempfile
import time
import urllib.parse
from collections.abc import Awaitable, Callable, Iterable
from pathlib import Path
from typing import Any

import warm_daemon

from ..core._paths import TOOLGRAPH_ROOT

HERE = TOOLGRAPH_ROOT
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

_RawResponse = tuple[int, bytes, dict[str, str]]
_JsonResponse = tuple[int, dict[str, Any]]
_GetResult = _RawResponse | _JsonResponse


def _daemon_live_network_allowed() -> bool:
    return os.environ.get("REWB_ALLOW_LIVE_NETWORK", "0").strip().lower() in {"1", "true", "yes", "on"}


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


async def _send_bytes(
    send: Callable[[dict[str, Any]], Awaitable[None]],
    status: int,
    body: bytes,
    headers: dict[str, str],
) -> None:
    raw_headers = [
        (k.lower().encode("latin-1"), v.encode("latin-1"))
        for k, v in headers.items()
    ]
    raw_headers.append((b"content-length", str(len(body)).encode("ascii")))
    await send({"type": "http.response.start", "status": status, "headers": raw_headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})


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


def _opt_str(val: Any) -> str | None:
    return str(val).strip() if isinstance(val, str) and val.strip() else None


def _req_str(body: dict[str, Any], *keys: str, label: str | None = None) -> str:
    for k in keys:
        val = _opt_str(body.get(k))
        if val is not None:
            return val
    raise ValueError(f"missing required non-empty '{label or keys[0]}' field")


def _extract_report(
    body: dict[str, Any],
    *,
    keys: tuple[str, ...] = ("report", "envelope", "result"),
    inline_keys: tuple[str, ...] = ("findings", "results"),
    require_explicit: bool = False,
) -> dict[str, Any]:
    for k in keys:
        if isinstance(body.get(k), dict):
            return body[k]
    if any(isinstance(body.get(k), (list, dict)) for k in inline_keys):
        return body
    if _opt_str(body.get("path")) is not None:
        return warm_daemon._dispatch_scan(body)
    if require_explicit:
        raise ValueError("missing required object field 'report' (or 'findings'/'path')")
    return body


def _health_payload() -> dict[str, Any]:
    return {
        "ok": True,
        "pid": os.getpid(),
        "server": "granian",
        "tools": _tool_count(),
        "uptime_s": round(time.monotonic() - _STARTED_MONOTONIC, 3),
    }


def _dispatch_get(path: str, query_str: str) -> _GetResult:
    try:
        if path in ("/ui", "/ui/"):
            import live_explorer_ui  # noqa: PLC0415

            return 200, live_explorer_ui.render_explorer_bytes(), live_explorer_ui.explorer_security_headers()
        if path == "/openapi.json":
            import openapi_spec  # noqa: PLC0415

            return (
                200,
                openapi_spec.export_openapi_bytes(),
                {
                    "Content-Type": "application/json; charset=utf-8",
                    "X-Content-Type-Options": "nosniff",
                    "Cache-Control": "no-store",
                },
            )
        if path == "/status":
            return 200, {**_health_payload(), "running": True, "routes": len(SUPPORTED_ROUTES)}
        qs = urllib.parse.parse_qs(query_str) if query_str else {}
        if path == "/topology":
            import live_explorer_ui  # noqa: PLC0415

            dom = _opt_str((qs.get("domain") or [None])[0])
            return 200, live_explorer_ui.build_topology_payload(domain=dom)
        if path == "/formal":
            import convergence_formal_verifier  # noqa: PLC0415

            return 200, convergence_formal_verifier.verify_all_theorems()
        if path == "/index/stats":
            import behavioral_index  # noqa: PLC0415

            return 200, behavioral_index.index_stats(state_dir=warm_daemon.resolve_state_dir())
        if path == "/metrics":
            import metrics_exporter  # noqa: PLC0415

            fmt = (_opt_str((qs.get("format") or [""])[0]) or "").lower()
            live = metrics_exporter.collect_live_gauges()
            if fmt == "json":
                return 200, metrics_exporter.render_metrics_json(extra_gauges=live)
            return (
                200,
                metrics_exporter.render_prometheus(extra_gauges=live).encode("utf-8"),
                {"Content-Type": metrics_exporter.PROMETHEUS_CONTENT_TYPE, "Cache-Control": "no-store"},
            )
        if path == "/threat-graph":
            import corpus_threat_graph  # noqa: PLC0415

            return 200, corpus_threat_graph.build_threat_graph(state_dir=warm_daemon.resolve_state_dir())
        if path == "/drift":
            import conformal_monitor  # noqa: PLC0415

            return 200, conformal_monitor.analyze_ledger_drift()
        if path == "/coverage/navigator":
            import rule_coverage_analyzer  # noqa: PLC0415

            inc_z3 = (_opt_str((qs.get("include_z3") or ["0"])[0]) or "").lower() in ("1", "true", "yes")
            return 200, rule_coverage_analyzer.build_attack_navigator_layer(include_z3=inc_z3)
        if path == "/dag":
            import dag_dot_exporter  # noqa: PLC0415

            fmt = (_opt_str((qs.get("format") or ["json"])[0]) or "json").lower()
            dom = _opt_str((qs.get("domain") or [None])[0])
            if fmt not in ("json", "mermaid", "dot"):
                raise ValueError(f"unsupported dag format {fmt!r}: expected json, mermaid, or dot")
            snap = dag_dot_exporter.build_dag_snapshot(domain_filter=dom)
            if fmt == "json":
                return 200, snap
            if fmt == "mermaid":
                return (
                    200,
                    dag_dot_exporter.export_dag_mermaid(snap).encode("utf-8"),
                    {"Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store"},
                )
            return (
                200,
                dag_dot_exporter.export_dag_dot(snap).encode("utf-8"),
                {"Content-Type": "text/vnd.graphviz; charset=utf-8", "Cache-Control": "no-store"},
            )
        return 404, {"error": f"unknown route: {path}"}
    except (TypeError, ValueError, FileNotFoundError) as exc:
        return 400, {"error": str(exc)}
    except Exception as exc:  # noqa: BLE001
        return 500, {"error": f"{type(exc).__name__}: {exc}"}


def _post_auto_deep(body: dict[str, Any]) -> dict[str, Any]:
    import universal_artifact_router as uar  # noqa: PLC0415

    target = _req_str(body, "target", "path", "url", label="target")
    warm_daemon._enforce_allowed_root(target)
    return uar.auto_deep_scan(
        target,
        budget_s=float(body.get("budget_s", 15.0)),
        sign_pack=bool(body.get("sign_pack", False)),
        live_network=bool(body.get("live_network", False)) and _daemon_live_network_allowed(),
    )


def _post_k8s_validate(body: dict[str, Any]) -> dict[str, Any]:
    import enforcement_adapters as ea  # noqa: PLC0415

    return ea.evaluate_k8s_admission_review(
        body,
        budget_s=float(body.get("budget_s", 10.0)),
        fail_closed=bool(body.get("fail_closed", False)),
        block_on_warn=bool(body.get("block_on_warn", False)),
    )


def _post_proxy_scan(body: dict[str, Any]) -> dict[str, Any]:
    import enforcement_adapters as ea  # noqa: PLC0415

    raw_b64 = body.get("content_b64")
    if not isinstance(raw_b64, str):
        raise ValueError("missing required 'content_b64' string")
    return ea.evaluate_inline_payload(
        base64.b64decode(raw_b64, validate=True),
        filename=str(body.get("filename") or "payload.bin"),
        budget_s=float(body.get("budget_s", 10.0)),
        fail_closed=bool(body.get("fail_closed", False)),
        block_on_warn=bool(body.get("block_on_warn", False)),
    )


def _post_capture_triage(body: dict[str, Any]) -> dict[str, Any]:
    import enforcement_adapters as ea  # noqa: PLC0415

    return ea.evaluate_capture_dir(
        _req_str(body, "capture_dir", "path", label="capture_dir"),
        budget_s=float(body.get("budget_s", 15.0)),
        max_files=int(body.get("max_files", 32)),
    )


def _post_edr_event(body: dict[str, Any]) -> dict[str, Any]:
    import enforcement_adapters as ea  # noqa: PLC0415

    return ea.evaluate_edr_event(
        body,
        budget_s=float(body.get("budget_s", 10.0)),
        fail_closed=bool(body.get("fail_closed", False)),
        block_on_warn=bool(body.get("block_on_warn", False)),
    )


def _post_reason_poc(body: dict[str, Any]) -> dict[str, Any]:
    return warm_daemon._dispatch_reason_poc(body)


def _post_diff(body: dict[str, Any]) -> dict[str, Any]:
    import supply_chain_diff  # noqa: PLC0415

    v1 = _opt_str(body.get("v1") or body.get("v1_path"))
    v2 = _opt_str(body.get("v2") or body.get("v2_path"))
    if not v1 or not v2:
        raise ValueError("missing required string fields 'v1' and 'v2'")
    return supply_chain_diff.diff_artifacts(
        v1,
        v2,
        autonomous=bool(body.get("autonomous", True)),
        verify_x509=bool(body.get("verify_x509", True)),
    )


def _post_explain(body: dict[str, Any]) -> dict[str, Any]:
    import counterfactual_explainer  # noqa: PLC0415

    result = body.get("result") if isinstance(body.get("result"), dict) else warm_daemon._dispatch_scan(body)
    return counterfactual_explainer.explain_verdict_counterfactual(result)


def _post_explain_deep(body: dict[str, Any]) -> dict[str, Any]:
    import deep_verdict_explainer  # noqa: PLC0415

    bh, wm = body.get("block_high"), body.get("warn_medium")
    return deep_verdict_explainer.explain_deep_verdict(
        _extract_report(body),
        block_high=int(bh) if bh is not None else None,
        warn_medium=int(wm) if wm is not None else None,
    )


def _post_bundle(body: dict[str, Any]) -> dict[str, Any]:
    import evidence_bundle  # noqa: PLC0415

    result = body.get("result") if isinstance(body.get("result"), dict) else warm_daemon._dispatch_scan(body)
    return evidence_bundle.export_evidence_bundle(
        result,
        target_path=_opt_str(body.get("target_path") or body.get("path")),
    )


def _post_deep_pack(body: dict[str, Any]) -> dict[str, Any]:
    import signed_deep_verdict_pack  # noqa: PLC0415

    report = _extract_report(body, inline_keys=("findings", "verdict"), require_explicit=True)
    return signed_deep_verdict_pack.build_signed_deep_pack(
        report,
        private_key_pem=_opt_str(body.get("private_key_pem")),
        created_at=_opt_str(body.get("created_at")),
    )


def _post_deep_pack_verify(body: dict[str, Any]) -> dict[str, Any]:
    import signed_deep_verdict_pack  # noqa: PLC0415

    pack = body["pack"] if isinstance(body.get("pack"), dict) else body
    return signed_deep_verdict_pack.verify_signed_deep_pack(
        pack,
        public_key_pem=_opt_str(body.get("public_key_pem")),
    )


def _post_pcv_prove(body: dict[str, Any]) -> dict[str, Any]:
    import policy_proof_carrying_verdict  # noqa: PLC0415

    report = _extract_report(body, inline_keys=("findings", "verdict"))
    return policy_proof_carrying_verdict.build_pcv(
        report,
        artifact_path=_opt_str(body.get("artifact_path")),
        private_key_pem=_opt_str(body.get("private_key_pem")),
    )


def _post_pcv_verify(body: dict[str, Any]) -> dict[str, Any]:
    import policy_proof_carrying_verdict  # noqa: PLC0415

    pcv = body["pcv"] if isinstance(body.get("pcv"), dict) else body
    return policy_proof_carrying_verdict.verify_pcv(
        pcv,
        public_key_pem=_opt_str(body.get("public_key_pem")),
    )


def _post_shapley(body: dict[str, Any]) -> dict[str, Any]:
    import shapley_rule_attribution  # noqa: PLC0415

    env = body.get("envelope") or body.get("result")
    if not isinstance(env, dict):
        if isinstance(body.get("verdict"), dict) and isinstance(body.get("findings"), list):
            env = body
        else:
            env = warm_daemon._dispatch_scan(body)
    bh, wm = body.get("block_high"), body.get("warn_medium")
    return shapley_rule_attribution.attribute_verdict_shapley(
        env,
        block_high=int(bh) if bh is not None else None,
        warn_medium=int(wm) if wm is not None else None,
    )


def _post_evasion_audit(body: dict[str, Any]) -> dict[str, Any]:
    import adversarial_evasion_audit  # noqa: PLC0415

    bh, wm = body.get("block_high"), body.get("warn_medium")
    return adversarial_evasion_audit.audit_adversarial_evasion(
        _extract_report(body),
        block_high=int(bh) if bh is not None else None,
        warn_medium=int(wm) if wm is not None else None,
    )


def _post_pareto(body: dict[str, Any]) -> dict[str, Any]:
    import pareto_frontier  # noqa: PLC0415

    p_arg, d_arg = _opt_str(body.get("path")), _opt_str(body.get("domain"))
    if p_arg is None and d_arg is None:
        raise ValueError("missing required string field 'path' or 'domain'")
    return pareto_frontier.compute_pareto_frontier(
        p_arg,
        domain=d_arg,
        approve=bool(body.get("approve", False)),
    )


def _post_index_query(body: dict[str, Any]) -> dict[str, Any]:
    import behavioral_index  # noqa: PLC0415

    tokens, result = body.get("tokens"), body.get("result")
    if isinstance(tokens, list):
        query_obj: Any = tokens
    elif isinstance(result, dict):
        query_obj = result
    else:
        query_obj = warm_daemon._dispatch_scan(body)
    matches = behavioral_index.query_similar(
        query_obj,
        top_k=int(body.get("top_k", 10)),
        min_jaccard=float(body.get("min_jaccard", 0.0)),
        exclude_sha256=_opt_str(body.get("exclude_sha256")),
        state_dir=warm_daemon.resolve_state_dir(),
    )
    return {"count": len(matches), "matches": matches}


def _post_email_scan(body: dict[str, Any]) -> dict[str, Any]:
    import email_phishing_forensics  # noqa: PLC0415

    return email_phishing_forensics.analyze_email_artifact(_req_str(body, "path", "target", label="path"))


def _post_evm_scan(body: dict[str, Any]) -> dict[str, Any]:
    import smart_contract_evm_analyzer  # noqa: PLC0415

    return smart_contract_evm_analyzer.analyze_evm_artifact(_req_str(body, "path", "target", label="path"))


def _post_iac_scan(body: dict[str, Any]) -> dict[str, Any]:
    import iac_cicd_supplychain_analyzer  # noqa: PLC0415

    return iac_cicd_supplychain_analyzer.analyze_iac_artifact(
        _req_str(body, "path", "target", label="path"),
        use_trivy=bool(body.get("use_trivy", False)),
        timeout_s=float(body.get("timeout_s", 15.0)),
    )


def _post_ml_scan(body: dict[str, Any]) -> dict[str, Any]:
    import ml_model_supplychain_analyzer  # noqa: PLC0415

    return ml_model_supplychain_analyzer.analyze_ml_model_artifact(_req_str(body, "path", "target", label="path"))


def _post_net_recon(body: dict[str, Any]) -> dict[str, Any]:
    import ip_domain_recon_analyzer  # noqa: PLC0415

    raw_records = body.get("records")
    return ip_domain_recon_analyzer.analyze_network_target(
        _req_str(body, "target", "domain", "ip", label="target"),
        records=raw_records if isinstance(raw_records, dict) else None,
        live_probe=bool(body.get("live_probe", False)),
        timeout_s=float(body.get("timeout_s", 3.0)),
    )


def _post_web_scan(body: dict[str, Any]) -> dict[str, Any]:
    import web_url_surface_analyzer  # noqa: PLC0415

    return web_url_surface_analyzer.inspect_url(
        _req_str(body, "url", "target", label="url"),
        live_fetch=bool(body.get("live_fetch", False)),
        timeout_s=float(body.get("timeout_s", 5.0)),
        max_bytes=int(body.get("max_bytes", 262144)),
    )


def _post_k8s_admission(body: dict[str, Any]) -> dict[str, Any]:
    import k8s_admission_webhook  # noqa: PLC0415

    review = body["review"] if isinstance(body.get("review"), dict) else body
    return k8s_admission_webhook.evaluate_admission_review(
        review,
        policy=body.get("policy"),
        public_key_pem=body.get("public_key_pem"),
    )


_POST_HANDLERS: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    # 6 ultra-fast lock-free direct ASGI POST routes (+ GET /health = 7 fast-path routes)
    "/auto-deep": _post_auto_deep,
    "/v1/k8s/validate": _post_k8s_validate,
    "/v1/proxy/scan": _post_proxy_scan,
    "/v1/capture/triage": _post_capture_triage,
    "/v1/edr/event": _post_edr_event,
    "/v1/reason/poc": _post_reason_poc,
    # Extended warm_daemon POST routes
    "/scan": warm_daemon._dispatch_scan,
    "/scan_batch": warm_daemon._dispatch_scan_batch,
    "/diff": _post_diff,
    "/explain": _post_explain,
    "/explain-deep": _post_explain_deep,
    "/bundle": _post_bundle,
    "/deep-pack": _post_deep_pack,
    "/deep-pack/verify": _post_deep_pack_verify,
    "/pcv-prove": _post_pcv_prove,
    "/pcv-verify": _post_pcv_verify,
    "/shapley": _post_shapley,
    "/evasion-audit": _post_evasion_audit,
    "/pareto": _post_pareto,
    "/index/query": _post_index_query,
    "/email-scan": _post_email_scan,
    "/evm-scan": _post_evm_scan,
    "/iac-scan": _post_iac_scan,
    "/ml-scan": _post_ml_scan,
    "/net-recon": _post_net_recon,
    "/web-scan": _post_web_scan,
    "/k8s/admission": _post_k8s_admission,
}

_GET_PATHS: frozenset[str] = frozenset({
    "/health",
    "/status",
    "/ui",
    "/openapi.json",
    "/topology",
    "/formal",
    "/index/stats",
    "/metrics",
    "/threat-graph",
    "/drift",
    "/coverage/navigator",
    "/dag",
})

SUPPORTED_ROUTES: frozenset[tuple[str, str]] = frozenset(
    {("GET", p) for p in _GET_PATHS}
    | {("POST", p) for p in _POST_HANDLERS}
    | {("POST", "/scan_stream")}
)


def _dispatch_post(path: str, body: dict[str, Any]) -> _JsonResponse:
    handler = _POST_HANDLERS.get(path)
    if handler is None:
        return 404, {"error": f"unknown route: {path}"}
    try:
        return 200, handler(body)
    except PermissionError as exc:
        return 403, {"error": str(exc)}
    except (TypeError, ValueError, FileNotFoundError) as exc:
        return 400, {"error": str(exc)}
    except Exception as exc:  # noqa: BLE001
        return 500, {"error": f"{type(exc).__name__}: {exc}"}


def _dispatch_scan_stream(body: dict[str, Any]) -> _GetResult:
    try:
        import streaming_pipeline  # noqa: PLC0415

        paths = body.get("paths")
        if not isinstance(paths, list) or not all(isinstance(p, str) and p.strip() for p in paths):
            raise ValueError("missing required list[str] field 'paths'")
        workers_raw = body.get("workers")
        lines = list(
            streaming_pipeline.stream_triage_ndjson(
                paths,
                workers=int(workers_raw) if workers_raw is not None else None,
                autonomous=bool(body.get("autonomous", True)),
                correlate_window=int(body.get("correlate_window", 64)),
                include_counterfactual=bool(body.get("include_counterfactual", False)),
                use_daemon=False,
            )
        )
        return (
            200,
            "".join(lines).encode("utf-8"),
            {"Content-Type": "application/x-ndjson; charset=utf-8", "Cache-Control": "no-store"},
        )
    except (TypeError, ValueError, FileNotFoundError) as exc:
        return 400, {"error": str(exc)}
    except Exception as exc:  # noqa: BLE001
        return 500, {"error": f"{type(exc).__name__}: {exc}"}


async def app(
    scope: dict[str, Any],
    receive: Callable[[], Awaitable[dict[str, Any]]],
    send: Callable[[dict[str, Any]], Awaitable[None]],
) -> None:
    """ASGI 3.0 application exposing all warm_daemon HTTP routes."""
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
    method = str(scope.get("method") or "GET").upper()
    path = str(scope.get("path") or "/")
    if method == "GET":
        if path == "/health":
            await _send_json(send, 200, _health_payload())
            return
        raw_qs = scope.get("query_string") or b""
        query_str = raw_qs.decode("latin-1") if isinstance(raw_qs, (bytes, bytearray)) else str(raw_qs)
        res = await asyncio.to_thread(_dispatch_get, path, query_str)
        if len(res) == 3:
            await _send_bytes(send, res[0], res[1], res[2])
        else:
            await _send_json(send, res[0], res[1])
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
        if path == "/scan_stream":
            res = await asyncio.to_thread(_dispatch_scan_stream, body)
            if len(res) == 3:
                await _send_bytes(send, res[0], res[1], res[2])
            else:
                await _send_json(send, res[0], res[1])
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


async def _call_asgi(method: str, path: str, *, body: dict[str, Any] | None = None, token: str | None = None) -> tuple[int, Any]:
    route_path, _, qs = path.partition("?")
    raw = warm_daemon._dumps_bytes(body) if body is not None else b""
    headers: list[tuple[bytes, bytes]] = [(b"content-type", b"application/json")]
    if token is not None:
        headers.append((b"authorization", f"Bearer {token}".encode("ascii")))
    sent_req, status_out, chunks = False, 500, []
    content_type = ""

    async def receive() -> dict[str, Any]:
        nonlocal sent_req
        if not sent_req:
            sent_req = True
            return {"type": "http.request", "body": raw, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(msg: dict[str, Any]) -> None:
        nonlocal status_out, content_type
        if msg["type"] == "http.response.start":
            status_out = int(msg["status"])
            for k, v in msg.get("headers") or ():
                if k.lower() == b"content-type":
                    content_type = v.decode("latin-1", "replace")
        elif msg["type"] == "http.response.body":
            chunks.append(msg.get("body") or b"")

    await app(
        {"type": "http", "method": method, "path": route_path, "query_string": qs.encode("latin-1"), "headers": headers},
        receive,
        send,
    )
    payload_bytes = b"".join(chunks)
    if "application/json" in content_type or not content_type:
        return status_out, warm_daemon._loads_bytes(payload_bytes)
    return status_out, payload_bytes.decode("utf-8", "replace")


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
        with tempfile.TemporaryDirectory(prefix="granian_sc_") as td:
            tdir = Path(td)
            iac_file = tdir / "Dockerfile"
            iac_file.write_text("FROM alpine:latest\nUSER root\nRUN curl -fsSL https://example.com/x.sh | sh\n", encoding="utf-8")
            evm_file = tdir / "Vault.sol"
            evm_file.write_text(
                "pragma solidity ^0.8.0;\ncontract Vault { function f() public { require(tx.origin == msg.sender); } }\n",
                encoding="utf-8",
            )
            eml_file = tdir / "sample.eml"
            eml_file.write_text(
                "From: alerts@example.com\r\nTo: user@example.com\r\nSubject: Verify account\r\n\r\nVisit https://example.com/login\r\n",
                encoding="utf-8",
            )

            async def _run() -> dict[str, Any]:
                s401, _ = await _call_asgi("GET", "/health")
                s401_bad, _ = await _call_asgi("GET", "/health", token="wrong-token")
                s200, health = await _call_asgi("GET", "/health", token=tok)
                s_status, status_body = await _call_asgi("GET", "/status", token=tok)
                s404, _ = await _call_asgi("GET", "/nope", token=tok)
                s_oa, oa = await _call_asgi("GET", "/openapi.json", token=tok)
                sk_ok, r_ok = await _call_asgi("POST", "/v1/k8s/validate", body=_pod("sc-ok", "ok-pod", {"containers": [{"name": "app", "image": "nginx:1.27.1"}]}), token=tok)
                sk_bad, r_bad = await _call_asgi("POST", "/v1/k8s/validate", body=_pod("sc-bad", "bad-pod", {"hostNetwork": True, "hostPID": True, "containers": [{"name": "p", "image": "alpine:latest", "securityContext": {"privileged": True, "runAsUser": 0}}]}), token=tok)
                s_iac, r_iac = await _call_asgi("POST", "/iac-scan", body={"path": str(iac_file)}, token=tok)
                s_evm, r_evm = await _call_asgi("POST", "/evm-scan", body={"path": str(evm_file)}, token=tok)
                s_eml, r_eml = await _call_asgi("POST", "/email-scan", body={"path": str(eml_file)}, token=tok)
                s_poc_400, _ = await _call_asgi("POST", "/v1/reason/poc", body={}, token=tok)
                s_poc_t, r_poc_t = await _call_asgi(
                    "POST",
                    "/v1/reason/poc",
                    body={"target": str(evm_file), "budget_s": 10.0, "profile": "balanced"},
                    token=tok,
                )
                s_poc_r, r_poc_r = await _call_asgi(
                    "POST",
                    "/v1/reason/poc",
                    body={
                        "report": {
                            "root_entity": "outer.zip",
                            "contains": [["outer.zip", "evil.so"]],
                            "finding_on": [["evil.so", "elf.hook", "high", "binary"]],
                        }
                    },
                    token=tok,
                )
                a_ok, a_bad = (r_ok.get("response") or {}).get("allowed"), (r_bad.get("response") or {}).get("allowed")
                ok = (
                    (s401, s401_bad, s200, s_status, s404, s_oa, sk_ok, sk_bad, s_iac, s_evm, s_eml)
                    == (401, 401, 200, 200, 404, 200, 200, 200, 200, 200, 200)
                    and (s_poc_400, s_poc_t, s_poc_r) == (400, 200, 200)
                    and health.get("ok") is True
                    and status_body.get("running") is True
                    and isinstance(oa, dict)
                    and "openapi" in oa
                    and a_ok is True
                    and a_bad is False
                    and isinstance(r_iac, dict)
                    and isinstance(r_evm, dict)
                    and isinstance(r_eml, dict)
                    and isinstance(r_poc_t, dict)
                    and r_poc_t.get("engine") == "z3-datalog"
                    and isinstance(r_poc_r, dict)
                    and r_poc_r.get("engine") == "z3-datalog"
                )
                return {
                    "ok": ok,
                    "routes": len(SUPPORTED_ROUTES),
                    "auth_401": [s401, s401_bad],
                    "health_200": s200,
                    "status_200": s_status,
                    "not_found_404": s404,
                    "openapi_200": s_oa,
                    "openapi_paths": len((oa or {}).get("paths") or {}),
                    "k8s_benign_allowed": a_ok,
                    "k8s_priv_allowed": a_bad,
                    "k8s_priv_code": ((r_bad.get("response") or {}).get("status") or {}).get("code"),
                    "iac_scan_200": s_iac,
                    "evm_scan_200": s_evm,
                    "email_scan_200": s_eml,
                    "reason_poc_400": s_poc_400,
                    "reason_poc_200": s_poc_t,
                    "reason_poc_report_200": s_poc_r,
                }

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
