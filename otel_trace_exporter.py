"""otel_trace_exporter.py -- zero-dependency OpenTelemetry OTLP/JSON v1 trace exporter.

Converts a `tool-graph` scan envelope into a deterministic, W3C TraceContext
compliant OTLP/JSON v1 trace (`export_otlp_trace`) with a root `tool_graph.scan`
span and child spans for every executed tool step, stripping all host paths to
basename-only (`artifact.name`) for zero-PII telemetry.

CLI:
    python otel_trace_exporter.py <envelope.json> [--out trace.otlp.json]
    python otel_trace_exporter.py --self-check
"""
import argparse
import hashlib
import json
import re
import sys
import time
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "rewb.otel_trace.v1"
SCOPE_NAME = "tool-graph"
SCOPE_VERSION = "2.1.0"
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _safe_basename(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    cleaned = raw.strip().replace("\\", "/").rstrip("/")
    if not cleaned:
        return ""
    return cleaned.rsplit("/", 1)[-1]


def _extract_sha256(envelope: dict[str, Any]) -> str:
    for container in (
        envelope,
        envelope.get("artifact") if isinstance(envelope.get("artifact"), dict) else {},
        envelope.get("execution") if isinstance(envelope.get("execution"), dict) else {},
        envelope.get("route") if isinstance(envelope.get("route"), dict) else {},
    ):
        val = container.get("sha256")
        if isinstance(val, str) and _SHA256_RE.match(val.strip()):
            return val.strip().lower()
    return ""


def _extract_artifact_name(envelope: dict[str, Any]) -> str:
    for container in (
        envelope,
        envelope.get("artifact") if isinstance(envelope.get("artifact"), dict) else {},
        envelope.get("route") if isinstance(envelope.get("route"), dict) else {},
        envelope.get("execution") if isinstance(envelope.get("execution"), dict) else {},
    ):
        for key in ("path", "sample", "artifact_path", "file", "name", "filename"):
            name = _safe_basename(container.get(key))
            if name:
                return name
    return "unknown"


def _otlp_attr(key: str, value: Any) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"key": key, "value": {"boolValue": value}}
    if isinstance(value, int):
        return {"key": key, "value": {"intValue": str(value)}}
    if isinstance(value, float):
        return {"key": key, "value": {"doubleValue": float(value)}}
    return {"key": key, "value": {"stringValue": str(value)}}


def _trace_id(seed_payload: dict[str, Any]) -> str:
    digest = hashlib.sha256(
        json.dumps(seed_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()
    tid = digest[:32]
    return tid if tid != "0" * 32 else ("1" + tid[1:])


def _span_id(trace_id: str, label: str) -> str:
    digest = hashlib.sha256(f"{trace_id}|{label}".encode()).hexdigest()
    sid = digest[:16]
    return sid if sid != "0" * 16 else ("1" + sid[1:])


def _extract_steps(envelope: dict[str, Any]) -> list[dict[str, Any]]:
    execution = envelope.get("execution") if isinstance(envelope.get("execution"), dict) else {}
    raw_steps = execution.get("steps")
    cache_hits = execution.get("cache_hits")
    cache_hit_set = {str(x) for x in cache_hits} if isinstance(cache_hits, (list, set, tuple)) else set()

    steps: list[dict[str, Any]] = []
    if isinstance(raw_steps, list) and raw_steps:
        for item in raw_steps:
            if isinstance(item, dict):
                tool = str(item.get("tool") or item.get("name") or "unknown")
                lat = item.get("latency_s")
                lat_f = float(lat) if isinstance(lat, (int, float)) and not isinstance(lat, bool) and lat >= 0 else 0.0
                p90 = item.get("p90_s")
                p90_f = float(p90) if isinstance(p90, (int, float)) and not isinstance(p90, bool) and p90 >= 0 else 0.0
                err = str(item.get("error") or "none")
                hit = bool(item.get("cache_hit", tool in cache_hit_set))
                steps.append({
                    "tool": tool,
                    "latency_s": lat_f,
                    "p90_s": p90_f,
                    "cache_hit": hit,
                    "error": err,
                })
            elif isinstance(item, str) and item.strip():
                tname = item.strip()
                steps.append({
                    "tool": tname,
                    "latency_s": 0.0,
                    "p90_s": 0.0,
                    "cache_hit": tname in cache_hit_set,
                    "error": "none",
                })
        return steps

    route = envelope.get("route") if isinstance(envelope.get("route"), dict) else {}
    plan = route.get("plan")
    if isinstance(plan, list):
        for item in plan:
            if isinstance(item, str) and item.strip():
                tname = item.strip()
                steps.append({
                    "tool": tname,
                    "latency_s": 0.0,
                    "p90_s": 0.0,
                    "cache_hit": tname in cache_hit_set,
                    "error": "none",
                })
    return steps


def export_otlp_trace(
    envelope: dict[str, Any],
    *,
    service_name: str = SCOPE_NAME,
    start_time_unix_nano: int | None = None,
) -> dict[str, Any]:
    """Export a tool-graph scan envelope as an OpenTelemetry OTLP/JSON v1 trace."""
    if not isinstance(envelope, dict):
        raise TypeError("envelope must be a dict")

    verdict_obj = envelope.get("verdict") if isinstance(envelope.get("verdict"), dict) else {}
    decision = str(verdict_obj.get("decision") or envelope.get("decision") or "unknown").strip().lower()
    route_obj = envelope.get("route") if isinstance(envelope.get("route"), dict) else {}
    domain = str(route_obj.get("domain") or envelope.get("domain") or "artifact").strip().lower()
    execution = envelope.get("execution") if isinstance(envelope.get("execution"), dict) else {}
    plan_status = str(execution.get("plan_status") or "ok").strip()
    findings = envelope.get("findings")
    findings_count = len(findings) if isinstance(findings, list) else 0

    artifact_name = _extract_artifact_name(envelope)
    artifact_sha256 = _extract_sha256(envelope)
    steps = _extract_steps(envelope)

    base_ns = int(start_time_unix_nano) if start_time_unix_nano is not None else time.time_ns()
    seed = {
        "schema": SCHEMA_VERSION,
        "artifact": artifact_name,
        "sha256": artifact_sha256,
        "domain": domain,
        "decision": decision,
        "findings_count": findings_count,
        "tools": [s["tool"] for s in steps],
    }
    tid = _trace_id(seed)
    root_sid = _span_id(tid, "root")

    cur_ns = base_ns
    child_spans: list[dict[str, Any]] = []
    any_error = False

    for idx, step in enumerate(steps):
        dur_ns = max(1_000, int(round(step["latency_s"] * 1_000_000_000)))
        step_start = cur_ns
        step_end = step_start + dur_ns
        cur_ns = step_end

        is_err = step["error"] not in ("", "none", "ok")
        if is_err:
            any_error = True
        status: dict[str, Any] = (
            {"code": "CODE_ERROR", "message": step["error"]}
            if is_err
            else {"code": "CODE_OK"}
        )

        child_spans.append({
            "traceId": tid,
            "spanId": _span_id(tid, f"step:{idx}:{step['tool']}"),
            "parentSpanId": root_sid,
            "name": f"tool_graph.tool.{step['tool']}",
            "kind": "SPAN_KIND_INTERNAL",
            "startTimeUnixNano": str(step_start),
            "endTimeUnixNano": str(step_end),
            "attributes": [
                _otlp_attr("tool.name", step["tool"]),
                _otlp_attr("tool.p90_s", step["p90_s"]),
                _otlp_attr("tool.cache_hit", step["cache_hit"]),
                _otlp_attr("artifact.name", artifact_name),
            ],
            "status": status,
        })

    total_exec_s = execution.get("elapsed_s")
    if isinstance(total_exec_s, (int, float)) and not isinstance(total_exec_s, bool) and total_exec_s > 0:
        root_end = max(cur_ns, base_ns + int(round(float(total_exec_s) * 1_000_000_000)))
    else:
        root_end = max(cur_ns, base_ns + 1_000)

    root_err = any_error or plan_status.startswith(("error", "failed", "unmeasured"))
    root_status: dict[str, Any] = (
        {"code": "CODE_ERROR", "message": plan_status}
        if root_err
        else {"code": "CODE_OK"}
    )

    root_span: dict[str, Any] = {
        "traceId": tid,
        "spanId": root_sid,
        "name": "tool_graph.scan",
        "kind": "SPAN_KIND_INTERNAL",
        "startTimeUnixNano": str(base_ns),
        "endTimeUnixNano": str(root_end),
        "attributes": [
            _otlp_attr("artifact.name", artifact_name),
            _otlp_attr("artifact.sha256", artifact_sha256),
            _otlp_attr("artifact.domain", domain),
            _otlp_attr("verdict.decision", decision),
            _otlp_attr("findings.count", findings_count),
            _otlp_attr("plan.status", plan_status),
        ],
        "status": root_status,
    }

    return {
        "schema_version": SCHEMA_VERSION,
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        _otlp_attr("service.name", service_name),
                        _otlp_attr("service.version", SCOPE_VERSION),
                    ]
                },
                "scopeSpans": [
                    {
                        "scope": {"name": SCOPE_NAME, "version": SCOPE_VERSION},
                        "spans": [root_span, *child_spans],
                    }
                ],
            }
        ],
    }


def export_otlp_trace_json(
    envelope: dict[str, Any],
    *,
    service_name: str = SCOPE_NAME,
    start_time_unix_nano: int | None = None,
) -> str:
    """Serialize OTLP/JSON v1 trace to compact UTF-8 JSON string."""
    return json.dumps(
        export_otlp_trace(
            envelope,
            service_name=service_name,
            start_time_unix_nano=start_time_unix_nano,
        ),
        ensure_ascii=False,
    )


def _self_check() -> dict[str, Any]:
    import statistics

    sample_env: dict[str, Any] = {
        "path": r"C:\Users\example_user\Downloads\sample_app.exe",
        "sha256": "b" * 64,
        "route": {"domain": "pe", "plan": ["mmap_pe_imports", "detect_pe_injection_apis", "evaluate_verdict"]},
        "verdict": {"decision": "allow"},
        "findings": [{"rule": "pe.info", "severity": "info", "message": "clean"}],
        "execution": {
            "plan_status": "ok",
            "elapsed_s": 0.004,
            "cache_hits": ["mmap_pe_imports"],
            "steps": [
                {"tool": "mmap_pe_imports", "latency_s": 0.0005, "p90_s": 0.0014, "error": "none"},
                {"tool": "detect_pe_injection_apis", "latency_s": 0.0002, "p90_s": 0.0003, "error": "none"},
                {"tool": "evaluate_verdict", "latency_s": 0.0001, "p90_s": 0.0002, "error": "none"},
            ],
        },
    }
    fixed_ns = 1_700_000_000_000_000_000
    t1 = export_otlp_trace(sample_env, start_time_unix_nano=fixed_ns)
    t2 = export_otlp_trace(sample_env, start_time_unix_nano=fixed_ns)
    assert t1 == t2, "OTLP trace export must be deterministic"

    spans = t1["resourceSpans"][0]["scopeSpans"][0]["spans"]
    assert len(spans) == 4
    root = spans[0]
    assert len(root["traceId"]) == 32 and len(root["spanId"]) == 16
    assert root["name"] == "tool_graph.scan"
    assert root["status"]["code"] == "CODE_OK"
    for child in spans[1:]:
        assert child["traceId"] == root["traceId"]
        assert child["parentSpanId"] == root["spanId"]
        assert len(child["spanId"]) == 16

    dumped = json.dumps(t1)
    assert "example_user" not in dumped and "Downloads" not in dumped
    assert "sample_app.exe" in dumped

    # Error propagation check
    err_env = dict(sample_env, execution={"plan_status": "ok", "steps": [{"tool": "bad_tool", "latency_s": 0.001, "error": "transient"}]})
    t_err = export_otlp_trace(err_env, start_time_unix_nano=fixed_ns)
    err_spans = t_err["resourceSpans"][0]["scopeSpans"][0]["spans"]
    assert err_spans[0]["status"]["code"] == "CODE_ERROR"
    assert err_spans[1]["status"]["code"] == "CODE_ERROR"

    times: list[float] = []
    for _ in range(100):
        t0 = time.perf_counter()
        export_otlp_trace(sample_env, start_time_unix_nano=fixed_ns)
        times.append((time.perf_counter() - t0) * 1000.0)

    return {
        "schema_version": SCHEMA_VERSION,
        "spans": len(spans),
        "median_ms": round(statistics.median(times), 4),
        "min_ms": round(min(times), 4),
        "pass": True,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Export a tool-graph scan envelope to OpenTelemetry OTLP/JSON v1."
    )
    parser.add_argument("envelope", nargs="?", type=Path, help="Path to JSON scan envelope")
    parser.add_argument("--service-name", default=SCOPE_NAME, help="OTLP resource service.name")
    parser.add_argument("--out", type=Path, default=None, help="Optional output OTLP JSON file")
    parser.add_argument("--self-check", action="store_true", help="Run built-in self-check & benchmark")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.self_check:
        report = _self_check()
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
        return 0 if report.get("pass") else 1
    if args.envelope is None:
        sys.stderr.write("error: provide <envelope.json> or --self-check\n")
        return 2
    payload = json.loads(args.envelope.read_text(encoding="utf-8"))
    out_text = export_otlp_trace_json(payload, service_name=args.service_name)
    if args.out is not None:
        args.out.write_text(out_text, encoding="utf-8")
    else:
        sys.stdout.write(out_text + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
