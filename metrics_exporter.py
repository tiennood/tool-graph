"""metrics_exporter.py -- Zero-dependency Prometheus 0.0.4 + JSON live metrics.

Pure Python standard library only. Provides a thread-safe `MetricsRegistry`
tracking exact counters, summaries, and gauges (zero weights / zero EMA), plus
sub-0.2ms Prometheus text exposition (`0.0.4`) and structured JSON renderers for
`warm_daemon` `GET /metrics`.
"""
from __future__ import annotations

import logging
import math
import re
import threading
import time
from typing import Any

__all__ = [
    "GLOBAL_METRICS",
    "METRICS_SCHEMA",
    "PROMETHEUS_CONTENT_TYPE",
    "MetricsRegistry",
    "collect_live_gauges",
    "render_metrics_json",
    "render_prometheus",
]

PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
METRICS_SCHEMA = "rewb.metrics.v1"

_METRIC_NAME_RE = re.compile(r"[^a-zA-Z0-9_:]")
_LOG = logging.getLogger(__name__)
_DEFAULT_GAUGES: tuple[tuple[str, str], ...] = (
    ("tools_registered", "Total registered graph nodes in the tool registry."),
    ("tools_priceable", "Total empirically measured priceable tools in cost_model."),
    ("cost_inversions", "Kendall rank inversions between empirical p90 and derived cost."),
)


def _escape_label_value(value: Any) -> str:
    text = str(value)
    return text.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _sanitize_metric_name(name: str) -> str:
    cleaned = _METRIC_NAME_RE.sub("_", str(name).strip())
    if not cleaned:
        return "metric"
    if cleaned[0].isdigit():
        return f"_{cleaned}"
    return cleaned


def _format_number(value: int | float) -> str:
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, int):
        return str(value)
    fval = float(value)
    if not math.isfinite(fval):
        return "0"
    return f"{fval:.6f}".rstrip("0").rstrip(".") if "." in f"{fval:.6f}" else f"{fval:.6f}"


class MetricsRegistry:
    """Thread-safe exact counter, summary, and gauge registry (zero weights/EMA)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._started_monotonic = time.monotonic()
        self._scans_by_decision: dict[str, int] = {}
        self._scan_duration_sum: float = 0.0
        self._scan_duration_count: int = 0
        self._http_requests: dict[tuple[str, str], int] = {}
        self._cas_hits: int = 0
        self._cas_misses: int = 0
        self._gauges: dict[str, int | float] = {
            "tools_registered": 0,
            "tools_priceable": 0,
            "cost_inversions": 0,
        }

    def record_scan(self, decision: str, duration_s: float, *, count: int = 1) -> None:
        """Record one or more completed scans with exact verdict decision and wall duration."""
        dec = str(decision or "inconclusive").strip().lower() or "inconclusive"
        dur = max(0.0, float(duration_s)) if math.isfinite(float(duration_s)) else 0.0
        cnt = max(1, int(count))
        with self._lock:
            self._scans_by_decision[dec] = self._scans_by_decision.get(dec, 0) + cnt
            self._scan_duration_sum += dur
            self._scan_duration_count += cnt

    def record_http_request(self, route: str, status: int) -> None:
        """Record an HTTP request by route path and numeric status code."""
        r_key = str(route or "/").split("?", 1)[0] or "/"
        s_key = str(int(status))
        with self._lock:
            pair = (r_key, s_key)
            self._http_requests[pair] = self._http_requests.get(pair, 0) + 1

    record_http = record_http_request

    def record_cas(self, *, hits: int = 0, misses: int = 0) -> None:
        """Add exact CAS hit and miss counts."""
        h = max(0, int(hits))
        m = max(0, int(misses))
        if h == 0 and m == 0:
            return
        with self._lock:
            self._cas_hits += h
            self._cas_misses += m

    def set_gauge(self, name: str, value: int | float) -> None:
        """Set a named numeric gauge atomically."""
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise TypeError(f"gauge value must be int or float, got {type(value).__name__}")
        key = _sanitize_metric_name(name)
        with self._lock:
            self._gauges[key] = value

    def reset(self) -> None:
        """Reset all counters and summaries (for isolated verification)."""
        with self._lock:
            self._started_monotonic = time.monotonic()
            self._scans_by_decision.clear()
            self._scan_duration_sum = 0.0
            self._scan_duration_count = 0
            self._http_requests.clear()
            self._cas_hits = 0
            self._cas_misses = 0
            self._gauges = {
                "tools_registered": 0,
                "tools_priceable": 0,
                "cost_inversions": 0,
            }

    def snapshot(self, *, extra_gauges: dict[str, int | float] | None = None) -> dict[str, Any]:
        """Return an atomic point-in-time copy of all metrics."""
        with self._lock:
            scans = dict(self._scans_by_decision)
            dur_sum = self._scan_duration_sum
            dur_cnt = self._scan_duration_count
            http_reqs = dict(self._http_requests)
            cas_hits = self._cas_hits
            cas_misses = self._cas_misses
            gauges = dict(self._gauges)
            uptime_s = max(0.0, time.monotonic() - self._started_monotonic)

        if extra_gauges:
            for k, v in extra_gauges.items():
                if not isinstance(v, bool) and isinstance(v, (int, float)):
                    gauges[_sanitize_metric_name(k)] = v

        return {
            "uptime_s": round(uptime_s, 3),
            "scans_by_decision": scans,
            "scan_duration_seconds_sum": dur_sum,
            "scan_duration_seconds_count": dur_cnt,
            "http_requests": http_reqs,
            "cas_hits_total": cas_hits,
            "cas_misses_total": cas_misses,
            "gauges": gauges,
        }


GLOBAL_METRICS = MetricsRegistry()


def collect_live_gauges() -> dict[str, int | float]:
    """Read-only snapshot of live registry, cost_model, and CAS gauges (never mutates state)."""
    out: dict[str, int | float] = {}
    try:
        from typed_graph import REG  # noqa: PLC0415

        out["tools_registered"] = len(REG.nodes)
    except (ImportError, AttributeError, TypeError) as exc:
        _LOG.debug("tools_registered gauge skipped: %s", exc)
    try:
        import cost_model  # noqa: PLC0415

        audit = cost_model.audit()
        out["tools_priceable"] = int(audit.get("tools", 0))
        out["cost_inversions"] = int(audit.get("inversions", 0))
    except (ImportError, AttributeError, OSError, RuntimeError, TypeError, ValueError) as exc:
        _LOG.debug("cost_model gauges skipped: %s", exc)
    try:
        import content_cas  # noqa: PLC0415

        stats = content_cas.cas_stats()
        out["cas_entries"] = int(stats.get("entries", 0))
        out["cas_hits_live"] = int(stats.get("hits", 0))
        out["cas_misses_live"] = int(stats.get("misses", 0))
    except (ImportError, AttributeError, OSError, RuntimeError, TypeError, ValueError) as exc:
        _LOG.debug("content_cas gauges skipped: %s", exc)
    return out


def render_prometheus(
    registry: MetricsRegistry | None = None,
    *,
    extra_gauges: dict[str, int | float] | None = None,
    prefix: str = "",
) -> str:
    """Render metrics in valid Prometheus text exposition format `0.0.4`."""
    reg = registry if registry is not None else GLOBAL_METRICS
    snap = reg.snapshot(extra_gauges=extra_gauges)
    pfx = _sanitize_metric_name(prefix) if prefix else ""

    lines: list[str] = []

    # 1. scans_total{decision=...}
    m_scans = f"{pfx}scans_total"
    lines.append(f"# HELP {m_scans} Total completed artifact scans partitioned by verdict decision.")
    lines.append(f"# TYPE {m_scans} counter")
    scans = snap["scans_by_decision"]
    if scans:
        for decision in sorted(scans):
            lines.append(f'{m_scans}{{decision="{_escape_label_value(decision)}"}} {scans[decision]}')
    else:
        lines.append(f'{m_scans}{{decision="allow"}} 0')

    # 2. scan_duration_seconds summary (_sum / _count)
    m_dur = f"{pfx}scan_duration_seconds"
    lines.append(f"# HELP {m_dur} Exact cumulative wall-clock duration and count of completed scans.")
    lines.append(f"# TYPE {m_dur} summary")
    lines.append(f"{m_dur}_sum {_format_number(snap['scan_duration_seconds_sum'])}")
    lines.append(f"{m_dur}_count {snap['scan_duration_seconds_count']}")

    # 3. http_requests_total{route=...,status=...}
    m_http = f"{pfx}http_requests_total"
    lines.append(f"# HELP {m_http} Total HTTP requests served by route and status code.")
    lines.append(f"# TYPE {m_http} counter")
    http_reqs = snap["http_requests"]
    if http_reqs:
        for (route, status) in sorted(http_reqs):
            r_esc = _escape_label_value(route)
            s_esc = _escape_label_value(status)
            lines.append(f'{m_http}{{route="{r_esc}",status="{s_esc}"}} {http_reqs[(route, status)]}')
    else:
        lines.append(f'{m_http}{{route="/health",status="200"}} 0')

    # 4. cas_hits_total & cas_misses_total
    cas_hits = snap["cas_hits_total"]
    cas_misses = snap["cas_misses_total"]
    if "cas_hits_live" in snap["gauges"] and cas_hits == 0:
        cas_hits = int(snap["gauges"]["cas_hits_live"])
    if "cas_misses_live" in snap["gauges"] and cas_misses == 0:
        cas_misses = int(snap["gauges"]["cas_misses_live"])

    m_hits = f"{pfx}cas_hits_total"
    lines.append(f"# HELP {m_hits} Total Content-Addressed Store (CAS) hits.")
    lines.append(f"# TYPE {m_hits} counter")
    lines.append(f"{m_hits} {cas_hits}")

    m_misses = f"{pfx}cas_misses_total"
    lines.append(f"# HELP {m_misses} Total Content-Addressed Store (CAS) misses.")
    lines.append(f"# TYPE {m_misses} counter")
    lines.append(f"{m_misses} {cas_misses}")

    # 5. Core & extra gauges
    help_map = dict(_DEFAULT_GAUGES)
    gauges = snap["gauges"]
    for gname in sorted(gauges):
        if gname in ("cas_hits_live", "cas_misses_live"):
            continue
        m_g = f"{pfx}{gname}"
        ghelp = help_map.get(gname, f"Live gauge {gname}.")
        lines.append(f"# HELP {m_g} {ghelp}")
        lines.append(f"# TYPE {m_g} gauge")
        lines.append(f"{m_g} {_format_number(gauges[gname])}")

    return "\n".join(lines) + "\n"


def render_metrics_json(
    registry: MetricsRegistry | None = None,
    *,
    extra_gauges: dict[str, int | float] | None = None,
) -> dict[str, Any]:
    """Render metrics as a structured JSON-serializable dictionary."""
    reg = registry if registry is not None else GLOBAL_METRICS
    snap = reg.snapshot(extra_gauges=extra_gauges)
    gauges = dict(snap["gauges"])
    cas_hits = snap["cas_hits_total"]
    cas_misses = snap["cas_misses_total"]
    if "cas_hits_live" in gauges and cas_hits == 0:
        cas_hits = int(gauges.pop("cas_hits_live"))
    else:
        gauges.pop("cas_hits_live", None)
    if "cas_misses_live" in gauges and cas_misses == 0:
        cas_misses = int(gauges.pop("cas_misses_live"))
    else:
        gauges.pop("cas_misses_live", None)

    http_list = [
        {"route": route, "status": int(status), "count": cnt}
        for (route, status), cnt in sorted(snap["http_requests"].items())
    ]
    return {
        "schema_version": METRICS_SCHEMA,
        "uptime_s": snap["uptime_s"],
        "scans_total": dict(sorted(snap["scans_by_decision"].items())),
        "scan_duration_seconds": {
            "sum": round(snap["scan_duration_seconds_sum"], 6),
            "count": snap["scan_duration_seconds_count"],
        },
        "http_requests_total": http_list,
        "cas_hits_total": cas_hits,
        "cas_misses_total": cas_misses,
        "tools_registered": gauges.get("tools_registered", 0),
        "tools_priceable": gauges.get("tools_priceable", 0),
        "cost_inversions": gauges.get("cost_inversions", 0),
        "gauges": dict(sorted(gauges.items())),
    }
