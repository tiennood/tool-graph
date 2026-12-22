"""fast_serializer.py -- zero-copy msgspec.json + orjson serializer for tool-graph.

Replaces hot-path Pydantic `.model_dump()` and stdlib `json.dumps()` overhead on
`VerdictDoc`, `Finding`, `FindingsDoc`, `Route`, `Execution`, and batch response
envelopes while guaranteeing exact JSON schema equivalence:

    json.loads(fast_dumps_bytes(envelope)) == json.loads(json.dumps(pydantic_envelope))

Thread-safe across `ThreadPoolExecutor` / `ThreadingHTTPServer` (per-thread
`msgspec.json.Encoder` via `threading.local()`, stateless `orjson.dumps`, clean
pure-stdlib `json` fallback).
"""
import dataclasses
import json
import os
import threading
from typing import Any

try:
    import orjson as _orjson  # type: ignore[import-not-found]
except ImportError:
    _orjson = None

try:
    import msgspec as _msgspec  # type: ignore[import-not-found]
except ImportError:
    _msgspec = None

__all__ = [
    "MSGSPEC_AVAILABLE",
    "ORJSON_AVAILABLE",
    "SERIALIZER_BACKEND",
    "build_scan_envelope",
    "encode_msgspec_bytes",
    "encode_orjson_bytes",
    "fast_dump_findings",
    "fast_dump_model",
    "fast_dumps_bytes",
    "fast_dumps_str",
    "fast_loads",
]

ORJSON_AVAILABLE: bool = _orjson is not None
MSGSPEC_AVAILABLE: bool = _msgspec is not None and hasattr(_msgspec, "json")

if ORJSON_AVAILABLE:
    SERIALIZER_BACKEND = "orjson"
elif MSGSPEC_AVAILABLE:
    SERIALIZER_BACKEND = "msgspec"
else:
    SERIALIZER_BACKEND = "json"

_TLS = threading.local()


def _is_pydantic_instance(obj: Any) -> bool:
    return not isinstance(obj, type) and hasattr(obj, "__pydantic_fields__")


def _dump_value(val: Any) -> Any:
    if val is None or isinstance(val, (str, int, float, bool)):
        return val
    if _is_pydantic_instance(val):
        return fast_dump_model(val)
    if isinstance(val, list):
        return [_dump_value(item) for item in val]
    if isinstance(val, dict):
        return {k: _dump_value(v) for k, v in val.items()}
    if isinstance(val, tuple):
        return tuple(_dump_value(item) for item in val)
    if isinstance(val, (set, frozenset)):
        return [_dump_value(item) for item in val]
    if isinstance(val, os.PathLike):
        return os.fspath(val)
    if dataclasses.is_dataclass(val) and not isinstance(val, type):
        return {k: _dump_value(v) for k, v in val.__dict__.items()}
    return val


def fast_dump_model(obj: Any) -> dict[str, Any]:
    """Extract a plain dict from VerdictDoc/Finding/FindingsDoc/BaseModel without `.model_dump()`."""
    if isinstance(obj, dict):
        return {k: _dump_value(v) for k, v in obj.items()}
    if not _is_pydantic_instance(obj):
        if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
            return {k: _dump_value(v) for k, v in obj.__dict__.items()}
        raise TypeError(f"fast_dump_model expected BaseModel/dict/dataclass, got {type(obj).__name__}")

    extra = getattr(obj, "__pydantic_extra__", None)
    fields = obj.__dict__

    # Fast paths for the 3 hot envelope models (VerdictDoc, Finding, FindingsDoc).
    if "decision" in fields and "severity_counts" in fields and "budget_ok" in fields:
        out: dict[str, Any] = {
            "decision": fields["decision"],
            "reasons": list(fields["reasons"]),
            "severity_counts": dict(fields["severity_counts"]),
            "budget_ok": bool(fields["budget_ok"]),
            "total_p90_s": float(fields["total_p90_s"]),
        }
        if extra:
            for k, v in extra.items():
                out[k] = _dump_value(v)
        return out

    if "rule" in fields and "severity" in fields and "evidence" in fields:
        ev = fields["evidence"]
        out = {
            "rule": fields["rule"],
            "severity": fields["severity"],
            "message": fields["message"],
            "evidence": dict(ev) if isinstance(ev, dict) else _dump_value(ev),
        }
        if extra:
            out.update(extra)
        return out

    if "findings" in fields and len(fields) == 1:
        out = {"findings": fast_dump_findings(fields["findings"])}
        if extra:
            out.update(extra)
        return out

    out = {k: _dump_value(v) for k, v in fields.items()}
    if extra:
        for k, v in extra.items():
            out[k] = _dump_value(v)
    return out


def fast_dump_findings(findings_or_doc: Any) -> list[dict[str, Any]]:
    """Extract a list of plain finding dicts from a `FindingsDoc` or `Sequence[Finding]`."""
    if findings_or_doc is None:
        return []
    items = getattr(findings_or_doc, "findings", findings_or_doc)
    if not items:
        return []
    out: list[dict[str, Any]] = []
    for item in items:
        if isinstance(item, dict):
            out.append(dict(item))
            continue
        fields = item.__dict__
        ev = fields["evidence"]
        row: dict[str, Any] = {
            "rule": fields["rule"],
            "severity": fields["severity"],
            "message": fields["message"],
            "evidence": dict(ev) if isinstance(ev, dict) else _dump_value(ev),
        }
        extra = getattr(item, "__pydantic_extra__", None)
        if extra:
            row.update(extra)
        out.append(row)
    return out


def build_scan_envelope(
    verdict: Any,
    execution: dict[str, Any],
    findings: Any,
    route: dict[str, Any],
) -> dict[str, Any]:
    """Build the standard 4-key scan envelope without Pydantic `.model_dump()` overhead."""
    return {
        "verdict": fast_dump_model(verdict),
        "execution": execution,
        "findings": fast_dump_findings(findings),
        "route": route,
    }


def _enc_hook(obj: Any) -> Any:
    """Zero-intermediate-dict hook for `orjson` / `msgspec.json` / stdlib `json`."""
    if _is_pydantic_instance(obj):
        extra = getattr(obj, "__pydantic_extra__", None)
        if extra:
            return {**obj.__dict__, **extra}
        return obj.__dict__
    if isinstance(obj, os.PathLike):
        return os.fspath(obj)
    if isinstance(obj, (set, frozenset)):
        return list(obj)
    if isinstance(obj, (bytes, bytearray)):
        return bytes(obj).decode("utf-8", "replace")
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return obj.__dict__
    return str(obj)


def _msgspec_encoder(*, sort_keys: bool = False) -> Any:
    if sort_keys:
        enc = getattr(_TLS, "ms_enc_sorted", None)
        if enc is None:
            enc = _msgspec.json.Encoder(enc_hook=_enc_hook, order="sorted")
            _TLS.ms_enc_sorted = enc
        return enc
    enc = getattr(_TLS, "ms_enc", None)
    if enc is None:
        enc = _msgspec.json.Encoder(enc_hook=_enc_hook)
        _TLS.ms_enc = enc
    return enc


def encode_orjson_bytes(payload: Any, *, sort_keys: bool = False) -> bytes:
    """Encode `payload` directly to UTF-8 JSON bytes via `orjson`."""
    if _orjson is None:
        raise RuntimeError("orjson is not installed")
    opt = _orjson.OPT_SORT_KEYS if sort_keys else 0
    return bytes(_orjson.dumps(payload, default=_enc_hook, option=opt))


def encode_msgspec_bytes(payload: Any, *, sort_keys: bool = False) -> bytes:
    """Encode `payload` directly to UTF-8 JSON bytes via thread-local `msgspec.json.Encoder`."""
    if not MSGSPEC_AVAILABLE:
        raise RuntimeError("msgspec is not installed")
    return bytes(_msgspec_encoder(sort_keys=sort_keys).encode(payload))


def fast_dumps_bytes(payload: Any, *, sort_keys: bool = False) -> bytes:
    """Single-pass UTF-8 JSON byte encoder (`orjson` -> `msgspec.json` -> stdlib `json`)."""
    if _orjson is not None:
        try:
            opt = _orjson.OPT_SORT_KEYS if sort_keys else 0
            return bytes(_orjson.dumps(payload, default=_enc_hook, option=opt))
        except TypeError:
            pass
    if MSGSPEC_AVAILABLE:
        try:
            return bytes(_msgspec_encoder(sort_keys=sort_keys).encode(payload))
        except TypeError:
            pass
    return json.dumps(
        payload,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=sort_keys,
        default=_enc_hook,
    ).encode("utf-8")


def fast_dumps_str(payload: Any, *, sort_keys: bool = False) -> str:
    """Single-pass UTF-8 JSON string encoder (`orjson` -> `msgspec.json` -> stdlib `json`)."""
    return fast_dumps_bytes(payload, sort_keys=sort_keys).decode("utf-8")


def fast_loads(raw: bytes | bytearray | memoryview | str) -> Any:
    """Fast UTF-8 JSON decoder (`orjson` -> `msgspec.json` -> stdlib `json`)."""
    if _orjson is not None:
        return _orjson.loads(raw)
    if MSGSPEC_AVAILABLE:
        return _msgspec.json.decode(raw)
    if isinstance(raw, (bytes, bytearray, memoryview)):
        return json.loads(bytes(raw).decode("utf-8"))
    return json.loads(raw)


if __name__ == "__main__":
    import statistics
    import time

    from models import Finding, FindingsDoc
    from verdict import VerdictDoc

    verdict = VerdictDoc(
        decision="warn",
        reasons=["pe.dynamic_load", "strings.ioc.url"],
        severity_counts={"high": 0, "medium": 2, "low": 1, "info": 0},
        budget_ok=True,
        total_p90_s=0.042,
        extra_tag="ok",
    )
    findings = [
        Finding(
            rule=f"pe.rule_{i}",
            severity="medium" if i % 2 == 0 else "low",
            message=f"finding detail #{i}",
            evidence={"apis": ["LoadLibraryA", "GetProcAddress"], "index": i},
            source="unit",
        )
        for i in range(50)
    ]
    fdoc = FindingsDoc(findings=findings, authority="merged")
    exec_block = {
        "plan_status": "ok",
        "steps": ["mmap_pe_imports", "detect_pe_injection_apis", "evaluate_verdict"],
        "elapsed_s": 0.002,
        "budget_s": 10.0,
        "predicted_p90_s": 0.042,
        "cache_hits": ["mmap_pe_imports"],
        "approved": False,
        "dag_depth": 3,
        "dag_layers": [["mmap_pe_imports"], ["detect_pe_injection_apis"], ["evaluate_verdict"]],
    }
    route_block = {
        "domain": "pe",
        "goals": ["(VerdictDoc, artifact)"],
        "rationale": "default safety",
    }

    # 1. Strict parity check: Pydantic model_dump + json.dumps vs fast_serializer
    pyd_env = {
        "verdict": verdict.model_dump(),
        "execution": exec_block,
        "findings": [f.model_dump() for f in fdoc.findings],
        "route": route_block,
    }
    fast_env = build_scan_envelope(verdict, exec_block, fdoc, route_block)
    direct_env = {
        "verdict": verdict,
        "execution": exec_block,
        "findings": fdoc.findings,
        "route": route_block,
    }

    pyd_json = json.dumps(pyd_env, ensure_ascii=False, sort_keys=True)
    fast_bytes_sorted = fast_dumps_bytes(direct_env, sort_keys=True)
    fast_str_sorted = fast_dumps_str(fast_env, sort_keys=True)

    parity_dict = fast_env == pyd_env
    parity_keys = sorted(fast_env.keys()) == ["execution", "findings", "route", "verdict"]
    parity_json = json.loads(fast_bytes_sorted) == json.loads(pyd_json)
    parity_str = json.loads(fast_str_sorted) == json.loads(pyd_json)
    parity_fdoc = fast_dump_model(fdoc) == fdoc.model_dump()
    parity_ms = (
        json.loads(encode_msgspec_bytes(direct_env, sort_keys=True)) == json.loads(pyd_json)
        if MSGSPEC_AVAILABLE
        else True
    )
    parity_or = (
        json.loads(encode_orjson_bytes(direct_env, sort_keys=True)) == json.loads(pyd_json)
        if ORJSON_AVAILABLE
        else True
    )

    # 2. Multi-thread safety check (8 threads encoding concurrently)
    mt_errors: list[str] = []

    def _worker(tid: int) -> None:
        for _ in range(50):
            b = fast_dumps_bytes(direct_env)
            if fast_loads(b) != pyd_env:
                mt_errors.append(f"mismatch:{tid}")
            if MSGSPEC_AVAILABLE:
                bm = encode_msgspec_bytes(direct_env)
                if fast_loads(bm) != pyd_env:
                    mt_errors.append(f"ms_mismatch:{tid}")

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    # 3. Micro-benchmark (50-finding envelope: Pydantic+json vs fast_dump_model vs direct bytes)
    reps = 500
    t_pyd, t_dump, t_fast, t_ms = [], [], [], []
    for _ in range(reps):
        t0 = time.perf_counter()
        _ = json.dumps(
            {
                "verdict": verdict.model_dump(),
                "execution": exec_block,
                "findings": [f.model_dump() for f in fdoc.findings],
                "route": route_block,
            },
            ensure_ascii=False,
        ).encode("utf-8")
        t_pyd.append((time.perf_counter() - t0) * 1e6)

        t0 = time.perf_counter()
        _ = build_scan_envelope(verdict, exec_block, fdoc, route_block)
        t_dump.append((time.perf_counter() - t0) * 1e6)

        t0 = time.perf_counter()
        _ = fast_dumps_bytes(direct_env)
        t_fast.append((time.perf_counter() - t0) * 1e6)

        if MSGSPEC_AVAILABLE:
            t0 = time.perf_counter()
            _ = encode_msgspec_bytes(direct_env)
            t_ms.append((time.perf_counter() - t0) * 1e6)

    pyd_med = statistics.median(t_pyd)
    dump_med = statistics.median(t_dump)
    fast_med = statistics.median(t_fast)
    ms_med = statistics.median(t_ms) if t_ms else 0.0
    print(
        f"BACKEND={SERIALIZER_BACKEND} "
        f"pydantic+json={pyd_med:.1f}us "
        f"build_scan_envelope={dump_med:.1f}us "
        f"fast_dumps_bytes={fast_med:.1f}us ({pyd_med / max(fast_med, 1e-6):.1f}x) "
        f"msgspec_bytes={ms_med:.1f}us ({pyd_med / max(ms_med, 1e-6):.1f}x)"
    )

    ok = (
        parity_dict
        and parity_keys
        and parity_json
        and parity_str
        and parity_fdoc
        and parity_ms
        and parity_or
        and not mt_errors
    )
    print(f"PASS={ok}")
    if not ok:
        raise SystemExit(1)
