"""sarif_stix_exporter.py -- Zero-weight OASIS SARIF 2.1.0 & STIX 2.1 JSON exporter.

Converts single-scan envelopes (`entrypoint.analyze` / `warm_daemon /scan`),
batch envelopes (`entrypoint.analyze_batch(..., correlate=True)`), and
`watch_daemon` JSONL triage records into standards-compliant:
  1. OASIS SARIF 2.1.0 (`to_sarif`, `to_sarif_bytes`, `to_sarif_str`)
  2. OASIS STIX 2.1 Bundles (`to_stix`, `to_stix_bytes`, `to_stix_str`)
     emitting `identity`, `file`, `indicator`, `malware`, and `relationship`
     objects with deterministic UUIDv5 IDs.

Uses `fast_serializer.py` (`orjson`/`msgspec`) with pure-stdlib `json` fallback
for sub-millisecond serialization. Zero hand-tuned weights, zero hardcoded
TOOL_P90 floats, 100% deterministic.
"""
from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

import models

try:
    import fast_serializer as _fast_ser
except ImportError:
    _fast_ser = None

__all__ = [
    "SARIF_SCHEMA",
    "SARIF_VERSION",
    "STIX_SPEC_VERSION",
    "export_report",
    "export_report_bytes",
    "export_sarif",
    "export_sarif_bytes",
    "export_sarif_str",
    "export_stix",
    "export_stix_bytes",
    "export_stix_str",
    "to_sarif",
    "to_sarif_bytes",
    "to_sarif_str",
    "to_stix",
    "to_stix_bytes",
    "to_stix_str",
]

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
STIX_SPEC_VERSION = "2.1"

_STIX_NS = uuid.UUID("7f3c9a42-9c5d-5e1b-8b11-6c4d2e9a1b0f")
_SHA256_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
_URL_RE = re.compile(r"https?://[^\s'\"<>\\]{4,256}", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

_SEV_TO_SARIF_LEVEL = {
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def _dumps_bytes(payload: Any) -> bytes:
    if _fast_ser is not None:
        return _fast_ser.fast_dumps_bytes(payload)
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")


def _dumps_str(payload: Any) -> str:
    if _fast_ser is not None:
        return _fast_ser.fast_dumps_str(payload)
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)


def _stix_id(obj_type: str, key: str) -> str:
    return f"{obj_type}--{uuid.uuid5(_STIX_NS, f'{obj_type}:{key}')}"


def _utc_now_stix() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _escape_stix_value(text: str) -> str:
    return text.replace("\\", "\\\\").replace("'", "\\'")


def _path_to_uri(path_str: str) -> str:
    clean = models.strip_host_path(path_str) if path_str else ""
    if not clean:
        return "unknown"
    return quote(clean, safe="/:")


def _unwrap_findings(raw_findings: Any) -> list[Any]:
    if isinstance(raw_findings, dict) and isinstance(raw_findings.get("items"), list):
        return list(raw_findings["items"])
    if isinstance(raw_findings, (list, tuple)):
        return list(raw_findings)
    return []


def _norm_finding(raw: Any, source_tool: str = "sarif_exporter") -> dict[str, Any]:
    if isinstance(raw, models.Finding):
        payload: Any = raw
    elif isinstance(raw, dict):
        payload = dict(raw)
        if not payload.get("message") and payload.get("title"):
            payload["message"] = str(payload["title"])
    elif _fast_ser is not None:
        payload = _fast_ser.fast_dump_model(raw)
    elif hasattr(raw, "model_dump"):
        payload = raw.model_dump()
    else:
        return {}
    norm = models.normalize_finding(payload, source_tool, strict_internal=False)
    dumped = norm.model_dump()
    msg = dumped.get("message") or str(dumped.get("title") or dumped["rule"])
    out: dict[str, Any] = {
        "rule": dumped["rule"],
        "severity": dumped["severity"],
        "message": msg,
        "evidence": dumped["evidence"],
    }
    if "location" in dumped and dumped["location"] is not None:
        out["location"] = dumped["location"]
    return out


def _extract_sha256(item: dict[str, Any]) -> str | None:
    for key in ("sha256", "hash"):
        val = item.get(key)
        if isinstance(val, str) and len(val) == 64 and _SHA256_RE.fullmatch(val):
            return val.lower()
    for f in _unwrap_findings(item.get("findings")):
        if not isinstance(f, dict):
            continue
        ev = f.get("evidence")
        if isinstance(ev, dict):
            for k in ("sha256", "file_sha256"):
                v = ev.get(k)
                if isinstance(v, str) and len(v) == 64 and _SHA256_RE.fullmatch(v):
                    return v.lower()
    return None


def _normalize_payload(
    payload: dict[str, Any],
    *,
    target_path: str | Path | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None, str]:
    """Normalize single-scan, analyze_batch, or watch_daemon record into uniform items."""
    if not isinstance(payload, dict):
        raise TypeError(f"expected dict scan/batch/watch payload, got {type(payload).__name__}")

    ts = str(payload.get("ts") or _utc_now_stix())
    if len(ts) == 20 and ts.endswith("Z"):
        ts = ts[:-1] + ".000Z"

    # 1. watch_daemon JSONL triage record
    if payload.get("schema") == "rewb.watch_alert.v1" or (
        "files" in payload and "alerts" in payload and "results" not in payload
    ):
        alert_by_path: dict[str, dict[str, Any]] = {}
        for al in payload.get("alerts") or ():
            if isinstance(al, dict) and al.get("path"):
                alert_by_path[str(al["path"])] = al
        items: list[dict[str, Any]] = []
        for fpath in payload.get("files") or ():
            pstr = str(fpath)
            al = alert_by_path.get(pstr)
            if al is not None:
                items.append({
                    "path": pstr,
                    "domain": str(al.get("domain") or "unknown"),
                    "decision": str(al.get("decision") or "warn"),
                    "reasons": list(al.get("reasons") or []),
                    "severity_counts": dict(al.get("severity_counts") or {}),
                    "findings": [nf for f in _unwrap_findings(al.get("findings")) if (nf := _norm_finding(f))],
                })
            else:
                items.append({
                    "path": pstr,
                    "domain": "unknown",
                    "decision": "allow",
                    "reasons": [],
                    "severity_counts": {},
                    "findings": [],
                })
        corr = payload.get("correlation")
        if corr is None and payload.get("campaigns"):
            corr = {"campaigns": list(payload["campaigns"]), "shared": {}}
        return items, corr if isinstance(corr, dict) else None, ts

    # 2. analyze_batch / warm_daemon /scan_batch envelope
    if isinstance(payload.get("results"), list):
        items = []
        for res in payload["results"]:
            if not isinstance(res, dict):
                continue
            verdict = res.get("verdict") if isinstance(res.get("verdict"), dict) else {}
            route = res.get("route") if isinstance(res.get("route"), dict) else {}
            items.append({
                "path": str(res.get("path") or ""),
                "domain": str(route.get("domain") or "unknown"),
                "decision": str(verdict.get("decision") or "inconclusive"),
                "reasons": list(verdict.get("reasons") or []),
                "severity_counts": dict(verdict.get("severity_counts") or {}),
                "findings": [nf for f in _unwrap_findings(res.get("findings")) if (nf := _norm_finding(f))],
                "sha256": _extract_sha256(res),
            })
        corr = payload.get("correlation")
        return items, corr if isinstance(corr, dict) else None, ts

    # 3. Single-scan envelope (entrypoint.analyze / warm_daemon /scan)
    verdict = payload.get("verdict") if isinstance(payload.get("verdict"), dict) else {}
    route = payload.get("route") if isinstance(payload.get("route"), dict) else {}
    path_val = (
        str(target_path)
        if target_path is not None
        else str(payload.get("path") or route.get("target") or payload.get("artifact_name") or "")
    )
    items = [{
        "path": path_val,
        "domain": str(route.get("domain") or route.get("route_family") or payload.get("route_family") or "unknown"),
        "decision": str(verdict.get("decision") or "inconclusive"),
        "reasons": list(verdict.get("reasons") or []),
        "severity_counts": dict(verdict.get("severity_counts") or {}),
        "findings": [nf for f in _unwrap_findings(payload.get("findings")) if (nf := _norm_finding(f))],
        "sha256": _extract_sha256(payload),
    }]
    return items, None, ts


# --------------------------------------------------------------------------- #
# 1. OASIS SARIF 2.1.0 Exporter
# --------------------------------------------------------------------------- #


def to_sarif(
    payload: dict[str, Any],
    *,
    target_path: str | Path | None = None,
    tool_name: str = "tool-graph",
    tool_version: str = "1.0.0",
) -> dict[str, Any]:
    """Convert scan / batch / watch_daemon output into an OASIS SARIF 2.1.0 dict."""
    items, correlation, _ts = _normalize_payload(payload, target_path=target_path)

    rules_by_id: dict[str, dict[str, Any]] = {}
    rule_order: list[str] = []
    results: list[dict[str, Any]] = []
    artifacts: list[dict[str, Any]] = []
    seen_uris: set[str] = set()
    verdict_counts: Counter[str] = Counter()

    for item in items:
        pstr = item["path"]
        safe_path = models.strip_host_path(pstr) or "unknown"
        uri = _path_to_uri(pstr)
        decision = item["decision"]
        domain = item["domain"]
        verdict_counts[decision] += 1

        if uri not in seen_uris:
            seen_uris.add(uri)
            artifacts.append({
                "location": {"uri": uri},
                "properties": {
                    "path": safe_path,
                    "domain": domain,
                    "decision": decision,
                },
            })

        for f in item["findings"]:
            rule_id = f["rule"]
            sev = f["severity"]
            level = _SEV_TO_SARIF_LEVEL.get(sev, "note")
            msg = f["message"]

            if rule_id not in rules_by_id:
                rule_order.append(rule_id)
                rules_by_id[rule_id] = {
                    "id": rule_id,
                    "name": rule_id.replace(".", "_"),
                    "shortDescription": {"text": rule_id},
                    "defaultConfiguration": {"level": level},
                    "properties": {"severity": sev},
                }

            fp_raw = f"{rule_id}|{uri}|{sev}|{msg}".encode("utf-8", "replace")
            fp_hex = hashlib.sha256(fp_raw).hexdigest()[:16]
            props: dict[str, Any] = {
                "severity": sev,
                "decision": decision,
                "domain": domain,
            }
            if "evidence" in f:
                props["evidence"] = f["evidence"]

            results.append({
                "ruleId": rule_id,
                "level": level,
                "message": {"text": msg},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                        }
                    }
                ],
                "partialFingerprints": {"rewb/v1": fp_hex},
                "properties": props,
            })

    rule_order.sort()
    rule_index = {rid: idx for idx, rid in enumerate(rule_order)}
    rules_list = [rules_by_id[rid] for rid in rule_order]
    for res in results:
        res["ruleIndex"] = rule_index[res["ruleId"]]

    inv_props: dict[str, Any] = {"verdict_counts": dict(sorted(verdict_counts.items()))}
    if correlation is not None:
        inv_props["campaigns"] = list(correlation.get("campaigns") or [])

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": tool_version,
                        "rules": rules_list,
                    }
                },
                "artifacts": artifacts,
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": inv_props,
                    }
                ],
            }
        ],
    }


def to_sarif_bytes(
    payload: dict[str, Any],
    *,
    target_path: str | Path | None = None,
    tool_name: str = "tool-graph",
    tool_version: str = "1.0.0",
) -> bytes:
    return _dumps_bytes(
        to_sarif(payload, target_path=target_path, tool_name=tool_name, tool_version=tool_version)
    )


def to_sarif_str(
    payload: dict[str, Any],
    *,
    target_path: str | Path | None = None,
    tool_name: str = "tool-graph",
    tool_version: str = "1.0.0",
) -> str:
    return _dumps_str(
        to_sarif(payload, target_path=target_path, tool_name=tool_name, tool_version=tool_version)
    )


# --------------------------------------------------------------------------- #
# 2. OASIS STIX 2.1 Bundle Exporter
# --------------------------------------------------------------------------- #


def _pattern_for_finding(
    finding: dict[str, Any],
    *,
    file_name: str,
    sha256: str | None,
) -> str:
    ev = finding.get("evidence")
    if isinstance(ev, dict):
        imphash = ev.get("imphash")
        if isinstance(imphash, str) and imphash.strip():
            return f"[file:extensions.'windows-pebinary-ext'.imphash = '{_escape_stix_value(imphash.strip().lower())}']"
        urls = ev.get("urls")
        if isinstance(urls, list) and urls and isinstance(urls[0], str):
            return f"[url:value = '{_escape_stix_value(urls[0])}']"
        ips = ev.get("ips") or ev.get("ipv4")
        if isinstance(ips, list) and ips and isinstance(ips[0], str):
            return f"[ipv4-addr:value = '{_escape_stix_value(ips[0])}']"
    elif isinstance(ev, str):
        m_url = _URL_RE.search(ev)
        if m_url:
            return f"[url:value = '{_escape_stix_value(m_url.group(0))}']"
        m_ip = _IPV4_RE.search(ev)
        if m_ip:
            return f"[ipv4-addr:value = '{_escape_stix_value(m_ip.group(0))}']"

    if sha256:
        return f"[file:hashes.'SHA-256' = '{sha256}']"
    return f"[file:name = '{_escape_stix_value(file_name or 'unknown')}']"


def to_stix(
    payload: dict[str, Any],
    *,
    target_path: str | Path | None = None,
    identity_name: str = "tool-graph",
) -> dict[str, Any]:
    """Convert scan / batch / watch_daemon output into an OASIS STIX 2.1 Bundle dict."""
    items, correlation, ts = _normalize_payload(payload, target_path=target_path)

    objects: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    def _add(obj: dict[str, Any]) -> str:
        oid = obj["id"]
        if oid not in seen_ids:
            seen_ids.add(oid)
            objects.append(obj)
        return oid

    identity_id = _add({
        "type": "identity",
        "spec_version": STIX_SPEC_VERSION,
        "id": _stix_id("identity", identity_name),
        "created": ts,
        "modified": ts,
        "name": identity_name,
        "identity_class": "system",
    })

    file_id_by_path: dict[str, str] = {}
    malware_id_by_path: dict[str, str] = {}

    for item in items:
        pstr = item["path"]
        fname = models.strip_host_path(pstr) or "unknown"
        sha256 = item.get("sha256")
        file_key = sha256 or fname
        file_obj: dict[str, Any] = {
            "type": "file",
            "spec_version": STIX_SPEC_VERSION,
            "id": _stix_id("file", file_key),
            "name": fname,
            "x_rewb_domain": item["domain"],
            "x_rewb_verdict": item["decision"],
        }
        if pstr:
            file_obj["x_rewb_path"] = fname
        if sha256:
            file_obj["hashes"] = {"SHA-256": sha256}
        file_id = _add(file_obj)
        if pstr:
            file_id_by_path[pstr] = file_id
        file_id_by_path[fname] = file_id

        mal_id: str | None = None
        if item["decision"] in ("block", "warn"):
            mal_name = f"suspicious:{fname}"
            mal_id = _add({
                "type": "malware",
                "spec_version": STIX_SPEC_VERSION,
                "id": _stix_id("malware", f"{file_key}:{item['decision']}"),
                "created_by_ref": identity_id,
                "created": ts,
                "modified": ts,
                "name": mal_name,
                "is_family": False,
                "malware_types": ["unknown"],
                "description": ", ".join(item["reasons"]) or f"Verdict {item['decision']} on {fname}",
            })
            if pstr:
                malware_id_by_path[pstr] = mal_id
            _add({
                "type": "relationship",
                "spec_version": STIX_SPEC_VERSION,
                "id": _stix_id("relationship", f"{mal_id}:related-to:{file_id}"),
                "created_by_ref": identity_id,
                "created": ts,
                "modified": ts,
                "relationship_type": "related-to",
                "source_ref": mal_id,
                "target_ref": file_id,
            })

        for f in item["findings"]:
            if f["severity"] not in ("high", "medium"):
                continue
            pattern = _pattern_for_finding(f, file_name=fname, sha256=sha256)
            ind_key = f"{file_key}:{f['rule']}:{pattern}"
            ind_id = _add({
                "type": "indicator",
                "spec_version": STIX_SPEC_VERSION,
                "id": _stix_id("indicator", ind_key),
                "created_by_ref": identity_id,
                "created": ts,
                "modified": ts,
                "name": f["rule"],
                "description": f["message"],
                "indicator_types": ["malicious-activity" if f["severity"] == "high" else "anomalous-activity"],
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": ts,
            })
            _add({
                "type": "relationship",
                "spec_version": STIX_SPEC_VERSION,
                "id": _stix_id("relationship", f"{ind_id}:based-on:{file_id}"),
                "created_by_ref": identity_id,
                "created": ts,
                "modified": ts,
                "relationship_type": "based-on",
                "source_ref": ind_id,
                "target_ref": file_id,
            })
            if mal_id is not None:
                _add({
                    "type": "relationship",
                    "spec_version": STIX_SPEC_VERSION,
                    "id": _stix_id("relationship", f"{ind_id}:indicates:{mal_id}"),
                    "created_by_ref": identity_id,
                    "created": ts,
                    "modified": ts,
                    "relationship_type": "indicates",
                    "source_ref": ind_id,
                    "target_ref": mal_id,
                })

    # Correlated campaign clusters -> family malware SDO + shared indicators + relationships
    if correlation is not None:
        for camp in correlation.get("campaigns") or ():
            if not isinstance(camp, dict):
                continue
            cid = str(camp.get("id") or "campaign")
            c_files = [str(p) for p in (camp.get("files") or [])]
            signals = [str(s) for s in (camp.get("signals") or camp.get("shared_signals") or [])]
            fam_id = _add({
                "type": "malware",
                "spec_version": STIX_SPEC_VERSION,
                "id": _stix_id("malware", f"{cid}:{','.join(sorted(c_files))}"),
                "created_by_ref": identity_id,
                "created": ts,
                "modified": ts,
                "name": cid,
                "is_family": True,
                "malware_types": ["unknown"],
                "description": f"Correlated campaign cluster ({len(c_files)} files; signals={','.join(signals)})",
            })
            for cf in c_files:
                fid = file_id_by_path.get(cf)
                if fid is not None:
                    _add({
                        "type": "relationship",
                        "spec_version": STIX_SPEC_VERSION,
                        "id": _stix_id("relationship", f"{fam_id}:related-to:{fid}"),
                        "created_by_ref": identity_id,
                        "created": ts,
                        "modified": ts,
                        "relationship_type": "related-to",
                        "source_ref": fam_id,
                        "target_ref": fid,
                    })

        shared = correlation.get("shared") if isinstance(correlation.get("shared"), dict) else {}
        shared_specs = (
            ("imphashes", lambda k: f"[file:extensions.'windows-pebinary-ext'.imphash = '{_escape_stix_value(k)}']"),
            ("urls", lambda k: f"[url:value = '{_escape_stix_value(k)}']"),
            ("ips", lambda k: f"[ipv4-addr:value = '{_escape_stix_value(k)}']"),
        )
        for field_name, pat_fn in shared_specs:
            mapping = shared.get(field_name)
            if not isinstance(mapping, dict):
                continue
            for val, paths in sorted(mapping.items()):
                pattern = pat_fn(str(val))
                ind_id = _add({
                    "type": "indicator",
                    "spec_version": STIX_SPEC_VERSION,
                    "id": _stix_id("indicator", f"shared:{field_name}:{val}"),
                    "created_by_ref": identity_id,
                    "created": ts,
                    "modified": ts,
                    "name": f"shared.{field_name}",
                    "description": f"Shared {field_name} indicator across {len(paths)} files",
                    "indicator_types": ["malicious-activity"],
                    "pattern": pattern,
                    "pattern_type": "stix",
                    "valid_from": ts,
                })
                for pstr in paths:
                    fid = file_id_by_path.get(str(pstr))
                    if fid is not None:
                        _add({
                            "type": "relationship",
                            "spec_version": STIX_SPEC_VERSION,
                            "id": _stix_id("relationship", f"{ind_id}:based-on:{fid}"),
                            "created_by_ref": identity_id,
                            "created": ts,
                            "modified": ts,
                            "relationship_type": "based-on",
                            "source_ref": ind_id,
                            "target_ref": fid,
                        })

    bundle_key = "|".join(obj["id"] for obj in objects)
    return {
        "type": "bundle",
        "id": _stix_id("bundle", bundle_key),
        "objects": objects,
    }


def to_stix_bytes(
    payload: dict[str, Any],
    *,
    target_path: str | Path | None = None,
    identity_name: str = "tool-graph",
) -> bytes:
    return _dumps_bytes(
        to_stix(payload, target_path=target_path, identity_name=identity_name)
    )


def to_stix_str(
    payload: dict[str, Any],
    *,
    target_path: str | Path | None = None,
    identity_name: str = "tool-graph",
) -> str:
    return _dumps_str(
        to_stix(payload, target_path=target_path, identity_name=identity_name)
    )


# --------------------------------------------------------------------------- #
# 3. Unified Format Dispatcher (for entrypoint.py --format sarif|stix|json)
# --------------------------------------------------------------------------- #


# Contract aliases (#233 §4)
export_sarif = to_sarif
export_sarif_bytes = to_sarif_bytes
export_sarif_str = to_sarif_str
export_stix = to_stix
export_stix_bytes = to_stix_bytes
export_stix_str = to_stix_str


def export_report_bytes(
    payload: dict[str, Any],
    fmt: str = "json",
    *,
    target_path: str | Path | None = None,
) -> bytes:
    kind = fmt.strip().lower()
    if kind == "sarif":
        return to_sarif_bytes(payload, target_path=target_path)
    if kind == "stix":
        return to_stix_bytes(payload, target_path=target_path)
    if kind == "json":
        return _dumps_bytes(payload)
    raise ValueError(f"unsupported export format: {fmt!r} (expected 'json', 'sarif', or 'stix')")


def export_report(
    payload: dict[str, Any],
    fmt: str = "json",
    *,
    target_path: str | Path | None = None,
) -> str:
    kind = fmt.strip().lower()
    if kind == "sarif":
        return to_sarif_str(payload, target_path=target_path)
    if kind == "stix":
        return to_stix_str(payload, target_path=target_path)
    if kind == "json":
        return _dumps_str(payload)
    raise ValueError(f"unsupported export format: {fmt!r} (expected 'json', 'sarif', or 'stix')")
