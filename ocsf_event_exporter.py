"""ocsf_event_exporter.py -- Zero-dependency OCSF v1.3.0 Detection Finding Exporter.

Exports single-scan envelopes (`export_ocsf_finding`) or multi-envelope batches
(`export_ocsf_batch`) into deterministic, PII-free **Open Cybersecurity Schema
Framework (OCSF v1.3.0)** Detection Finding events (`class_uid=2004`,
`category_uid=2`, `activity_id=1`, `type_uid=200401`):
  - `severity_id` mapped strictly from exact verdict decision:
    `block -> 4 (High)`, `warn -> 3 (Medium)`, `inconclusive -> 2 (Low)`,
    `allow -> 1 (Informational)` (zero heuristic weights)
  - `finding_info` with deterministic UUIDv5 `uid`
  - `attacks` array with MITRE ATT&CK `T1xxx[.xxx]` `technique.uid`
  - `evidences` array with basename-only `file.name` + SHA-256 `file.hashes`
    (`algorithm_id=3`, `algorithm="SHA-256"`) — zero local host paths / PII

Pure Python stdlib only. Zero hand-tuned weights, zero local PII.

    python ocsf_event_exporter.py <envelope.json> [--out event.ocsf.json] [--self-check]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import time
import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import models

__all__ = [
    "ACTIVITY_ID",
    "CATEGORY_UID",
    "CLASS_UID",
    "OCSF_NAMESPACE",
    "OCSF_VERSION",
    "TYPE_UID",
    "export_ocsf_batch",
    "export_ocsf_finding",
    "main",
]

OCSF_VERSION = "1.3.0"
CLASS_UID = 2004
CATEGORY_UID = 2
ACTIVITY_ID = 1
TYPE_UID = 200401
OCSF_NAMESPACE = uuid.UUID("4d9c8e12-5a31-5f74-8b20-1c6e9a4d2f83")

_VERDICT_SEVERITY: dict[str, tuple[int, str]] = {
    "block": (4, "High"),
    "warn": (3, "Medium"),
    "inconclusive": (2, "Low"),
    "allow": (1, "Informational"),
}
_SHA256_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
_MITRE_RE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")
_HASH_CHUNK = 1024 * 1024


def _safe_basename(raw: str | Path | None) -> str:
    if raw is None:
        return "artifact"
    return models.strip_host_path(str(raw)) or "artifact"


def _unwrap_findings(raw_findings: Any) -> list[Any]:
    if isinstance(raw_findings, Mapping) and isinstance(raw_findings.get("items"), Sequence) and not isinstance(
        raw_findings.get("items"), (str, bytes)
    ):
        return list(raw_findings["items"])
    if isinstance(raw_findings, Sequence) and not isinstance(raw_findings, (str, bytes)):
        return list(raw_findings)
    return []


def _hash_file_sha256(path: Path) -> str | None:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            while True:
                chunk = fh.read(_HASH_CHUNK)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _extract_sha256(envelope: Mapping[str, Any], artifact_path: str | Path | None = None) -> str | None:
    for key in ("sha256", "artifact_sha256", "hash"):
        val = envelope.get(key)
        if isinstance(val, str) and len(val) == 64 and _SHA256_RE.fullmatch(val):
            return val.lower()
    art = envelope.get("artifact")
    if isinstance(art, Mapping):
        val = art.get("sha256")
        if isinstance(val, str) and len(val) == 64 and _SHA256_RE.fullmatch(val):
            return val.lower()
    for raw in _unwrap_findings(envelope.get("findings")):
        if not isinstance(raw, Mapping):
            continue
        ev = raw.get("evidence")
        if isinstance(ev, Mapping):
            for k in ("sha256", "file_sha256"):
                val = ev.get(k)
                if isinstance(val, str) and len(val) == 64 and _SHA256_RE.fullmatch(val):
                    return val.lower()
    if artifact_path is not None:
        return _hash_file_sha256(Path(artifact_path))
    return None


def _scan_mitre(val: Any, out: set[str]) -> None:
    if isinstance(val, str):
        out.update(_MITRE_RE.findall(val))
    elif isinstance(val, (list, tuple, set, frozenset)):
        for item in val:
            if isinstance(item, str):
                out.update(_MITRE_RE.findall(item))


def _extract_mitre_techniques(findings: Sequence[Mapping[str, Any]]) -> list[str]:
    found: set[str] = set()
    for raw in findings:
        for key in ("mitre", "tags", "technique", "techniques", "message", "description"):
            _scan_mitre(raw.get(key), found)
        ev = raw.get("evidence")
        if isinstance(ev, Mapping):
            for key in ("mitre", "mitre_techniques", "tags", "technique", "techniques"):
                _scan_mitre(ev.get(key), found)
    return sorted(found)


def export_ocsf_finding(
    envelope: Mapping[str, Any],
    *,
    artifact_path: str | Path | None = None,
    time_ms: int | None = None,
) -> dict[str, Any]:
    """Export a single scan envelope into a deterministic OCSF v1.3.0 Detection Finding."""
    if not isinstance(envelope, Mapping):
        raise TypeError(f"expected mapping envelope, got {type(envelope).__name__}")

    verdict = envelope.get("verdict") if isinstance(envelope.get("verdict"), Mapping) else {}
    route = envelope.get("route") if isinstance(envelope.get("route"), Mapping) else {}
    domain = str(route.get("domain") or route.get("route_family") or envelope.get("route_family") or "unknown").strip()
    raw_items = _unwrap_findings(envelope.get("findings"))
    findings: list[dict[str, Any]] = [
        models.normalize_finding(dict(f), domain, strict_internal=False).model_dump()
        for f in raw_items
        if isinstance(f, Mapping)
    ]

    decision = str(verdict.get("decision") or "inconclusive").strip().lower()
    reasons = [str(r) for r in (verdict.get("reasons") or ())]
    severity_id, severity_label = _VERDICT_SEVERITY.get(decision, (2, "Low"))

    art = envelope.get("artifact")
    raw_path = (
        artifact_path
        if artifact_path is not None
        else envelope.get("path")
        or route.get("target")
        or envelope.get("artifact_name")
        or (art.get("path") if isinstance(art, Mapping) else None)
    )
    basename = _safe_basename(raw_path)
    sha256 = _extract_sha256(envelope, artifact_path=artifact_path)

    rules = sorted({str(f["rule"]) for f in findings if f.get("rule")})
    techniques = _extract_mitre_techniques(findings)

    event_time_ms = int(time_ms) if time_ms is not None else int(time.time() * 1000)
    event_time = datetime.fromtimestamp(event_time_ms / 1000.0, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    uid_seed = f"{sha256 or basename}:{domain}:{decision}:{'|'.join(rules)}:{'|'.join(techniques)}"
    finding_uid = str(uuid.uuid5(OCSF_NAMESPACE, uid_seed))

    file_obj: dict[str, Any] = {
        "name": basename,
        "type_id": 1,
    }
    if sha256:
        file_obj["hashes"] = [
            {
                "algorithm_id": 3,
                "algorithm": "SHA-256",
                "value": sha256,
            }
        ]

    attacks = [
        {
            "technique": {
                "uid": tech,
                "name": f"MITRE ATT&CK {tech}",
            },
            "version": "14.1",
        }
        for tech in techniques
    ]

    reason_text = ", ".join(reasons) if reasons else f"tool-graph {decision} verdict on {basename}"
    reason_text = models._sanitize_host_paths(reason_text, [False])

    return {
        "class_uid": CLASS_UID,
        "class_name": "Detection Finding",
        "category_uid": CATEGORY_UID,
        "category_name": "Findings",
        "activity_id": ACTIVITY_ID,
        "activity_name": "Create",
        "type_uid": TYPE_UID,
        "type_name": "Detection Finding: Create",
        "severity_id": severity_id,
        "severity": severity_label,
        "status_id": 1,
        "status": "New",
        "time": event_time,
        "message": f"tool-graph verdict={decision} domain={domain} artifact={basename} findings={len(findings)}",
        "metadata": {
            "version": OCSF_VERSION,
            "product": {
                "name": "tool-graph",
                "vendor_name": "tool-graph",
            },
        },
        "finding_info": {
            "uid": finding_uid,
            "title": f"{decision.upper()}: {basename}",
            "desc": reason_text,
            "types": rules,
        },
        "attacks": attacks,
        "evidences": [{"file": file_obj}],
        "unmapped": {
            "domain": domain,
            "verdict": decision,
            "finding_count": len(findings),
        },
    }


def export_ocsf_batch(
    envelopes: Sequence[Mapping[str, Any]] | Mapping[str, Any],
    *,
    time_ms: int | None = None,
) -> list[dict[str, Any]]:
    """Export a sequence of scan envelopes (or `analyze_batch` dict) into OCSF v1.3.0 events."""
    items: Sequence[Mapping[str, Any]]
    if isinstance(envelopes, Mapping):
        raw_res = envelopes.get("results")
        items = raw_res if isinstance(raw_res, Sequence) and not isinstance(raw_res, (str, bytes)) else [envelopes]
    else:
        items = envelopes
    ts = int(time_ms) if time_ms is not None else int(time.time() * 1000)
    return [export_ocsf_finding(env, time_ms=ts) for env in items if isinstance(env, Mapping)]


def _run_self_check() -> int:
    ts = 1767225600000
    env_block = {
        "artifact": {"path": r"C:\secret_user\private\dropper.exe", "sha256": "a" * 64},
        "route": {"domain": "pe"},
        "verdict": {"decision": "block", "reasons": ["r_inject"]},
        "findings": [
            {"rule": "r_inject", "severity": "high", "evidence": {"mitre": ["T1055", "T1553.002"]}},
        ],
    }
    e1 = export_ocsf_finding(env_block, time_ms=ts)
    e2 = export_ocsf_finding(env_block, time_ms=ts)
    assert e1 == e2, "OCSF finding must be deterministic"
    assert e1["class_uid"] == CLASS_UID and e1["category_uid"] == CATEGORY_UID
    assert e1["activity_id"] == ACTIVITY_ID and e1["type_uid"] == TYPE_UID
    assert e1["severity_id"] == 4 and e1["status_id"] == 1
    assert e1["metadata"]["version"] == OCSF_VERSION
    assert e1["evidences"][0]["file"]["name"] == "dropper.exe"
    assert e1["evidences"][0]["file"]["hashes"][0]["value"] == "a" * 64
    assert [a["technique"]["uid"] for a in e1["attacks"]] == ["T1055", "T1553.002"]
    dumped = json.dumps(e1)
    assert "secret_user" not in dumped and "private" not in dumped, "PII leak detected"

    for dec, want_sev in (("warn", 3), ("allow", 1), ("inconclusive", 2)):
        ev = export_ocsf_finding({"path": "/home/alice/x.bin", "verdict": {"decision": dec}}, time_ms=ts)
        assert ev["severity_id"] == want_sev
        assert "alice" not in json.dumps(ev)

    batch = export_ocsf_batch({"results": [env_block, {"path": "clean.bin", "verdict": {"decision": "allow"}}]}, time_ms=ts)
    assert len(batch) == 2 and batch[0]["severity_id"] == 4 and batch[1]["severity_id"] == 1

    print(json.dumps({"self_check": "PASS", "ocsf_version": OCSF_VERSION, "type_uid": TYPE_UID}))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export tool-graph scan envelope to OCSF v1.3.0 Detection Finding JSON.")
    parser.add_argument("envelope", nargs="?", default=None, help="Path to JSON scan envelope or analyze_batch JSON.")
    parser.add_argument("--out", default=None, help="Write OCSF v1.3.0 JSON to file.")
    parser.add_argument("--time-ms", type=int, default=None, help="Override epoch-ms timestamp for deterministic output.")
    parser.add_argument("--self-check", action="store_true", help="Run built-in schema, determinism & PII self-check.")
    args = parser.parse_args(argv)

    if args.self_check:
        return _run_self_check()
    if not args.envelope:
        parser.error("provide <envelope.json> or --self-check")

    raw = json.loads(Path(args.envelope).read_text(encoding="utf-8"))
    if isinstance(raw, list) or (isinstance(raw, dict) and isinstance(raw.get("results"), list)):
        out_obj: Any = export_ocsf_batch(raw, time_ms=args.time_ms)
    else:
        out_obj = export_ocsf_finding(raw, time_ms=args.time_ms)

    text = json.dumps(out_obj, indent=2, ensure_ascii=False)
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
