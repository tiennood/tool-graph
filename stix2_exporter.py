"""stix2_exporter.py -- Zero-dependency OASIS STIX 2.1 Threat Intelligence Bundle Exporter.

Exports single-scan envelopes (`export_stix2_bundle`) or multi-envelope batches
(`export_stix2_batch`) into deterministic, PII-free OASIS **STIX 2.1** JSON
bundles containing:
  - `identity` SDO (producer identity)
  - `file` SCO (SHA-256 hash + basename only; never leaks full local paths)
  - `indicator` SDO (for `warn`/`block` verdicts with valid STIX 2.1 pattern)
  - `attack-pattern` SDOs (for every MITRE ATT&CK `T1xxx[.xxx]` technique in
    findings, with `mitre-attack` external references)
  - `report` SDO linking `file`, `indicator`, and `attack-pattern` refs with
    exact verdict & finding count summaries
  - `relationship` SROs (`indicates`, `uses`)

Pure Python stdlib only. Deterministic UUIDv5 IDs. Zero magic weights, zero PII.

    python stix2_exporter.py <envelope.json> [--out bundle.json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

__all__ = [
    "STIX_NAMESPACE",
    "STIX_SPEC_VERSION",
    "export_stix2_batch",
    "export_stix2_bundle",
    "extract_mitre_techniques",
    "main",
]

STIX_SPEC_VERSION = "2.1"
STIX_NAMESPACE = uuid.UUID("6b7e91c4-3a12-5d48-9e10-4f2b8a7c1d3e")

_SHA256_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
_MITRE_RE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")


def _stix_id(obj_type: str, canonical_key: str) -> str:
    return f"{obj_type}--{uuid.uuid5(STIX_NAMESPACE, f'{obj_type}:{canonical_key}')}"


def _utc_stix_ts(created: str | None = None) -> str:
    if created:
        text = str(created).strip()
        if len(text) == 20 and text.endswith("Z"):
            return text[:-1] + ".000Z"
        return text
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _safe_basename(raw_path: str | Path | None) -> str:
    if not raw_path:
        return "artifact"
    norm = str(raw_path).replace("\\", "/")
    name = norm.rsplit("/", 1)[-1].strip()
    return name or "artifact"


def _escape_stix_pattern_val(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _hash_file_sha256(path: Path) -> str | None:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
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
    for f in envelope.get("findings") or ():
        if not isinstance(f, Mapping):
            continue
        ev = f.get("evidence")
        if isinstance(ev, Mapping):
            for k in ("sha256", "file_sha256"):
                val = ev.get(k)
                if isinstance(val, str) and len(val) == 64 and _SHA256_RE.fullmatch(val):
                    return val.lower()
    if artifact_path is not None:
        return _hash_file_sha256(Path(artifact_path))
    return None


def _scan_mitre_val(val: Any, found: set[str]) -> None:
    if isinstance(val, str):
        found.update(_MITRE_RE.findall(val))
    elif isinstance(val, (list, tuple, set, frozenset)):
        for item in val:
            if isinstance(item, str):
                found.update(_MITRE_RE.findall(item))


def extract_mitre_techniques(findings: Sequence[Any]) -> list[str]:
    """Extract sorted unique MITRE ATT&CK technique IDs (`T1xxx[.xxx]`) from findings."""
    found: set[str] = set()
    for raw in findings:
        if not isinstance(raw, Mapping):
            continue
        for key in ("mitre", "tags", "technique", "techniques", "message", "description"):
            _scan_mitre_val(raw.get(key), found)
        ev = raw.get("evidence")
        if isinstance(ev, Mapping):
            for key in ("mitre", "tags", "technique", "techniques"):
                _scan_mitre_val(ev.get(key), found)
    return sorted(found)


def _mitre_url(tech_id: str) -> str:
    return f"https://attack.mitre.org/techniques/{tech_id.replace('.', '/')}/"


def _emit_envelope_objects(
    envelope: Mapping[str, Any],
    *,
    identity_id: str,
    ts: str,
    add_obj: Any,
    artifact_path: str | Path | None = None,
) -> None:
    verdict = envelope.get("verdict") if isinstance(envelope.get("verdict"), Mapping) else {}
    route = envelope.get("route") if isinstance(envelope.get("route"), Mapping) else {}
    findings = envelope.get("findings") if isinstance(envelope.get("findings"), Sequence) else ()

    decision = str(verdict.get("decision") or "inconclusive").lower()
    reasons = [str(r) for r in (verdict.get("reasons") or ())]
    domain = str(route.get("domain") or "unknown")

    art = envelope.get("artifact")
    raw_path = (
        artifact_path
        if artifact_path is not None
        else envelope.get("path") or (art.get("path") if isinstance(art, Mapping) else None)
    )
    basename = _safe_basename(raw_path)
    sha256 = _extract_sha256(envelope, artifact_path=artifact_path)
    file_key = sha256 or f"{domain}:{basename}"

    file_obj: dict[str, Any] = {
        "type": "file",
        "spec_version": STIX_SPEC_VERSION,
        "id": _stix_id("file", file_key),
        "name": basename,
        "x_rewb_domain": domain,
        "x_rewb_verdict": decision,
    }
    if sha256:
        file_obj["hashes"] = {"SHA-256": sha256}
    file_id = add_obj(file_obj)

    report_refs: list[str] = [file_id]

    # Emit indicator SDO for WARN / BLOCK verdicts
    indicator_id: str | None = None
    if decision in ("warn", "block"):
        pattern = (
            f"[file:hashes.'SHA-256' = '{sha256}']"
            if sha256
            else f"[file:name = '{_escape_stix_pattern_val(basename)}']"
        )
        ind_types = ["malicious-activity"] if decision == "block" else ["anomalous-activity"]
        labels = sorted({f"verdict:{decision}", f"domain:{domain}", *(f"rule:{r}" for r in reasons[:8])})
        indicator_id = add_obj({
            "type": "indicator",
            "spec_version": STIX_SPEC_VERSION,
            "id": _stix_id("indicator", f"{file_key}:{decision}:{pattern}"),
            "created_by_ref": identity_id,
            "created": ts,
            "modified": ts,
            "name": f"{decision.upper()}: {basename}",
            "description": ", ".join(reasons) if reasons else f"tool-graph {decision} verdict on {basename}",
            "indicator_types": ind_types,
            "labels": labels,
            "pattern": pattern,
            "pattern_type": "stix",
            "valid_from": ts,
        })
        report_refs.append(indicator_id)

    # Emit MITRE ATT&CK attack-pattern SDOs + relationship SROs (`indicates`, `uses`)
    techniques = extract_mitre_techniques(findings)
    for tech in techniques:
        ap_id = add_obj({
            "type": "attack-pattern",
            "spec_version": STIX_SPEC_VERSION,
            "id": _stix_id("attack-pattern", tech),
            "created_by_ref": identity_id,
            "created": ts,
            "modified": ts,
            "name": f"MITRE ATT&CK {tech}",
            "external_references": [
                {
                    "source_name": "mitre-attack",
                    "external_id": tech,
                    "url": _mitre_url(tech),
                }
            ],
        })
        report_refs.append(ap_id)
        add_obj({
            "type": "relationship",
            "spec_version": STIX_SPEC_VERSION,
            "id": _stix_id("relationship", f"{file_id}:uses:{ap_id}"),
            "created_by_ref": identity_id,
            "created": ts,
            "modified": ts,
            "relationship_type": "uses",
            "source_ref": file_id,
            "target_ref": ap_id,
        })
        if indicator_id is not None:
            add_obj({
                "type": "relationship",
                "spec_version": STIX_SPEC_VERSION,
                "id": _stix_id("relationship", f"{indicator_id}:indicates:{ap_id}"),
                "created_by_ref": identity_id,
                "created": ts,
                "modified": ts,
                "relationship_type": "indicates",
                "source_ref": indicator_id,
                "target_ref": ap_id,
            })

    # Emit report SDO linking file, indicator, and attack-patterns
    sev_counts = dict(verdict.get("severity_counts") or {})
    add_obj({
        "type": "report",
        "spec_version": STIX_SPEC_VERSION,
        "id": _stix_id("report", f"{file_key}:{decision}:{len(findings)}"),
        "created_by_ref": identity_id,
        "created": ts,
        "modified": ts,
        "name": f"tool-graph Triage Report: {basename}",
        "description": (
            f"Verdict={decision}, domain={domain}, findings={len(findings)}, "
            f"mitre_techniques={len(techniques)}"
        ),
        "report_types": ["threat-report"],
        "published": ts,
        "object_refs": report_refs,
        "x_rewb_verdict": decision,
        "x_rewb_finding_count": len(findings),
        "x_rewb_severity_counts": sev_counts,
    })


def export_stix2_bundle(
    envelope: Mapping[str, Any],
    *,
    artifact_path: str | Path | None = None,
    created: str | None = None,
    producer_name: str = "tool-graph",
) -> dict[str, Any]:
    """Export a single scan envelope into a deterministic OASIS STIX 2.1 Bundle."""
    if not isinstance(envelope, Mapping):
        raise TypeError(f"expected mapping envelope, got {type(envelope).__name__}")
    ts = _utc_stix_ts(created)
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
        "id": _stix_id("identity", producer_name),
        "created": ts,
        "modified": ts,
        "name": producer_name,
        "identity_class": "system",
    })

    _emit_envelope_objects(
        envelope,
        identity_id=identity_id,
        ts=ts,
        add_obj=_add,
        artifact_path=artifact_path,
    )

    bundle_key = "|".join(obj["id"] for obj in objects)
    return {
        "type": "bundle",
        "spec_version": STIX_SPEC_VERSION,
        "id": _stix_id("bundle", bundle_key),
        "objects": objects,
    }


def export_stix2_batch(
    envelopes: Sequence[Mapping[str, Any]] | Mapping[str, Any],
    *,
    created: str | None = None,
    producer_name: str = "tool-graph",
) -> dict[str, Any]:
    """Export a sequence of scan envelopes (or `analyze_batch` dict) into one STIX 2.1 Bundle."""
    items: Sequence[Mapping[str, Any]]
    if isinstance(envelopes, Mapping):
        raw_res = envelopes.get("results")
        items = raw_res if isinstance(raw_res, Sequence) else [envelopes]
    else:
        items = envelopes

    ts = _utc_stix_ts(created)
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
        "id": _stix_id("identity", producer_name),
        "created": ts,
        "modified": ts,
        "name": producer_name,
        "identity_class": "system",
    })

    for env in items:
        if isinstance(env, Mapping):
            _emit_envelope_objects(env, identity_id=identity_id, ts=ts, add_obj=_add)

    bundle_key = "|".join(obj["id"] for obj in objects)
    return {
        "type": "bundle",
        "spec_version": STIX_SPEC_VERSION,
        "id": _stix_id("bundle", bundle_key),
        "objects": objects,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export tool-graph scan envelope to OASIS STIX 2.1 JSON.")
    parser.add_argument("envelope", help="Path to JSON scan envelope or analyze_batch JSON.")
    parser.add_argument("--out", default=None, help="Write STIX 2.1 bundle JSON to file.")
    parser.add_argument("--created", default=None, help="Override ISO-8601 UTC timestamp for deterministic output.")
    args = parser.parse_args(argv)

    raw = json.loads(Path(args.envelope).read_text(encoding="utf-8"))
    if isinstance(raw, list) or (isinstance(raw, dict) and isinstance(raw.get("results"), list)):
        bundle = export_stix2_batch(raw, created=args.created)
    else:
        bundle = export_stix2_bundle(raw, created=args.created)

    text = json.dumps(bundle, indent=2, ensure_ascii=False)
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
