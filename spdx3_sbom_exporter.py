"""spdx3_sbom_exporter.py -- Zero-dependency Linux Foundation SPDX 3.0.1 JSON-LD SBOM & VEX Exporter.

Exports single-scan envelopes (`export_spdx3_document`) or multi-envelope
batches (`export_spdx3_batch`) into deterministic, PII-free **SPDX 3.0.1**
JSON-LD (`@context` + `@graph`) containing:
  - `CreationInfo` + `Tool` (producer metadata)
  - `SpdxDocument` (`core`, `software`, `security` profile conformance)
  - `software_File` (basename-only, SHA-256 `Hash` in `verifiedUsing`, zero local paths)
  - `security_Vulnerability` (for finding rules & MITRE ATT&CK `T1xxx[.xxx]` techniques)
  - `security_VexAffectedVulnAssessmentRelationship` (`warn`/`block`) or
    `security_VexNotAffectedVulnAssessmentRelationship` (`allow`/other)
    mapped strictly from exact verdict decision (zero heuristic weights)

Pure Python stdlib only. Deterministic UUIDv5 `spdxId` URIs (`urn:spdx:tool-graph:...`).

    python spdx3_sbom_exporter.py <envelope.json> [--out sbom.spdx.json] [--created ISO]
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
    "SPDX_CONTEXT",
    "SPDX_NAMESPACE",
    "SPDX_SPEC_VERSION",
    "export_spdx3_batch",
    "export_spdx3_document",
    "main",
]

SPDX_CONTEXT = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"
SPDX_SPEC_VERSION = "3.0.1"
SPDX_NAMESPACE = uuid.UUID("c3a8e194-4b27-5f61-8d39-2e7c5a1b904f")

_SHA256_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
_MITRE_RE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")
_CREATION_INFO_ID = "_:creationInfo"
_HASH_CHUNK = 1024 * 1024


def _spdx_id(kind: str, canonical_key: str) -> str:
    return f"urn:spdx:tool-graph:{kind}:{uuid.uuid5(SPDX_NAMESPACE, f'{kind}:{canonical_key}')}"


def _utc_iso(created: str | None = None) -> str:
    if created:
        text = str(created).strip()
        if text:
            return text
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe_basename(raw: str | Path | None) -> str:
    if raw is None:
        return "artifact"
    norm = str(raw).replace("\\", "/")
    name = norm.rsplit("/", 1)[-1].strip()
    return name or "artifact"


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
    for raw in envelope.get("findings") or ():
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


def _finding_mitre_ids(finding: Mapping[str, Any]) -> list[str]:
    found: set[str] = set()
    for key in ("mitre", "tags", "technique", "techniques", "message", "description"):
        _scan_mitre(finding.get(key), found)
    ev = finding.get("evidence")
    if isinstance(ev, Mapping):
        for key in ("mitre", "mitre_techniques", "tags", "technique", "techniques"):
            _scan_mitre(ev.get(key), found)
    return sorted(found)


def _mitre_url(tech_id: str) -> str:
    return f"https://attack.mitre.org/techniques/{tech_id.replace('.', '/')}/"


def _emit_envelope_nodes(
    envelope: Mapping[str, Any],
    *,
    add_node: Any,
    root_elements: list[str],
    all_elements: list[str],
    artifact_path: str | Path | None = None,
) -> None:
    verdict = envelope.get("verdict") if isinstance(envelope.get("verdict"), Mapping) else {}
    route = envelope.get("route") if isinstance(envelope.get("route"), Mapping) else {}
    raw_findings = envelope.get("findings")
    findings: list[Mapping[str, Any]] = [
        f for f in (raw_findings if isinstance(raw_findings, Sequence) and not isinstance(raw_findings, (str, bytes)) else ())
        if isinstance(f, Mapping)
    ]

    decision = str(verdict.get("decision") or "inconclusive").strip().lower()
    reasons = [str(r) for r in (verdict.get("reasons") or ())]
    domain = str(route.get("domain") or "unknown").strip()

    art = envelope.get("artifact")
    raw_path = (
        artifact_path
        if artifact_path is not None
        else envelope.get("path") or (art.get("path") if isinstance(art, Mapping) else None)
    )
    basename = _safe_basename(raw_path)
    sha256 = _extract_sha256(envelope, artifact_path=artifact_path)
    file_key = sha256 or f"{domain}:{basename}"

    file_id = _spdx_id("file", file_key)
    file_node: dict[str, Any] = {
        "type": "software_File",
        "spdxId": file_id,
        "creationInfo": _CREATION_INFO_ID,
        "name": basename,
        "software_primaryPurpose": "executable" if domain in ("pe", "elf", "macho", "wasm") else "file",
        "comment": f"domain={domain}; verdict={decision}",
    }
    if sha256:
        file_node["verifiedUsing"] = [
            {
                "type": "Hash",
                "algorithm": "sha256",
                "hashValue": sha256,
            }
        ]
    add_node(file_node)
    if file_id not in root_elements:
        root_elements.append(file_id)
    if file_id not in all_elements:
        all_elements.append(file_id)

    is_affected = decision in ("block", "warn")
    reason_text = ", ".join(reasons) if reasons else f"tool-graph verdict={decision}"

    # Emit one security_Vulnerability + VEX relationship per distinct rule/MITRE finding
    emitted_vuln_keys: set[str] = set()
    for idx, f in enumerate(findings):
        rule_id = str(f.get("rule") or f.get("id") or f.get("title") or f"finding-{idx}").strip()
        severity = str(f.get("severity") or "info").strip().lower()
        mitre_ids = _finding_mitre_ids(f)
        vuln_key = f"{rule_id}:{'|'.join(mitre_ids)}"
        if vuln_key in emitted_vuln_keys:
            continue
        emitted_vuln_keys.add(vuln_key)

        vuln_id = _spdx_id("vuln", vuln_key)
        ext_ids: list[dict[str, Any]] = [
            {
                "type": "ExternalIdentifier",
                "externalIdentifierType": "other",
                "identifier": rule_id,
            }
        ]
        for tid in mitre_ids:
            ext_ids.append({
                "type": "ExternalIdentifier",
                "externalIdentifierType": "securityOther",
                "identifier": tid,
                "identifierLocator": [_mitre_url(tid)],
            })

        vuln_node: dict[str, Any] = {
            "type": "security_Vulnerability",
            "spdxId": vuln_id,
            "creationInfo": _CREATION_INFO_ID,
            "name": rule_id,
            "description": str(f.get("message") or f.get("description") or f"Rule {rule_id} (severity={severity})"),
            "externalIdentifier": ext_ids,
        }
        add_node(vuln_node)
        if vuln_id not in all_elements:
            all_elements.append(vuln_id)

        if is_affected:
            vex_id = _spdx_id("vex-affected", f"{vuln_id}:{file_id}:{decision}")
            vex_node: dict[str, Any] = {
                "type": "security_VexAffectedVulnAssessmentRelationship",
                "spdxId": vex_id,
                "creationInfo": _CREATION_INFO_ID,
                "relationshipType": "affects",
                "from": vuln_id,
                "to": [file_id],
                "security_assessedElement": file_id,
                "security_statusNotes": f"verdict={decision}; severity={severity}",
                "security_actionStatement": f"Remediation required ({decision}): {reason_text}",
            }
        else:
            vex_id = _spdx_id("vex-not-affected", f"{vuln_id}:{file_id}:{decision}")
            vex_node = {
                "type": "security_VexNotAffectedVulnAssessmentRelationship",
                "spdxId": vex_id,
                "creationInfo": _CREATION_INFO_ID,
                "relationshipType": "doesNotAffect",
                "from": vuln_id,
                "to": [file_id],
                "security_assessedElement": file_id,
                "security_statusNotes": f"verdict={decision}; severity={severity}",
                "security_impactStatement": f"Artifact verdict={decision}: {reason_text}",
                "security_justificationType": "vulnerableCodeNotPresent",
            }
        add_node(vex_node)
        if vex_id not in all_elements:
            all_elements.append(vex_id)


def _build_spdx3_graph(
    envelopes: Sequence[Mapping[str, Any]],
    *,
    artifact_path: str | Path | None = None,
    created: str | None = None,
    tool_name: str = "tool-graph",
) -> dict[str, Any]:
    ts = _utc_iso(created)
    tool_id = _spdx_id("tool", tool_name)
    agent_id = _spdx_id("agent", f"{tool_name}:agent")

    graph: list[dict[str, Any]] = [
        {
            "type": "CreationInfo",
            "@id": _CREATION_INFO_ID,
            "specVersion": SPDX_SPEC_VERSION,
            "created": ts,
            "createdBy": [agent_id],
            "createdUsing": [tool_id],
        },
        {
            "type": "SoftwareAgent",
            "spdxId": agent_id,
            "creationInfo": _CREATION_INFO_ID,
            "name": tool_name,
        },
        {
            "type": "Tool",
            "spdxId": tool_id,
            "creationInfo": _CREATION_INFO_ID,
            "name": tool_name,
        },
    ]
    seen_ids: set[str] = {agent_id, tool_id}

    def _add_node(node: dict[str, Any]) -> str:
        sid = str(node["spdxId"])
        if sid not in seen_ids:
            seen_ids.add(sid)
            graph.append(node)
        return sid

    root_elements: list[str] = []
    all_elements: list[str] = [agent_id, tool_id]

    for idx, env in enumerate(envelopes):
        if isinstance(env, Mapping):
            _emit_envelope_nodes(
                env,
                add_node=_add_node,
                root_elements=root_elements,
                all_elements=all_elements,
                artifact_path=artifact_path if idx == 0 and len(envelopes) == 1 else None,
            )

    doc_key = "|".join(all_elements)
    doc_id = _spdx_id("document", doc_key)
    graph.append({
        "type": "SpdxDocument",
        "spdxId": doc_id,
        "creationInfo": _CREATION_INFO_ID,
        "name": f"{tool_name}-sbom",
        "profileConformance": ["core", "software", "security"],
        "dataLicense": "CC0-1.0",
        "rootElement": root_elements,
        "element": all_elements,
    })

    return {
        "@context": SPDX_CONTEXT,
        "@graph": graph,
    }


def export_spdx3_document(
    envelope: Mapping[str, Any],
    *,
    artifact_path: str | Path | None = None,
    created: str | None = None,
    tool_name: str = "tool-graph",
) -> dict[str, Any]:
    """Export a single scan envelope into a deterministic SPDX 3.0.1 JSON-LD document."""
    if not isinstance(envelope, Mapping):
        raise TypeError(f"expected mapping envelope, got {type(envelope).__name__}")
    return _build_spdx3_graph([envelope], artifact_path=artifact_path, created=created, tool_name=tool_name)


def export_spdx3_batch(
    envelopes: Sequence[Mapping[str, Any]] | Mapping[str, Any],
    *,
    created: str | None = None,
    tool_name: str = "tool-graph",
) -> dict[str, Any]:
    """Export a sequence of scan envelopes (or `analyze_batch` dict) into one SPDX 3.0.1 JSON-LD document."""
    items: Sequence[Mapping[str, Any]]
    if isinstance(envelopes, Mapping):
        raw_res = envelopes.get("results")
        items = raw_res if isinstance(raw_res, Sequence) and not isinstance(raw_res, (str, bytes)) else [envelopes]
    else:
        items = envelopes
    return _build_spdx3_graph(items, created=created, tool_name=tool_name)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export tool-graph scan envelope to SPDX 3.0.1 JSON-LD SBOM.")
    parser.add_argument("envelope", help="Path to JSON scan envelope or analyze_batch JSON.")
    parser.add_argument("--out", default=None, help="Write SPDX 3.0.1 JSON-LD to file.")
    parser.add_argument("--created", default=None, help="Override ISO-8601 UTC timestamp for deterministic output.")
    args = parser.parse_args(argv)

    raw = json.loads(Path(args.envelope).read_text(encoding="utf-8"))
    if isinstance(raw, list) or (isinstance(raw, dict) and isinstance(raw.get("results"), list)):
        doc = export_spdx3_batch(raw, created=args.created)
    else:
        doc = export_spdx3_document(raw, created=args.created)

    text = json.dumps(doc, indent=2, ensure_ascii=False)
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
