"""csaf_vex_exporter.py -- Zero-dependency OASIS CSAF 2.0 VEX Advisory Exporter.

Exports single-scan envelopes (`export_csaf_vex`) or multi-envelope batches
(`export_csaf_batch`) into deterministic, PII-free **OASIS CSAF 2.0**
(`category="csaf_vex"`, `csaf_version="2.0"`) JSON advisories containing:
  - `document`: `category`, `csaf_version`, deterministic `tracking.id`
    (`TOOL-GRAPH-VEX-<12HEX>`), `tracking.status="final"`, `publisher`, `title`
  - `product_tree`: deduplicated `full_product_names` with basename-only names
    and SHA-256 `file_hashes` (zero local host paths / PII)
  - `vulnerabilities`: findings & MITRE ATT&CK `T1xxx[.xxx]` rules mapped
    strictly to `product_status.known_affected` (`block`/`warn`) or
    `product_status.known_not_affected` (`allow`/other), with `threats`,
    `remediations`, and CSAF 2.0 VEX `flags`

Pure Python stdlib only. Zero hand-tuned weights, zero local PII.

    python csaf_vex_exporter.py <envelope.json> [--out advisory.csaf.json] [--self-check]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

__all__ = [
    "CSAF_CATEGORY",
    "CSAF_VERSION",
    "DEFAULT_PUBLISHER_NAME",
    "DEFAULT_PUBLISHER_NAMESPACE",
    "export_csaf_batch",
    "export_csaf_vex",
    "main",
]

CSAF_VERSION = "2.0"
CSAF_CATEGORY = "csaf_vex"
DEFAULT_PUBLISHER_NAME = "tool-graph"
DEFAULT_PUBLISHER_NAMESPACE = "https://github.com/tiennood/tool-graph"

_SHA256_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
_MITRE_RE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")
_HASH_CHUNK = 1024 * 1024


def _utc_iso(timestamp: str | None = None) -> str:
    if timestamp:
        text = str(timestamp).strip()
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


def _short_hex(seed: str, n: int = 12) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:n].upper()


def _build_csaf_advisory(
    envelopes: Sequence[Mapping[str, Any]],
    *,
    artifact_path: str | Path | None = None,
    publisher_name: str = DEFAULT_PUBLISHER_NAME,
    publisher_namespace: str = DEFAULT_PUBLISHER_NAMESPACE,
    timestamp: str | None = None,
) -> dict[str, Any]:
    ts = _utc_iso(timestamp)
    products_by_id: dict[str, dict[str, Any]] = {}
    vulns_by_key: dict[str, dict[str, Any]] = {}
    tracking_parts: list[str] = []

    for env_idx, env in enumerate(envelopes):
        if not isinstance(env, Mapping):
            continue
        verdict = env.get("verdict") if isinstance(env.get("verdict"), Mapping) else {}
        route = env.get("route") if isinstance(env.get("route"), Mapping) else {}
        raw_findings = env.get("findings")
        findings: list[Mapping[str, Any]] = [
            f
            for f in (
                raw_findings
                if isinstance(raw_findings, Sequence) and not isinstance(raw_findings, (str, bytes))
                else ()
            )
            if isinstance(f, Mapping)
        ]

        decision = str(verdict.get("decision") or "inconclusive").strip().lower()
        reasons = [str(r) for r in (verdict.get("reasons") or ())]
        domain = str(route.get("domain") or "unknown").strip()

        eff_art_path = artifact_path if env_idx == 0 and len(envelopes) == 1 else None
        art = env.get("artifact")
        raw_path = (
            eff_art_path
            if eff_art_path is not None
            else env.get("path") or (art.get("path") if isinstance(art, Mapping) else None)
        )
        basename = _safe_basename(raw_path)
        sha256 = _extract_sha256(env, artifact_path=eff_art_path)
        prod_key = sha256 or f"{domain}:{basename}"
        product_id = f"CSAFPID-{_short_hex(prod_key)}"

        if product_id not in products_by_id:
            prod_entry: dict[str, Any] = {
                "name": basename,
                "product_id": product_id,
            }
            if sha256:
                prod_entry["product_identification_helper"] = {
                    "hashes": [
                        {
                            "filename": basename,
                            "file_hashes": [
                                {"algorithm": "sha256", "value": sha256},
                            ],
                        }
                    ]
                }
            products_by_id[product_id] = prod_entry

        is_affected = decision in ("block", "warn")
        reason_text = ", ".join(reasons) if reasons else f"tool-graph verdict={decision}"
        tracking_parts.append(f"{product_id}:{decision}:{len(findings)}")

        for f_idx, f in enumerate(findings):
            rule_id = str(f.get("rule") or f.get("id") or f.get("title") or f"finding-{f_idx}").strip()
            severity = str(f.get("severity") or "info").strip().lower()
            mitre_ids = _finding_mitre_ids(f)
            vuln_key = f"{rule_id}:{'|'.join(mitre_ids)}"
            description = str(f.get("message") or f.get("description") or f"Rule {rule_id} (severity={severity})")

            bucket = vulns_by_key.get(vuln_key)
            if bucket is None:
                bucket = {
                    "rule_id": rule_id,
                    "severity": severity,
                    "mitre_ids": mitre_ids,
                    "description": description,
                    "known_affected": set(),
                    "known_not_affected": set(),
                    "affected_reasons": set(),
                    "not_affected_reasons": set(),
                }
                vulns_by_key[vuln_key] = bucket

            if is_affected:
                bucket["known_affected"].add(product_id)
                bucket["affected_reasons"].add(f"verdict={decision} ({reason_text})")
            else:
                bucket["known_not_affected"].add(product_id)
                bucket["not_affected_reasons"].add(f"verdict={decision} ({reason_text})")

    vulnerabilities: list[dict[str, Any]] = []
    for vkey in sorted(vulns_by_key):
        b = vulns_by_key[vkey]
        affected = sorted(b["known_affected"])
        not_affected = sorted(b["known_not_affected"] - b["known_affected"])

        ids_list: list[dict[str, str]] = [{"system_name": publisher_name, "text": b["rule_id"]}]
        for tid in b["mitre_ids"]:
            ids_list.append({"system_name": "mitre-attack", "text": tid})

        product_status: dict[str, list[str]] = {}
        if affected:
            product_status["known_affected"] = affected
        if not_affected:
            product_status["known_not_affected"] = not_affected

        threats: list[dict[str, Any]] = []
        remediations: list[dict[str, Any]] = []
        flags: list[dict[str, Any]] = []

        if affected:
            threats.append({
                "category": "impact",
                "details": f"severity={b['severity']}; " + "; ".join(sorted(b["affected_reasons"])),
                "product_ids": affected,
            })
            remediations.append({
                "category": "mitigation",
                "details": f"Quarantine or remediate affected artifact(s) matching rule {b['rule_id']}.",
                "product_ids": affected,
            })
        if not_affected:
            threats.append({
                "category": "impact",
                "details": f"severity={b['severity']}; " + "; ".join(sorted(b["not_affected_reasons"])),
                "product_ids": not_affected,
            })
            remediations.append({
                "category": "none_available",
                "details": f"No remediation required for non-affected artifact(s) under rule {b['rule_id']}.",
                "product_ids": not_affected,
            })
            flags.append({
                "label": "vulnerable_code_not_present",
                "product_ids": not_affected,
            })

        vuln_obj: dict[str, Any] = {
            "title": b["rule_id"],
            "ids": ids_list,
            "notes": [
                {
                    "category": "description",
                    "text": b["description"],
                }
            ],
            "product_status": product_status,
            "threats": threats,
            "remediations": remediations,
        }
        if flags:
            vuln_obj["flags"] = flags
        vulnerabilities.append(vuln_obj)

    full_products = [products_by_id[pid] for pid in sorted(products_by_id)]
    tracking_seed = "|".join(sorted(tracking_parts) + sorted(vulns_by_key))
    tracking_id = f"TOOL-GRAPH-VEX-{_short_hex(tracking_seed or 'empty')}"

    if len(full_products) == 1:
        title = f"{publisher_name} VEX Advisory: {full_products[0]['name']}"
    else:
        title = f"{publisher_name} Batch VEX Advisory ({len(full_products)} artifacts)"

    return {
        "document": {
            "category": CSAF_CATEGORY,
            "csaf_version": CSAF_VERSION,
            "title": title,
            "publisher": {
                "category": "tool",
                "name": publisher_name,
                "namespace": publisher_namespace,
            },
            "tracking": {
                "id": tracking_id,
                "status": "final",
                "version": "1",
                "initial_release_date": ts,
                "current_release_date": ts,
                "revision_history": [
                    {
                        "date": ts,
                        "number": "1",
                        "summary": f"Automated CSAF 2.0 VEX advisory generated by {publisher_name}.",
                    }
                ],
                "generator": {
                    "engine": {"name": publisher_name},
                },
            },
        },
        "product_tree": {
            "full_product_names": full_products,
        },
        "vulnerabilities": vulnerabilities,
    }


def export_csaf_vex(
    envelope: Mapping[str, Any],
    *,
    artifact_path: str | Path | None = None,
    publisher_name: str = DEFAULT_PUBLISHER_NAME,
    publisher_namespace: str = DEFAULT_PUBLISHER_NAMESPACE,
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Export a single scan envelope into a deterministic OASIS CSAF 2.0 VEX advisory."""
    if not isinstance(envelope, Mapping):
        raise TypeError(f"expected mapping envelope, got {type(envelope).__name__}")
    return _build_csaf_advisory(
        [envelope],
        artifact_path=artifact_path,
        publisher_name=publisher_name,
        publisher_namespace=publisher_namespace,
        timestamp=timestamp,
    )


def export_csaf_batch(
    envelopes: Sequence[Mapping[str, Any]] | Mapping[str, Any],
    *,
    publisher_name: str = DEFAULT_PUBLISHER_NAME,
    publisher_namespace: str = DEFAULT_PUBLISHER_NAMESPACE,
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Export a sequence of scan envelopes (or `analyze_batch` dict) into one CSAF 2.0 VEX advisory."""
    items: Sequence[Mapping[str, Any]]
    if isinstance(envelopes, Mapping):
        raw_res = envelopes.get("results")
        items = raw_res if isinstance(raw_res, Sequence) and not isinstance(raw_res, (str, bytes)) else [envelopes]
    else:
        items = envelopes
    return _build_csaf_advisory(
        items,
        publisher_name=publisher_name,
        publisher_namespace=publisher_namespace,
        timestamp=timestamp,
    )


def _run_self_check() -> int:
    ts = "2026-01-01T00:00:00Z"
    env_block = {
        "artifact": {"path": r"C:\secret_user\private\dropper.exe", "sha256": "a" * 64},
        "route": {"domain": "pe"},
        "verdict": {"decision": "block", "reasons": ["r_inject"]},
        "findings": [
            {"rule": "r_inject", "severity": "high", "message": "Injection T1055", "evidence": {"mitre": ["T1055"]}},
        ],
    }
    env_allow = {
        "path": "/home/alice/clean.bin",
        "sha256": "b" * 64,
        "route": {"domain": "elf"},
        "verdict": {"decision": "allow", "reasons": []},
        "findings": [{"rule": "r_info", "severity": "info", "message": "Info only"}],
    }
    a1 = export_csaf_vex(env_block, timestamp=ts)
    a2 = export_csaf_vex(env_block, timestamp=ts)
    assert a1 == a2, "CSAF VEX must be byte-identical deterministic"
    assert a1["document"]["category"] == CSAF_CATEGORY
    assert a1["document"]["csaf_version"] == CSAF_VERSION
    assert a1["document"]["tracking"]["id"].startswith("TOOL-GRAPH-VEX-")
    assert a1["document"]["tracking"]["status"] == "final"
    dumped = json.dumps(a1)
    assert "secret_user" not in dumped and "private" not in dumped, "PII leak detected"
    assert a1["product_tree"]["full_product_names"][0]["name"] == "dropper.exe"
    assert "known_affected" in a1["vulnerabilities"][0]["product_status"]

    ab = export_csaf_batch([env_block, env_block, env_allow], timestamp=ts)
    assert len(ab["product_tree"]["full_product_names"]) == 2
    assert "alice" not in json.dumps(ab)
    statuses = {v["title"]: v["product_status"] for v in ab["vulnerabilities"]}
    assert "known_affected" in statuses["r_inject"]
    assert "known_not_affected" in statuses["r_info"]

    print(json.dumps({"self_check": "PASS", "csaf_version": CSAF_VERSION, "category": CSAF_CATEGORY}))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export tool-graph scan envelope to OASIS CSAF 2.0 VEX JSON.")
    parser.add_argument("envelope", nargs="?", default=None, help="Path to JSON scan envelope or analyze_batch JSON.")
    parser.add_argument("--out", default=None, help="Write CSAF 2.0 VEX JSON to file.")
    parser.add_argument("--timestamp", default=None, help="Override ISO-8601 UTC timestamp for deterministic output.")
    parser.add_argument("--self-check", action="store_true", help="Run built-in determinism & PII self-check.")
    args = parser.parse_args(argv)

    if args.self_check:
        return _run_self_check()
    if not args.envelope:
        parser.error("provide <envelope.json> or --self-check")

    raw = json.loads(Path(args.envelope).read_text(encoding="utf-8"))
    if isinstance(raw, list) or (isinstance(raw, dict) and isinstance(raw.get("results"), list)):
        advisory = export_csaf_batch(raw, timestamp=args.timestamp)
    else:
        advisory = export_csaf_vex(raw, timestamp=args.timestamp)

    text = json.dumps(advisory, indent=2, ensure_ascii=False)
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
