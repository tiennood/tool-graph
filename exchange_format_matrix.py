"""exchange_format_matrix.py -- Atomic 6-Standard Security Exchange Bundle Exporter.

Atomically generates all six global security exchange formats from a single
tool-graph scan envelope (`SCHEMA_VERSION = "rewb.exchange_bundle.v1"`):
  1. `sarif`     -- OASIS SARIF 2.1.0 (`sarif_stix_exporter.py`)
  2. `cyclonedx` -- OWASP CycloneDX 1.5 SBOM + VEX (`cyclonedx_exporter.py`)
  3. `stix2`     -- OASIS STIX 2.1 Bundle (`stix2_exporter.py`)
  4. `spdx3`     -- Linux Foundation SPDX 3.0.1 JSON-LD (`spdx3_sbom_exporter.py`)
  5. `csaf`      -- OASIS CSAF 2.0 VEX Advisory (`csaf_vex_exporter.py`)
  6. `ocsf`      -- OCSF v1.3.0 Detection Finding (`ocsf_event_exporter.py`)

Computes deterministic SHA-256 digests per format + canonical `bundle_sha256`,
sanitizes all host paths to basename-only, and verifies zero host-path PII
across all 6 outputs. Zero third-party dependencies, zero hand-tuned weights.

    python exchange_format_matrix.py <envelope.json> [--out-dir DIR] [--self-check]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import csaf_vex_exporter
import cyclonedx_exporter
import ocsf_event_exporter
import sarif_stix_exporter
import spdx3_sbom_exporter
import stix2_exporter

__all__ = [
    "FORMAT_FILENAMES",
    "MANIFEST_FILENAME",
    "SCHEMA_VERSION",
    "export_all_standards",
    "main",
    "write_exchange_bundle",
]

SCHEMA_VERSION = "rewb.exchange_bundle.v1"
MANIFEST_FILENAME = "exchange_manifest.json"
FORMAT_FILENAMES: dict[str, str] = {
    "sarif": "report.sarif.json",
    "cyclonedx": "sbom.cdx.json",
    "stix2": "bundle.stix.json",
    "spdx3": "sbom.spdx.json",
    "csaf": "advisory.csaf.json",
    "ocsf": "event.ocsf.json",
}

_SHA256_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
_HOST_PATH_RE = re.compile(r"(?:[A-Za-z]:\\Users\\|[A-Za-z]:/Users/|/Users/|/home/)")
_HASH_CHUNK = 1024 * 1024


def _utc_iso(timestamp: str | None = None) -> str:
    if timestamp:
        text = str(timestamp).strip()
        if text:
            return text
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _iso_to_epoch_ms(iso_ts: str) -> int:
    text = iso_ts[:-1] + "+00:00" if iso_ts.endswith("Z") else iso_ts
    try:
        return int(datetime.fromisoformat(text).timestamp() * 1000)
    except ValueError:
        return 0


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
    if artifact_path is not None:
        return _hash_file_sha256(Path(artifact_path))
    return None


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")


def _sanitize_envelope(
    envelope: Mapping[str, Any],
    *,
    artifact_path: str | Path | None = None,
) -> tuple[dict[str, Any], str, str | None]:
    art = envelope.get("artifact") if isinstance(envelope.get("artifact"), Mapping) else None
    route = envelope.get("route") if isinstance(envelope.get("route"), Mapping) else None

    raw_path = (
        artifact_path
        if artifact_path is not None
        else envelope.get("path")
        or (art.get("path") if art else None)
        or (route.get("sample") if route else None)
    )
    basename = _safe_basename(raw_path)
    sha256 = _extract_sha256(envelope, artifact_path=artifact_path)

    clean: dict[str, Any] = dict(envelope)
    clean["path"] = basename
    if sha256:
        clean["sha256"] = sha256
    if art is not None:
        clean_art = dict(art)
        clean_art["path"] = basename
        clean_art["basename"] = basename
        if sha256:
            clean_art["sha256"] = sha256
        clean["artifact"] = clean_art
    if route is not None:
        clean_route = dict(route)
        if "sample" in clean_route:
            clean_route["sample"] = _safe_basename(clean_route["sample"])
        clean["route"] = clean_route

    return clean, basename, sha256


def export_all_standards(
    envelope: Mapping[str, Any],
    *,
    artifact_path: str | Path | None = None,
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Atomically generate all 6 security exchange formats + SHA-256 digests + PII check."""
    if not isinstance(envelope, Mapping):
        raise TypeError(f"expected mapping envelope, got {type(envelope).__name__}")

    ts = _utc_iso(timestamp)
    time_ms = _iso_to_epoch_ms(ts)
    clean_env, basename, sha256 = _sanitize_envelope(envelope, artifact_path=artifact_path)

    sarif_obj = sarif_stix_exporter.to_sarif(clean_env, target_path=basename)
    cdx_obj = cyclonedx_exporter.export_cyclonedx(clean_env, target_path=basename)
    if isinstance(cdx_obj.get("metadata"), dict):
        cdx_obj["metadata"]["timestamp"] = ts

    stix_obj = stix2_exporter.export_stix2_bundle(clean_env, created=ts)
    spdx_obj = spdx3_sbom_exporter.export_spdx3_document(clean_env, created=ts)
    csaf_obj = csaf_vex_exporter.export_csaf_vex(clean_env, timestamp=ts)
    ocsf_obj = ocsf_event_exporter.export_ocsf_finding(clean_env, time_ms=time_ms)

    formats: dict[str, dict[str, Any]] = {
        "sarif": sarif_obj,
        "cyclonedx": cdx_obj,
        "stix2": stix_obj,
        "spdx3": spdx_obj,
        "csaf": csaf_obj,
        "ocsf": ocsf_obj,
    }

    digests: dict[str, str] = {}
    pii_clean = True
    for name in FORMAT_FILENAMES:
        raw_bytes = _canonical_json_bytes(formats[name])
        digests[name] = hashlib.sha256(raw_bytes).hexdigest()
        if pii_clean and _HOST_PATH_RE.search(raw_bytes.decode("utf-8")):
            pii_clean = False

    bundle_sha256 = hashlib.sha256(_canonical_json_bytes(digests)).hexdigest()

    return {
        "schema_version": SCHEMA_VERSION,
        "timestamp": ts,
        "artifact_name": basename,
        "artifact_sha256": sha256 or "",
        "formats": formats,
        "digests": digests,
        "filenames": dict(FORMAT_FILENAMES),
        "bundle_sha256": bundle_sha256,
        "pii_clean": pii_clean,
    }


def write_exchange_bundle(bundle: Mapping[str, Any], out_dir: str | Path) -> dict[str, Any]:
    """Write all 6 exchange JSON files + `exchange_manifest.json` (relative filenames only)."""
    formats = bundle.get("formats")
    if not isinstance(formats, Mapping):
        raise ValueError("bundle missing 'formats' mapping")

    dest = Path(out_dir)
    dest.mkdir(parents=True, exist_ok=True)

    files_written: list[str] = []
    for fmt, fname in FORMAT_FILENAMES.items():
        if fmt not in formats:
            raise ValueError(f"bundle missing format {fmt!r}")
        text = json.dumps(formats[fmt], indent=2, ensure_ascii=False) + "\n"
        (dest / fname).write_text(text, encoding="utf-8")
        files_written.append(fname)

    manifest: dict[str, Any] = {
        "schema_version": str(bundle.get("schema_version") or SCHEMA_VERSION),
        "timestamp": str(bundle.get("timestamp") or ""),
        "artifact_name": str(bundle.get("artifact_name") or "artifact"),
        "artifact_sha256": str(bundle.get("artifact_sha256") or ""),
        "filenames": dict(FORMAT_FILENAMES),
        "digests": dict(bundle.get("digests") or {}),
        "bundle_sha256": str(bundle.get("bundle_sha256") or ""),
        "pii_clean": bool(bundle.get("pii_clean", False)),
        "files_written": [*files_written, MANIFEST_FILENAME],
    }
    (dest / MANIFEST_FILENAME).write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest


def _run_self_check() -> int:
    import tempfile

    ts = "2026-01-01T00:00:00Z"
    env = {
        "artifact": {"path": r"C:\sandbox\private\payload.exe", "sha256": "a" * 64},
        "route": {"domain": "pe", "sample": r"C:\sandbox\private\payload.exe"},
        "verdict": {"decision": "block", "reasons": ["r_inject"]},
        "findings": [
            {
                "rule": "r_inject",
                "severity": "high",
                "message": "Process injection T1055",
                "evidence": {"mitre": ["T1055"]},
            }
        ],
    }
    b1 = export_all_standards(env, timestamp=ts)
    b2 = export_all_standards(env, timestamp=ts)
    assert b1 == b2, "Exchange bundle must be deterministic"
    assert b1["pii_clean"] is True, "Host path PII leaked"
    assert set(b1["formats"].keys()) == set(FORMAT_FILENAMES.keys())
    assert b1["formats"]["sarif"]["version"] == "2.1.0"
    assert b1["formats"]["cyclonedx"]["specVersion"] == "1.5"
    assert b1["formats"]["stix2"]["spec_version"] == "2.1"
    assert b1["formats"]["spdx3"]["@context"].endswith("3.0.1/spdx-context.jsonld")
    assert b1["formats"]["csaf"]["document"]["csaf_version"] == "2.0"
    assert b1["formats"]["ocsf"]["type_uid"] == 200401

    with tempfile.TemporaryDirectory() as td:
        manifest = write_exchange_bundle(b1, td)
        assert len(manifest["files_written"]) == 7
        for fname in manifest["files_written"]:
            content = (Path(td) / fname).read_text(encoding="utf-8")
            assert "sandbox" not in content and "private" not in content, f"PII leak in {fname}"
            json.loads(content)

    print(
        json.dumps({
            "self_check": "PASS",
            "schema_version": SCHEMA_VERSION,
            "format_count": len(FORMAT_FILENAMES),
            "bundle_sha256": b1["bundle_sha256"],
            "pii_clean": b1["pii_clean"],
        })
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export all 6 global security exchange formats from a scan envelope.")
    parser.add_argument("envelope", nargs="?", default=None, help="Path to JSON scan envelope.")
    parser.add_argument("--artifact", default=None, help="Optional artifact file path for SHA-256 digest.")
    parser.add_argument("--out-dir", default=None, help="Directory to write all 6 JSON files + exchange_manifest.json.")
    parser.add_argument("--timestamp", default=None, help="Override ISO-8601 UTC timestamp for deterministic output.")
    parser.add_argument("--self-check", action="store_true", help="Run built-in 6-format determinism & PII self-check.")
    args = parser.parse_args(argv)

    if args.self_check:
        return _run_self_check()
    if not args.envelope:
        parser.error("provide <envelope.json> or --self-check")

    env = json.loads(Path(args.envelope).read_text(encoding="utf-8"))
    bundle = export_all_standards(env, artifact_path=args.artifact, timestamp=args.timestamp)
    if args.out_dir:
        manifest = write_exchange_bundle(bundle, args.out_dir)
        print(json.dumps(manifest, indent=2, ensure_ascii=False))
    else:
        print(json.dumps(bundle, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
