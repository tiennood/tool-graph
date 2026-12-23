"""evidence_bundle.py -- Deterministic Offline Replay & Merkle Evidence Bundle (`rewb.bundle.v1`).

Exports a self-contained, portable, PII-free JSON evidence bundle for any
`tool-graph` scan result containing:
  * Full-file SHA-256 + BLAKE3 artifact identity (streamed in 1 MiB chunks)
  * Canonical verdict, findings, execution DAG trace, and route metadata
  * Optional counterfactual proof, empirical ledger slice, and SARIF/STIX exports
  * RFC 6962 domain-separated Merkle tree integrity root (`0x00` leaf / `0x01`
    internal node) over SHA-256 and BLAKE3 so any third party can verify
    byte-for-byte offline and pinpoint any tampered section.
"""
import dataclasses
import hashlib
import json
import math
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..core._paths import TOOLGRAPH_ROOT

try:
    import blake3 as _blake3  # type: ignore[import-not-found]
except ImportError:
    _blake3 = None

__all__ = [
    "SCHEMA_VERSION",
    "canonical_json_bytes",
    "compute_merkle_integrity",
    "export_evidence_bundle",
    "export_evidence_bundle_bytes",
    "hash_artifact",
    "load_evidence_bundle",
    "save_evidence_bundle",
    "verify_evidence_bundle",
]

SCHEMA_VERSION = "rewb.bundle.v1"
_STREAM_CHUNK = 1024 * 1024  # 1 MiB streaming hash chunk
_LEAF_PREFIX = b"\x00"
_NODE_PREFIX = b"\x01"
_LEAF_ORDER = ("artifact", "execution", "findings", "proof", "route", "verdict")


def _canonical_normalize(obj: Any) -> Any:
    """Normalize Python values so canonical JSON bytes never depend on optional C backends or hash seed."""
    if obj is None or isinstance(obj, (bool, int, str)):
        return obj
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise ValueError(f"non-finite float in canonical JSON: {obj!r}")
        return 0.0 if obj == 0.0 else obj
    if isinstance(obj, dict):
        return {str(k): _canonical_normalize(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_canonical_normalize(x) for x in obj]
    if isinstance(obj, (set, frozenset)):
        items = [_canonical_normalize(x) for x in obj]
        return sorted(
            items,
            key=lambda x: json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False),
        )
    if hasattr(obj, "model_dump"):
        return _canonical_normalize(obj.model_dump())
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return _canonical_normalize(dataclasses.asdict(obj))
    if isinstance(obj, (bytes, bytearray, memoryview)):
        return bytes(obj).decode("utf-8", errors="replace")
    if isinstance(obj, os.PathLike):
        return os.fspath(obj)
    return str(obj)


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize `obj` to deterministic canonical UTF-8 JSON bytes across all environments."""
    return json.dumps(
        _canonical_normalize(obj),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _blake3_bytes(data: bytes) -> bytes | None:
    if _blake3 is None:
        return None
    return bytes(_blake3.blake3(data).digest())


def _merkle_fold(digests: list[bytes], hash_fn: Any) -> bytes:
    if not digests:
        return hash_fn(b"")
    level = list(digests)
    while len(level) > 1:
        nxt: list[bytes] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else left
            nxt.append(hash_fn(_NODE_PREFIX + left + right))
        level = nxt
    return level[0]


def hash_artifact(target_path: str | Path) -> dict[str, Any]:
    """Compute portable artifact identity (basename, size, SHA-256, BLAKE3) via 1 MiB streaming."""
    path = Path(target_path)
    if not path.is_file():
        raise FileNotFoundError(f"artifact not found or not a regular file: {path}")
    sha = hashlib.sha256()
    b3 = _blake3.blake3() if _blake3 is not None else None
    total = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(_STREAM_CHUNK)
            if not chunk:
                break
            total += len(chunk)
            sha.update(chunk)
            if b3 is not None:
                b3.update(chunk)
    return {
        "basename": path.name,
        "size_bytes": total,
        "sha256": sha.hexdigest(),
        "blake3": b3.hexdigest() if b3 is not None else None,
    }


def _sanitize_execution(execution: Any) -> dict[str, Any]:
    """Copy execution trace while stripping machine-local paths (e.g. `state_dir`)."""
    if not isinstance(execution, dict):
        return {}
    out = dict(execution)
    auto = out.get("autonomous")
    if isinstance(auto, dict):
        auto_clean = {k: v for k, v in auto.items() if k != "state_dir"}
        out["autonomous"] = auto_clean
    return out


def _normalize_findings(findings: Any) -> list[dict[str, Any]]:
    if not findings:
        return []
    rows = [
        f.model_dump() if hasattr(f, "model_dump") else dict(f)
        for f in (getattr(findings, "findings", findings) or [])
    ]
    rows.sort(key=lambda r: (str(r.get("rule", "")), str(r.get("severity", "")), str(r.get("message", ""))))
    return rows


def _normalize_verdict(verdict: Any) -> dict[str, Any]:
    if not verdict:
        return {}
    if hasattr(verdict, "model_dump"):
        return dict(verdict.model_dump())
    return dict(verdict) if isinstance(verdict, dict) else {}


def _empirical_p90(samples: list[float]) -> float | None:
    """Exact ceil(0.9 * n) order statistic matching `latency_ledger.empirical_p90`."""
    n = len(samples)
    if n == 0:
        return None
    ordered = sorted(float(x) for x in samples)
    idx = min(n - 1, max(0, (9 * n + 9) // 10 - 1))
    return ordered[idx]


def _derive_cost(p90_s: float | None) -> float | None:
    if p90_s is None or not math.isfinite(p90_s) or p90_s < 0.0:
        return None
    return round(math.log2(1.0 + p90_s), 6)


def _extract_ledger_slice(
    steps: Any,
    *,
    ledger_path: str | Path | None = None,
    ledger_slice: dict[str, float] | None = None,
) -> dict[str, Any]:
    """Extract raw cold ledger samples + exact empirical_p90 & log2(1+p90) for executed steps."""
    step_names = sorted({str(s) for s in (steps or []) if isinstance(s, str) and s})
    if not step_names:
        return {}
    if ledger_slice is not None:
        out: dict[str, Any] = {}
        for name in step_names:
            if name in ledger_slice:
                val = round(float(ledger_slice[name]), 6)
                out[name] = {
                    "samples_s": [val],
                    "n": 1,
                    "empirical_p90_s": val,
                    "derive_cost": _derive_cost(val),
                }
        return out

    target = Path(ledger_path) if ledger_path is not None else Path(
        os.environ.get("REWB_LATENCY_LEDGER") or (TOOLGRAPH_ROOT / "latency_ledger.jsonl")
    )
    if not target.is_file():
        return {}
    want = set(step_names)
    buckets: dict[str, list[float]] = {name: [] for name in step_names}
    try:
        with target.open("r", encoding="utf-8") as handle:
            for line in handle:
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                tool = row.get("tool")
                if tool not in want:
                    continue
                if row.get("cached") or not row.get("ok", True):
                    continue
                lat = row.get("duration_s", row.get("latency_s"))
                if isinstance(lat, (int, float)) and not isinstance(lat, bool) and math.isfinite(float(lat)) and float(lat) >= 0.0:
                    buckets[tool].append(round(float(lat), 6))
    except OSError:
        return {}

    out = {}
    for name in step_names:
        samples = buckets[name]
        if not samples:
            continue
        p90 = _empirical_p90(samples)
        out[name] = {
            "samples_s": samples,
            "n": len(samples),
            "empirical_p90_s": p90,
            "derive_cost": _derive_cost(p90),
        }
    return out


def _build_proof_section(
    result: dict[str, Any],
    *,
    include_counterfactual: bool = True,
    include_sarif: bool = True,
    include_stix: bool = True,
    ledger_path: str | Path | None = None,
    ledger_slice: dict[str, float] | None = None,
    supply_chain_diff: dict[str, Any] | None = None,
) -> dict[str, Any]:
    proof: dict[str, Any] = {}
    steps = (result.get("execution") or {}).get("steps", []) if isinstance(result.get("execution"), dict) else []
    proof["empirical_ledger_slice"] = _extract_ledger_slice(
        steps, ledger_path=ledger_path, ledger_slice=ledger_slice
    )
    if include_counterfactual:
        try:
            import counterfactual_explainer as CE  # noqa: PLC0415

            proof["counterfactual"] = CE.explain_verdict_counterfactual(result)
        except Exception:
            verdict = _normalize_verdict(result.get("verdict"))
            proof["counterfactual"] = {
                "decision": verdict.get("decision", "inconclusive"),
                "reasons": list(verdict.get("reasons", [])),
                "severity_counts": dict(verdict.get("severity_counts", {})),
            }
    if include_sarif:
        try:
            import sarif_stix_exporter as SE  # noqa: PLC0415

            proof["sarif"] = SE.export_sarif(result)
        except Exception:
            proof["sarif"] = None
    if include_stix:
        try:
            import sarif_stix_exporter as SE  # noqa: PLC0415

            proof["stix"] = SE.export_stix(result)
        except Exception:
            proof["stix"] = None
    if supply_chain_diff is not None:
        proof["supply_chain_diff"] = supply_chain_diff
    return proof


def compute_merkle_integrity(sections: dict[str, Any]) -> dict[str, Any]:
    """Compute RFC 6962 domain-separated Merkle roots (SHA-256 + optional BLAKE3)."""
    leaf_order = sorted(sections.keys())
    leaf_sha_raw: list[bytes] = []
    leaf_sha_hex: dict[str, str] = {}
    leaf_b3_raw: list[bytes] = []
    leaf_b3_hex: dict[str, str] = {}
    has_b3 = _blake3 is not None

    for name in leaf_order:
        canon = canonical_json_bytes(sections[name])
        framed = _LEAF_PREFIX + name.encode("utf-8") + b"\x00" + canon
        d_sha = _sha256_bytes(framed)
        leaf_sha_raw.append(d_sha)
        leaf_sha_hex[name] = d_sha.hex()
        if has_b3:
            d_b3 = _blake3_bytes(framed)
            assert d_b3 is not None
            leaf_b3_raw.append(d_b3)
            leaf_b3_hex[name] = d_b3.hex()

    root_sha = _merkle_fold(leaf_sha_raw, _sha256_bytes).hex()
    root_b3 = _merkle_fold(leaf_b3_raw, lambda b: _blake3_bytes(b)).hex() if has_b3 else None

    return {
        "algorithm": "merkle-sha256+blake3" if has_b3 else "merkle-sha256",
        "leaf_order": leaf_order,
        "leaf_sha256": leaf_sha_hex,
        "section_hashes": dict(leaf_sha_hex),
        "leaf_blake3": leaf_b3_hex if has_b3 else None,
        "merkle_root_sha256": root_sha,
        "merkle_root_blake3": root_b3,
    }


def export_evidence_bundle(
    result: dict[str, Any],
    target_path: str | Path | None = None,
    *,
    ledger_path: str | Path | None = None,
    include_counterfactual: bool = True,
    include_sarif: bool = True,
    include_stix: bool = True,
    ledger_slice: dict[str, float] | None = None,
    supply_chain_diff: dict[str, Any] | None = None,
    created_at: str | None = None,
) -> dict[str, Any]:
    """Build a self-contained, verifiable `rewb.bundle.v1` JSON evidence bundle."""
    route_dict = dict(result.get("route") or {})
    artifact = hash_artifact(target_path) if target_path is not None else None
    if artifact is not None:
        artifact["domain"] = str(route_dict.get("domain", "unknown"))
    sections: dict[str, Any] = {
        "artifact": artifact,
        "execution": _sanitize_execution(result.get("execution")),
        "findings": _normalize_findings(result.get("findings")),
        "proof": _build_proof_section(
            result,
            include_counterfactual=include_counterfactual,
            include_sarif=include_sarif,
            include_stix=include_stix,
            ledger_path=ledger_path,
            ledger_slice=ledger_slice,
            supply_chain_diff=supply_chain_diff,
        ),
        "route": route_dict,
        "verdict": _normalize_verdict(result.get("verdict")),
    }
    integrity = compute_merkle_integrity(sections)
    ts = created_at or datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "created_at": ts,
        "sections": sections,
        "integrity": integrity,
    }


def export_evidence_bundle_bytes(
    result: dict[str, Any],
    target_path: str | Path | None = None,
    **kwargs: Any,
) -> bytes:
    """Build and serialize a canonical `rewb.bundle.v1` JSON evidence bundle to UTF-8 bytes."""
    return canonical_json_bytes(export_evidence_bundle(result, target_path, **kwargs))


def save_evidence_bundle(bundle: dict[str, Any], out_path: str | Path) -> Path:
    """Atomically write an evidence bundle JSON file."""
    dest = Path(out_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f"{dest.name}.{os.getpid()}.tmp")
    raw = canonical_json_bytes(bundle)
    try:
        with open(tmp, "wb") as handle:
            handle.write(raw)
        os.replace(tmp, dest)
    except OSError:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return dest


def load_evidence_bundle(bundle_path: str | Path) -> dict[str, Any]:
    """Load an evidence bundle JSON file from disk."""
    raw = Path(bundle_path).read_bytes()
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("evidence bundle root must be a JSON object")
    return data


def verify_evidence_bundle(
    bundle: dict[str, Any] | bytes | str | Path,
    *,
    target_path: str | Path | None = None,
) -> dict[str, Any]:
    """Verify a `rewb.bundle.v1` evidence bundle offline (and optionally re-verify target file)."""
    if isinstance(bundle, Path):
        data = load_evidence_bundle(bundle)
    elif isinstance(bundle, (bytes, bytearray, memoryview)):
        data = json.loads(bytes(bundle).decode("utf-8"))
    elif isinstance(bundle, str):
        p = Path(bundle)
        data = load_evidence_bundle(p) if not bundle.lstrip().startswith("{") and p.is_file() else json.loads(bundle)
    elif isinstance(bundle, dict):
        data = bundle
    else:
        return {
            "valid": False,
            "schema": "",
            "merkle_root_sha256": "",
            "merkle_root_blake3": None,
            "verified_leaves": [],
            "errors": [f"unsupported bundle input type: {type(bundle).__name__}"],
        }

    errors: list[str] = []
    tampered_sections: list[str] = []
    schema = str(data.get("schema_version") or data.get("schema") or "")
    if schema != SCHEMA_VERSION:
        errors.append(f"unexpected_schema:{schema}")

    sections = data.get("sections")
    integrity = data.get("integrity")
    if not isinstance(sections, dict):
        errors.append("missing_sections")
        return {
            "valid": False,
            "schema": schema,
            "schema_version": schema,
            "merkle_root_sha256": "",
            "merkle_root_blake3": None,
            "verified_leaves": [],
            "tampered_sections": ["sections"],
            "checks": {"schema": False, "merkle_sha256": False, "ledger_p90": False},
            "errors": errors,
        }
    if not isinstance(integrity, dict):
        errors.append("missing_integrity")
        return {
            "valid": False,
            "schema": schema,
            "schema_version": schema,
            "merkle_root_sha256": "",
            "merkle_root_blake3": None,
            "verified_leaves": [],
            "tampered_sections": ["integrity"],
            "checks": {"schema": schema == SCHEMA_VERSION, "merkle_sha256": False, "ledger_p90": False},
            "errors": errors,
        }

    recomputed = compute_merkle_integrity(sections)
    claimed_leaf_sha = integrity.get("leaf_sha256") or integrity.get("section_hashes") or {}
    verified_leaves: list[str] = []

    if list(integrity.get("leaf_order") or []) != recomputed["leaf_order"]:
        errors.append("leaf_order_mismatch")

    for name in recomputed["leaf_order"]:
        if claimed_leaf_sha.get(name) != recomputed["leaf_sha256"][name]:
            errors.append(f"tampered_leaf:{name}")
            tampered_sections.append(name)
        else:
            verified_leaves.append(name)

    claimed_root_sha = str(integrity.get("merkle_root_sha256", ""))
    sha_root_ok = claimed_root_sha == recomputed["merkle_root_sha256"]
    if not sha_root_ok:
        errors.append("merkle_root_sha256_mismatch")

    b3_root_ok = True
    claimed_root_b3 = integrity.get("merkle_root_blake3")
    if claimed_root_b3 is not None and recomputed["merkle_root_blake3"] is not None:
        b3_root_ok = claimed_root_b3 == recomputed["merkle_root_blake3"]
        if not b3_root_ok:
            errors.append("merkle_root_blake3_mismatch")
        claimed_leaf_b3 = integrity.get("leaf_blake3") or {}
        for name in recomputed["leaf_order"]:
            if claimed_leaf_b3.get(name) != recomputed["leaf_blake3"][name]:
                if f"tampered_leaf:{name}" not in errors:
                    errors.append(f"tampered_leaf_blake3:{name}")
                if name not in tampered_sections:
                    tampered_sections.append(name)

    # Offline verification of empirical_p90 & derive_cost from raw ledger samples
    ledger_ok = True
    proof_sec = sections.get("proof")
    if isinstance(proof_sec, dict) and isinstance(proof_sec.get("empirical_ledger_slice"), dict):
        for tool_name, entry in proof_sec["empirical_ledger_slice"].items():
            if not isinstance(entry, dict) or not isinstance(entry.get("samples_s"), list):
                ledger_ok = False
                errors.append(f"invalid_ledger_entry:{tool_name}")
                continue
            recomp_p90 = _empirical_p90(entry["samples_s"])
            if recomp_p90 != entry.get("empirical_p90_s"):
                ledger_ok = False
                errors.append(f"ledger_p90_mismatch:{tool_name}")
                if "proof" not in tampered_sections:
                    tampered_sections.append("proof")

    artifact_ok = True
    if target_path is not None:
        claimed_art = sections.get("artifact")
        if not isinstance(claimed_art, dict):
            artifact_ok = False
            errors.append("bundle_missing_artifact_section")
        else:
            try:
                actual_art = hash_artifact(target_path)
            except OSError as exc:
                artifact_ok = False
                errors.append(f"target_unreadable:{exc}")
            else:
                if actual_art["sha256"] != claimed_art.get("sha256"):
                    artifact_ok = False
                    errors.append("artifact_sha256_mismatch")
                if (
                    actual_art["blake3"] is not None
                    and claimed_art.get("blake3") is not None
                    and actual_art["blake3"] != claimed_art.get("blake3")
                ):
                    artifact_ok = False
                    errors.append("artifact_blake3_mismatch")

    return {
        "valid": len(errors) == 0,
        "schema": schema,
        "schema_version": schema,
        "merkle_root_sha256": recomputed["merkle_root_sha256"],
        "merkle_root_blake3": recomputed["merkle_root_blake3"],
        "verified_leaves": verified_leaves,
        "tampered_sections": tampered_sections,
        "checks": {
            "schema": schema == SCHEMA_VERSION,
            "merkle_sha256": sha_root_ok,
            "merkle_blake3": b3_root_ok,
            "ledger_p90": ledger_ok,
            "artifact_hash": artifact_ok,
        },
        "errors": errors,
    }


if __name__ == "__main__":
    import statistics
    import tempfile
    import time

    sample_result = {
        "verdict": {
            "decision": "block",
            "reasons": ["killchain.pe.packed_injector"],
            "severity_counts": {"high": 1, "medium": 0, "low": 0, "info": 0},
            "budget_ok": True,
            "total_p90_s": 0.015,
        },
        "execution": {
            "plan_status": "ok",
            "steps": ["mmap_pe_imports", "detect_pe_injection_apis", "evaluate_verdict"],
            "elapsed_s": 0.002,
            "budget_s": 10.0,
            "predicted_p90_s": 0.015,
            "dag_depth": 3,
            "autonomous": {"solver": "hypergraph", "state_dir": "/local/private/path"},
        },
        "findings": [
            {
                "rule": "killchain.pe.packed_injector",
                "severity": "high",
                "message": "Packed PE with injection APIs",
                "evidence": {"mitre": ["T1055", "T1027"]},
            }
        ],
        "route": {
            "domain": "pe",
            "goals": ["(VerdictDoc, artifact)"],
            "rationale": "safety verdict",
        },
    }

    with tempfile.TemporaryDirectory() as td:
        sample_file = Path(td) / "sample.exe"
        sample_file.write_bytes(b"MZ" + b"\x90" * 4096)

        bundle = export_evidence_bundle(
            sample_result,
            sample_file,
            ledger_slice={"mmap_pe_imports": 0.001433, "detect_pe_injection_apis": 0.0001},
        )
        # Ensure machine-local state_dir was stripped (PII-free portable bundle)
        no_local_path = "state_dir" not in bundle["sections"]["execution"].get("autonomous", {})

        # Save, reload, and verify offline (including on-disk artifact hash verification)
        bundle_path = save_evidence_bundle(bundle, Path(td) / "report.bundle.json")
        v_ok = verify_evidence_bundle(bundle_path, target_path=sample_file)

        # Tamper 1 field in verdict -> verifier MUST detect exact tampered leaf
        tampered = json.loads(bundle_path.read_text(encoding="utf-8"))
        tampered["sections"]["verdict"]["decision"] = "allow"
        v_tampered = verify_evidence_bundle(tampered)
        tamper_caught = (
            not v_tampered["valid"]
            and "tampered_leaf:verdict" in v_tampered["errors"]
            and "merkle_root_sha256_mismatch" in v_tampered["errors"]
        )

        # Modify file on disk -> target_path verification MUST catch mismatch
        sample_file.write_bytes(b"MZ" + b"\xCC" * 4096)
        v_file_tampered = verify_evidence_bundle(bundle_path, target_path=sample_file)
        file_tamper_caught = (
            not v_file_tampered["valid"]
            and "artifact_sha256_mismatch" in v_file_tampered["errors"]
        )

        # Micro-benchmark export + verify (in-memory)
        sample_file.write_bytes(b"MZ" + b"\x90" * 4096)
        exp_us, ver_us = [], []
        for _ in range(100):
            t0 = time.perf_counter()
            b = export_evidence_bundle(sample_result, sample_file)
            exp_us.append((time.perf_counter() - t0) * 1e6)
            t1 = time.perf_counter()
            vr = verify_evidence_bundle(b)
            ver_us.append((time.perf_counter() - t1) * 1e6)
            assert vr["valid"]

        ok = no_local_path and v_ok["valid"] and tamper_caught and file_tamper_caught
        print(
            f"SCHEMA={SCHEMA_VERSION} ALGO={bundle['integrity']['algorithm']} "
            f"export={statistics.median(exp_us):.1f}us verify={statistics.median(ver_us):.1f}us "
            f"root={v_ok['merkle_root_sha256'][:16]} PASS={ok}"
        )
        if not ok:
            raise SystemExit(1)
