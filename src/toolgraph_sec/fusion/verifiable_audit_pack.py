"""verifiable_audit_pack.py -- Unified Offline-Verifiable Compliance & Forensics Audit Pack (`rewb.audit_pack.v1`).

Assembles a portable, PII-free, cryptographically verifiable directory pack for
any `tool-graph` triage envelope containing:
  1. `verdict_certificate.json` (`verdict_certificate.build_verdict_certificate`)
  2. `slsa_provenance.json` (`slsa_provenance_v1.build_slsa_provenance` or signed DSSE)
  3. `attribution.json` (exact Shapley + Banzhaf + Owen + Coalition Core)
  4. `exchange/` (all 6 compliance/interchange standards via `exchange_format_matrix`)
  5. `audit_pack_manifest.json` (sorted relative POSIX paths + SHA-256 of every
     file + canonical `pack_sha256`, plus optional Ed25519 `audit_pack_manifest.sig.json`)

Zero hand-tuned weights, zero host-path PII, fail-closed offline verification.
"""
import argparse
import hashlib
import json
import os
import threading
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import banzhaf_power_index
import ed25519_signer
import evidence_bundle
import exchange_format_matrix
import shapley_rule_attribution
import slsa_provenance_v1
import verdict_certificate
import verdict_coalition_core
import verdict_owen_coalition

__all__ = [
    "MANIFEST_FILENAME",
    "MANIFEST_SIG_FILENAME",
    "SCHEMA_VERSION",
    "build_audit_pack",
    "verify_audit_pack",
]

SCHEMA_VERSION = "rewb.audit_pack.v1"
MANIFEST_FILENAME = "audit_pack_manifest.json"
MANIFEST_SIG_FILENAME = "audit_pack_manifest.sig.json"


def _write_json_atomic(dest: Path, obj: Any) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f"{dest.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    raw = json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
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


def _sha256_file(path: Path) -> tuple[int, str]:
    raw = path.read_bytes()
    return len(raw), hashlib.sha256(raw).hexdigest()


def _canonical_pack_sha256(manifest: Mapping[str, Any]) -> str:
    body = {k: v for k, v in manifest.items() if k != "pack_sha256"}
    return hashlib.sha256(evidence_bundle.canonical_json_bytes(body)).hexdigest()


def _collect_pack_files(pack_dir: Path) -> list[dict[str, Any]]:
    excluded = {MANIFEST_FILENAME, MANIFEST_SIG_FILENAME}
    entries: list[dict[str, Any]] = []
    for item in sorted(pack_dir.rglob("*"), key=lambda p: p.relative_to(pack_dir).as_posix()):
        if not item.is_file():
            continue
        rel = item.relative_to(pack_dir).as_posix()
        if rel in excluded:
            continue
        size_bytes, digest = _sha256_file(item)
        entries.append({"path": rel, "size_bytes": size_bytes, "sha256": digest})
    return entries


def build_audit_pack(
    envelope: Mapping[str, Any],
    out_dir: str | Path,
    *,
    artifact_path: str | Path | None = None,
    private_key_pem: str | bytes | Path | None = None,
    include_formal: bool = False,
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Build and atomically write an offline-verifiable `rewb.audit_pack.v1` directory."""
    if not isinstance(envelope, Mapping):
        raise TypeError(f"build_audit_pack expected Mapping envelope, got {type(envelope).__name__}")

    ts = timestamp or datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
    dest = Path(out_dir)
    dest.mkdir(parents=True, exist_ok=True)

    # 1. Verdict certificate
    cert = verdict_certificate.build_verdict_certificate(
        envelope,
        artifact_path=artifact_path,
        include_formal=include_formal,
        include_runner_ups=False,
        created_at=ts,
    )
    _write_json_atomic(dest / "verdict_certificate.json", cert)

    # 2. SLSA v1.0 provenance (DSSE-signed when private_key_pem supplied)
    slsa_stmt = slsa_provenance_v1.build_slsa_provenance(
        envelope,
        artifact_path=artifact_path,
        finished_on=ts,
    )
    slsa_obj = (
        slsa_provenance_v1.sign_slsa_provenance(slsa_stmt, private_key_pem)
        if private_key_pem is not None
        else slsa_stmt
    )
    _write_json_atomic(dest / "slsa_provenance.json", slsa_obj)

    # 3. Unified cooperative game-theory attribution (Shapley + Banzhaf + Owen + Core)
    attribution = {
        "schema_version": "rewb.attribution_bundle.v1",
        "shapley": shapley_rule_attribution.attribute_verdict_shapley(envelope),
        "banzhaf": banzhaf_power_index.compute_verdict_banzhaf(envelope),
        "owen": verdict_owen_coalition.attribute_verdict_owen(envelope),
        "core": verdict_coalition_core.analyze_verdict_core(envelope),
    }
    _write_json_atomic(dest / "attribution.json", attribution)

    # 4. All 6 compliance/interchange formats under exchange/
    ex_bundle = exchange_format_matrix.export_all_standards(
        envelope,
        artifact_path=artifact_path,
        timestamp=ts,
    )
    exchange_format_matrix.write_exchange_bundle(ex_bundle, dest / "exchange")

    # 5. Deterministic manifest over all pack files (PII-free relative POSIX paths only)
    files = _collect_pack_files(dest)
    verdict_block = envelope.get("verdict") if isinstance(envelope.get("verdict"), Mapping) else {}
    route_block = envelope.get("route") if isinstance(envelope.get("route"), Mapping) else {}
    manifest: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "created_at": ts,
        "signed": private_key_pem is not None,
        "artifact_basename": (
            str(artifact_path).replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
            if artifact_path is not None
            else ""
        ),
        "domain": str(route_block.get("domain") or "unknown"),
        "decision": str(verdict_block.get("decision") or "inconclusive"),
        "file_count": len(files),
        "files": files,
    }
    manifest["pack_sha256"] = _canonical_pack_sha256(manifest)
    _write_json_atomic(dest / MANIFEST_FILENAME, manifest)

    sig_key_id: str | None = None
    if private_key_pem is not None:
        signed_manifest = ed25519_signer.sign_payload(manifest, private_key_pem)
        sig_key_id = str(signed_manifest.get("key_id") or "")
        _write_json_atomic(dest / MANIFEST_SIG_FILENAME, signed_manifest)

    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "pack_sha256": manifest["pack_sha256"],
        "file_count": manifest["file_count"],
        "signed": manifest["signed"],
        "key_id": sig_key_id,
        "files": [f["path"] for f in files],
    }


def verify_audit_pack(
    pack_dir: str | Path,
    *,
    public_key_pem: str | bytes | Path | None = None,
) -> dict[str, Any]:
    """Fail-closed offline verification of a `rewb.audit_pack.v1` directory."""
    root = Path(pack_dir)
    errors: list[str] = []
    manifest_path = root / MANIFEST_FILENAME
    if not manifest_path.is_file():
        return {
            "valid": False,
            "schema": "",
            "pack_sha256": "",
            "checked_files": 0,
            "missing_files": [MANIFEST_FILENAME],
            "tampered_files": [],
            "checks": {
                "schema": False,
                "pack_sha256": False,
                "files_intact": False,
                "verdict_certificate": False,
                "signature": None,
                "slsa_signature": None,
            },
            "errors": ["missing_audit_pack_manifest"],
        }

    try:
        manifest = json.loads(manifest_path.read_bytes().decode("utf-8"))
    except Exception as exc:
        return {
            "valid": False,
            "schema": "",
            "pack_sha256": "",
            "checked_files": 0,
            "missing_files": [],
            "tampered_files": [MANIFEST_FILENAME],
            "checks": {
                "schema": False,
                "pack_sha256": False,
                "files_intact": False,
                "verdict_certificate": False,
                "signature": None,
                "slsa_signature": None,
            },
            "errors": [f"unreadable_manifest:{exc}"],
        }

    schema = str(manifest.get("schema") or manifest.get("schema_version") or "")
    schema_ok = schema == SCHEMA_VERSION
    if not schema_ok:
        errors.append(f"unexpected_schema:{schema}")

    recomputed_pack_sha = _canonical_pack_sha256(manifest)
    pack_sha_ok = str(manifest.get("pack_sha256") or "") == recomputed_pack_sha
    if not pack_sha_ok:
        errors.append("pack_sha256_mismatch")

    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        errors.append("missing_or_empty_files_list")
        files = []

    checked = 0
    missing_files: list[str] = []
    tampered_files: list[str] = []
    for entry in files:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            errors.append("malformed_file_entry")
            continue
        rel = entry["path"]
        if rel.startswith("/") or ".." in Path(rel).parts:
            errors.append(f"unsafe_relative_path:{rel}")
            continue
        target = root / rel
        if not target.is_file():
            missing_files.append(rel)
            errors.append(f"missing_file:{rel}")
            continue
        _, actual_sha = _sha256_file(target)
        checked += 1
        if actual_sha != entry.get("sha256"):
            tampered_files.append(rel)
            errors.append(f"tampered_file:{rel}")

    files_intact = len(missing_files) == 0 and len(tampered_files) == 0 and checked > 0

    # Verify inner verdict_certificate.json
    cert_ok = False
    cert_path = root / "verdict_certificate.json"
    if cert_path.is_file():
        try:
            cv = verdict_certificate.verify_verdict_certificate(cert_path)
            cert_ok = bool(cv.get("valid"))
            if not cert_ok:
                errors.extend(f"verdict_cert:{e}" for e in cv.get("errors", []))
        except Exception as exc:
            errors.append(f"verdict_cert_error:{exc}")
    else:
        errors.append("missing_verdict_certificate")

    # Optional Ed25519 manifest & SLSA DSSE verification
    sig_ok: bool | None = None
    slsa_sig_ok: bool | None = None
    sig_path = root / MANIFEST_SIG_FILENAME
    if public_key_pem is not None:
        if not sig_path.is_file():
            sig_ok = False
            errors.append("missing_manifest_signature")
        else:
            att = ed25519_signer.verify_attestation(sig_path, public_key_pem)
            sig_ok = bool(att.get("valid"))
            if not sig_ok:
                errors.extend(f"manifest_sig:{e}" for e in att.get("errors", []))
            else:
                sig_env = json.loads(sig_path.read_bytes().decode("utf-8"))
                signed_payload = sig_env.get("payload") if isinstance(sig_env, dict) else None
                if not isinstance(signed_payload, dict) or signed_payload.get("pack_sha256") != recomputed_pack_sha:
                    sig_ok = False
                    errors.append("signed_manifest_pack_sha256_mismatch")

        slsa_path = root / "slsa_provenance.json"
        if slsa_path.is_file():
            slsa_obj = json.loads(slsa_path.read_bytes().decode("utf-8"))
            if isinstance(slsa_obj, dict) and "payloadType" in slsa_obj and "signatures" in slsa_obj:
                sv = slsa_provenance_v1.verify_slsa_provenance(slsa_obj, public_key_pem)
                slsa_sig_ok = bool(sv.get("valid"))
                if not slsa_sig_ok:
                    errors.extend(f"slsa_sig:{e}" for e in sv.get("errors", []))

    valid = (
        schema_ok
        and pack_sha_ok
        and files_intact
        and cert_ok
        and (sig_ok is not False)
        and (slsa_sig_ok is not False)
        and not errors
    )
    return {
        "valid": valid,
        "schema": schema,
        "pack_sha256": recomputed_pack_sha,
        "checked_files": checked,
        "missing_files": missing_files,
        "tampered_files": tampered_files,
        "checks": {
            "schema": schema_ok,
            "pack_sha256": pack_sha_ok,
            "files_intact": files_intact,
            "verdict_certificate": cert_ok,
            "signature": sig_ok,
            "slsa_signature": slsa_sig_ok,
        },
        "errors": errors,
    }


def _run_self_check() -> int:
    import tempfile
    import time

    sample_env = {
        "verdict": {
            "decision": "block",
            "reasons": ["killchain.pe.packed_injector", "pe.injection.triplet"],
            "severity_counts": {"high": 2, "medium": 0, "low": 0, "info": 0},
            "budget_ok": True,
            "total_p90_s": 0.014,
        },
        "execution": {
            "plan_status": "ok",
            "steps": ["mmap_pe_imports", "detect_pe_injection_apis", "evaluate_verdict"],
            "elapsed_s": 0.002,
            "budget_s": 10.0,
            "predicted_p90_s": 0.014,
            "dag_depth": 3,
        },
        "findings": [
            {
                "rule": "killchain.pe.packed_injector",
                "severity": "high",
                "message": "Packed PE with injection APIs",
                "evidence": {"mitre": ["T1055", "T1027"]},
            },
            {
                "rule": "pe.injection.triplet",
                "severity": "high",
                "message": "VirtualAllocEx + WriteProcessMemory + CreateRemoteThread",
                "evidence": {"apis": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]},
            },
        ],
        "route": {
            "domain": "pe",
            "goals": ["(VerdictDoc, artifact)"],
            "rationale": "safety verdict",
        },
    }

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        sample_bin = root / "sample.exe"
        sample_bin.write_bytes(b"MZ" + b"\x90" * 1024)
        pack_dir = root / "audit_pack"
        kp = ed25519_signer.generate_keypair()
        kp_wrong = ed25519_signer.generate_keypair()

        t0 = time.perf_counter()
        built = build_audit_pack(
            sample_env,
            pack_dir,
            artifact_path=sample_bin,
            private_key_pem=kp["private_key_pem"],
            include_formal=False,
        )
        build_ms = (time.perf_counter() - t0) * 1e3

        t1 = time.perf_counter()
        ver_ok = verify_audit_pack(pack_dir, public_key_pem=kp["public_key_pem"])
        ver_ms = (time.perf_counter() - t1) * 1e3

        # Wrong key MUST fail
        ver_wrong_key = verify_audit_pack(pack_dir, public_key_pem=kp_wrong["public_key_pem"])

        # 1-byte tamper in attribution.json MUST fail
        attr_path = pack_dir / "attribution.json"
        orig_attr = attr_path.read_bytes()
        attr_path.write_bytes(orig_attr + b" ")
        ver_tamper = verify_audit_pack(pack_dir, public_key_pem=kp["public_key_pem"])
        attr_path.write_bytes(orig_attr)

        # Missing file MUST fail
        slsa_path = pack_dir / "slsa_provenance.json"
        slsa_path.unlink()
        ver_missing = verify_audit_pack(pack_dir, public_key_pem=kp["public_key_pem"])

    ok = (
        built["file_count"] >= 9
        and ver_ok["valid"]
        and ver_ok["checks"]["signature"] is True
        and ver_ok["checks"]["slsa_signature"] is True
        and not ver_wrong_key["valid"]
        and not ver_tamper["valid"]
        and "attribution.json" in ver_tamper["tampered_files"]
        and not ver_missing["valid"]
        and "slsa_provenance.json" in ver_missing["missing_files"]
    )
    print(
        f"SCHEMA={SCHEMA_VERSION} files={built['file_count']} "
        f"build={build_ms:.2f}ms verify={ver_ms:.2f}ms PASS={ok}"
    )
    return 0 if ok else 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build or verify an offline rewb.audit_pack.v1 directory.")
    parser.add_argument("envelope_json", nargs="?", default=None, help="Scan envelope JSON file")
    parser.add_argument("--out-dir", default=None, help="Output directory for audit pack")
    parser.add_argument("--artifact", default=None, help="Optional target artifact file path")
    parser.add_argument("--sign-key", default=None, help="Optional Ed25519 private key PEM file")
    parser.add_argument("--include-formal", action="store_true", help="Include Z3 formal proof in verdict certificate")
    parser.add_argument("--verify-dir", default=None, help="Verify an existing audit pack directory")
    parser.add_argument("--verify-pub", default=None, help="Optional Ed25519 public key PEM for verification")
    parser.add_argument("--self-check", action="store_true", help="Run standalone self-checks")
    args = parser.parse_args(argv)

    if args.self_check:
        return _run_self_check()
    if args.verify_dir:
        res = verify_audit_pack(args.verify_dir, public_key_pem=args.verify_pub)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["valid"] else 1
    if args.envelope_json and args.out_dir:
        env = json.loads(Path(args.envelope_json).read_text(encoding="utf-8"))
        out = build_audit_pack(
            env,
            args.out_dir,
            artifact_path=args.artifact,
            private_key_pem=args.sign_key,
            include_formal=args.include_formal,
        )
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0
    return _run_self_check()


if __name__ == "__main__":
    raise SystemExit(main())
