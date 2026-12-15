"""verdict_certificate.py -- Self-Contained Proof-Carrying Verdict Certificates (`rewb.verdict_cert.v1`).

Produces an offline-verifiable, PII-free verdict certificate combining:
  * Canonical verdict and basename-only artifact identity (`sha256` + optional `blake3`)
  * Proof-carrying counterfactual explanation (`counterfactual_explainer.explain_verdict_counterfactual`)
  * RFC 6962 Merkle integrity root (`evidence_bundle.export_evidence_bundle`)
  * Optional Z3 SMT formal kill-chain proof summary (`convergence_formal_verifier.verify_all_theorems`)
  * Domain-separated canonical `certificate_sha256` and optional Ed25519 attestation (`ed25519_signer`)

Zero hand-tuned weights, zero hardcoded TOOL_P90 floats, zero PII.

    python verdict_certificate.py <envelope.json> [--out cert.json]
    python verdict_certificate.py --verify cert.json [--target FILE]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import threading
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import counterfactual_explainer
import ed25519_signer
import evidence_bundle

__all__ = [
    "SCHEMA_VERSION",
    "build_verdict_certificate",
    "load_verdict_certificate",
    "main",
    "save_verdict_certificate",
    "sign_verdict_certificate",
    "verify_signed_verdict_certificate",
    "verify_verdict_certificate",
]

SCHEMA_VERSION = "rewb.verdict_cert.v1"
_CERT_DOMAIN = b"rewb.verdict_cert.v1\x00"
_LEAF_PREFIX = b"\x00"
_NODE_PREFIX = b"\x01"


def _sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _merkle_fold_sha256(digests: list[bytes]) -> str:
    if not digests:
        return hashlib.sha256(b"").hexdigest()
    level = list(digests)
    while len(level) > 1:
        nxt: list[bytes] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else left
            nxt.append(_sha256_bytes(_NODE_PREFIX + left + right))
        level = nxt
    return level[0].hex()


def _extract_artifact_info(
    envelope: Mapping[str, Any],
    artifact_path: str | Path | None,
) -> dict[str, Any]:
    """Return portable, PII-free artifact identity (basename + sha256 only)."""
    route = envelope.get("route") if isinstance(envelope.get("route"), Mapping) else {}
    domain = str(route.get("domain") or "unknown")

    if artifact_path is not None:
        path = Path(artifact_path)
        if path.is_file():
            hashed = evidence_bundle.hash_artifact(path)
            return {
                "basename": hashed["basename"],
                "size_bytes": hashed["size_bytes"],
                "sha256": hashed["sha256"],
                "blake3": hashed["blake3"],
                "domain": domain,
            }
        basename = path.name
    else:
        basename = ""

    raw_art = envelope.get("artifact") if isinstance(envelope.get("artifact"), Mapping) else {}
    if not basename:
        raw_name = raw_art.get("basename") or raw_art.get("name") or route.get("file") or ""
        basename = Path(str(raw_name)).name if raw_name else "unknown"

    sha256_hex = raw_art.get("sha256")
    if not isinstance(sha256_hex, str) or len(sha256_hex) != 64:
        sha256_hex = None
        findings = envelope.get("findings")
        if isinstance(findings, list):
            for item in findings:
                ev = item.get("evidence") if isinstance(item, Mapping) else None
                if isinstance(ev, Mapping):
                    cand = ev.get("sha256")
                    if isinstance(cand, str) and len(cand) == 64:
                        sha256_hex = cand.lower()
                        break

    out: dict[str, Any] = {
        "basename": basename,
        "sha256": sha256_hex,
        "domain": domain,
    }
    if isinstance(raw_art.get("size_bytes"), int):
        out["size_bytes"] = raw_art["size_bytes"]
    if isinstance(raw_art.get("blake3"), str):
        out["blake3"] = raw_art["blake3"]
    return out


def _build_formal_summary() -> dict[str, Any]:
    import convergence_formal_verifier as CFV  # noqa: PLC0415

    report = CFV.verify_all_theorems(include_live_lattice=True)
    theorems_raw = report.get("theorems") if isinstance(report.get("theorems"), Mapping) else {}
    theorem_flags = {
        str(name): bool(val.get("proved", False))
        for name, val in theorems_raw.items()
        if isinstance(val, Mapping)
    }
    return {
        "schema_version": str(report.get("schema_version") or "rewb.formal_proof.v1"),
        "solver": str(report.get("solver") or "z3"),
        "all_theorems_proved": bool(report.get("all_theorems_proved", False)),
        "rules_proved": int(report.get("rules_proved", 0) or 0),
        "theorems": theorem_flags,
        "elapsed_ms": float(report.get("elapsed_ms", 0.0) or 0.0),
    }


def _compute_certificate_sha256(body: Mapping[str, Any]) -> str:
    canon = evidence_bundle.canonical_json_bytes(body)
    return hashlib.sha256(_CERT_DOMAIN + canon).hexdigest()


def build_verdict_certificate(
    envelope: Mapping[str, Any],
    *,
    artifact_path: str | Path | None = None,
    include_formal: bool = True,
    include_runner_ups: bool = True,
    created_at: str | None = None,
) -> dict[str, Any]:
    """Build a self-contained Proof-Carrying Verdict Certificate (`rewb.verdict_cert.v1`)."""
    if not isinstance(envelope, Mapping):
        raise TypeError(f"expected scan envelope mapping, got {type(envelope).__name__}")

    env_dict = dict(envelope)
    ts = created_at or datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
    target_for_bundle = (
        Path(artifact_path)
        if artifact_path is not None and Path(artifact_path).is_file()
        else None
    )

    artifact = _extract_artifact_info(env_dict, artifact_path)
    counterfactual = counterfactual_explainer.explain_verdict_counterfactual(
        env_dict,
        include_runner_ups=include_runner_ups,
    )
    bundle = evidence_bundle.export_evidence_bundle(
        env_dict,
        target_path=target_for_bundle,
        include_counterfactual=False,
        include_sarif=False,
        include_stix=False,
        created_at=ts,
    )
    verdict = dict(bundle["sections"]["verdict"])
    merkle = dict(bundle["integrity"])
    formal_proof = _build_formal_summary() if include_formal else None

    body: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "created_at": ts,
        "artifact": artifact,
        "verdict": verdict,
        "counterfactual": counterfactual,
        "merkle": merkle,
        "formal_proof": formal_proof,
    }
    cert_sha256 = _compute_certificate_sha256(body)
    return {
        **body,
        "certificate_sha256": cert_sha256,
    }


def _coerce_cert(cert: Mapping[str, Any] | str | bytes | Path) -> dict[str, Any]:
    if isinstance(cert, Path):
        data = json.loads(cert.read_text(encoding="utf-8"))
    elif isinstance(cert, bytes):
        data = json.loads(cert.decode("utf-8"))
    elif isinstance(cert, str):
        candidate = Path(cert)
        if not cert.lstrip().startswith("{") and candidate.is_file():
            data = json.loads(candidate.read_text(encoding="utf-8"))
        else:
            data = json.loads(cert)
    elif isinstance(cert, Mapping):
        data = dict(cert)
    else:
        raise TypeError(f"unsupported certificate type: {type(cert).__name__}")
    if not isinstance(data, dict):
        raise ValueError("verdict certificate root must be a JSON object")
    return data


def verify_verdict_certificate(
    cert: Mapping[str, Any] | str | bytes | Path,
    *,
    target_path: str | Path | None = None,
) -> dict[str, Any]:
    """Verify a Proof-Carrying Verdict Certificate offline (fail-closed)."""
    errors: list[str] = []
    try:
        doc = _coerce_cert(cert)
    except Exception as exc:
        return {
            "valid": False,
            "checks": {
                "schema": False,
                "certificate_sha256": False,
                "merkle_root": False,
                "verdict_leaf_binding": False,
                "verdict_counterfactual_consistency": False,
                "formal_proof": False,
            },
            "certificate_sha256": None,
            "decision": None,
            "errors": [f"invalid certificate payload: {exc}"],
        }

    # 1. Schema check
    schema_ok = doc.get("schema_version") == SCHEMA_VERSION
    if not schema_ok:
        errors.append(f"unexpected schema_version: {doc.get('schema_version')!r}")

    # 2. Canonical certificate_sha256 check
    claimed_sha = doc.get("certificate_sha256")
    body = {k: v for k, v in doc.items() if k != "certificate_sha256"}
    expected_sha = _compute_certificate_sha256(body)
    cert_sha_ok = isinstance(claimed_sha, str) and claimed_sha == expected_sha
    if not cert_sha_ok:
        errors.append("certificate_sha256 mismatch (certificate tampered)")

    # 3. Inner RFC 6962 Merkle root consistency check
    merkle = doc.get("merkle")
    merkle_ok = False
    verdict_leaf_ok = False
    if isinstance(merkle, Mapping):
        leaf_order = merkle.get("leaf_order")
        leaf_sha = merkle.get("leaf_sha256")
        claimed_root = merkle.get("merkle_root_sha256")
        if (
            isinstance(leaf_order, list)
            and leaf_order
            and isinstance(leaf_sha, Mapping)
            and isinstance(claimed_root, str)
        ):
            try:
                digests = [bytes.fromhex(str(leaf_sha[name])) for name in leaf_order]
                recomputed_root = _merkle_fold_sha256(digests)
                merkle_ok = recomputed_root == claimed_root
                if not merkle_ok:
                    errors.append("merkle_root_sha256 does not match leaf_sha256 tree")
            except (KeyError, ValueError) as exc:
                errors.append(f"malformed merkle leaf_sha256: {exc}")

            # 4. Bind cert["verdict"] directly to RFC 6962 "verdict" leaf hash
            verdict_leaf_claimed = leaf_sha.get("verdict")
            verdict_obj = doc.get("verdict")
            if isinstance(verdict_leaf_claimed, str) and isinstance(verdict_obj, Mapping):
                canon_v = evidence_bundle.canonical_json_bytes(dict(verdict_obj))
                recomputed_v_leaf = hashlib.sha256(_LEAF_PREFIX + b"verdict\x00" + canon_v).hexdigest()
                verdict_leaf_ok = recomputed_v_leaf == verdict_leaf_claimed
                if not verdict_leaf_ok:
                    errors.append("verdict section does not match merkle leaf_sha256['verdict']")
            else:
                errors.append("missing verdict section or merkle verdict leaf")
        else:
            errors.append("incomplete merkle integrity structure")
    else:
        errors.append("missing merkle section")

    # 5. Verdict <-> counterfactual decision consistency
    verdict_obj = doc.get("verdict") if isinstance(doc.get("verdict"), Mapping) else {}
    cf_obj = doc.get("counterfactual") if isinstance(doc.get("counterfactual"), Mapping) else {}
    cf_inner = cf_obj.get("counterfactual") if isinstance(cf_obj.get("counterfactual"), Mapping) else {}
    v_dec = verdict_obj.get("decision")
    cf_dec = cf_inner.get("current_decision")
    consistency_ok = isinstance(v_dec, str) and isinstance(cf_dec, str) and v_dec == cf_dec
    if not consistency_ok:
        errors.append(f"verdict decision {v_dec!r} != counterfactual decision {cf_dec!r}")

    # 6. Optional formal proof check
    formal_obj = doc.get("formal_proof")
    if formal_obj is None:
        formal_ok = True
    elif isinstance(formal_obj, Mapping):
        theorems = formal_obj.get("theorems")
        theorems_ok = isinstance(theorems, Mapping) and bool(theorems) and all(bool(v) for v in theorems.values())
        formal_ok = bool(formal_obj.get("all_theorems_proved") is True) and theorems_ok
        if not formal_ok:
            errors.append("embedded formal_proof is not all_theorems_proved=True")
    else:
        formal_ok = False
        errors.append("malformed formal_proof section")

    checks: dict[str, bool] = {
        "schema": schema_ok,
        "certificate_sha256": cert_sha_ok,
        "merkle_root": merkle_ok,
        "verdict_leaf_binding": verdict_leaf_ok,
        "verdict_counterfactual_consistency": consistency_ok,
        "formal_proof": formal_ok,
    }

    # 7. Optional target file hash binding
    if target_path is not None:
        artifact = doc.get("artifact") if isinstance(doc.get("artifact"), Mapping) else {}
        claimed_art_sha = artifact.get("sha256")
        if not isinstance(claimed_art_sha, str) or len(claimed_art_sha) != 64:
            checks["artifact_hash"] = False
            errors.append("certificate artifact.sha256 missing; cannot bind target_path")
        else:
            try:
                actual = evidence_bundle.hash_artifact(target_path)
                art_ok = actual["sha256"] == claimed_art_sha
                checks["artifact_hash"] = art_ok
                if not art_ok:
                    errors.append("target_path SHA-256 does not match certificate artifact.sha256")
            except OSError as exc:
                checks["artifact_hash"] = False
                errors.append(f"failed to hash target_path: {exc}")

    return {
        "valid": all(checks.values()),
        "checks": checks,
        "certificate_sha256": claimed_sha if isinstance(claimed_sha, str) else None,
        "decision": v_dec if isinstance(v_dec, str) else None,
        "errors": errors,
    }


def sign_verdict_certificate(
    cert: Mapping[str, Any],
    private_key_pem: str | bytes | Path,
    *,
    key_id: str | None = None,
) -> dict[str, Any]:
    """Sign a verdict certificate with Ed25519 via `ed25519_signer.sign_payload`."""
    return ed25519_signer.sign_payload(dict(cert), private_key_pem, key_id=key_id)


def verify_signed_verdict_certificate(
    signed_envelope: Mapping[str, Any] | str | bytes,
    public_key_pem: str | bytes | Path,
    *,
    target_path: str | Path | None = None,
) -> dict[str, Any]:
    """Verify both the Ed25519 attestation AND the inner `rewb.verdict_cert.v1` certificate."""
    att = ed25519_signer.verify_attestation(signed_envelope, public_key_pem)
    errors = list(att.get("errors", []))
    checks = dict(att.get("checks", {}))

    payload: Any = None
    if isinstance(signed_envelope, Mapping):
        payload = signed_envelope.get("payload")
    elif isinstance(signed_envelope, (str, bytes)):
        try:
            raw = signed_envelope.decode("utf-8") if isinstance(signed_envelope, bytes) else signed_envelope
            parsed = json.loads(raw)
            if isinstance(parsed, Mapping):
                payload = parsed.get("payload")
        except Exception:
            payload = None

    cert_res = (
        verify_verdict_certificate(payload, target_path=target_path)
        if isinstance(payload, Mapping)
        else {"valid": False, "checks": {}, "errors": ["missing inner certificate payload"]}
    )
    checks["certificate_valid"] = bool(cert_res.get("valid", False))
    for k, v in (cert_res.get("checks") or {}).items():
        checks[f"cert_{k}"] = bool(v)
    errors.extend(cert_res.get("errors", []))

    return {
        "valid": bool(att.get("valid", False)) and bool(cert_res.get("valid", False)),
        "checks": checks,
        "key_id": att.get("key_id"),
        "certificate_sha256": cert_res.get("certificate_sha256"),
        "decision": cert_res.get("decision"),
        "errors": errors,
    }


def save_verdict_certificate(cert: Mapping[str, Any], out_path: str | Path) -> Path:
    """Atomically write a verdict certificate JSON file."""
    dest = Path(out_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f"{dest.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    raw = evidence_bundle.canonical_json_bytes(dict(cert))
    try:
        with open(tmp, "wb") as handle:
            handle.write(raw)
        os.replace(tmp, dest)
    except OSError:
        tmp.unlink(missing_ok=True)
        raise
    return dest


def load_verdict_certificate(cert_path: str | Path) -> dict[str, Any]:
    """Load a verdict certificate JSON file from disk."""
    return _coerce_cert(Path(cert_path))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build or verify a Proof-Carrying Verdict Certificate (rewb.verdict_cert.v1).",
    )
    parser.add_argument("envelope", nargs="?", help="Path to a tool-graph scan envelope JSON file.")
    parser.add_argument("--artifact", help="Optional target file path to hash into the certificate.")
    parser.add_argument("--no-formal", action="store_true", help="Omit Z3 formal proof summary.")
    parser.add_argument("--no-runner-ups", action="store_true", help="Omit runner-up plan search.")
    parser.add_argument("--verify", dest="verify_path", help="Verify an existing certificate JSON file.")
    parser.add_argument("--target", help="Optional artifact file to verify against certificate SHA-256.")
    parser.add_argument("--sign-key", help="Optional Ed25519 private key PEM path to sign the certificate.")
    parser.add_argument("--verify-pub", help="Optional Ed25519 public key PEM path for verifying a signed certificate.")
    parser.add_argument("--out", help="Optional output file path for the certificate JSON.")
    args = parser.parse_args(argv)

    if args.verify_path:
        raw_text = Path(args.verify_path).read_text(encoding="utf-8")
        if args.verify_pub:
            res = verify_signed_verdict_certificate(raw_text, Path(args.verify_pub), target_path=args.target)
        else:
            res = verify_verdict_certificate(raw_text, target_path=args.target)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["valid"] else 1

    if not args.envelope:
        parser.error("provide <envelope.json> to build a certificate or --verify <cert.json>")

    env_data = json.loads(Path(args.envelope).read_text(encoding="utf-8"))
    cert = build_verdict_certificate(
        env_data,
        artifact_path=args.artifact,
        include_formal=not args.no_formal,
        include_runner_ups=not args.no_runner_ups,
    )
    output_obj: dict[str, Any] = (
        sign_verdict_certificate(cert, Path(args.sign_key)) if args.sign_key else cert
    )
    if args.out:
        save_verdict_certificate(output_obj, args.out)
    print(json.dumps(output_obj, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
