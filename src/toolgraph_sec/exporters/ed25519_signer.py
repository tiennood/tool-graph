"""ed25519_signer.py -- Ed25519 Signed Evidence Bundles & Policy Receipts (`rewb.attestation.v1`).

Provides cryptographic non-repudiation for `rewb.bundle.v1` evidence bundles,
`rewb.policy_eval.v1` policy receipts, `rewb.supply_chain_diff.v1` diffs, and
any canonical JSON triage artifact using lazy-loaded Ed25519 (`cryptography`).

Security & design invariants:
  * Lazy `importlib` loading behind `_CRYPTO_LOCK` (sub-ms cold module import).
  * Domain-separated Ed25519 signing over `b"rewb.attestation.v1\\x00" + canonical_json`.
  * Private keys written atomically with `0o600` permissions (never logged).
  * Verifying an attested `rewb.bundle.v1` automatically chains into
    `evidence_bundle.verify_evidence_bundle()` (and optional `target_path` file
    hash verification) so tampering even with a recomputed Merkle root fails.
"""
import base64
import hashlib
import importlib
import json
import os
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import evidence_bundle

__all__ = [
    "ALGORITHM",
    "SCHEMA_VERSION",
    "generate_keypair",
    "load_attestation",
    "public_key_fingerprint",
    "save_attestation",
    "sign_payload",
    "verify_attestation",
]

SCHEMA_VERSION = "rewb.attestation.v1"
ALGORITHM = "Ed25519"
_SIGNING_DOMAIN = b"rewb.attestation.v1\x00"

_CRYPTO_LOCK = threading.Lock()
_CRYPTO_CACHE: tuple[Any, Any] | None = None


def _load_crypto() -> tuple[Any, Any]:
    """Lazily import `ed25519` and `serialization` from `cryptography`."""
    global _CRYPTO_CACHE
    if _CRYPTO_CACHE is not None:
        return _CRYPTO_CACHE
    with _CRYPTO_LOCK:
        if _CRYPTO_CACHE is None:
            ed25519 = importlib.import_module("cryptography.hazmat.primitives.asymmetric.ed25519")
            serialization = importlib.import_module("cryptography.hazmat.primitives.serialization")
            _CRYPTO_CACHE = (ed25519, serialization)
        return _CRYPTO_CACHE


def _read_pem_bytes(pem_or_path: str | bytes | Path) -> bytes:
    if isinstance(pem_or_path, Path):
        return pem_or_path.read_bytes()
    if isinstance(pem_or_path, bytes):
        return pem_or_path
    if isinstance(pem_or_path, str):
        if "-----BEGIN " in pem_or_path:
            return pem_or_path.encode("utf-8")
        candidate = Path(pem_or_path)
        if candidate.is_file():
            return candidate.read_bytes()
        return pem_or_path.encode("utf-8")
    raise TypeError(f"expected PEM str/bytes or Path, got {type(pem_or_path).__name__}")


def _spki_fingerprint(public_key: Any, serialization: Any) -> str:
    spki = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(spki).hexdigest()


def public_key_fingerprint(public_key_pem: str | bytes | Path) -> str:
    """Return the deterministic SHA-256 hex fingerprint of an Ed25519 public key (SPKI DER)."""
    ed25519, serialization = _load_crypto()
    pub = serialization.load_pem_public_key(_read_pem_bytes(public_key_pem))
    if not isinstance(pub, ed25519.Ed25519PublicKey):
        raise ValueError(f"expected Ed25519 public key, got {type(pub).__name__}")
    return _spki_fingerprint(pub, serialization)


def _write_atomic(dest: Path, data: bytes, *, mode: int) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f"{dest.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        with open(tmp, "wb") as handle:
            handle.write(data)
        try:
            os.chmod(tmp, mode)
        except OSError:
            pass
        os.replace(tmp, dest)
    except OSError:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def generate_keypair(
    out_dir: str | Path | None = None,
    *,
    prefix: str = "rewb_ed25519",
    overwrite: bool = False,
) -> dict[str, Any]:
    """Generate an Ed25519 keypair, returning PEM strings or writing `0o600` PEM files to `out_dir`."""
    ed25519, serialization = _load_crypto()
    priv = ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_id = _spki_fingerprint(pub, serialization)[:16]

    if out_dir is None:
        return {
            "schema_version": SCHEMA_VERSION,
            "algorithm": ALGORITHM,
            "key_id": key_id,
            "private_key_pem": priv_pem.decode("ascii"),
            "public_key_pem": pub_pem.decode("ascii"),
        }

    base = Path(out_dir)
    priv_path = base / f"{prefix}.key.pem"
    pub_path = base / f"{prefix}.pub.pem"
    if not overwrite and (priv_path.exists() or pub_path.exists()):
        raise FileExistsError(f"keypair already exists in {base} (pass overwrite=True to replace)")
    _write_atomic(priv_path, priv_pem, mode=0o600)
    _write_atomic(pub_path, pub_pem, mode=0o644)
    return {
        "schema_version": SCHEMA_VERSION,
        "algorithm": ALGORITHM,
        "key_id": key_id,
        "private_key_path": str(priv_path),
        "public_key_path": str(pub_path),
        "public_key_pem": pub_pem.decode("ascii"),
    }


def sign_payload(
    payload: dict[str, Any],
    private_key_pem: str | bytes | Path,
    *,
    key_id: str | None = None,
    signed_at: str | None = None,
) -> dict[str, Any]:
    """Sign any canonical JSON-serializable `payload` dict with Ed25519 (non-mutating)."""
    if not isinstance(payload, dict):
        raise TypeError(f"sign_payload expected dict payload, got {type(payload).__name__}")
    ed25519, serialization = _load_crypto()
    priv = serialization.load_pem_private_key(_read_pem_bytes(private_key_pem), password=None)
    if not isinstance(priv, ed25519.Ed25519PrivateKey):
        raise ValueError(f"expected Ed25519 private key, got {type(priv).__name__}")

    derived_key_id = _spki_fingerprint(priv.public_key(), serialization)[:16]
    canon = evidence_bundle.canonical_json_bytes(payload)
    payload_sha256 = hashlib.sha256(canon).hexdigest()
    sig_raw = priv.sign(_SIGNING_DOMAIN + canon)
    sig_b64 = base64.urlsafe_b64encode(sig_raw).decode("ascii").rstrip("=")
    ts = signed_at or datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")

    return {
        "schema_version": SCHEMA_VERSION,
        "algorithm": ALGORITHM,
        "key_id": key_id if key_id is not None else derived_key_id,
        "signed_at": ts,
        "payload_sha256": payload_sha256,
        "signature_b64": sig_b64,
        "payload": payload,
    }


def save_attestation(envelope: dict[str, Any], out_path: str | Path) -> Path:
    """Atomically save a signed attestation envelope JSON file."""
    dest = Path(out_path)
    _write_atomic(dest, evidence_bundle.canonical_json_bytes(envelope), mode=0o644)
    return dest


def load_attestation(path: str | Path) -> dict[str, Any]:
    """Load a signed attestation envelope JSON file from disk."""
    data = json.loads(Path(path).read_bytes().decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("attestation envelope root must be a JSON object")
    return data


def _coerce_envelope(envelope: dict[str, Any] | bytes | str | Path) -> dict[str, Any]:
    if isinstance(envelope, dict):
        return envelope
    if isinstance(envelope, Path):
        return load_attestation(envelope)
    if isinstance(envelope, (bytes, bytearray, memoryview)):
        data = json.loads(bytes(envelope).decode("utf-8"))
    elif isinstance(envelope, str):
        candidate = Path(envelope)
        if not envelope.lstrip().startswith("{") and candidate.is_file():
            data = load_attestation(candidate)
        else:
            data = json.loads(envelope)
    else:
        raise TypeError(f"unsupported attestation envelope type: {type(envelope).__name__}")
    if not isinstance(data, dict):
        raise ValueError("attestation envelope root must be a JSON object")
    return data


def verify_attestation(
    envelope: dict[str, Any] | bytes | str | Path,
    public_key_pem: str | bytes | Path,
    *,
    target_path: str | Path | None = None,
) -> dict[str, Any]:
    """Verify an Ed25519 attestation envelope (and inner `rewb.bundle.v1` Merkle/artifact integrity)."""
    errors: list[str] = []
    try:
        data = _coerce_envelope(envelope)
    except Exception as exc:
        return {
            "valid": False,
            "schema_version": "",
            "algorithm": "",
            "key_id": "",
            "signer_key_id": "",
            "payload_sha256": "",
            "checks": {"schema": False, "payload_sha256": False, "signature": False, "bundle": None},
            "bundle_verification": None,
            "errors": [f"invalid_envelope:{exc}"],
        }

    schema = str(data.get("schema_version") or "")
    algo = str(data.get("algorithm") or "")
    claimed_key_id = str(data.get("key_id") or "")
    claimed_sha = str(data.get("payload_sha256") or "")
    sig_b64 = data.get("signature_b64")
    payload = data.get("payload")

    schema_ok = schema == SCHEMA_VERSION and algo == ALGORITHM
    if schema != SCHEMA_VERSION:
        errors.append(f"unexpected_schema:{schema}")
    if algo != ALGORITHM:
        errors.append(f"unexpected_algorithm:{algo}")
    if not isinstance(payload, dict):
        errors.append("missing_or_invalid_payload")
        return {
            "valid": False,
            "schema_version": schema,
            "algorithm": algo,
            "key_id": claimed_key_id,
            "signer_key_id": "",
            "payload_sha256": "",
            "checks": {"schema": schema_ok, "payload_sha256": False, "signature": False, "bundle": None},
            "bundle_verification": None,
            "errors": errors,
        }

    canon = evidence_bundle.canonical_json_bytes(payload)
    actual_sha = hashlib.sha256(canon).hexdigest()
    sha_ok = claimed_sha == actual_sha
    if not sha_ok:
        errors.append("payload_sha256_mismatch")

    signer_key_id = ""
    sig_ok = False
    key_id_ok = False
    try:
        ed25519, serialization = _load_crypto()
        pub = serialization.load_pem_public_key(_read_pem_bytes(public_key_pem))
        if not isinstance(pub, ed25519.Ed25519PublicKey):
            errors.append(f"invalid_public_key_type:{type(pub).__name__}")
        else:
            signer_key_id = _spki_fingerprint(pub, serialization)[:16]
            key_id_ok = bool(claimed_key_id) and (
                claimed_key_id == signer_key_id or not claimed_key_id
            )
            if not isinstance(sig_b64, str) or not sig_b64:
                errors.append("missing_signature")
            else:
                padded = sig_b64 + ("=" * (-len(sig_b64) % 4))
                sig_raw = base64.urlsafe_b64decode(padded.encode("ascii"))
                pub.verify(sig_raw, _SIGNING_DOMAIN + canon)
                sig_ok = True
    except Exception as exc:
        errors.append(f"signature_verification_failed:{type(exc).__name__}")

    bundle_ok: bool | None = None
    bundle_ver: dict[str, Any] | None = None
    payload_schema = payload.get("schema_version") or payload.get("schema")
    if payload_schema == evidence_bundle.SCHEMA_VERSION:
        bundle_ver = evidence_bundle.verify_evidence_bundle(payload, target_path=target_path)
        bundle_ok = bool(bundle_ver.get("valid"))
        if not bundle_ok:
            for err in bundle_ver.get("errors", []):
                errors.append(f"bundle:{err}")

    valid = schema_ok and sha_ok and sig_ok and (bundle_ok is not False) and len(errors) == 0
    return {
        "valid": valid,
        "schema_version": schema,
        "algorithm": algo,
        "key_id": claimed_key_id,
        "signer_key_id": signer_key_id,
        "payload_sha256": actual_sha,
        "checks": {
            "schema": schema_ok,
            "payload_sha256": sha_ok,
            "signature": sig_ok,
            "ed25519_signature": sig_ok,
            "key_id": key_id_ok,
            "bundle": bundle_ok,
            "bundle_merkle": bundle_ok,
        },
        "bundle_verification": bundle_ver,
        "errors": errors,
    }


if __name__ == "__main__":
    import copy
    import statistics
    import tempfile
    import time

    sample_result = {
        "verdict": {
            "decision": "block",
            "reasons": ["killchain.pe.packed_injector"],
            "severity_counts": {"high": 1, "medium": 0, "low": 0, "info": 0},
            "budget_ok": True,
            "total_p90_s": 0.012,
        },
        "execution": {
            "plan_status": "ok",
            "steps": ["mmap_pe_imports", "detect_pe_injection_apis"],
            "elapsed_s": 0.002,
            "budget_s": 10.0,
            "predicted_p90_s": 0.012,
            "dag_depth": 2,
        },
        "findings": [
            {
                "rule": "killchain.pe.packed_injector",
                "severity": "high",
                "message": "Packed PE with injection APIs",
                "evidence": {"mitre": ["T1055"]},
            }
        ],
        "route": {"domain": "pe", "goals": ["(VerdictDoc, artifact)"], "rationale": "safety"},
    }

    with tempfile.TemporaryDirectory() as td:
        sample_file = Path(td) / "sample.exe"
        sample_file.write_bytes(b"MZ" + b"\x90" * 2048)

        # 1. Keygen (both in-memory and disk 0o600)
        kp_mem = generate_keypair()
        kp_disk = generate_keypair(Path(td) / "keys")
        assert Path(kp_disk["private_key_path"]).is_file()
        assert Path(kp_disk["public_key_path"]).is_file()

        # 2. Export bundle + sign + save + verify offline (with target_path)
        bundle = evidence_bundle.export_evidence_bundle(
            sample_result, sample_file, include_sarif=False, include_stix=False
        )
        signed = sign_payload(bundle, kp_disk["private_key_path"])
        saved_path = save_attestation(signed, Path(td) / "signed.attestation.json")
        v_ok = verify_attestation(saved_path, kp_disk["public_key_path"], target_path=sample_file)

        # 3. Tamper payload + recompute Merkle root + recompute payload_sha256 -> Ed25519 MUST reject!
        tampered = copy.deepcopy(signed)
        tampered["payload"]["sections"]["verdict"]["decision"] = "allow"
        tampered["payload"]["integrity"] = evidence_bundle.compute_merkle_integrity(
            tampered["payload"]["sections"]
        )
        tampered["payload_sha256"] = hashlib.sha256(
            evidence_bundle.canonical_json_bytes(tampered["payload"])
        ).hexdigest()
        v_tampered = verify_attestation(tampered, kp_disk["public_key_path"])
        tamper_caught = not v_tampered["valid"] and not v_tampered["checks"]["signature"]

        # 4. Wrong public key MUST reject!
        v_wrong_key = verify_attestation(signed, kp_mem["public_key_pem"])
        wrong_key_caught = not v_wrong_key["valid"] and not v_wrong_key["checks"]["signature"]

        # 5. Micro-benchmark sign + verify latency (100 reps)
        sign_us, ver_us = [], []
        for _ in range(100):
            t0 = time.perf_counter()
            env = sign_payload(bundle, kp_mem["private_key_pem"])
            sign_us.append((time.perf_counter() - t0) * 1e6)
            t1 = time.perf_counter()
            vr = verify_attestation(env, kp_mem["public_key_pem"])
            ver_us.append((time.perf_counter() - t1) * 1e6)
            assert vr["valid"]

        ok = v_ok["valid"] and all(v_ok["checks"].values()) and tamper_caught and wrong_key_caught
        print(
            f"SCHEMA={SCHEMA_VERSION} ALGO={ALGORITHM} "
            f"sign={statistics.median(sign_us):.1f}us verify={statistics.median(ver_us):.1f}us "
            f"key_id={kp_disk['key_id'][:16]} PASS={ok}"
        )
        if not ok:
            raise SystemExit(1)
