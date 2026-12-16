"""k_of_n_threshold_signer.py -- M-of-N Multi-Party Ed25519 Quorum Approval (`rewb.quorum_sig.v1`).

Provides fail-closed M-of-N cryptographic quorum signing and verification over
canonical JSON payloads (e.g. `rewb.bundle.v1`, `rewb.policy_eval.v1`,
`rewb.repro.v1`) by reusing `ed25519_signer.py` and `evidence_bundle.py`:
  * Domain-separated Ed25519 signing: `b"rewb.quorum_sig.v1\\x00" + canonical_json`
  * Strictly enforces `>= M` DISTINCT valid Ed25519 signatures from trusted keys
  * Explicitly rejects duplicate signers trying to satisfy `M >= 2`, unknown
    keys, invalid signatures, and 1-byte payload tampering.

Zero hand-tuned weights, zero duplicated crypto, zero local PII.
"""
import argparse
import base64
import copy
import hashlib
import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import ed25519_signer
import evidence_bundle

__all__ = [
    "ALGORITHM",
    "SCHEMA_VERSION",
    "add_quorum_signature",
    "create_quorum_envelope",
    "verify_quorum_envelope",
]

SCHEMA_VERSION = "rewb.quorum_sig.v1"
ALGORITHM = "Ed25519"
_SIGNING_DOMAIN = b"rewb.quorum_sig.v1\x00"


def create_quorum_envelope(
    payload: dict[str, Any],
    threshold: int,
    *,
    authorized_key_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Create an unsigned M-of-N Ed25519 quorum envelope around `payload`."""
    if not isinstance(payload, dict):
        raise TypeError(f"create_quorum_envelope expected dict payload, got {type(payload).__name__}")
    if isinstance(threshold, bool) or not isinstance(threshold, int) or threshold < 1:
        raise ValueError(f"threshold must be an int >= 1, got {threshold!r}")

    auth_ids: list[str] | None = None
    if authorized_key_ids is not None:
        auth_ids = sorted({str(k).strip() for k in authorized_key_ids if str(k).strip()})
        if threshold > len(auth_ids):
            raise ValueError(
                f"threshold ({threshold}) cannot exceed authorized_key_ids count ({len(auth_ids)})"
            )

    canon = evidence_bundle.canonical_json_bytes(payload)
    payload_sha256 = hashlib.sha256(canon).hexdigest()
    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "algorithm": ALGORITHM,
        "threshold": threshold,
        "authorized_key_ids": auth_ids,
        "payload_sha256": payload_sha256,
        "payload": payload,
        "signatures": [],
    }


def add_quorum_signature(
    envelope: dict[str, Any],
    private_key_pem: bytes | str | Path,
    *,
    signer_id: str | None = None,
    signed_at: str | None = None,
) -> dict[str, Any]:
    """Sign `envelope` with an Ed25519 private key and return a new updated envelope (non-mutating)."""
    if not isinstance(envelope, dict) or not isinstance(envelope.get("payload"), dict):
        raise ValueError("invalid quorum envelope: missing dict payload")
    payload = envelope["payload"]
    canon = evidence_bundle.canonical_json_bytes(payload)
    actual_sha = hashlib.sha256(canon).hexdigest()
    if envelope.get("payload_sha256") != actual_sha:
        raise ValueError("refusing to sign envelope with mismatched payload_sha256")

    ed25519, serialization = ed25519_signer._load_crypto()
    priv = serialization.load_pem_private_key(ed25519_signer._read_pem_bytes(private_key_pem), password=None)
    if not isinstance(priv, ed25519.Ed25519PrivateKey):
        raise ValueError(f"expected Ed25519 private key, got {type(priv).__name__}")

    key_id = ed25519_signer._spki_fingerprint(priv.public_key(), serialization)[:16]
    auth_ids = envelope.get("authorized_key_ids")
    if isinstance(auth_ids, list) and key_id not in auth_ids:
        raise ValueError(f"key_id {key_id!r} is not in authorized_key_ids")

    existing_sigs = list(envelope.get("signatures") or [])
    if any(isinstance(s, dict) and s.get("key_id") == key_id for s in existing_sigs):
        raise ValueError(f"duplicate signature by key_id {key_id!r}")

    sig_raw = priv.sign(_SIGNING_DOMAIN + canon)
    sig_b64 = base64.urlsafe_b64encode(sig_raw).decode("ascii").rstrip("=")
    ts = signed_at or datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")

    updated = dict(envelope)
    updated["signatures"] = [
        *existing_sigs,
        {
            "key_id": key_id,
            "signer_id": signer_id if signer_id is not None else key_id,
            "signed_at": ts,
            "signature_b64": sig_b64,
        },
    ]
    return updated


def _load_trusted_keys(
    trusted_public_keys: Mapping[str, bytes | str | Path] | Sequence[bytes | str | Path],
) -> dict[str, Any]:
    ed25519, serialization = ed25519_signer._load_crypto()
    raw_items = list(trusted_public_keys.values()) if isinstance(trusted_public_keys, Mapping) else list(trusted_public_keys)
    key_map: dict[str, Any] = {}
    for item in raw_items:
        pub = serialization.load_pem_public_key(ed25519_signer._read_pem_bytes(item))
        if not isinstance(pub, ed25519.Ed25519PublicKey):
            raise ValueError(f"expected Ed25519 public key, got {type(pub).__name__}")
        kid = ed25519_signer._spki_fingerprint(pub, serialization)[:16]
        key_map[kid] = pub
    return key_map


def verify_quorum_envelope(
    envelope: dict[str, Any] | bytes | str | Path,
    trusted_public_keys: Mapping[str, bytes | str | Path] | Sequence[bytes | str | Path],
    *,
    min_threshold: int | None = None,
) -> dict[str, Any]:
    """Fail-closed M-of-N verification requiring >= threshold distinct valid Ed25519 signatures."""
    errors: list[str] = []
    if isinstance(envelope, Path):
        data = json.loads(envelope.read_bytes().decode("utf-8"))
    elif isinstance(envelope, (bytes, bytearray, memoryview)):
        data = json.loads(bytes(envelope).decode("utf-8"))
    elif isinstance(envelope, str):
        cand = Path(envelope)
        if not envelope.lstrip().startswith("{") and cand.is_file():
            data = json.loads(cand.read_bytes().decode("utf-8"))
        else:
            data = json.loads(envelope)
    elif isinstance(envelope, dict):
        data = envelope
    else:
        return {
            "valid": False,
            "schema": "",
            "required_threshold": 0,
            "valid_count": 0,
            "valid_signers": [],
            "rejected_signatures": [],
            "payload_sha256": "",
            "checks": {"schema": False, "payload_sha256": False, "quorum_met": False},
            "errors": [f"unsupported_envelope_type:{type(envelope).__name__}"],
        }

    schema = str(data.get("schema") or data.get("schema_version") or "")
    algo = str(data.get("algorithm") or "")
    env_threshold = data.get("threshold")
    schema_ok = (
        schema == SCHEMA_VERSION
        and algo == ALGORITHM
        and isinstance(env_threshold, int)
        and not isinstance(env_threshold, bool)
        and env_threshold >= 1
    )
    if not schema_ok:
        errors.append("invalid_quorum_schema_or_threshold")

    req_threshold = int(env_threshold) if isinstance(env_threshold, int) and env_threshold >= 1 else 1
    if min_threshold is not None:
        if isinstance(min_threshold, bool) or not isinstance(min_threshold, int) or min_threshold < 1:
            errors.append("invalid_min_threshold")
        else:
            req_threshold = max(req_threshold, min_threshold)

    payload = data.get("payload")
    if not isinstance(payload, dict):
        errors.append("missing_or_invalid_payload")
        return {
            "valid": False,
            "schema": schema,
            "required_threshold": req_threshold,
            "valid_count": 0,
            "valid_signers": [],
            "rejected_signatures": [],
            "payload_sha256": "",
            "checks": {"schema": schema_ok, "payload_sha256": False, "quorum_met": False},
            "errors": errors,
        }

    canon = evidence_bundle.canonical_json_bytes(payload)
    actual_sha = hashlib.sha256(canon).hexdigest()
    sha_ok = str(data.get("payload_sha256") or "") == actual_sha
    if not sha_ok:
        errors.append("payload_sha256_mismatch")

    try:
        key_map = _load_trusted_keys(trusted_public_keys)
    except Exception as exc:
        errors.append(f"invalid_trusted_keys:{exc}")
        key_map = {}

    auth_ids = data.get("authorized_key_ids")
    auth_set = set(auth_ids) if isinstance(auth_ids, list) else None

    valid_signers: set[str] = set()
    rejected: list[dict[str, str]] = []
    sigs = data.get("signatures")
    if not isinstance(sigs, list):
        errors.append("missing_signatures_list")
        sigs = []

    signing_msg = _SIGNING_DOMAIN + canon
    for entry in sigs:
        if not isinstance(entry, dict):
            rejected.append({"key_id": "", "reason": "malformed_signature_entry"})
            continue
        kid = str(entry.get("key_id") or "")
        sig_b64 = entry.get("signature_b64")
        if kid in valid_signers:
            rejected.append({"key_id": kid, "reason": "duplicate_signer"})
            continue
        if auth_set is not None and kid not in auth_set:
            rejected.append({"key_id": kid, "reason": "unauthorized_key_id"})
            continue
        pub = key_map.get(kid)
        if pub is None:
            rejected.append({"key_id": kid, "reason": "untrusted_key_id"})
            continue
        if not isinstance(sig_b64, str) or not sig_b64:
            rejected.append({"key_id": kid, "reason": "missing_signature_b64"})
            continue
        try:
            padded = sig_b64 + ("=" * (-len(sig_b64) % 4))
            sig_raw = base64.urlsafe_b64decode(padded.encode("ascii"))
            pub.verify(sig_raw, signing_msg)
            valid_signers.add(kid)
        except Exception:
            rejected.append({"key_id": kid, "reason": "invalid_ed25519_signature"})

    quorum_met = len(valid_signers) >= req_threshold
    if not quorum_met:
        errors.append(f"quorum_not_met:{len(valid_signers)}_of_{req_threshold}")

    valid = schema_ok and sha_ok and quorum_met and not errors
    return {
        "valid": valid,
        "schema": schema,
        "required_threshold": req_threshold,
        "valid_count": len(valid_signers),
        "valid_signers": sorted(valid_signers),
        "rejected_signatures": rejected,
        "payload_sha256": actual_sha,
        "checks": {
            "schema": schema_ok,
            "payload_sha256": sha_ok,
            "quorum_met": quorum_met,
        },
        "errors": errors,
    }


def _run_self_check() -> int:
    import statistics
    import time

    # Generate 3 trusted signers (Alice, Bob, Carol) + 1 untrusted attacker (Mallory)
    alice = ed25519_signer.generate_keypair()
    bob = ed25519_signer.generate_keypair()
    carol = ed25519_signer.generate_keypair()
    mallory = ed25519_signer.generate_keypair()
    trusted = {
        "alice": alice["public_key_pem"],
        "bob": bob["public_key_pem"],
        "carol": carol["public_key_pem"],
    }
    payload = {"action": "release_signoff", "version": "2.2.0", "verdict": "allow"}

    # 1. Create 2-of-3 quorum envelope; 1 signature must FAIL, 2 distinct signatures must PASS
    env0 = create_quorum_envelope(
        payload,
        threshold=2,
        authorized_key_ids=[alice["key_id"], bob["key_id"], carol["key_id"]],
    )
    env1 = add_quorum_signature(env0, alice["private_key_pem"], signer_id="alice")
    v_one = verify_quorum_envelope(env1, trusted)

    # Duplicate signer attack (Alice tries to sign twice via crafted envelope) -> MUST FAIL!
    dup_env = copy.deepcopy(env1)
    dup_env["signatures"].append(dict(env1["signatures"][0]))
    v_dup = verify_quorum_envelope(dup_env, trusted)

    # Untrusted key (Mallory) + Alice -> MUST FAIL!
    mallory_env = create_quorum_envelope(payload, threshold=2)
    mallory_env = add_quorum_signature(mallory_env, alice["private_key_pem"], signer_id="alice")
    mallory_env = add_quorum_signature(mallory_env, mallory["private_key_pem"], signer_id="mallory")
    v_mallory = verify_quorum_envelope(mallory_env, trusted)

    # 2 distinct trusted signatures (Alice + Bob) -> MUST PASS!
    env2 = add_quorum_signature(env1, bob["private_key_pem"], signer_id="bob")
    v_two = verify_quorum_envelope(env2, trusted)

    # 1-byte payload tamper -> MUST FAIL!
    tampered = copy.deepcopy(env2)
    tampered["payload"]["verdict"] = "block"
    v_tamper = verify_quorum_envelope(tampered, trusted)

    # Micro-benchmark 2-of-3 verification (200 reps)
    ver_us = []
    for _ in range(200):
        t0 = time.perf_counter()
        assert verify_quorum_envelope(env2, trusted)["valid"]
        ver_us.append((time.perf_counter() - t0) * 1e6)

    ok = (
        not v_one["valid"]
        and not v_dup["valid"]
        and any(r["reason"] == "duplicate_signer" for r in v_dup["rejected_signatures"])
        and not v_mallory["valid"]
        and any(r["reason"] == "untrusted_key_id" for r in v_mallory["rejected_signatures"])
        and v_two["valid"]
        and v_two["valid_count"] == 2
        and not v_tamper["valid"]
    )
    print(
        f"SCHEMA={SCHEMA_VERSION} 2_of_3_verify_med={statistics.median(ver_us):.1f}us "
        f"dup_rejected={not v_dup['valid']} tamper_rejected={not v_tamper['valid']} PASS={ok}"
    )
    return 0 if ok else 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="M-of-N Ed25519 quorum signer and verifier.")
    parser.add_argument("--self-check", action="store_true", help="Run standalone self-checks")
    sub = parser.add_subparsers(dest="cmd")

    p_sign = sub.add_parser("sign", help="Create or co-sign a quorum envelope")
    p_sign.add_argument("input_json", help="Payload JSON or existing quorum envelope JSON")
    p_sign.add_argument("--key", required=True, help="Ed25519 private key PEM path")
    p_sign.add_argument("--threshold", type=int, default=2, help="Quorum threshold M (when creating)")
    p_sign.add_argument("--signer-id", default=None, help="Optional signer label")
    p_sign.add_argument("--out", default=None, help="Optional output JSON path")

    p_ver = sub.add_parser("verify", help="Verify a quorum envelope against trusted public keys")
    p_ver.add_argument("envelope_json", help="Quorum envelope JSON path")
    p_ver.add_argument("--pub", action="append", required=True, help="Trusted Ed25519 public key PEM (repeatable)")
    p_ver.add_argument("--min-threshold", type=int, default=None, help="Minimum required quorum threshold")

    args = parser.parse_args(argv)
    if args.self_check or args.cmd is None:
        return _run_self_check()
    if args.cmd == "sign":
        obj = json.loads(Path(args.input_json).read_text(encoding="utf-8"))
        if obj.get("schema") != SCHEMA_VERSION and obj.get("schema_version") != SCHEMA_VERSION:
            obj = create_quorum_envelope(obj, threshold=args.threshold)
        signed = add_quorum_signature(obj, args.key, signer_id=args.signer_id)
        text = json.dumps(signed, indent=2, ensure_ascii=False)
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8")
        print(text)
        return 0
    if args.cmd == "verify":
        res = verify_quorum_envelope(args.envelope_json, args.pub, min_threshold=args.min_threshold)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["valid"] else 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
