"""signed_deep_verdict_pack.py -- Cryptographically Signed Deep-Verdict Pack (`rewb.signed_deep_pack.v1`).

Combines:
  * PII-free normalized deep scan report (basename-only paths)
  * `deep_verdict_explainer.explain_deep_verdict()` (exact rational Shapley /
    Banzhaf power indices, Minimal Winning Coalitions, and `evasion_k`)
  * RFC 6962 Merkle tree root & per-section inclusion proofs (`merkle_log_consistency`)
  * Ed25519 signature over the canonical RFC 6962 Merkle root (`ed25519_signer`)

Zero hand-tuned weights, zero local PII, fail-closed offline verification.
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

import deep_verdict_explainer
import ed25519_signer
import evidence_bundle
import merkle_log_consistency as mlc

__all__ = [
    "ALGORITHM",
    "SCHEMA_VERSION",
    "build_signed_deep_pack",
    "verify_signed_deep_pack",
]

SCHEMA_VERSION = "rewb.signed_deep_pack.v1"
ALGORITHM = "Ed25519"
_SIGNING_DOMAIN = b"rewb.signed_deep_pack.v1\x00"
_PATH_KEYS = frozenset({"path", "file", "target", "apk_path", "artifact_path", "source_path"})
_STRIP_KEYS = frozenset({"state_dir", "db_path", "cache_path"})


def _sanitize_value(val: Any) -> Any:
    if isinstance(val, Mapping):
        out: dict[str, Any] = {}
        for k, v in val.items():
            ks = str(k)
            if ks in _STRIP_KEYS:
                continue
            if ks in _PATH_KEYS and isinstance(v, str) and v:
                out[ks] = str(v).replace("\\", "/").rstrip("/").rsplit("/", 1)[-1] or v
            else:
                out[ks] = _sanitize_value(v)
        return out
    if isinstance(val, list):
        return [_sanitize_value(x) for x in val]
    if isinstance(val, tuple):
        return [_sanitize_value(x) for x in val]
    if isinstance(val, Path):
        return str(val).replace("\\", "/").rstrip("/").rsplit("/", 1)[-1] or val.name
    return val


def _section_leaves(sections: Mapping[str, Any]) -> tuple[list[str], list[bytes], dict[str, str]]:
    order = sorted(sections.keys())
    leaves: list[bytes] = []
    leaf_sha256: dict[str, str] = {}
    for name in order:
        canon = evidence_bundle.canonical_json_bytes(sections[name])
        leaf_bytes = name.encode() + b"\x00" + canon
        leaves.append(leaf_bytes)
        leaf_sha256[name] = hashlib.sha256(leaf_bytes).hexdigest()
    return order, leaves, leaf_sha256


def build_signed_deep_pack(
    report: Mapping[str, Any],
    *,
    private_key_pem: str | bytes | Path | None = None,
    created_at: str | None = None,
) -> dict[str, Any]:
    """Build a portable, RFC 6962 Merkle + Ed25519 signed `rewb.signed_deep_pack.v1` bundle."""
    if not isinstance(report, Mapping):
        raise TypeError(f"build_signed_deep_pack expected Mapping report, got {type(report).__name__}")

    sanitized_report = _sanitize_value(report)
    explanation = deep_verdict_explainer.explain_deep_verdict(sanitized_report)
    ts = created_at or datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
    findings_raw = sanitized_report.get("findings")
    finding_count = len(findings_raw) if isinstance(findings_raw, list) else 0
    decision = str(
        (sanitized_report.get("verdict") or {}).get("decision")
        if isinstance(sanitized_report.get("verdict"), Mapping)
        else explanation.get("decision") or "inconclusive"
    )

    sections: dict[str, Any] = {
        "explanation": explanation,
        "metadata": {
            "schema_version": SCHEMA_VERSION,
            "created_at": ts,
            "decision": decision,
            "finding_count": finding_count,
        },
        "report": sanitized_report,
    }

    leaf_order, leaves, section_sha256 = _section_leaves(sections)
    merkle_root_bytes = mlc.merkle_tree_hash(leaves)
    merkle_root_hex = merkle_root_bytes.hex()
    inclusion_proofs = {
        name: mlc.generate_inclusion_proof(leaves, idx)
        for idx, name in enumerate(leaf_order)
    }

    ed25519, serialization = ed25519_signer._load_crypto()
    ephemeral_key = private_key_pem is None
    if ephemeral_key:
        kp = ed25519_signer.generate_keypair()
        priv_bytes = kp["private_key_pem"].encode("ascii")
    else:
        assert private_key_pem is not None
        priv_bytes = ed25519_signer._read_pem_bytes(private_key_pem)

    priv = serialization.load_pem_private_key(priv_bytes, password=None)
    if not isinstance(priv, ed25519.Ed25519PrivateKey):
        raise ValueError(f"expected Ed25519 private key, got {type(priv).__name__}")
    pub = priv.public_key()
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    key_id = ed25519_signer._spki_fingerprint(pub, serialization)[:16]
    sig_raw = priv.sign(_SIGNING_DOMAIN + merkle_root_bytes)
    sig_b64 = base64.urlsafe_b64encode(sig_raw).decode("ascii").rstrip("=")

    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "created_at": ts,
        "sections": sections,
        "merkle": {
            "standard": "RFC6962",
            "leaf_order": leaf_order,
            "section_sha256": section_sha256,
            "inclusion_proofs": inclusion_proofs,
            "root_sha256": merkle_root_hex,
        },
        "signature": {
            "algorithm": ALGORITHM,
            "key_id": key_id,
            "ephemeral_key": ephemeral_key,
            "public_key_pem": pub_pem,
            "signature_b64": sig_b64,
        },
    }


def _coerce_pack(pack: Mapping[str, Any] | bytes | str | Path) -> Mapping[str, Any]:
    if isinstance(pack, Mapping):
        return pack
    if isinstance(pack, Path):
        data = json.loads(pack.read_bytes().decode("utf-8"))
    elif isinstance(pack, (bytes, bytearray, memoryview)):
        data = json.loads(bytes(pack).decode("utf-8"))
    elif isinstance(pack, str):
        cand = Path(pack)
        if not pack.lstrip().startswith("{") and cand.is_file():
            data = json.loads(cand.read_bytes().decode("utf-8"))
        else:
            data = json.loads(pack)
    else:
        raise TypeError(f"unsupported pack type: {type(pack).__name__}")
    if not isinstance(data, Mapping):
        raise ValueError("signed deep pack root must be a JSON object")
    return data


def verify_signed_deep_pack(
    pack: Mapping[str, Any] | bytes | str | Path,
    *,
    public_key_pem: str | bytes | Path | None = None,
) -> dict[str, Any]:
    """Fail-closed offline verification of RFC 6962 Merkle root, inclusion proofs, and Ed25519 signature."""
    errors: list[str] = []
    try:
        data = _coerce_pack(pack)
    except Exception as exc:
        return {
            "valid": False,
            "schema_version": "",
            "merkle_root_sha256": "",
            "key_id": "",
            "tampered_sections": [],
            "checks": {
                "schema": False,
                "section_hashes": False,
                "merkle_root": False,
                "inclusion_proofs": False,
                "ed25519_signature": False,
                "key_id": False,
            },
            "errors": [f"invalid_pack:{exc}"],
        }

    schema = str(data.get("schema_version") or data.get("schema") or "")
    schema_ok = schema == SCHEMA_VERSION
    if not schema_ok:
        errors.append(f"unexpected_schema:{schema}")

    sections = data.get("sections")
    merkle = data.get("merkle")
    sig_block = data.get("signature")
    if not isinstance(sections, Mapping) or not isinstance(merkle, Mapping) or not isinstance(sig_block, Mapping):
        errors.append("missing_required_pack_blocks")
        return {
            "valid": False,
            "schema_version": schema,
            "merkle_root_sha256": "",
            "key_id": "",
            "tampered_sections": [],
            "checks": {
                "schema": schema_ok,
                "section_hashes": False,
                "merkle_root": False,
                "inclusion_proofs": False,
                "ed25519_signature": False,
                "key_id": False,
            },
            "errors": errors,
        }

    leaf_order, leaves, actual_section_sha = _section_leaves(sections)
    actual_root_bytes = mlc.merkle_tree_hash(leaves)
    actual_root_hex = actual_root_bytes.hex()

    claimed_order = list(merkle.get("leaf_order") or [])
    claimed_sec_sha = merkle.get("section_sha256") if isinstance(merkle.get("section_sha256"), Mapping) else {}
    tampered_sections: list[str] = []
    if claimed_order != leaf_order:
        errors.append("leaf_order_mismatch")
    for name in leaf_order:
        if claimed_sec_sha.get(name) != actual_section_sha[name]:
            tampered_sections.append(name)
            errors.append(f"tampered_section:{name}")
    section_hashes_ok = claimed_order == leaf_order and not tampered_sections

    claimed_root_hex = str(merkle.get("root_sha256") or "")
    merkle_root_ok = claimed_root_hex == actual_root_hex
    if not merkle_root_ok:
        errors.append("merkle_root_mismatch")

    claimed_proofs = merkle.get("inclusion_proofs") if isinstance(merkle.get("inclusion_proofs"), Mapping) else {}
    inclusion_ok = True
    for idx, name in enumerate(leaf_order):
        proof_hex = claimed_proofs.get(name)
        if not isinstance(proof_hex, list) or not mlc.verify_inclusion_proof(
            leaves[idx], idx, len(leaves), proof_hex, actual_root_hex
        ):
            inclusion_ok = False
            errors.append(f"inclusion_proof_failed:{name}")

    sig_ok = False
    key_id_ok = False
    actual_key_id = ""
    claimed_key_id = str(sig_block.get("key_id") or "")
    if str(sig_block.get("algorithm") or "") != ALGORITHM:
        errors.append("unexpected_signature_algorithm")
    else:
        pub_src = public_key_pem if public_key_pem is not None else sig_block.get("public_key_pem")
        sig_b64 = sig_block.get("signature_b64")
        if pub_src is None or not isinstance(sig_b64, str) or not sig_b64:
            errors.append("missing_public_key_or_signature")
        else:
            try:
                ed25519, serialization = ed25519_signer._load_crypto()
                pub = serialization.load_pem_public_key(ed25519_signer._read_pem_bytes(pub_src))
                if not isinstance(pub, ed25519.Ed25519PublicKey):
                    errors.append(f"invalid_public_key_type:{type(pub).__name__}")
                else:
                    actual_key_id = ed25519_signer._spki_fingerprint(pub, serialization)[:16]
                    key_id_ok = claimed_key_id == actual_key_id
                    if not key_id_ok:
                        errors.append("key_id_mismatch")
                    padded = sig_b64 + ("=" * (-len(sig_b64) % 4))
                    sig_raw = base64.urlsafe_b64decode(padded.encode("ascii"))
                    pub.verify(sig_raw, _SIGNING_DOMAIN + actual_root_bytes)
                    sig_ok = True
            except Exception as exc:
                errors.append(f"ed25519_verification_failed:{type(exc).__name__}")

    valid = (
        schema_ok
        and section_hashes_ok
        and merkle_root_ok
        and inclusion_ok
        and sig_ok
        and key_id_ok
        and not errors
    )
    return {
        "valid": valid,
        "schema_version": schema,
        "merkle_root_sha256": actual_root_hex,
        "key_id": actual_key_id or claimed_key_id,
        "tampered_sections": tampered_sections,
        "checks": {
            "schema": schema_ok,
            "section_hashes": section_hashes_ok,
            "merkle_root": merkle_root_ok,
            "inclusion_proofs": inclusion_ok,
            "ed25519_signature": sig_ok,
            "key_id": key_id_ok,
        },
        "errors": errors,
    }


def _run_self_check() -> int:
    import statistics
    import time

    report = {
        "path": "/var/intake/dropper.exe",
        "verdict": {
            "decision": "block",
            "reasons": ["killchain.native.verified_cfg_injector", "pe.injection.triplet"],
            "severity_counts": {"high": 2, "medium": 0, "low": 0, "info": 0},
            "budget_ok": True,
            "total_p90_s": 0.015,
        },
        "findings": [
            {
                "rule": "killchain.native.verified_cfg_injector",
                "severity": "high",
                "message": "CFG injection chain with anti-debug",
                "evidence": {"mitre": ["T1055"]},
            },
            {
                "rule": "pe.injection.triplet",
                "severity": "high",
                "message": "VirtualAllocEx + WriteProcessMemory + CreateRemoteThread",
                "evidence": {"apis": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]},
            },
        ],
        "route": {"domain": "pe", "goals": ["(VerdictDoc, artifact)"], "rationale": "safety"},
    }

    kp = ed25519_signer.generate_keypair()
    kp_wrong = ed25519_signer.generate_keypair()

    pack = build_signed_deep_pack(report, private_key_pem=kp["private_key_pem"])
    # Ensure path sanitized to basename (zero host path PII)
    sanitized_ok = pack["sections"]["report"]["path"] == "dropper.exe"
    v_ok = verify_signed_deep_pack(pack)
    v_pub_ok = verify_signed_deep_pack(pack, public_key_pem=kp["public_key_pem"])
    v_wrong_pub = verify_signed_deep_pack(pack, public_key_pem=kp_wrong["public_key_pem"])

    # 1-bit tamper in findings -> MUST fail
    t_findings = copy.deepcopy(pack)
    t_findings["sections"]["report"]["findings"][0]["severity"] = "low"
    v_tamper_findings = verify_signed_deep_pack(t_findings)

    # 1-bit tamper in explanation -> MUST fail
    t_exp = copy.deepcopy(pack)
    t_exp["sections"]["explanation"]["evasion_k"] = 999
    v_tamper_exp = verify_signed_deep_pack(t_exp)

    # 1-bit tamper in signature -> MUST fail
    t_sig = copy.deepcopy(pack)
    sb = t_sig["signature"]["signature_b64"]
    t_sig["signature"]["signature_b64"] = ("A" if sb[0] != "A" else "B") + sb[1:]
    v_tamper_sig = verify_signed_deep_pack(t_sig)

    # Ephemeral key self-verifying pack
    pack_eph = build_signed_deep_pack(report)
    v_eph = verify_signed_deep_pack(pack_eph)

    # Micro-benchmark build + verify (100 reps)
    b_us, v_us = [], []
    for _ in range(100):
        t0 = time.perf_counter()
        p = build_signed_deep_pack(report, private_key_pem=kp["private_key_pem"])
        b_us.append((time.perf_counter() - t0) * 1e6)
        t1 = time.perf_counter()
        assert verify_signed_deep_pack(p)["valid"]
        v_us.append((time.perf_counter() - t1) * 1e6)

    ok = (
        sanitized_ok
        and v_ok["valid"]
        and v_pub_ok["valid"]
        and v_eph["valid"]
        and not v_wrong_pub["valid"]
        and not v_tamper_findings["valid"]
        and "report" in v_tamper_findings["tampered_sections"]
        and not v_tamper_exp["valid"]
        and "explanation" in v_tamper_exp["tampered_sections"]
        and not v_tamper_sig["valid"]
    )
    print(
        f"SCHEMA={SCHEMA_VERSION} build_med={statistics.median(b_us):.1f}us "
        f"verify_med={statistics.median(v_us):.1f}us root={v_ok['merkle_root_sha256'][:16]} PASS={ok}"
    )
    return 0 if ok else 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build or verify a signed deep-verdict pack.")
    parser.add_argument("report_json", nargs="?", default=None, help="Deep scan report JSON file")
    parser.add_argument("--sign-key", default=None, help="Optional Ed25519 private key PEM file")
    parser.add_argument("--out", default=None, help="Optional output pack JSON file")
    parser.add_argument("--verify", default=None, help="Verify an existing signed deep pack JSON file")
    parser.add_argument("--verify-pub", default=None, help="Optional Ed25519 public key PEM file")
    parser.add_argument("--self-check", action="store_true", help="Run standalone self-checks")
    args = parser.parse_args(argv)

    if args.self_check:
        return _run_self_check()
    if args.verify:
        res = verify_signed_deep_pack(args.verify, public_key_pem=args.verify_pub)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["valid"] else 1
    if args.report_json:
        rep = json.loads(Path(args.report_json).read_text(encoding="utf-8"))
        pack = build_signed_deep_pack(rep, private_key_pem=args.sign_key)
        text = json.dumps(pack, indent=2, ensure_ascii=False)
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8")
        print(text)
        return 0
    return _run_self_check()


if __name__ == "__main__":
    raise SystemExit(main())
